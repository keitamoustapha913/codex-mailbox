"""Private, rollback-isolated ledger for runtime qualification incidents."""

from datetime import timedelta
from hashlib import sha256
import json
import os
import re
from uuid import uuid4

from notification_store import NotificationStore, RUNTIME_EVENT, now_timestamp, parse_timestamp


FILENAME = "runtime-events.db"
HEX = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
STATE = "qualification_required"
REASON = "unqualified_fingerprint"
ALERT_LIFETIME = timedelta(minutes=15)

DEFINITION = {
    "name": RUNTIME_EVENT,
    "description": "A verified local App Server executable needs mailbox qualification. Native mailbox execution is held.",
    "delivery": ["webhook"],
    "inputSchema": {
        "type": "object", "properties": {"runtime_alerts": {"type": "boolean", "const": True}},
        "required": ["runtime_alerts"], "additionalProperties": False,
    },
    "payloadSchema": {
        "type": "object",
        "properties": {
            "incident_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
            "fingerprint": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "version": {"type": "string", "pattern": "^[0-9]{1,6}\\.[0-9]{1,6}\\.[0-9]{1,6}$"},
            "observed_at": {"type": "string", "format": "date-time"},
            "state": {"type": "string", "const": STATE},
            "reason": {"type": "string", "const": REASON},
            "execution_held": {"type": "boolean", "const": True},
        },
        "required": ["incident_id", "fingerprint", "version", "observed_at", "state", "reason", "execution_held"],
        "additionalProperties": False,
    },
}


def valid_payload(value):
    return (isinstance(value, dict) and set(value) == set(DEFINITION["payloadSchema"]["required"])
            and isinstance(value["incident_id"], str) and re.fullmatch(r"[0-9a-f]{32}", value["incident_id"])
            and isinstance(value["fingerprint"], str) and HEX.fullmatch(value["fingerprint"])
            and isinstance(value["version"], str) and VERSION.fullmatch(value["version"])
            and isinstance(value["observed_at"], str) and len(value["observed_at"]) <= 32
            and bool(parse_timestamp(value["observed_at"])) and value["state"] == STATE
            and value["reason"] == REASON and value["execution_held"] is True)


class RuntimeAlerts(NotificationStore):
    """Reuse subscription, lease and retention machinery without sharing report selectors."""

    event_name = RUNTIME_EVENT

    def __init__(self, report_store):
        self.report_store = report_store
        database = report_store.database.with_name(FILENAME)
        report_store._validate_database()
        try:
            fd = os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        super().__init__(database, max_outbox=200)
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS runtime_incidents (
                endpoint TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, observed_at TEXT NOT NULL
            )""")

    def _report_settings(self):
        with self.report_store.connect() as db:
            return tuple(db.execute("SELECT enabled,epoch FROM notification_settings WHERE singleton=1").fetchone())

    def _sync_settings(self, db):
        enabled, epoch = self._report_settings()
        prior = db.execute("SELECT enabled,epoch FROM notification_settings WHERE singleton=1").fetchone()
        if tuple(prior) != (enabled, epoch):
            db.execute("UPDATE notification_settings SET enabled=?,epoch=?,updated_at=? WHERE singleton=1",
                       (enabled, epoch, now_timestamp()))
            db.execute("UPDATE notification_subscriptions SET active=0,updated_at=? WHERE active=1",
                       (now_timestamp(),))
            db.execute("""UPDATE notification_deliveries SET state='disabled', lease_token=NULL,
                lease_until=NULL, updated_at=? WHERE state IN ('pending','retrying','leased')""", (now_timestamp(),))
        return enabled, epoch

    def status(self):
        result = super().status()
        enabled, epoch = self._report_settings()
        return {**result, "enabled": bool(enabled), "epoch": epoch}

    def create_subscription(self, *args, **kwargs):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._sync_settings(db)
        return super().create_subscription(*args, **kwargs)

    def claim_deliveries(self, **kwargs):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._sync_settings(db)
        return super().claim_deliveries(**kwargs)

    def reconcile_completion_intents(self, *, limit=100):
        return 0  # Runtime event and all initial delivery rows commit together.

    def observe(self, endpoint, version, fingerprint, *, qualified):
        if not VERSION.fullmatch(version) or not HEX.fullmatch(fingerprint):
            raise ValueError("Invalid runtime identity.")
        key = sha256(endpoint.encode()).hexdigest()
        now = now_timestamp()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if qualified:
                db.execute("DELETE FROM runtime_incidents WHERE endpoint=?", (key,))
                return
            prior = db.execute("SELECT fingerprint FROM runtime_incidents WHERE endpoint=?", (key,)).fetchone()
            if prior and prior[0] == fingerprint:
                return
            if prior is None and db.execute("SELECT count(*) FROM runtime_incidents").fetchone()[0] >= 64:
                return
            db.execute("INSERT OR REPLACE INTO runtime_incidents VALUES (?,?,?)", (key, fingerprint, now))
            enabled, epoch = self._sync_settings(db)
            if not enabled:
                return
            recipients = db.execute("""SELECT subscription_id,expires_at FROM notification_subscriptions
                WHERE active=1 AND expires_at>? ORDER BY subscription_id""", (now,)).fetchall()
            active = db.execute("""SELECT count(*) FROM notification_deliveries WHERE
                state IN ('pending','retrying','leased') AND expires_at>?""", (now,)).fetchone()[0]
            if not recipients or active + len(recipients) > self.max_outbox:
                if recipients:
                    db.execute("UPDATE notification_settings SET dropped=dropped+1 WHERE singleton=1")
                return
            incident = uuid4().hex
            event_id = "runtime_" + incident
            payload = dict(incident_id=incident, version=version, fingerprint=fingerprint,
                           observed_at=now, state=STATE, reason=REASON, execution_held=True)
            # The sidecar reuses generic lease and retention columns; internal IDs
            # never represent a mailbox task or a native thread.
            db.execute("INSERT INTO notification_events VALUES (?,?,?,?,?,?,?)",
                       (event_id, incident, key, RUNTIME_EVENT, now, epoch, json.dumps(payload)))
            expiry = (parse_timestamp(now) + ALERT_LIFETIME).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            db.executemany("""INSERT INTO notification_deliveries
                (event_id,subscription_id,epoch,state,attempts,next_attempt_at,expires_at,created_at,updated_at)
                VALUES (?,?,?,'pending',0,?,?,?,?)""",
                [(event_id, sid, epoch, now, min(lease, expiry), now, now) for sid, lease in recipients])
