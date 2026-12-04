"""Private SQLite state for opt-in report-ready notification delivery.

This module shares the mailbox database so an adapter-confirmed report and its
notification intent can commit in one transaction. It contains no transport
code and never stores report or prompt contents.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from urllib.parse import urlsplit


EVENT_NAME = "mailbox.report_ready"
RUNTIME_EVENT = "mailbox.runtime_qualification_required"
ID_PATTERN = re.compile(r"[0-9a-f]{32}")
MAX_SUBSCRIPTION_SECONDS = 30 * 24 * 60 * 60
MAX_ACTIVE_SUBSCRIPTIONS = 500
MAX_ACTIVE_PER_PRINCIPAL = 25
MAX_ATTEMPTS = 6
MAX_CLAIM_LIMIT = 100
MAX_PRUNE_BATCH = 100


def now_timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_timestamp(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("Timestamp is invalid.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        raise ValueError("Timestamp is invalid.") from None
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include a timezone.")
    return parsed.astimezone(UTC)


def ensure_schema(db: sqlite3.Connection, event_name=EVENT_NAME) -> None:
    """Apply additive notification migrations."""
    if event_name not in (EVENT_NAME, RUNTIME_EVENT):
        raise ValueError("Unsupported notification ledger.")
    db.execute("""CREATE TABLE IF NOT EXISTS notification_settings (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
        epoch INTEGER NOT NULL DEFAULT 0,
        dropped INTEGER NOT NULL DEFAULT 0,
        queue_limit INTEGER NOT NULL DEFAULT 1000,
        retention_seconds INTEGER NOT NULL DEFAULT 604800,
        updated_at TEXT NOT NULL
    )""")
    settings_columns = {row["name"] for row in db.execute("PRAGMA table_info(notification_settings)")}
    if "queue_limit" not in settings_columns:
        db.execute("ALTER TABLE notification_settings ADD COLUMN queue_limit INTEGER NOT NULL DEFAULT 1000")
    if "retention_seconds" not in settings_columns:
        db.execute("ALTER TABLE notification_settings ADD COLUMN retention_seconds INTEGER NOT NULL DEFAULT 604800")
    db.execute(
        "INSERT OR IGNORE INTO notification_settings(singleton, enabled, epoch, dropped, updated_at) VALUES (1, 0, 0, 0, ?)"
        , (now_timestamp(),)
    )
    db.execute("""CREATE TABLE IF NOT EXISTS notification_subscriptions (
        subscription_id TEXT PRIMARY KEY,
        principal TEXT NOT NULL,
        callback_url TEXT NOT NULL,
        secret TEXT NOT NULL,
        previous_secret TEXT,
        previous_secret_until TEXT,
        session_filter TEXT,
        task_filter TEXT,
        expires_at TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS notification_subscriptions_principal ON notification_subscriptions(principal, active, expires_at)")
    db.execute(f"""CREATE TABLE IF NOT EXISTS notification_events (
        event_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL UNIQUE,
        session_id TEXT NOT NULL,
        event_name TEXT NOT NULL CHECK (event_name = '{event_name}'),
        event_time TEXT NOT NULL,
        created_epoch INTEGER NOT NULL,
        payload_json TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS notification_deliveries (
        delivery_id INTEGER PRIMARY KEY,
        event_id TEXT NOT NULL REFERENCES notification_events(event_id),
        subscription_id TEXT NOT NULL REFERENCES notification_subscriptions(subscription_id),
        epoch INTEGER NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('pending', 'leased', 'retrying', 'delivered', 'failed', 'expired', 'disabled')),
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        lease_token TEXT,
        lease_until TEXT,
        failure_category TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (event_id, subscription_id)
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS notification_delivery_queue ON notification_deliveries(state, next_attempt_at, expires_at)")
    db.execute("CREATE INDEX IF NOT EXISTS notification_delivery_event ON notification_deliveries(event_id)")
    db.execute("""CREATE TABLE IF NOT EXISTS notification_completion_intents (
        task_id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        completed_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        recipients_json TEXT NOT NULL,
        processed INTEGER NOT NULL DEFAULT 0 CHECK (processed IN (0, 1)),
        created_at TEXT NOT NULL,
        processed_at TEXT
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS notification_intent_queue ON notification_completion_intents(processed, created_at)")


class NotificationStore:
    """Transactional notification state layered into the existing mailbox database."""

    event_name = EVENT_NAME

    def __init__(self, database: Path, *, max_outbox: int = 1000, retention_seconds: int = 7 * 24 * 60 * 60,
                 migrate: bool = True):
        if not isinstance(max_outbox, int) or not 1 <= max_outbox <= 100_000:
            raise ValueError("Queue limit is invalid.")
        if not isinstance(retention_seconds, int) or not 60 <= retention_seconds <= 30 * 24 * 60 * 60:
            raise ValueError("Retention period is invalid.")
        self.database = Path(database)
        self.max_outbox = max_outbox
        self.retention_seconds = retention_seconds
        self.initialized = self.database.exists()
        if self.initialized:
            self._validate_database()
            if migrate:
                with self.connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    ensure_schema(db, self.event_name)
                    db.execute("UPDATE notification_settings SET queue_limit = ?, retention_seconds = ? WHERE singleton = 1",
                               (max_outbox, retention_seconds))

    def _tables_exist(self) -> bool:
        if not self.database.exists():
            return False
        with self.connect() as db:
            return db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'notification_settings'").fetchone() is not None

    def _validate_database(self) -> None:
        info = self.database.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise PermissionError("The mailbox database must be owner-only (0600).")
        parent = self.database.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid()
                or stat.S_IMODE(parent.st_mode) != 0o700):
            raise PermissionError("The mailbox state directory must be owner-only (0700).")

    @contextmanager
    def connect(self):
        if not self.database.exists():
            raise ValueError("Mailbox database is not initialized.")
        self._validate_database()
        with closing(sqlite3.connect(self.database, timeout=1.0)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            yield db

    @staticmethod
    def deterministic_event_id(task_id: str) -> str | None:
        if not ID_PATTERN.fullmatch(task_id):
            return None
        return "evt_" + sha256((EVENT_NAME + ":" + task_id).encode()).hexdigest()[:32]

    @staticmethod
    def _filter_id(value: str | None, field: str) -> str | None:
        if value is not None and (not isinstance(value, str) or not ID_PATTERN.fullmatch(value)):
            raise ValueError(f"{field} must be a 32-character lowercase hexadecimal ID.")
        return value

    def _safe_subscription(self, row: sqlite3.Row, now: str) -> dict:
        return {
            "subscription_id": row["subscription_id"],
            "event_name": self.event_name,
            "session_filter": row["session_filter"],
            "task_filter": row["task_filter"],
            "expires_at": row["expires_at"],
            "active": bool(row["active"] and row["expires_at"] > now),
            "created_at": row["created_at"],
        }

    def status(self) -> dict:
        empty = {
            "enabled": False, "epoch": 0, "subscriptions_active": 0,
            "pending": 0, "retrying": 0, "leased": 0, "delivered": 0,
            "failed": 0, "expired": 0, "disabled": 0,
            "completion_intents_pending": 0, "intents_pending": 0,
            "queue_limit": self.max_outbox, "dropped": 0,
        }
        if not self._tables_exist():
            return empty
        now = now_timestamp()
        with self.connect() as db:
            settings = db.execute("SELECT enabled, epoch, dropped, queue_limit FROM notification_settings WHERE singleton = 1").fetchone()
            if settings is None:
                return empty
            counts = {row["state"]: row["count"] for row in db.execute(
                "SELECT state, COUNT(*) AS count FROM notification_deliveries GROUP BY state"
            )}
            active = db.execute(
                "SELECT COUNT(*) FROM notification_subscriptions WHERE active = 1 AND expires_at > ?", (now,)
            ).fetchone()[0]
            intents = db.execute("SELECT COUNT(*) FROM notification_completion_intents WHERE processed = 0 AND expires_at > ?", (now,)).fetchone()[0]
        return {
            "enabled": bool(settings["enabled"]), "epoch": settings["epoch"],
            "subscriptions_active": active,
            **{name: int(counts.get(name, 0)) for name in ("pending", "retrying", "leased", "delivered", "failed", "expired", "disabled")},
            "completion_intents_pending": intents,
            "intents_pending": intents,
            "queue_limit": settings["queue_limit"], "dropped": settings["dropped"],
        }

    def set_enabled(self, enabled: bool) -> dict:
        if not isinstance(enabled, bool):
            raise ValueError("Notification state must be enabled or disabled.")
        now = now_timestamp()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT enabled FROM notification_settings WHERE singleton = 1").fetchone()
            if bool(current["enabled"]) != enabled:
                db.execute("UPDATE notification_settings SET enabled = ?, epoch = epoch + 1, updated_at = ? WHERE singleton = 1", (int(enabled), now))
            if not enabled:
                db.execute("""UPDATE notification_deliveries SET state = 'disabled', lease_token = NULL,
                           lease_until = NULL, updated_at = ? WHERE state IN ('pending', 'retrying', 'leased')""", (now,))
                db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE processed = 0", (now,))
                db.execute("UPDATE notification_subscriptions SET active = 0, updated_at = ? WHERE active = 1", (now,))
        return self.status()

    def create_subscription(
        self, subscription_id: str, principal: str, callback_url: str, secret: str, *,
        session_filter: str | None = None, task_filter: str | None = None,
        expires_at: str, challenge_verified: bool = False,
        previous_secret: str | None = None, previous_secret_until: str | None = None,
        expected_epoch: int | None = None,
    ) -> dict:
        self._filter_id(session_filter, "Session filter")
        self._filter_id(task_filter, "Task filter")
        if not challenge_verified:
            raise ValueError("Callback challenge must be verified before storing a subscription.")
        if not isinstance(subscription_id, str) or not 1 <= len(subscription_id) <= 128 or not subscription_id.isprintable():
            raise ValueError("Subscription ID is invalid.")
        if not isinstance(principal, str) or not 1 <= len(principal) <= 256 or not principal.isprintable():
            raise ValueError("Subscription principal is invalid.")
        if not isinstance(secret, str) or not 16 <= len(secret) <= 4096:
            raise ValueError("Subscription signing secret is invalid.")
        if previous_secret is not None and (not isinstance(previous_secret, str) or not 16 <= len(previous_secret) <= 4096):
            raise ValueError("Previous subscription signing secret is invalid.")
        try:
            callback = urlsplit(callback_url) if isinstance(callback_url, str) and len(callback_url) <= 2048 else None
        except ValueError:
            raise ValueError("Callback URL is invalid.") from None
        if callback is None or callback.scheme != "https" or not callback.hostname or callback.username or callback.password or callback.fragment:
            raise ValueError("Callback URL is invalid.")
        now = now_timestamp()
        expires = parse_timestamp(expires_at)
        if expires <= parse_timestamp(now) or (expires - parse_timestamp(now)).total_seconds() > MAX_SUBSCRIPTION_SECONDS:
            raise ValueError("Subscription expiry is outside the allowed period.")
        if previous_secret_until is not None:
            parse_timestamp(previous_secret_until)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            settings = db.execute("SELECT enabled, epoch FROM notification_settings WHERE singleton = 1").fetchone()
            if settings is None or not settings["enabled"] or (expected_epoch is not None and settings["epoch"] != expected_epoch):
                raise ValueError("Notifications must be enabled before creating a subscription.")
            if session_filter is not None:
                session = db.execute("SELECT registered FROM sessions WHERE session_id = ?", (session_filter,)).fetchone()
                if session is None or not session["registered"]:
                    raise ValueError("Subscription session filter is unavailable.")
            if task_filter is not None:
                task = db.execute("SELECT session_id FROM tasks WHERE task_id = ?", (task_filter,)).fetchone()
                if task is None or (session_filter is not None and task["session_id"] != session_filter):
                    raise ValueError("Subscription task filter is unavailable.")
            existing = db.execute("SELECT principal, secret FROM notification_subscriptions WHERE subscription_id = ?", (subscription_id,)).fetchone()
            if existing is not None and existing["principal"] != principal:
                raise ValueError("Subscription ID is already in use.")
            active_counts = db.execute("""SELECT COUNT(*) AS all_count,
                SUM(CASE WHEN principal = ? THEN 1 ELSE 0 END) AS principal_count
                FROM notification_subscriptions WHERE active = 1 AND expires_at > ? AND subscription_id != ?""", (principal, now, subscription_id)).fetchone()
            if active_counts["all_count"] >= MAX_ACTIVE_SUBSCRIPTIONS or (active_counts["principal_count"] or 0) >= MAX_ACTIVE_PER_PRINCIPAL:
                raise ValueError("Active subscription limit has been reached.")
            if existing is not None:
                old_secret = existing["secret"]
                grace_end = (datetime.now(UTC) + timedelta(minutes=5)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                db.execute("""UPDATE notification_subscriptions SET callback_url = ?, secret = ?,
                    previous_secret = ?, previous_secret_until = ?, session_filter = ?, task_filter = ?,
                    expires_at = ?, active = 1, updated_at = ? WHERE subscription_id = ? AND principal = ?""",
                    (callback_url, secret, old_secret, grace_end, session_filter, task_filter,
                     expires.isoformat(timespec="milliseconds").replace("+00:00", "Z"), now, subscription_id, principal))
            else:
                try:
                    db.execute("""INSERT INTO notification_subscriptions
                        (subscription_id, principal, callback_url, secret, previous_secret, previous_secret_until,
                         session_filter, task_filter, expires_at, active, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)""",
                        (subscription_id, principal, callback_url, secret, previous_secret, previous_secret_until,
                         session_filter, task_filter, expires.isoformat(timespec="milliseconds").replace("+00:00", "Z"), now, now))
                except sqlite3.IntegrityError:
                    raise ValueError("Subscription ID is already in use.") from None
            row = db.execute("SELECT * FROM notification_subscriptions WHERE subscription_id = ?", (subscription_id,)).fetchone()
        return self._safe_subscription(row, now)

    def list_subscriptions(self, principal: str | None = None, *, include_principal: bool = False) -> list[dict]:
        if not self._tables_exist():
            return []
        now = now_timestamp()
        with self.connect() as db:
            if principal is None:
                rows = db.execute("SELECT * FROM notification_subscriptions ORDER BY created_at, subscription_id").fetchall()
            else:
                rows = db.execute("SELECT * FROM notification_subscriptions WHERE principal = ? ORDER BY created_at, subscription_id", (principal,)).fetchall()
        summaries = [self._safe_subscription(row, now) for row in rows]
        if include_principal:
            for summary, row in zip(summaries, rows):
                summary["principal"] = row["principal"]
        return summaries

    def get_subscription_internal(self, subscription_id: str) -> dict | None:
        if not self._tables_exist():
            return None
        with self.connect() as db:
            row = db.execute("SELECT * FROM notification_subscriptions WHERE subscription_id = ?", (subscription_id,)).fetchone()
        return dict(row) if row is not None else None

    def unsubscribe(self, subscription_id: str, principal: str | None = None) -> bool:
        now = now_timestamp()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if principal is None:
                result = db.execute("UPDATE notification_subscriptions SET active = 0, updated_at = ? WHERE subscription_id = ? AND active = 1", (now, subscription_id))
            else:
                result = db.execute("UPDATE notification_subscriptions SET active = 0, updated_at = ? WHERE subscription_id = ? AND principal = ? AND active = 1", (now, subscription_id, principal))
            if result.rowcount:
                db.execute("""UPDATE notification_deliveries SET state = 'disabled', lease_token = NULL,
                           lease_until = NULL, updated_at = ? WHERE subscription_id = ?
                           AND state IN ('pending', 'retrying', 'leased')""", (now, subscription_id))
        return result.rowcount == 1

    def retire_legacy_subscriptions(self, dedicated_prefix: str) -> None:
        """Keep legacy history and cancel pending sends when switching resource."""
        now = now_timestamp()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""UPDATE notification_subscriptions SET active = 0, updated_at = ?
                WHERE active = 1 AND substr(principal, 1, ?) != ?""",
                       (now, len(dedicated_prefix), dedicated_prefix))
            db.execute("""UPDATE notification_deliveries SET state = 'disabled', lease_token = NULL,
                lease_until = NULL, updated_at = ? WHERE state IN ('pending', 'retrying', 'leased')
                AND subscription_id IN (SELECT subscription_id FROM notification_subscriptions
                WHERE substr(principal, 1, ?) != ?)""",
                       (now, len(dedicated_prefix), dedicated_prefix))

    def cancel_principal(self, principal: str) -> int:
        """Revoke subscriptions and pending delivery when their OAuth grant is revoked."""
        now = now_timestamp()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE notification_subscriptions SET active = 0, updated_at = ? WHERE principal = ? AND active = 1", (now, principal))
            result = db.execute("""UPDATE notification_deliveries SET state = 'disabled', lease_token = NULL,
                       lease_until = NULL, updated_at = ? WHERE subscription_id IN
                       (SELECT subscription_id FROM notification_subscriptions WHERE principal = ?)
                       AND state IN ('pending', 'retrying', 'leased')""", (now, principal))
        return result.rowcount

    def active_subscription_count(self, session_id: str, authorized_principals: set[str] | None = None) -> int:
        if not ID_PATTERN.fullmatch(session_id) or not self._tables_exist():
            return 0
        now = now_timestamp()
        with self.connect() as db:
            settings = db.execute("SELECT enabled FROM notification_settings WHERE singleton = 1").fetchone()
            if settings is None or not settings["enabled"]:
                return 0
            rows = db.execute("""SELECT s.subscription_id, s.principal FROM notification_subscriptions s
                WHERE s.active = 1 AND s.expires_at > ?
                  AND ((s.session_filter IS NULL AND s.task_filter IS NULL) OR s.session_filter = ?
                       OR s.task_filter IN (SELECT task_id FROM tasks WHERE session_id = ?))""",
                (now, session_id, session_id)).fetchall()
        return sum(1 for row in rows if authorized_principals is None or row["principal"] in authorized_principals)

    def delivery_lease_live(self, delivery_id: int, lease_token: str, epoch: int) -> bool:
        """Read-only lease fence for the final pre-send authorization check."""
        if not isinstance(delivery_id, int) or not isinstance(lease_token, str) or type(epoch) is not int:
            return False
        now = now_timestamp()
        linked = self.event_name == EVENT_NAME
        session_join = "JOIN sessions m ON m.session_id = e.session_id" if linked else ""
        registered = "AND m.registered = 1" if linked else ""
        with self.connect() as db:
            row = db.execute(f"""SELECT 1 FROM notification_deliveries d
                JOIN notification_subscriptions s USING (subscription_id)
                JOIN notification_events e USING (event_id)
                {session_join}
                JOIN notification_settings n ON n.singleton = 1
                WHERE d.delivery_id = ? AND d.state = 'leased' AND d.lease_token = ?
                  AND d.epoch = ? AND d.lease_until > ? AND d.expires_at > ?
                  AND s.active = 1 AND s.expires_at > ? {registered}
                  AND n.enabled = 1 AND n.epoch = ?""",
                (delivery_id, lease_token, epoch, now, now, now, epoch)).fetchone()
        return row is not None

    def cancel_session(self, session_id: str) -> int:
        if not ID_PATTERN.fullmatch(session_id):
            raise ValueError("Session ID is invalid.")
        now = now_timestamp()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            return self.cancel_session_in_transaction(db, session_id, now)

    @staticmethod
    def cancel_session_in_transaction(db: sqlite3.Connection, session_id: str, now: str | None = None) -> int:
        now = now or now_timestamp()
        settings = db.execute("SELECT enabled FROM notification_settings WHERE singleton = 1").fetchone()
        if settings is None or not settings["enabled"]:
            return 0
        result = db.execute("""UPDATE notification_deliveries SET state = 'disabled', lease_token = NULL,
                   lease_until = NULL, updated_at = ? WHERE event_id IN
                   (SELECT event_id FROM notification_events WHERE session_id = ?)
                   AND state IN ('pending', 'retrying', 'leased')""", (now, session_id))
        db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE session_id = ? AND processed = 0", (now, session_id))
        db.execute("""UPDATE notification_subscriptions SET active = 0, updated_at = ? WHERE active = 1
                   AND (session_filter = ? OR task_filter IN
                       (SELECT task_id FROM tasks WHERE session_id = ?))""", (now, session_id, session_id))
        return result.rowcount

    def reconcile_completion_intents(self, *, limit: int = 100) -> int:
        """Materialize bounded captured intents; never includes subscriptions added later."""
        if not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("Reconciliation limit is invalid.")
        now = now_timestamp()
        materialized = 0
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            settings = db.execute("SELECT enabled, epoch FROM notification_settings WHERE singleton = 1").fetchone()
            if settings is None:
                return 0
            if not settings["enabled"]:
                db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE processed = 0", (now,))
                return 0
            db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE processed = 0 AND expires_at <= ?", (now, now))
            db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE processed = 0 AND epoch != ?", (now, settings["epoch"]))
            rows = db.execute("SELECT task_id FROM notification_completion_intents WHERE processed = 0 ORDER BY created_at, task_id LIMIT ?", (limit,)).fetchall()
            for row in rows:
                db.execute("SAVEPOINT notification_materialize")
                try:
                    result = self.materialize_completion_intent(db, row["task_id"])
                    db.execute("RELEASE SAVEPOINT notification_materialize")
                except Exception:
                    db.execute("ROLLBACK TO SAVEPOINT notification_materialize")
                    db.execute("RELEASE SAVEPOINT notification_materialize")
                    try:
                        db.execute("UPDATE notification_settings SET dropped = dropped + 1, updated_at = ? WHERE singleton = 1", (now,))
                    except sqlite3.Error:
                        pass
                    continue
                materialized += int(result)
        return materialized

    def prune(self, *, limit: int = MAX_PRUNE_BATCH) -> int:
        """Apply bounded local retention cleanup, outside the report-completion transaction."""
        if not isinstance(limit, int) or not 1 <= limit <= MAX_PRUNE_BATCH:
            raise ValueError("Prune limit is invalid.")
        now = now_timestamp()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            settings = db.execute("SELECT retention_seconds FROM notification_settings WHERE singleton = 1").fetchone()
            if settings is None:
                return 0
            cutoff = (datetime.now(UTC) - timedelta(seconds=settings["retention_seconds"])).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            db.execute("""UPDATE notification_completion_intents SET processed = 1, processed_at = ?
                WHERE task_id IN (SELECT task_id FROM notification_completion_intents
                    WHERE processed = 0 AND expires_at <= ? LIMIT ?)""", (now, now, limit))
            changes = 0
            result = db.execute("""DELETE FROM notification_deliveries WHERE delivery_id IN
                (SELECT delivery_id FROM notification_deliveries
                 WHERE state IN ('delivered', 'failed', 'expired', 'disabled') AND updated_at < ? LIMIT ?)""", (cutoff, limit))
            changes += result.rowcount
            result = db.execute("""DELETE FROM notification_events WHERE event_id IN
                (SELECT e.event_id FROM notification_events e WHERE e.event_time < ?
                 AND NOT EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.event_id = e.event_id)
                 LIMIT ?)""", (cutoff, limit))
            changes += result.rowcount
            result = db.execute("""DELETE FROM notification_completion_intents WHERE task_id IN
                (SELECT task_id FROM notification_completion_intents WHERE processed = 1
                 AND created_at < ? LIMIT ?)""", (cutoff, limit))
            changes += result.rowcount
            result = db.execute("""DELETE FROM notification_subscriptions WHERE subscription_id IN
                (SELECT s.subscription_id FROM notification_subscriptions s
                 WHERE (s.active = 0 OR s.expires_at <= ?) AND s.updated_at < ?
                 AND NOT EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.subscription_id = s.subscription_id)
                 LIMIT ?)""", (now, cutoff, limit))
            changes += result.rowcount
        return changes

    def claim_deliveries(self, *, limit: int = 20, lease_seconds: int = 60) -> list[dict]:
        if not isinstance(limit, int) or not 1 <= limit <= MAX_CLAIM_LIMIT:
            raise ValueError("Claim limit is invalid.")
        if not isinstance(lease_seconds, int) or not 5 <= lease_seconds <= 300:
            raise ValueError("Lease duration is invalid.")
        now_dt = datetime.now(UTC)
        now = now_timestamp()
        lease_until = (now_dt + timedelta(seconds=lease_seconds)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        claimed: list[dict] = []
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""UPDATE notification_deliveries SET state = 'expired', lease_token = NULL,
                       lease_until = NULL, updated_at = ? WHERE state IN ('pending', 'retrying', 'leased')
                       AND expires_at <= ?""", (now, now))
            settings = db.execute("SELECT enabled, epoch FROM notification_settings WHERE singleton = 1").fetchone()
            if settings is None or not settings["enabled"]:
                return []
            db.execute("""UPDATE notification_deliveries SET
                       state = CASE WHEN attempts >= ? THEN 'failed' ELSE 'retrying' END,
                       failure_category = CASE WHEN attempts >= ? THEN 'other' ELSE failure_category END,
                       lease_token = NULL, lease_until = NULL, next_attempt_at = ?, updated_at = ?
                       WHERE state = 'leased' AND lease_until <= ? AND epoch = ?""",
                       (MAX_ATTEMPTS, MAX_ATTEMPTS, now, now, now, settings["epoch"]))
            db.execute("""UPDATE notification_deliveries SET state = 'disabled', lease_token = NULL,
                       lease_until = NULL, updated_at = ? WHERE state IN ('pending', 'retrying', 'leased')
                       AND epoch != ?""", (now, settings["epoch"]))
            for _ in range(limit):
                row = db.execute("""SELECT d.delivery_id FROM notification_deliveries d
                    JOIN notification_subscriptions s USING (subscription_id)
                    WHERE d.state IN ('pending', 'retrying') AND d.next_attempt_at <= ?
                      AND d.expires_at > ? AND d.epoch = ? AND s.active = 1 AND s.expires_at > ?
                    ORDER BY d.created_at, d.delivery_id LIMIT 1""", (now, now, settings["epoch"], now)).fetchone()
                if row is None:
                    break
                token = secrets.token_hex(16)
                changed = db.execute("""UPDATE notification_deliveries SET state = 'leased', attempts = attempts + 1,
                    lease_token = ?, lease_until = ?, updated_at = ? WHERE delivery_id = ?
                    AND state IN ('pending', 'retrying')""", (token, lease_until, now, row["delivery_id"]))
                if changed.rowcount != 1:
                    continue
                item = db.execute("""SELECT d.delivery_id, d.subscription_id, d.epoch, d.attempts,
                    d.expires_at, d.lease_token, s.principal, s.callback_url, s.secret,
                    s.previous_secret, s.previous_secret_until, e.event_id, e.event_name, e.event_time, e.payload_json
                    FROM notification_deliveries d JOIN notification_subscriptions s USING (subscription_id)
                    JOIN notification_events e USING (event_id) WHERE d.delivery_id = ?""", (row["delivery_id"],)).fetchone()
                claimed.append(dict(item))
        return claimed

    def complete_delivery(self, delivery_id: int, lease_token: str, epoch: int) -> bool:
        now = now_timestamp()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            settings = db.execute("SELECT enabled, epoch FROM notification_settings WHERE singleton = 1").fetchone()
            if settings is None or not settings["enabled"] or settings["epoch"] != epoch:
                return False
            row = db.execute("""UPDATE notification_deliveries SET state = 'delivered', lease_token = NULL,
                lease_until = NULL, updated_at = ? WHERE delivery_id = ? AND state = 'leased'
                AND lease_token = ? AND epoch = ? AND expires_at > ?
                AND EXISTS (SELECT 1 FROM notification_subscriptions s WHERE s.subscription_id = notification_deliveries.subscription_id AND s.active = 1 AND s.expires_at > ?)""", (now, delivery_id, lease_token, epoch, now, now))
        return row.rowcount == 1

    def retry_delivery(
        self, delivery_id: int, lease_token: str, epoch: int, *,
        next_attempt_at: str, category: str, permanent: bool = False,
    ) -> bool:
        next_dt = parse_timestamp(next_attempt_at)
        allowed = {"connect", "timeout", "http", "signature", "callback", "expired", "other"}
        if not isinstance(category, str) or category not in allowed:
            category = "other"
        now = now_timestamp()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            settings = db.execute("SELECT enabled, epoch FROM notification_settings WHERE singleton = 1").fetchone()
            row = db.execute("SELECT attempts, expires_at FROM notification_deliveries WHERE delivery_id = ? AND state = 'leased' AND lease_token = ? AND epoch = ?", (delivery_id, lease_token, epoch)).fetchone()
            if (settings is None or not settings["enabled"] or settings["epoch"] != epoch or row is None):
                return False
            if parse_timestamp(row["expires_at"]) <= parse_timestamp(now):
                state = "expired"
            elif permanent or row["attempts"] >= MAX_ATTEMPTS:
                state = "failed"
            else:
                state = "retrying"
            result = db.execute("""UPDATE notification_deliveries SET state = ?, next_attempt_at = ?,
                failure_category = ?, lease_token = NULL, lease_until = NULL, updated_at = ?
                WHERE delivery_id = ? AND state = 'leased' AND lease_token = ? AND epoch = ?""", (state, next_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z"), category, now, delivery_id, lease_token, epoch))
        return result.rowcount == 1

    def event_id_for_task(self, task_id: str) -> str | None:
        if not ID_PATTERN.fullmatch(task_id) or not self.database.exists():
            return None
        with self.connect() as db:
            row = db.execute("SELECT event_id FROM notification_events WHERE task_id = ?", (task_id,)).fetchone()
        return row["event_id"] if row is not None else None

    @staticmethod
    def capture_completion_intent(db: sqlite3.Connection, *, task_id: str, session_id: str, completed_at: str) -> str | None:
        """Capture the exact subscription audience in the same transaction as report completion."""
        settings = db.execute("SELECT enabled, epoch, queue_limit, retention_seconds FROM notification_settings WHERE singleton = 1").fetchone()
        if settings is None or not settings["enabled"]:
            return None
        if not ID_PATTERN.fullmatch(task_id) or not ID_PATTERN.fullmatch(session_id):
            return None
        session = db.execute("SELECT registered FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if session is None or not session["registered"]:
            return None
        now = now_timestamp()
        subscriptions = db.execute("""SELECT subscription_id, session_filter, task_filter, expires_at
            FROM notification_subscriptions WHERE active = 1 AND expires_at > ?""", (now,)).fetchall()
        matching = [sub for sub in subscriptions if
                    (sub["session_filter"] is None or sub["session_filter"] == session_id)
                    and (sub["task_filter"] is None or sub["task_filter"] == task_id)]
        if not matching:
            return None
        pending_count = db.execute("SELECT COUNT(*) FROM notification_completion_intents WHERE processed = 0 AND expires_at > ?", (now,)).fetchone()[0]
        if pending_count >= settings["queue_limit"]:
            db.execute("UPDATE notification_settings SET dropped = dropped + 1, updated_at = ? WHERE singleton = 1", (now,))
            return None
        expires = (datetime.now(UTC) + timedelta(seconds=settings["retention_seconds"])).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        recipients = json.dumps(sorted(sub["subscription_id"] for sub in matching), separators=(",", ":"))
        db.execute("""INSERT OR IGNORE INTO notification_completion_intents
            (task_id, session_id, epoch, completed_at, expires_at, recipients_json, processed, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)""", (task_id, session_id, settings["epoch"], completed_at, expires, recipients, now))
        row = db.execute("SELECT task_id FROM notification_completion_intents WHERE task_id = ? AND processed = 0", (task_id,)).fetchone()
        return row["task_id"] if row is not None else None

    @staticmethod
    def materialize_completion_intent(db: sqlite3.Connection, task_id: str) -> bool:
        now = now_timestamp()
        intent = db.execute("SELECT * FROM notification_completion_intents WHERE task_id = ? AND processed = 0", (task_id,)).fetchone()
        if intent is None:
            return False
        settings = db.execute("SELECT enabled, epoch, queue_limit FROM notification_settings WHERE singleton = 1").fetchone()
        if not settings or not settings["enabled"] or settings["epoch"] != intent["epoch"]:
            db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE task_id = ?", (now, task_id))
            return False
        if intent["expires_at"] <= now:
            db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE task_id = ?", (now, task_id))
            return False
        session = db.execute("SELECT registered FROM sessions WHERE session_id = ?", (intent["session_id"],)).fetchone()
        if session is None or not session["registered"]:
            db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE task_id = ?", (now, task_id))
            return False
        recipient_ids = json.loads(intent["recipients_json"])
        if not isinstance(recipient_ids, list):
            db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE task_id = ?", (now, task_id))
            return False
        active = []
        for subscription_id in recipient_ids:
            sub = db.execute("SELECT subscription_id, expires_at FROM notification_subscriptions WHERE subscription_id = ? AND active = 1 AND expires_at > ?", (subscription_id, now)).fetchone()
            if sub is not None:
                active.append(sub)
        if not active:
            db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE task_id = ?", (now, task_id))
            return False
        active_count = db.execute("SELECT COUNT(*) FROM notification_deliveries WHERE state IN ('pending', 'retrying', 'leased') AND expires_at > ?", (now,)).fetchone()[0]
        if active_count + len(active) > settings["queue_limit"]:
            return False
        event_id = NotificationStore.deterministic_event_id(task_id)
        payload = json.dumps({"task_id": task_id, "session_id": intent["session_id"], "status": "completed"}, separators=(",", ":"), sort_keys=True)
        db.execute("""INSERT OR IGNORE INTO notification_events
            (event_id, task_id, session_id, event_name, event_time, created_epoch, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)""", (event_id, task_id, intent["session_id"], EVENT_NAME, intent["completed_at"], settings["epoch"], payload))
        event = db.execute("SELECT event_id FROM notification_events WHERE task_id = ?", (task_id,)).fetchone()
        if event is None:
            return False
        for sub in active:
            expiry = min(parse_timestamp(intent["expires_at"]), parse_timestamp(sub["expires_at"]))
            db.execute("""INSERT OR IGNORE INTO notification_deliveries
                (event_id, subscription_id, epoch, state, attempts, next_attempt_at,
                 expires_at, created_at, updated_at)
                VALUES (?, ?, ?, 'pending', 0, ?, ?, ?, ?)""",
                (event["event_id"], sub["subscription_id"], intent["epoch"], now,
                 expiry.isoformat(timespec="milliseconds").replace("+00:00", "Z"), now, now))
        db.execute("UPDATE notification_completion_intents SET processed = 1, processed_at = ? WHERE task_id = ?", (now, task_id))
        return True
