"""Transactional incident and lease behavior independent of native task completion."""

from datetime import timedelta
from pathlib import Path
import sqlite3
import tempfile
import unittest

from mailbox_store import Mailbox
from notification_store import NotificationStore, now_timestamp, parse_timestamp
from runtime_notifications import RuntimeAlerts


class RuntimeLedgerTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        database = directory / "messages.db"
        Mailbox(database)
        self.reports = NotificationStore(database)
        self.reports.set_enabled(True)
        self.alerts = RuntimeAlerts(self.reports)

    def subscribe(self):
        expiry = (parse_timestamp(now_timestamp()) + timedelta(minutes=5)).isoformat()
        return self.alerts.create_subscription(
            "fixture", "fixture", "https://example.test/fixture", "fixture-secret-only",
            expires_at=expiry, challenge_verified=True,
        )

    def observe(self, fingerprint="a"):
        self.alerts.observe("/synthetic", "0.199.0", fingerprint * 64, qualified=False)

    def test_interrupted_transaction_does_not_consume_incident(self):
        self.subscribe()
        with self.alerts.connect() as db:
            db.execute("""CREATE TRIGGER reject_delivery BEFORE INSERT ON notification_deliveries
                          BEGIN SELECT RAISE(ABORT, 'fixture interruption'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.observe()
        reopened = RuntimeAlerts(self.reports)
        with reopened.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM runtime_incidents").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM notification_events").fetchone()[0], 0)
            db.execute("DROP TRIGGER reject_delivery")
        self.alerts = reopened
        self.observe()
        self.observe()
        self.assertEqual(self.alerts.status()["pending"], 1)

    def test_expired_lease_and_alert_are_not_replayed_after_renewal(self):
        self.subscribe()
        self.observe()
        with self.alerts.connect() as db:
            db.execute("UPDATE notification_subscriptions SET expires_at='2000-01-01T00:00:00.000Z'")
            db.execute("UPDATE notification_deliveries SET expires_at='2000-01-01T00:00:00.000Z'")
        self.assertEqual(self.alerts.claim_deliveries(), [])
        self.assertEqual(self.alerts.status()["expired"], 1)
        self.observe("b")
        self.subscribe()
        self.observe("b")
        self.assertEqual(self.alerts.claim_deliveries(), [])
        self.observe("c")
        row, = self.alerts.claim_deliveries()
        self.assertEqual(row["subscription_id"], "fixture")
