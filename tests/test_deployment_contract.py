"""Preservation and maintenance gates using only private local fixtures."""

from contextlib import contextmanager, closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from deployment_acceptance import Acceptance, AcceptanceError
from deployment_archive import archive_terminal
from deployment_host import HostMaintenance, LINKS, MaintenanceError
from deployment_observations import HEALTH_MAX_AGE
from deployment_preservation import grant_history, notification_history, recovery_receipts
from notification_store import NotificationStore
from test_deployment_acceptance import fixture_runtime


class ContractHostTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_terminal_archive_is_locked_nondestructive_and_resumes_after_rename(self):
        state = Acceptance(self.home / Acceptance.filename)
        old_id = "a" * 32
        state.create("d" * 40, old_id, "c" * 32)
        private = self.home / "archive"
        private.mkdir(mode=0o700)
        locked = []

        @contextmanager
        def manager_lock():
            locked.append(True)
            yield

        args = (state, private, old_id)
        with self.assertRaises(AcceptanceError):
            archive_terminal(*args, manager_lock=manager_lock, worker_exited=lambda: True)
        with state.transaction() as db:
            db.execute("UPDATE cutover SET phase='rolled_back'")
        original = state.path.read_bytes()
        with self.assertRaises(AcceptanceError):
            archive_terminal(*args, manager_lock=manager_lock, worker_exited=lambda: False)
        with patch("deployment_archive.os.fsync", side_effect=OSError), self.assertRaises(OSError):
            archive_terminal(*args, manager_lock=manager_lock, worker_exited=lambda: True)
        self.assertFalse(state.path.exists())
        archived = archive_terminal(*args, manager_lock=manager_lock, worker_exited=lambda: True)
        self.assertEqual(archived.read_bytes(), original)
        self.assertEqual(len(locked), 4)

    def test_grant_rotation_and_expiry_preserve_identity_and_detect_loss(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("ATTACH ':memory:' AS backup")
            for schema in ("main", "backup"):
                db.execute(f"""CREATE TABLE {schema}.credentials (
                    family, client_id, resource, scopes, expires, kind, consumed)""")
                db.executemany(f"INSERT INTO {schema}.credentials VALUES (?,?,?,?,?,?,?)", (
                    ("live", "c", "/mcp", "tools", 200, "refresh", 0),
                    ("old", "c", "/mcp", "tools", 90, "refresh", 1)))
            db.execute("UPDATE main.credentials SET consumed=1 WHERE family='live'")
            db.execute("INSERT INTO main.credentials VALUES ('live','c','/mcp','tools',200,'refresh',0)")
            db.execute("DELETE FROM main.credentials WHERE family='old'")
            self.assertTrue(grant_history(db, 100))
            self.assertFalse(grant_history(db, 89))
            db.execute("DELETE FROM main.credentials WHERE family='live'")
            self.assertFalse(grant_history(db, 100))

    def test_subscription_retention_does_not_hide_unexplained_history_loss(self):
        live, prior = (self.home / name for name in ("live.db", "prior.db"))
        from mailbox_store import Mailbox
        for path in (live, prior):
            Mailbox(path)
        stores = [NotificationStore(path) for path in (live, prior)]
        for store in stores:
            with store.connect() as db:
                db.execute("""INSERT INTO notification_subscriptions
                    (subscription_id,principal,callback_url,secret,expires_at,active,created_at,updated_at)
                    VALUES ('historical','family','fixture','fixture','2026-01-03',0,'2026-01-01','2026-01-02')""")
        with stores[0].connect() as db:
            db.execute("ATTACH DATABASE ? AS backup", (str(prior),))
            self.assertTrue(notification_history(db, "2026-01-10", "2026-01-05"))
            db.execute("UPDATE notification_subscriptions SET session_filter='drift'")
            self.assertFalse(notification_history(db, "2026-01-10", "2026-01-05"))
            db.execute("DELETE FROM notification_subscriptions")
            self.assertFalse(notification_history(db, "2026-01-10", "2026-01-01"))
            self.assertTrue(notification_history(db, "2026-01-10", "2026-01-05"))

    def test_external_recovery_receipt_fingerprint_detects_change_and_rejects_symlink(self):
        directory = self.home / "mailbox-existing-recovery"
        directory.mkdir(mode=0o700)
        file = directory / "verified-evidence.json"
        fd = os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write("original")
        prior = recovery_receipts(self.home)
        file.write_text("changed")
        self.assertNotEqual(prior, recovery_receipts(self.home))
        file.unlink()
        self.assertEqual(recovery_receipts(self.home), {})
        file.symlink_to("/dev/null")
        with self.assertRaises(OSError):
            recovery_receipts(self.home)

    def test_absolute_runtime_health_and_dispatcher_pulse_are_required(self):
        host = object.__new__(HostMaintenance)
        host.runtime = self.home
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE health(session_id, status, updated_at)")

        @contextmanager
        def journal(_):
            yield db

        host.db = journal
        now = time.time()
        identity = fixture_runtime(now - 100)
        fresh = datetime.fromtimestamp(now - 1, timezone.utc).isoformat()
        db.executemany("INSERT INTO health VALUES (?,'connected',?)", [(sid, fresh) for sid in LINKS])
        with self.assertRaisesRegex(MaintenanceError, "dispatcher_health"):
            host.runtime_health(identity, target=True)
        from mailbox_manager import write_atomic
        import json
        write_atomic(self.home / "dispatcher-health.json",
                     json.dumps({"http": identity["mailbox"], "at": now - 1}), 0o600)
        host.runtime_health(identity, target=True)
        old = datetime.fromtimestamp(now - HEALTH_MAX_AGE - 1, timezone.utc).isoformat()
        db.execute("UPDATE health SET updated_at=?", (old,))
        with self.assertRaisesRegex(MaintenanceError, "adapter_link_health"):
            host.runtime_health(identity, target=False)

    def test_readiness_report_needs_original_terminal_correlation(self):
        host = object.__new__(HostMaintenance)
        session = next(iter(LINKS))
        host.plan = {"session": session}
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE tasks(task_id,status,report,session_id,adapter_owned)")
            db.execute("CREATE TABLE dispatches(task_id,state,session_id,thread_id,client_id,turn_id,user_item_id,final_item_id)")
            db.execute("INSERT INTO tasks VALUES ('ready','completed','synthetic',?,1)", (session,))
            db.execute("INSERT INTO dispatches VALUES ('ready','completed',?,?,'ready','turn','user',NULL)",
                       (session, LINKS[session]))
            self.assertFalse(host.correlated_report(db, db, "ready"))
            db.execute("UPDATE dispatches SET final_item_id='final'")
            self.assertTrue(host.correlated_report(db, db, "ready", ["turn", "user"]))
            self.assertFalse(host.correlated_report(db, db, "ready", ["other-turn", "user"]))
            db.execute("UPDATE dispatches SET thread_id='other'")
            self.assertFalse(host.correlated_report(db, db, "ready"))
