from contextlib import contextmanager
from pathlib import Path
import sqlite3

from deployment_guard import Guard
import test_deployment_acceptance as acceptance_tests
from test_deployment_acceptance import CUTOVER, FAMILY, REVISION
import unittest


class Interrupted(BaseException):
    pass


class FixtureMaintenance:
    """Synthetic on-disk fixture. Restore only changes its installed revision."""

    def __init__(self, path):
        self.path = path
        self.revision = path / "revision"
        self.revision.write_text("baseline")
        self.records = path / "records.db"
        self.add_row("original")
        self.quiet = False
        self.slipped = False
        self.calls = []
        self.crash = None
        self.bad_target = False

    def add_row(self, text):
        with sqlite3.connect(self.records) as db:
            db.execute("CREATE TABLE IF NOT EXISTS reports (report TEXT)")
            db.execute("INSERT INTO reports VALUES (?)", (text,))

    def event(self, name):
        self.calls.append(name)
        if self.crash == name:
            raise Interrupted()

    def ready(self):
        return self.quiet

    @contextmanager
    def exclusive(self):
        yield

    def quiesce(self):
        self.event("quiesce")
        return not self.slipped

    def backup(self):
        with sqlite3.connect(self.records) as db, sqlite3.connect(self.path / "backup.db") as snapshot:
            db.backup(snapshot)
            assert snapshot.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        self.event("backup")

    def install(self):
        self.revision.write_text("target")
        self.event("install")

    def verify_target(self):
        self.event("verify_target")
        if self.bad_target:
            raise RuntimeError()

    def restore(self):
        self.revision.write_text("baseline")
        self.event("restore")


class GuardTests(unittest.TestCase):
    def setUp(self):
        acceptance_tests.AcceptanceTests.setUp(self)
        self.maintenance = FixtureMaintenance(self.path.parent)
        self.guard = self.reopen()

    def reopen(self):
        return Guard(self.state, self.maintenance, REVISION, wait_until=300,
                     cutover_seconds=60, recovery_seconds=60)

    def test_expiry_before_cutover_does_not_close_admissions(self):
        self.assertEqual(self.guard.step(), "prepared")
        self.assertFalse(self.state.admissions_closed())
        self.now = 300
        self.assertEqual(self.reopen().step(), "aborted")
        self.assertEqual(self.maintenance.calls, [])

    def test_remote_confirmation_opens_admissions_after_commit(self):
        self.maintenance.quiet = True
        self.assertEqual(self.guard.step(), "remote")
        nonce = self.state.exchange(REVISION, FAMILY)["challenge"]
        self.assertTrue(self.state.admissions_closed())
        self.state.exchange(REVISION, FAMILY, nonce, CUTOVER)
        self.now += 905
        self.assertEqual(self.reopen().step(), "accepted")
        self.assertFalse(self.state.admissions_closed())

    def test_stale_catalog_timeout_rolls_back_without_overwriting_newer_data(self):
        self.maintenance.quiet = True
        self.assertEqual(self.guard.step(), "remote")
        self.maintenance.add_row("newer")
        self.now += 900
        self.assertEqual(self.reopen().step(), "rolled_back")
        self.assertEqual(self.maintenance.revision.read_text(), "baseline")
        self.assertEqual(self.reopen().step(), "rolled_back")
        self.assertEqual(self.maintenance.calls.count("install"), 1)
        with sqlite3.connect(self.maintenance.records) as db:
            self.assertEqual(db.execute("SELECT report FROM reports ORDER BY rowid").fetchall(),
                             [("original",), ("newer",)])

    def test_shutdown_race_restores_baseline_without_install(self):
        self.maintenance.quiet = True
        self.maintenance.slipped = True
        self.assertEqual(self.guard.step(), "rolled_back")
        self.assertEqual(self.maintenance.calls, ["quiesce", "restore"])

    def test_failed_local_verification_never_opens_window(self):
        self.maintenance.quiet = True
        self.maintenance.bad_target = True
        self.assertEqual(self.guard.step(), "rolled_back")
        self.assertIsNone(self.guard.status()["deadline"])

    def test_interrupted_after_install_restores_without_retrying_deployment(self):
        self.maintenance.quiet = True
        self.maintenance.crash = "install"
        with self.assertRaises(Interrupted):
            self.guard.step()
        self.assertEqual(self.guard.status()["phase"], "cutover")
        self.maintenance.crash = None
        self.assertEqual(self.reopen().step(), "rolled_back")
        self.assertEqual(self.maintenance.calls.count("install"), 1)

    def test_second_guard_cannot_enter_while_exclusive_lock_held(self):
        with self.state.locked():
            with self.assertRaises(BlockingIOError):
                self.guard.step()
        self.assertEqual(self.guard.status()["phase"], "prepared")

    def test_interrupted_rollback_resumes(self):
        self.maintenance.quiet = True
        self.guard.step()
        self.now += 900
        self.maintenance.crash = "restore"
        with self.assertRaises(Interrupted):
            self.guard.step()
        self.assertEqual(self.guard.status()["phase"], "rolling_back")
        self.maintenance.crash = None
        self.assertEqual(self.reopen().step(), "rolled_back")

    def test_receipt_alone_does_not_accept_if_link_check_now_fails(self):
        self.maintenance.quiet = True
        self.assertEqual(self.guard.step(), "remote")
        nonce = self.state.exchange(REVISION, FAMILY)["challenge"]
        self.state.exchange(REVISION, FAMILY, nonce, CUTOVER)
        self.maintenance.bad_target = True
        self.assertEqual(self.guard.step(), "rolled_back")

    def test_restart_after_interruption_at_each_cutover_operation(self):
        for operation in ("quiesce", "backup", "install", "verify_target"):
            with self.subTest(operation=operation):
                self.setUp()
                self.maintenance.quiet = True
                self.maintenance.crash = operation
                with self.assertRaises(Interrupted):
                    self.guard.step()
                self.maintenance.crash = None
                self.assertEqual(self.reopen().step(), "rolled_back")
                self.assertEqual(self.reopen().step(), "rolled_back")
                self.assertEqual(self.maintenance.calls.count(operation), 1)

    def test_restart_cannot_extend_original_wait_deadline(self):
        self.assertEqual(self.guard.step(), "prepared")
        later = Guard(self.state, self.maintenance, REVISION, wait_until=400,
                      cutover_seconds=60, recovery_seconds=60)
        with self.assertRaises(acceptance_tests.AcceptanceError):
            later.step()
        self.assertEqual(self.guard.status()["wait_deadline"], 300)

    def test_process_death_releases_lock_and_resumes_recovery_from_disk(self):
        import os

        self.maintenance.quiet = True
        pid = os.fork()
        if pid == 0:
            try:
                self.maintenance.verify_target = lambda: os._exit(47)
                self.guard.step()
            finally:
                os._exit(48)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 47)
        self.assertEqual(self.guard.status()["phase"], "local_checks")
        self.assertEqual(self.maintenance.revision.read_text(), "target")
        self.assertEqual(self.reopen().step(), "rolled_back")
        self.assertEqual(self.maintenance.revision.read_text(), "baseline")

    def test_interrupted_rollback_resumes_even_after_attempt_budget_expires(self):
        self.maintenance.quiet = True
        self.assertEqual(self.guard.step(), "remote")
        self.now += 900
        self.maintenance.crash = "restore"
        with self.assertRaises(Interrupted):
            self.guard.step()
        self.now += 61
        self.maintenance.crash = None
        self.assertEqual(self.reopen().step(), "rolled_back")

    def test_repeated_rollback_worker_crashes_escalate_without_redeployment(self):
        self.maintenance.quiet = True
        self.assertEqual(self.guard.step(), "remote")
        self.now += 900
        self.maintenance.crash = "restore"
        for _ in range(4):
            with self.assertRaises(Interrupted):
                self.reopen().step()
        self.assertEqual(self.reopen().step(), "operator_recovery_required")
        self.assertEqual(self.maintenance.calls.count("install"), 1)

    def test_completed_rollback_is_verified_even_if_attempt_crosses_retry_deadline(self):
        self.maintenance.quiet = True
        self.assertEqual(self.guard.step(), "remote")
        self.now += 900
        original = self.maintenance.restore

        def restore():
            self.now += 61
            original()

        self.maintenance.restore = restore
        self.assertEqual(self.reopen().step(), "rolled_back")
