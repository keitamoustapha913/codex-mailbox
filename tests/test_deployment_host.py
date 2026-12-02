"""Isolated real Git/SQLite/process lifecycle fixtures for the host driver."""

import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from deployment_acceptance import Acceptance
from deployment_guard import Guard
from deployment_host import FILES, SERVICES, HostMaintenance, MaintenanceError
from deployment_supervisor import deadlines
from deployment_systemd import guard_options
from mailbox_processes import ProcessRegistry


LISTENER = """import socket,sys
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', int(sys.argv[1])))
s.listen()
while True:
    c, _ = s.accept()
    c.close()
"""


class Checks:
    def __init__(self, path, ports):
        self.script = path
        self.ports = ports

    def probe(self, name):
        try:
            with socket.create_connection(("127.0.0.1", self.ports[name]), 0.1):
                return "ready"
        except ConnectionRefusedError:
            return "absent"

    def start_command(self, name):
        return [sys.executable, "-B", str(self.script), str(self.ports[name])]


class FixtureHost(HostMaintenance):
    def __init__(self, root, directory, plan, checks):
        self.root, self.directory, self.plan = root, directory, plan
        self.fixture = True
        self.runtime = root / ".mailbox_runtime"
        self.registry = ProcessRegistry(self.runtime)
        self.checks = checks
        self.dispatching = False
        self.slipped = False
        self.outbox = False
        self.disconnected = False
        self.fail_restore = False
        self.crash = False
        self.base_pid = None

    def revisions(self):
        self.assert_base()
        self.git("merge-base", "--is-ancestor", self.plan["base"], self.plan["target"])

    def assert_base(self):
        assert self.checkout() == self.plan["base"]

    def protected(self):
        assert self.registry.owned("shared")
        assert self.registry.metadata("shared")["pid"] == self.base_pid
        return 4

    def ready(self):
        return self.handoff_quiet()

    def handoff_quiet(self):
        return not (self.dispatching or self.outbox or
                    (self.slipped and self.checks.probe("mailbox") == "absent"))

    def launch(self, mode):
        for name in SERVICES:
            if not self.registry.owned(name):
                self.registry.spawn(name, self.checks.start_command(name), self.root)
            wait_for(lambda: self.checks.probe(name) == "ready")

    def verify(self, *, target):
        assert self.protected() == 4
        if target and self.crash:
            os._exit(47)
        if target and self.disconnected:
            raise MaintenanceError("fixture_link_mismatch")
        if not target and self.fail_restore:
            raise MaintenanceError("fixture_baseline_unavailable")
        assert all(self.checks.probe(name) == "ready" for name in SERVICES)
        with self.db("messages") as db:
            assert db.execute("PRAGMA quick_check").fetchall() == [("ok",)]


def wait_for(predicate):
    for _ in range(100):
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("Fixture process did not become ready")


def ports():
    with socket.socket() as a, socket.socket() as b, socket.socket() as c:
        for fd in (a, b, c):
            fd.bind(("127.0.0.1", 0))
        return dict(zip(("mailbox", "adapter", "shared"), (fd.getsockname()[1] for fd in (a, b, c))))


class HostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root = self.tmp / "repo"
        root.mkdir()
        directory = self.tmp / "run"
        directory.mkdir(mode=0o700)

        def git(*args):
            return subprocess.check_output(["git", "-C", str(root), *args], text=True,
                                           stderr=subprocess.DEVNULL).strip()

        git("init", "-b", "main")
        git("config", "user.email", "test@example.test")
        git("config", "user.name", "Fixture")
        (root / ".gitignore").write_text(".mailbox_*\n")
        (root / "tracked").write_text("baseline")
        git("add", ".")
        git("commit", "-m", "baseline")
        base = git("rev-parse", "HEAD")
        git("checkout", "-b", "target")
        (root / "tracked").write_text("target")
        git("commit", "-am", "target")
        target = git("rev-parse", "HEAD")
        git("checkout", "main")
        self.target, self.base, self.git = target, base, git
        for path in FILES.values():
            path = root / path
            path.parent.mkdir(mode=0o700, exist_ok=True)
            with sqlite3.connect(path) as con:
                con.execute("CREATE TABLE fixture (id TEXT)")
                con.execute("INSERT INTO fixture VALUES ('old')")
            path.chmod(0o600)
        script = self.tmp / "fixture.py"
        script.write_text(LISTENER)
        self.host = FixtureHost(root, directory, {"branch": "main", "base": base, "target": target},
                                Checks(script, ports()))
        self.addCleanup(self.stop)
        self.host.registry.spawn("shared", self.host.checks.start_command("shared"), root)
        wait_for(lambda: self.host.checks.probe("shared") == "ready")
        self.host.base_pid = self.host.registry.metadata("shared")["pid"]
        self.host.launch("baseline")
        self.original = [self.host.registry.metadata(n)["pid"] for n in SERVICES]
        self.time = 100
        self.state = Acceptance(directory / "deployment.db", clock=lambda: self.time)
        self.family, self.cutover = "a" * 32, "b" * 32
        self.state.create(target, self.cutover, self.family)
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)

    def make_guard(self):
        return Guard(self.state, self.host, self.target, wait_until=300,
                     cutover_seconds=60, recovery_seconds=60)

    def stop(self):
        registry = ProcessRegistry(self.host.runtime)
        for name in (*SERVICES, "shared"):
            if registry.owned(name):
                registry.stop(name)

    def test_selective_start_success_and_independent_cgroup_unit_configuration(self):
        guard = self.make_guard()
        self.assertEqual(guard.step(), "remote")
        self.assertNotEqual(self.original, [self.host.registry.metadata(n)["pid"] for n in SERVICES])
        self.assertEqual(self.host.registry.metadata("shared")["pid"], self.host.base_pid)
        self.assertEqual(len(list((self.host.directory / "backups").glob("*.db"))), 4)
        for path in (self.host.directory / "backups").glob("*.db"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        challenge = self.state.exchange(self.target, self.family)["challenge"]
        self.state.exchange(self.target, self.family, challenge, self.cutover)
        self.assertEqual(guard.step(), "accepted")
        unit = guard_options("fixture.service")
        self.assertIn("--property=WatchdogSec=110", unit)
        self.assertIn("--property=Restart=on-failure", unit)
        self.assertIn("--property=KillMode=control-group", unit)
        self.assertFalse(any("RuntimeMaxSec" in item for item in unit))
        self.assertIn("deadline_paris", deadlines(guard.status()))

    def test_timeout_uses_exact_baseline_tree_and_preserves_a_newer_row(self):
        self.assertEqual(self.make_guard().step(), "remote")
        with sqlite3.connect(self.host.root / FILES["messages"]) as con:
            con.execute("INSERT INTO fixture VALUES ('new')")
        self.time += 901
        self.assertEqual(self.make_guard().step(), "rolled_back")
        self.assertEqual(self.git("rev-parse", "HEAD^{tree}"), self.git("rev-parse", self.base + "^{tree}"))
        self.assertEqual(self.git("rev-parse", "HEAD^"), self.target)
        with self.host.db("messages") as con:
            self.assertEqual(con.execute("SELECT id FROM fixture").fetchall(), [("old",), ("new",)])
        self.assertEqual(self.make_guard().step(), "rolled_back")

    def test_active_dispatch_and_outbox_then_shutdown_race_restore_baseline(self):
        guard = self.make_guard()
        self.host.dispatching = True
        self.assertEqual(guard.step(), "prepared")
        self.host.dispatching, self.host.outbox = False, True
        self.assertEqual(guard.step(), "prepared")
        self.assertEqual(self.original, [self.host.registry.metadata(n)["pid"] for n in SERVICES])
        self.host.outbox, self.host.slipped = False, True
        self.assertEqual(guard.step(), "rolled_back")
        self.assertEqual(self.git("rev-parse", "HEAD"), self.base)
        self.assertFalse((self.host.directory / "backups").exists())

    def test_crash_before_remote_and_restart_restores_original_services(self):
        self.host.crash = True
        pid = os.fork()
        if pid == 0:
            try:
                self.make_guard().step()
            finally:
                os._exit(48)
        _, code = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(code), 47)
        self.assertEqual(self.make_guard().status()["phase"], "local_checks")
        self.assertEqual(self.make_guard().step(), "rolled_back")

    def test_failed_link_and_failed_restore_escalate_without_reinstall(self):
        self.host.disconnected = self.host.fail_restore = True
        self.assertEqual(self.make_guard().step(), "rolling_back")
        self.time += 61
        self.assertEqual(self.make_guard().step(), "operator_recovery_required")
        self.assertEqual(self.git("rev-parse", "HEAD^{tree}"), self.git("rev-parse", self.base + "^{tree}"))
        self.assertEqual(self.make_guard().step(), "operator_recovery_required")

    def test_cancel_before_readiness_never_stops_services(self):
        guard = self.make_guard()
        guard.cancel()
        self.assertEqual(guard.step(), "aborted")
        self.assertEqual(self.original, [self.host.registry.metadata(n)["pid"] for n in SERVICES])

    def test_backup_retention_detects_missing_delivery_but_allows_later_rows(self):
        tables = {
            "messages": {"tasks": "task_id,session_id,status,report,prompt,request_id", "sessions": "id",
                         "notification_events": "id", "notification_deliveries": "id",
                         "notification_completion_intents": "id"},
            "journal": {"links": "id", "dispatches": "id", "history_scans": "id"},
        }
        for kind, table_map in tables.items():
            with sqlite3.connect(self.host.root / FILES[kind]) as db:
                for table, columns in table_map.items():
                    names = columns.split(",")
                    db.execute(f"CREATE TABLE {table} ({','.join(names)})")
                    db.execute(f"INSERT INTO {table} VALUES ({','.join('?' for _ in names)})", ['old'] * len(names))
        self.host.backup()
        with sqlite3.connect(self.host.root / FILES["messages"]) as db:
            db.execute("INSERT INTO notification_deliveries VALUES ('new')")
        self.host.verify_rows()
        with sqlite3.connect(self.host.root / FILES["messages"]) as db:
            db.execute("DELETE FROM notification_deliveries WHERE id='old'")
        with self.assertRaisesRegex(MaintenanceError, "preserved_database_rows_changed"):
            self.host.verify_rows()

    def test_wait_expiry_during_last_fresh_check_does_not_close_admission(self):
        def slow_check():
            self.time = 301
            return True

        self.host.ready = slow_check
        self.assertEqual(self.make_guard().step(), "aborted")
        self.assertEqual(self.original, [self.host.registry.metadata(n)["pid"] for n in SERVICES])
