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
        self.enforce_registry = False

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
        identity = self.acceptance_runtime()
        if self.enforce_registry:
            self.registry_health(identity, target=target)
        return identity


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

    def test_contract_wire_ack_after_actual_isolated_host_install(self):
        self.exercise_wire_contract()

    def test_pinned_release_wire_ack_after_actual_isolated_host_install(self):
        self.exercise_wire_contract(pinned=True)

    def test_pinned_manifest_drift_after_ack_rolls_back(self):
        self.exercise_wire_contract(pinned=True, tamper=True)

    def exercise_wire_contract(self, *, pinned=False, tamper=False):
        import json
        from datetime import UTC, datetime
        from unittest.mock import AsyncMock, patch
        from starlette.testclient import TestClient
        from adapter.journal import Journal
        from deployment_echo import PREFIX
        from deployment_acceptance import PROBE_SESSION
        from deployment_observations import LINKS, MARKER, REGISTRY_CONTRACT, BASE_TOOLS_DIGEST, release_registry
        from mailbox_tools import TOOLS, DEPLOYMENT_DESCRIPTOR, RUNTIME_EVIDENCE_TOOLS, register_tools
        from notification_rpc import EventsRPC
        from runtime_notifications import DEFINITION
        from mcp import types
        from mailbox_oauth import MailboxOAuth, SCOPE
        from mailbox_store import Mailbox
        from oauth_server import build_production_app
        from test_dedicated_events import DedicatedEventsTests, ORIGIN, metadata

        synthetic = types.Tool(name="synthetic_reviewed_fixture", description="Isolated test only.",
                               inputSchema={"type": "object", "additionalProperties": False})
        actual = [*TOOLS, DEPLOYMENT_DESCRIPTOR, *RUNTIME_EVIDENCE_TOOLS, synthetic]
        no_event_tools = types.ListToolsResult(tools=[])
        definitions = [EventsRPC(None, None, None, require_explicit_all=True).definition(), DEFINITION]
        expected = release_registry(types.ListToolsResult(tools=actual), no_event_tools, definitions)
        self.assertEqual(expected["base_tools_sha256"], BASE_TOOLS_DIGEST)
        manifest = {"contract": REGISTRY_CONTRACT, "revision": self.target, "registry": expected} if pinned else None
        def register(server, *args, **kwargs):
            register_tools(server, *args, **kwargs)
            async def fixture(_context, _params):
                return types.ListToolsResult(tools=actual)
            if pinned:
                server.add_request_handler("tools/list", types.PaginatedRequestParams, fixture)

        self.state = Acceptance(self.host.directory / "echo-contract.db")
        self.state.create(self.target, self.cutover, self.family, allow_echo=True, manifest=manifest)
        guard = Guard(self.state, self.host, self.target, wait_until=time.time() + 60,
                      cutover_seconds=60, recovery_seconds=60, echo_required=True, cutover=self.cutover,
                      registry_manifest=manifest)
        self.assertEqual(guard.step(), "remote")
        self.assertEqual(self.git("rev-parse", "HEAD"), self.target)
        self.assertEqual(self.host.registry.metadata("shared")["pid"], self.host.base_pid)

        root = self.host.directory
        messages, adapter, oauth_db = (root / name for name in ("wire-messages.db", "wire-adapter.db", "wire-oauth.db"))
        mailbox = Mailbox(messages)
        with mailbox.connect() as db:
            db.executemany("INSERT INTO sessions (session_id,name,created_at,updated_at) VALUES (?,?,?,?)",
                           [(sid, "fixture", "2026-01-01", "2026-01-01") for sid in LINKS])
        mailbox.send_prompt(PROBE_SESSION, "synthetic input", "synthetic-only")
        Journal(adapter)
        with sqlite3.connect(adapter) as db:
            rows = [(sid, thread, "fixture", "/synthetic", str(root), 0) for sid, thread in LINKS.items()]
            db.executemany("INSERT INTO links VALUES (?,?,?,?,?,?)", rows)
            health = datetime.now(UTC).isoformat()
            db.executemany("INSERT INTO health VALUES (?,'connected',?)", [(sid, health) for sid in LINKS])

        def report_registry(value):
            self.host.write("wire-catalog.json", value)
            from mailbox_manager import write_atomic
            write_atomic(self.host.runtime / "registry-health.json", json.dumps(value), 0o600)

        with patch("oauth_server.register_tools", side_effect=register):
            app, events, _ = build_production_app(ORIGIN, oauth_db, metadata, mailbox_db=messages,
                                                  adapter_db=adapter, acceptance=self.state, revision=self.target,
                                                  runtime=self.host.acceptance_runtime,
                                                  registry_reporter=report_registry if pinned else None,
                                                  evidence_root=root if pinned else None)
        if pinned:
            events.state.notification_store.set_enabled(True)
        events.state.notification_dispatcher.start = AsyncMock()
        oauth = MailboxOAuth(oauth_db, ORIGIN + "/mcp", metadata)
        now = int(time.time())
        with oauth.connect() as db:
            token = oauth.issue(db, [SCOPE], self.family, now, now + 900).access_token
        self.client = self.enterContext(TestClient(app, base_url=ORIGIN))
        if pinned:
            self.host.plan["registry_manifest"] = manifest
            self.host.plan["cutover"] = self.cutover
            self.client.portal.call(events.state.notification_dispatcher.pulse)
            self.host.registry_health(self.host.acceptance_runtime(), target=True)
            self.host.enforce_registry = True

        def call(name, args):
            reply = DedicatedEventsTests.rpc(self, "/mcp", "tools/call", {"name": name, "arguments": args}, token=token)
            return reply.json()["result"]

        self.assertEqual(call("ping", {})["structuredContent"]["result"], "Local Codex Mailbox is online.")
        self.assertEqual(len(call("list_sessions", {})["structuredContent"]["result"]), 4)
        self.assertEqual(call("echo", {"message": MARKER + self.cutover})["structuredContent"]["result"],
                         "Message received locally: " + MARKER + self.cutover)
        prompt = {"op": "probe", "revision": self.target, "cutover": self.cutover}
        if pinned:
            message = {"message": PREFIX + json.dumps(prompt)}
            mutations = [
                [*actual, types.Tool(name="unapproved", inputSchema={"type": "object"})],
                actual[:-1],
                [*actual[:-1], synthetic.model_copy(update={"description": "changed"})],
                [*actual[:-1], synthetic.model_copy(update={"input_schema": {"type": "object", "properties": {"x": {"type": "boolean"}}}})],
                [actual[0].model_copy(update={"description": "changed original"}), *actual[1:]],
            ]
            original = actual.copy()
            for index, mutation in enumerate(mutations):
                actual[:] = mutation
                self.assertTrue(call("echo", message)["isError"], index)
            actual[:] = original
            self.assertTrue(call("echo", {"message": PREFIX + json.dumps({**prompt, "revision": "0"*40})})["isError"])
        probe = json.loads(call("echo", {"message": PREFIX + json.dumps(prompt)})["structuredContent"]["result"])
        self.assertEqual(probe["deadline_unix"] - probe["opened_unix"], 900)
        self.assertEqual(probe["checks"]["absent_session"], {"list_tasks": True, "find_task": True})
        self.assertTrue(call("deployment_acceptance", {})["isError"])
        prompt.update(op="ack", challenge=probe["challenge"])
        if pinned:
            self.assertEqual(probe["registry_contract"], REGISTRY_CONTRACT)
            self.assertEqual(probe["checks"]["registry"], expected)
            actual.pop()
            self.assertTrue(call("echo", {"message": PREFIX + json.dumps(prompt)})["isError"])
            actual.append(synthetic)
        receipt = json.loads(call("echo", {"message": PREFIX + json.dumps(prompt)})["structuredContent"]["result"])
        self.assertTrue(receipt["acknowledged"])
        if tamper:
            with self.state.transaction() as db:
                db.execute("UPDATE cutover SET registry_manifest=NULL")
            self.assertEqual(guard.step(), "rolled_back")
            self.assertEqual(self.git("rev-parse", "HEAD^{tree}"), self.git("rev-parse", self.base + "^{tree}"))
            return
        self.assertEqual(guard.step(), "accepted")
        self.assertEqual(guard.step(), "accepted")
        self.assertEqual(self.git("rev-parse", "HEAD"), self.target)
        with mailbox.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM notification_events").fetchone()[0], 0)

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
        from mailbox_store import Mailbox
        from notification_store import NotificationStore

        path = self.host.root / FILES["messages"]
        Mailbox(path)
        store = NotificationStore(path)
        with store.connect() as db:
            db.execute("""INSERT INTO notification_events VALUES
                          ('old', 'fixture', 'fixture', 'mailbox.report_ready',
                           '2099-01-01', 1, '{}')""")
        with sqlite3.connect(self.host.root / FILES["journal"]) as db:
            for table in ("links", "dispatches", "history_scans"):
                db.execute(f"CREATE TABLE {table} (id)")
                db.execute(f"INSERT INTO {table} VALUES ('old')")
        for kind in ("events", "tools"):
            with sqlite3.connect(self.host.root / FILES[kind]) as db:
                db.execute("CREATE TABLE credentials (family,client_id,resource,scopes,expires,kind)")
        self.host.backup()
        self.host.write("recovery-receipts.json", {})
        with store.connect() as db:
            db.execute("""INSERT INTO notification_events VALUES
                          ('new', 'new-fixture', 'fixture', 'mailbox.report_ready',
                           '2099-01-01', 1, '{}')""")
        self.host.verify_rows()
        with store.connect() as db:
            db.execute("DELETE FROM notification_events WHERE event_id='old'")
        with self.assertRaisesRegex(MaintenanceError, "notification_history_drift"):
            self.host.verify_rows()

    def test_wait_expiry_during_last_fresh_check_does_not_close_admission(self):
        def slow_check():
            self.time = 301
            return True

        self.host.ready = slow_check
        self.assertEqual(self.make_guard().step(), "aborted")
        self.assertEqual(self.original, [self.host.registry.metadata(n)["pid"] for n in SERVICES])
