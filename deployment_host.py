"""Host maintenance for the one-shot deployment coordinator."""

import asyncio
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import time

import httpx

from adapter.dispatcher import read_binding
from adapter.journal import Link
from adapter.rpc_client import RpcClient
from deployment_acceptance import Acceptance
from deployment_observations import HEALTH_MAX_AGE, LINKS, fresh_health, runtime as deployment_runtime
from deployment_preservation import grant_history, notification_history, recovery_receipts
from mailbox_manager import Stack, load_origin, write_atomic
from mailbox_oauth import CHATGPT_CLIENT, event_grant_live_readonly
from mailbox_processes import ProcessRegistry
from mailbox_session_metadata import observed_time
from mailbox_stack_checks import StackChecks


FILES = {
    "messages": ".mailbox_messages/messages.db",
    "journal": ".mailbox_adapter/adapter.db",
    "tools": ".mailbox_oauth/mailbox.db",
    "events": ".mailbox_oauth/mailbox-events.db",
}
RUNTIME_LEDGER = ".mailbox_messages/runtime-events.db"
EVIDENCE_LEDGER = ".mailbox_adapter/runtime-evidence.db"
SERVICES = ("mailbox", "adapter")
WORK = "'completed','failed','interrupted'"
BRANCHES = {
    "b570197c7b724a8ea4d928154d756235": "main",
    "7bc030bea41d4824a453be021379a4f2": None,
    "366e76e6f4d64d4196507c162607a000": "main",
    "0cf367f6b4e9425b900e81364fc61853": "feat/erp-v2-redesign-from-main",
}


class MaintenanceError(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise MaintenanceError(reason)


def private(path, directory=False):
    return Acceptance._private(path, 0o700 if directory else 0o600,
                               stat.S_ISDIR if directory else stat.S_ISREG)


def read_db(path):
    private(path.parent, directory=True)
    private(path)
    return closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2))


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def pid_identity(pid):
    parts = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return [int(pid), parts[19]]


def process_peers(pid, run):
    import re

    pairs = {}
    for line in run("ss", "-H", "-xapn").splitlines():
        p = line.split(maxsplit=8)
        if len(p) >= 9 and p[1] == "ESTAB":
            pairs[p[5]] = (p[7], {int(x) for x in re.findall(r"pid=(\d+)", p[8])})
    return [other for remote, owners in pairs.values() if pid in owners
            for other in pairs.get(remote, ("", set()))[1] if other != pid]


class HostMaintenance:
    @staticmethod
    def pulse():
        pass

    def __init__(self, root, directory, plan, *, fixture=False):
        self.root, self.directory, self.plan = root, directory, plan
        self.fixture = fixture
        self.runtime = root / ".mailbox_runtime"
        self.origin = load_origin(self.runtime)
        self.checks = StackChecks(root, expected_origin=self.origin)
        self.registry = ProcessRegistry(self.runtime, create=False)

    def run(self, *args, timeout=10):
        self.pulse()
        result = subprocess.run(args, cwd=self.root, timeout=timeout, check=True, text=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.pulse()
        return result.stdout.strip()

    def git(self, *args):
        return self.run("git", "-c", "core.hooksPath=/dev/null", *args)

    def db(self, name):
        return read_db(self.root / FILES[name])

    def path(self, name):
        return self.directory / name

    def write(self, name, data):
        write_atomic(self.path(name), json.dumps(data, sort_keys=True) + "\n", 0o600)

    def saved(self, name):
        path = self.path(name)
        private(path)
        return json.loads(path.read_text())

    def checkout(self):
        require(not self.git("--no-optional-locks", "status", "--porcelain")
                and self.git("symbolic-ref", "--short", "HEAD") == self.plan["branch"],
                "checkout_drift")
        return self.git("rev-parse", "HEAD")

    def revisions(self):
        base, target = self.plan["base"], self.plan["target"]
        require(self.checkout() == base, "baseline_drift")
        self.git("merge-base", "--is-ancestor", base, target)
        self.git("diff", "--quiet", base, target, "--", "uv.lock", "pyproject.toml")
        self.run(self.plan["uv"], "lock", "--check", "--offline")

    def families(self):
        with self.db("tools") as db:
            return sorted({row[0] for row in db.execute(
                """SELECT family FROM credentials WHERE kind='refresh' AND consumed=0
                   AND resource=? AND client_id=? AND scopes='mailbox:tools' AND expires>?""",
                (self.origin + "/mcp", CHATGPT_CLIENT, time.time()),
            )})

    def ledger(self):
        with self.db("messages") as db:
            enabled, epoch = db.execute("SELECT enabled,epoch FROM notification_settings").fetchone()
            rows = db.execute("""SELECT subscription_id, principal, session_filter, task_filter
                               FROM notification_subscriptions WHERE active=1 AND expires_at>?""", (stamp(),)).fetchall()
            require(enabled and len(rows) == 1, "events_or_subscription")
            sid, principal, session_filter, task_filter = rows[0]
            require(session_filter is None and task_filter is None and event_grant_live_readonly(
                self.root / FILES["events"], self.origin + "/events/mcp", principal, enabled=True),
                "events_grant_or_filter")
            quiet = not (db.execute("SELECT 1 FROM notification_completion_intents WHERE processed=0 LIMIT 1").fetchone()
                         or db.execute("""SELECT 1 FROM notification_deliveries
                                          WHERE state IN ('pending','retrying','leased') LIMIT 1""").fetchone())
            delivered = db.execute("""SELECT 1 FROM notification_events AS e JOIN notification_deliveries AS d
                                     USING(event_id) WHERE e.task_id=? AND d.subscription_id=?
                                     AND d.state='delivered' LIMIT 1""", (self.plan["task"], sid)).fetchone()
        optional = self.root / RUNTIME_LEDGER
        if os.path.lexists(optional):
            with read_db(optional) as db:
                quiet = quiet and db.execute("""SELECT 1 FROM notification_deliveries
                    WHERE state IN ('pending','retrying','leased') AND expires_at>? LIMIT 1""", (stamp(),)).fetchone() is None
        evidence = self.root / EVIDENCE_LEDGER
        if os.path.lexists(evidence):
            with read_db(evidence) as db:
                quiet = quiet and db.execute("""SELECT 1 FROM job
                    WHERE state IN ('requested','running') AND created + 90 > ? LIMIT 1""", (time.time(),)).fetchone() is None
        return [sid, principal, epoch], quiet, bool(delivered)

    def correlated_report(self, m, j, task, expected=None):
        row = m.execute("""SELECT status,report IS NOT NULL,session_id,adapter_owned FROM tasks
                           WHERE task_id=?""", (task,)).fetchone()
        corr = j.execute("""SELECT state,session_id,thread_id,client_id,turn_id,user_item_id,final_item_id
                            FROM dispatches WHERE task_id=?""", (task,)).fetchone()
        return bool(row and corr and row[0] == corr[0] == "completed" and row[1] and row[3]
                and corr[1] == row[2] == self.plan["session"] and corr[2] == LINKS.get(row[2])
                and corr[3] == task and all(corr[4:])
                and (expected is None or list(corr[4:6]) == expected))

    def readiness(self):
        ready = self.saved("remote-ready.json")
        require(set(ready) == {"cutover", "target", "task", "turn_and_user"}
                and ready["cutover"] == self.plan["cutover"] and ready["target"] == self.plan["target"]
                and ready["task"] != self.plan["task"], "readiness_mismatch")
        return ready

    def handoff_quiet(self):
        if not self.path("remote-ready.json").exists():
            return False
        with self.db("messages") as m, self.db("journal") as j:
            ready = self.readiness()
            if (not self.correlated_report(m, j, self.plan["task"])
                    or not self.correlated_report(m, j, ready["task"], ready["turn_and_user"])):
                return False
            if (m.execute(f"SELECT 1 FROM tasks WHERE status NOT IN ({WORK}) LIMIT 1").fetchone()
                    or j.execute(f"""SELECT 1 FROM dispatches WHERE state NOT IN ({WORK},'abandoned')
                                 OR recovery_state IS NOT NULL LIMIT 1""").fetchone()):
                return False
        return all(self.ledger()[1:])

    def shared(self):
        require(self.origin and self.registry.owned("ngrok") and self.checks.current_origin() == self.origin,
                "ngrok_identity")
        with self.db("journal") as db:
            links = [Link(*row) for row in db.execute(
                "SELECT session_id,thread_id,name,socket_path,cwd,allow_resume FROM links ORDER BY session_id")]
        require({link.session_id: link.thread_id for link in links} == LINKS
                and len({link.socket_path for link in links}) == 1, "link_bindings")

        async def read():
            async with RpcClient(links[0].socket_path, request_timeout=3) as client:
                fd = client._websocket.transport.get_extra_info("socket")
                pid, uid, _ = struct.unpack("3i", fd.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                require(uid == os.getuid(), "shared_peer_uid")
                target = client._resolved_socket_path.stat()
                alias = Path(links[0].socket_path).lstat()
                for link in links:
                    result = await read_binding(client, link)
                    queue = await client.call("thread/queue/list", {"threadId": link.thread_id, "limit": 1})
                    require(result["status"]["type"] != "systemError" and isinstance(queue.get("data"), list)
                            and not queue["data"] and queue.get("nextCursor") is None, "thread_or_queue_unverified")
                return pid, [pid_identity(pid), client.server_version, [target.st_dev,target.st_ino],
                             [alias.st_dev,alias.st_ino]]

        self.pulse()
        pid, shared = asyncio.run(asyncio.wait_for(read(), 30))
        self.pulse()
        peers = process_peers(pid, self.run)
        adapter = self.registry.metadata("adapter")
        adapter_pid = adapter["pid"] if adapter and self.registry.owned("adapter") else None
        branches = {}
        for link in links:
            repo = subprocess.run(["git", "-C", link.cwd, "rev-parse", "--show-toplevel",
                                   "--abbrev-ref", "HEAD"], capture_output=True, text=True, timeout=3)
            checkout = repo.stdout.splitlines()
            branch = BRANCHES[link.session_id]
            require((not repo.returncode and len(checkout) == 2 and checkout[1] == branch)
                    or (repo.returncode != 0 and branch is None), "link_checkout")
            if link.session_id == "b570197c7b724a8ea4d928154d756235":
                require(Path(checkout[0]).resolve() == self.root, "mailbox_session_checkout")
            branches[link.session_id] = [link.cwd, checkout]
        return {
            "daemon": shared, "ngrok": pid_identity(self.registry.metadata("ngrok")["pid"]),
            "checkouts": branches,
            "peers": {str(p): pid_identity(p) for p in set(peers) - {os.getpid(), adapter_pid}},
        }, peers.count(adapter_pid)

    def protected(self):
        actual, sockets = self.shared()
        expected = self.saved("host.json")["shared"]
        require(all(actual[k] == expected[k] for k in ("daemon", "ngrok", "checkouts"))
                and all(actual["peers"].get(k) == v for k, v in expected["peers"].items()),
                "protected_identity_changed")
        return sockets

    def database_paths(self):
        paths = {name: self.root / file for name, file in FILES.items()}
        if os.path.lexists(self.root / RUNTIME_LEDGER):
            paths["runtime-events"] = self.root / RUNTIME_LEDGER
        if os.path.lexists(self.root / EVIDENCE_LEDGER):
            paths["runtime-evidence"] = self.root / EVIDENCE_LEDGER
        return paths

    def integrity(self):
        for path in self.database_paths().values():
            with read_db(path) as db:
                require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "database_integrity")

    def ready(self):
        self.revisions()
        if not self.path("remote-ready.json").exists() or not self.handoff_quiet():
            return False
        self.protected()
        self.integrity()
        return self.families() == self.plan["families"]

    @contextmanager
    def exclusive(self):
        # Serialize systemd-launched startup, which is not a guard subprocess.
        self.wait_launcher()
        self.registry = ProcessRegistry(self.runtime)
        try:
            with self.registry.locked(blocking=False):
                yield
        finally:
            self.registry = ProcessRegistry(self.runtime, create=False)

    def stop(self):
        for name in SERVICES:
            if self.registry.owned(name):
                require(self.registry.stop(name), "stop_failed")
            require(self.checks.probe(name) == "absent", "unowned_or_remaining_listener")

    def quiesce(self):
        if not self.fixture:
            from deployment_systemd import desktop

            require(desktop(self.run) == self.plan["desktop"], "desktop_or_manager_replaced")
        if not self.handoff_quiet():
            return False
        self.write("stopping.json", {"time": stamp()})
        self.stop()
        return self.handoff_quiet()

    def backup(self):
        folder = self.path("backups")
        folder.mkdir(mode=0o700)
        databases = self.database_paths()
        for name, live in databases.items():
            path = folder / (name + ".db")
            with read_db(live) as source, closing(sqlite3.connect(path)) as copy:
                source.backup(copy)
                require(copy.execute("PRAGMA quick_check").fetchall() == [("ok",)], "backup_integrity")
            private(path)
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        if not self.fixture:
            self.write("recovery-receipts.json", recovery_receipts(Path.home()))
        self.write("backup-complete.json", {"at": stamp(), "databases": sorted(databases)})

    def install(self):
        self.revisions()
        require(self.handoff_quiet(), "work_arrived")
        self.protected()
        self.git("merge", "--ff-only", self.plan["target"])
        require(self.checkout() == self.plan["target"], "wrong_target")
        self.start("target")

    def wait_launcher(self):
        if self.fixture:
            return
        for mode in ("target", "baseline"):
            unit = self.unit(mode) + ".service"
            until = time.monotonic() + 45
            while self.run("systemctl", "--user", "show", unit, "-p", "ActiveState", "--value") == "activating":
                require(time.monotonic() < until, "launcher_busy")
                time.sleep(0.25)

    def unit(self, mode):
        return "codex-mailbox-phase6o-launch-" + self.plan["cutover"] + "-" + mode

    def start(self, mode):
        if self.fixture:
            self.launch(mode)
            return
        # The separate unit keeps HTTP/adapter out of the guard's cgroup.
        unit = self.unit(mode)
        if not all(self.registry.owned(n) and self.checks.probe(n) == "ready" for n in SERVICES):
            active = self.run("systemctl", "--user", "show", unit + ".service", "-p", "ActiveState", "--value")
            require(active != "activating", "launcher_busy")
            if active == "failed":
                require(self.run("systemctl", "--user", "show", unit + ".service",
                                 "-p", "Transient", "--value") == "yes"
                        and not any(self.registry.owned(n) for n in SERVICES), "failed_launcher_not_clear")
                self.run("systemctl", "--user", "reset-failed", unit + ".service")
            elif active not in ("inactive", ""):
                require(active == "active", "launcher_state")
                # Do not stop a launcher cgroup if any managed service is alive.
                for name in SERVICES:
                    if self.registry.owned(name) and self.checks.probe(name) != "ready":
                        require(self.registry.stop(name), "partial_launch_stop_failed")
                require(not any(self.registry.owned(n) for n in SERVICES), "partial_launch")
                self.run("systemctl", "--user", "stop", unit + ".service")
            self.run("systemd-run", "--user", "--quiet", "--unit=" + unit, "--slice=app.slice",
                     "--property=Type=oneshot", "--property=RemainAfterExit=yes", "--property=TimeoutStartSec=45",
                     sys.executable, "-B", str(Path(__file__).with_name("deployment_supervisor.py")),
                     "launch", str(self.directory), mode, timeout=50)
        require(all(self.registry.owned(n) and self.checks.probe(n) == "ready" for n in SERVICES), "startup_failed")

    def launch(self, mode):
        head = self.checkout()
        expected = self.plan["target"] if mode == "target" else self.plan["base"]
        if mode == "baseline" and head != expected:
            require(self.git("rev-parse", head + "^{tree}") == self.git("rev-parse", expected + "^{tree}")
                    and self.git("rev-parse", head + "^") == self.plan["target"], "wrong_baseline_tree")
        else:
            require(head == expected, "wrong_start_revision")
        self.protected()
        # The coordinator holds the manager lock. This unit is only launched by
        # that coordinator, and recovery waits for the unit before retaking it.
        self.registry = ProcessRegistry(self.runtime)
        stack = Stack(self.root, self.runtime, self.registry, self.checks, output=lambda *_: None)
        for name in SERVICES:
            if not self.registry.owned(name):
                require(self.checks.probe(name) == "absent", "unexpected_listener")
                argv = self.checks.start_command(name)
                argv[0] = str(self.root / ".venv/bin/python")
                self.registry.spawn(name, argv, self.root)
            stack.wait_for(name)

    def routes(self):
        for base in ("http://127.0.0.1:30333", self.origin):
            with httpx.Client(base_url=base, timeout=4, trust_env=False,
                              headers={"ngrok-skip-browser-warning": "1"}) as client:
                for path, prefix, scope in (("/mcp", "", "mailbox:tools"), ("/events/mcp", "/events", "mailbox:events")):
                    prm = client.get("/.well-known/oauth-protected-resource" + path)
                    asm = client.get("/.well-known/oauth-authorization-server" + prefix)
                    issuer = self.origin + (prefix or "/")
                    require(prm.status_code == asm.status_code == 200 and prm.json().get("resource") == self.origin + path
                            and prm.json().get("authorization_servers") == [issuer]
                            and asm.json().get("issuer") == issuer
                            and asm.json().get("client_id_metadata_document_supported") is True
                            and asm.json().get("code_challenge_methods_supported") == ["S256"]
                            and all(r.json().get("scopes_supported") == [scope] for r in (prm, asm)), "mcp_metadata")
                    methods = [("initialize", {}), ("server/discover", {})]
                    if scope == "mailbox:tools":
                        methods += [("tools/list", {}), ("tools/call", {"name": "ping", "arguments": {}})]
                    for method, params in methods:
                        headers = {"Accept": "application/json, text/event-stream"}
                        if method == "server/discover":
                            headers.update({"Mcp-Method": method, "MCP-Protocol-Version": "2026-07-28"})
                        response = client.post(path, headers=headers,
                                               json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                        challenge = response.headers.get("www-authenticate", "")
                        require(response.status_code == 401 and f'scope="{scope}"' in challenge
                                and f'resource_metadata="{self.origin}/.well-known/oauth-protected-resource{path}"'
                                in challenge, "mcp_challenge")

    def acceptance_runtime(self):
        try:
            return deployment_runtime(self.runtime)
        except (OSError, ValueError, KeyError):
            return None

    def verify(self, *, target):
        identity = self.acceptance_runtime()
        require(identity is not None and self.protected() >= len(LINKS), "adapter_sockets")
        self.runtime_health(identity, target=target)
        self.registry_health(identity, target=target)
        self.integrity()
        require(self.families() == self.plan["families"] and self.ledger()[0] == self.saved("host.json")["ledger"],
                "grant_or_subscription_drift")
        self.verify_rows()
        self.routes()
        head = self.checkout()
        if target:
            require(head == self.plan["target"], "target_revision_drift")
        elif head != self.plan["base"]:
            require(self.git("rev-parse", head + "^") == self.plan["target"]
                    and self.git("rev-parse", head + "^{tree}") == self.git("rev-parse", self.plan["base"] + "^{tree}"),
                    "rollback_checkout_ambiguous")
        require(identity == self.acceptance_runtime(), "runtime_replaced")
        self.runtime_health(identity, target=target)
        self.registry_health(identity, target=target)
        return identity

    def registry_health(self, identity, *, target):
        manifest = self.plan.get("registry_manifest")
        if not target or manifest is None:
            return
        try:
            path = self.runtime / "registry-health.json"
            private(path)
            require(path.stat().st_size <= 8192, "oversized_registry_observation")
            proof = json.loads(path.read_text())
            at = proof["at"]
            now = time.time()
            ready = (set(proof) == {"revision", "cutover", "runtime", "at", "registry"}
                     and proof["revision"] == self.plan["target"] and proof["cutover"] == self.plan["cutover"]
                     and proof["runtime"] == identity and type(at) in (float, int)
                     and identity["mailbox"][3] <= at <= now and now - at <= HEALTH_MAX_AGE)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            ready = False
        require(ready, "registry_observation_unavailable")
        require(proof["registry"] == manifest["registry"], "runtime_registry_mismatch")

    def runtime_health(self, identity, *, target):
        with self.db("journal") as db:
            rows = db.execute("SELECT session_id,status,updated_at FROM health").fetchall()
        now = time.time()
        health = {sid for sid, status, updated in rows
                  if status == "connected" and (at := observed_time(updated)) is not None
                  and fresh_health(at.timestamp(), identity, now)}
        require(health == set(LINKS), "adapter_link_health")
        if target:
            try:
                path = self.runtime / "dispatcher-health.json"
                private(path)
                proof = json.loads(path.read_text())
                ready = (proof["http"] == identity["mailbox"] and 0 <= now - proof["at"] <= HEALTH_MAX_AGE)
            except (OSError, ValueError, KeyError, TypeError):
                ready = False
            require(ready, "dispatcher_health")

    def verify_rows(self):
        if not self.path("backup-complete.json").exists():
            return
        stable = {
            "messages": {"tasks": "*", "sessions": "*"},
            "journal": {"links": "*", "dispatches": "*", "history_scans": "*"},
        }
        for kind, tables in stable.items():
            backup = self.path("backups") / (kind + ".db")
            with self.db(kind) as live:
                live.execute("ATTACH DATABASE ? AS backup", (backup.as_uri() + "?mode=ro",))
                for table, columns in tables.items():
                    missing = live.execute(f"""SELECT {columns} FROM backup.{table}
                                             EXCEPT SELECT {columns} FROM main.{table} LIMIT 1""").fetchone()
                    require(missing is None, "preserved_database_rows_changed")
                if kind == "messages":
                    now = datetime.now(timezone.utc)
                    retention = live.execute("SELECT retention_seconds FROM backup.notification_settings").fetchone()[0]
                    cutoff = (now - timedelta(seconds=retention)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                    require(notification_history(live, stamp(), cutoff), "notification_history_drift")
        for kind in ("tools", "events"):
            with self.db(kind) as live:
                backup = self.path("backups") / (kind + ".db")
                private(backup)
                live.execute("ATTACH DATABASE ? AS backup", (backup.as_uri() + "?mode=ro",))
                require(grant_history(live, time.time()), "grant_history_drift")
        if "runtime-events" in self.saved("backup-complete.json")["databases"]:
            backup = self.path("backups") / "runtime-events.db"
            private(backup)
            with read_db(self.root / RUNTIME_LEDGER) as live:
                live.execute("ATTACH DATABASE ? AS backup", (backup.as_uri() + "?mode=ro",))
                now = datetime.now(timezone.utc)
                retention = live.execute("SELECT retention_seconds FROM backup.notification_settings").fetchone()[0]
                cutoff = (now - timedelta(seconds=retention)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                require(notification_history(live, stamp(), cutoff), "runtime_notification_history_drift")
        current = recovery_receipts(Path.home())
        require(all(current.get(name) == digest for name, digest in self.saved("recovery-receipts.json").items()),
                "recovery_receipt_drift")

    def verify_target(self):
        return self.verify_after_reconnect(target=True)

    def verify_after_reconnect(self, *, target):
        until = time.monotonic() + 12
        while True:
            try:
                return self.verify(target=target)
            except MaintenanceError as error:
                if str(error) not in {"adapter_link_health", "adapter_sockets", "dispatcher_health",
                                      "registry_observation_unavailable"} or time.monotonic() >= until:
                    raise
                # Existing workers reconnect without changing the link or
                # resuming an existing client merely to verify it.
                time.sleep(0.5)

    def restore(self):
        if not self.path("stopping.json").exists():
            return
        head = self.checkout()
        target, base = self.plan["target"], self.plan["base"]
        if head == target:
            self.stop()
            # Construct a forward rollback commit with the exact base tree.
            # This does not reset the branch or involve any application DB.
            tree = self.git("rev-parse", base + "^{tree}")
            rollback = self.git("commit-tree", tree, "-p", target, "-m",
                                "[revert][mailbox] Restore exact pre-cutover tree\n\n"
                                "[Summary]\nRestore baseline software.\n\n[Details]\nUse exact verified baseline tree.\n\n"
                                "[Safety]\nKeep current databases.\n\n[Validation]\nVerify baseline tree before startup.\n\n"
                                "[Comprehension]\nForward-only rollback commit.\n\n[Rollback]\nRequire separate release approval.")
            self.git("merge", "--ff-only", rollback)
            require(self.git("rev-parse", "HEAD^{tree}") == tree, "rollback_tree_mismatch")
        elif head != base:
            require(self.git("rev-parse", head + "^") == target
                    and self.git("rev-parse", head + "^{tree}") == self.git("rev-parse", base + "^{tree}"),
                    "rollback_checkout_ambiguous")
        self.start("baseline")
        self.verify_after_reconnect(target=False)
