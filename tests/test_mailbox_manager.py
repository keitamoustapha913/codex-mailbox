from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stdout
from functools import partial
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import sys
import threading

from mailbox_manager import CommandError, Stack, install_launcher, normalized_origin, parser, run


class Registry:
    def __init__(self):
        self.running = set()
        self.actions = []

    def owned(self, name):
        return name in self.running

    def locked(self):
        return nullcontext()

    def spawn(self, name, argv, cwd):
        self.running.add(name)
        self.actions.append(("spawn", name))

    def stop(self, name):
        self.actions.append(("stop", name))
        self.running.remove(name)
        return True


class Checks:
    expected_origin = None

    def __init__(self, registry, reused=()):
        self.registry = registry
        self.reused = set(reused)
        self.incompatible = set()
        self.daemon = False

    def preflight(self):
        pass

    def current_origin(self):
        return "https://demo.ngrok-free.dev" if self.probe("ngrok") == "ready" else None

    def probe(self, name):
        if name in self.incompatible:
            return "conflict"
        return "ready" if name in self.registry.running | self.reused or (name == "codex" and self.daemon) else "absent"

    def start_daemon(self):
        self.daemon = True

    def start_command(self, name):
        return ["dummy", name]


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.directory = self.root / "runtime"
        self.directory.mkdir(mode=0o700)
        self.registry = Registry()
        self.messages = []

    def stack(self, reused=()):
        probes = Checks(self.registry, reused)
        return Stack(self.root, self.directory, self.registry, probes, self.messages.append), probes

    def test_start_and_stop_only_own_components(self):
        stack, checks = self.stack(("ngrok", "mailbox"))
        stack.start()
        stack.start()
        self.assertEqual(self.registry.actions, [("spawn", "adapter")])
        self.assertTrue(checks.daemon)
        stack.stop()
        self.assertEqual(self.registry.actions, [("spawn", "adapter"), ("stop", "adapter")])
        self.assertTrue(checks.daemon)
        self.assertEqual(checks.reused, {"ngrok", "mailbox"})
        self.assertIn("Mailbox: ready (reused)", self.messages)

    def test_selective_stop_stops_only_named_owned_components(self):
        stack, checks = self.stack(("codex",))
        self.registry.running.update(("ngrok", "mailbox", "adapter"))
        stack.stop(("mailbox", "adapter"))
        self.assertEqual(self.registry.actions, [("stop", "adapter"), ("stop", "mailbox")])
        self.assertEqual(self.registry.running, {"ngrok"})
        self.assertTrue(checks.daemon is False)
        self.assertIn("codex", checks.reused)
        self.assertIn("Codex App Server: left untouched (not selected)", self.messages)

    def test_selective_stop_leaves_reused_component_running(self):
        stack, checks = self.stack(("ngrok", "codex"))
        self.registry.running.add("adapter")
        stack.stop(("adapter", "mailbox"))
        self.assertEqual(self.registry.actions, [("stop", "adapter")])
        self.assertIn("ngrok", checks.reused)

    def test_stop_cli_accepts_repeated_component_selection(self):
        args = parser().parse_args(["stop", "--component", "mailbox", "--component", "adapter"])
        self.assertEqual(args.component, ["mailbox", "adapter"])

    def test_notifications_cli_is_explicit_and_prints_only_bounded_status(self):
        class FakeNotificationStore:
            migrate_seen = []
            state = {"enabled": False, "subscriptions_active": 0, "pending": 1,
                     "retrying": 0, "leased": 0, "delivered": 2, "failed": 0,
                     "expired": 0, "disabled": 0}

            def __init__(self, database, migrate=True):
                self.database = database
                self.migrate = migrate
                type(self).migrate_seen.append(migrate)

            def status(self):
                return dict(self.state)

            def set_enabled(self, value):
                self.state["enabled"] = value
                return dict(self.state)

        output = StringIO()
        args = parser().parse_args(["notifications", "enable"])
        with patch.dict(sys.modules, {"notification_store": type(sys)("notification_store")}):
            sys.modules["notification_store"].NotificationStore = FakeNotificationStore
            with redirect_stdout(output):
                from mailbox_manager import notification_command
                notification_command(args, self.root)
        self.assertTrue(FakeNotificationStore.state["enabled"])
        self.assertEqual(FakeNotificationStore.migrate_seen, [True])
        self.assertIn("Report-ready notifications enabled", output.getvalue())
        self.assertIn("Stored active, unexpired subscriptions: 0", output.getvalue())
        self.assertNotIn("token", output.getvalue().lower())

    def test_notification_status_on_missing_database_does_not_create_state(self):
        class FakeNotificationStore:
            migrate_seen = None

            def __init__(self, database, migrate=True):
                self.database = database
                type(self).migrate_seen = migrate

            def status(self):
                self.database_was_missing = not self.database.exists()
                return {"enabled": False, "subscriptions_active": 0}

        output = StringIO()
        args = parser().parse_args(["notifications", "status"])
        fake_module = type(sys)("notification_store")
        fake_module.NotificationStore = FakeNotificationStore
        with patch.dict(sys.modules, {"notification_store": fake_module}), redirect_stdout(output):
            from mailbox_manager import notification_command
            notification_command(args, self.root)
        self.assertFalse((self.root / ".mailbox_messages").exists())
        self.assertIn("Notifications: disabled", output.getvalue())
        self.assertFalse(FakeNotificationStore.migrate_seen)

    def test_notification_enable_requires_initialized_mailbox(self):
        class FakeNotificationStore:
            def __init__(self, database, migrate=True):
                pass

            def set_enabled(self, value):
                raise ValueError("Mailbox database is not initialized.")

        fake_module = type(sys)("notification_store")
        fake_module.NotificationStore = FakeNotificationStore
        args = parser().parse_args(["notifications", "enable"])
        with patch.dict(sys.modules, {"notification_store": fake_module}):
            from mailbox_manager import notification_command
            with self.assertRaisesRegex(CommandError, "Start the mailbox once"):
                notification_command(args, self.root)

    def test_notification_disable_is_explicit_and_warns_inflight_may_finish(self):
        class FakeNotificationStore:
            state = {"enabled": True, "subscriptions_active": 1}

            def __init__(self, database, migrate=True):
                pass

            def set_enabled(self, value):
                self.state["enabled"] = value
                if not value:
                    self.state["subscriptions_active"] = 0
                return dict(self.state)

        output = StringIO()
        fake_module = type(sys)("notification_store")
        fake_module.NotificationStore = FakeNotificationStore
        args = parser().parse_args(["notifications", "disable"])
        with patch.dict(sys.modules, {"notification_store": fake_module}), redirect_stdout(output):
            from mailbox_manager import notification_command
            notification_command(args, self.root)
        self.assertFalse(FakeNotificationStore.state["enabled"])
        self.assertIn("An in-flight callback may finish", output.getvalue())
        self.assertIn("Notifications: disabled", output.getvalue())

    def test_notification_session_status_requires_link_and_reports_only_count(self):
        class FakeNotificationStore:
            def __init__(self, database, migrate=True):
                pass

            def status(self):
                return {"enabled": True, "subscriptions_active": 1}

            def list_subscriptions(self, *, include_principal=False):
                return [{"active": True, "principal": "b" * 32}]

            def active_subscription_count(self, session_id, *, authorized_principals=None):
                self.session_id = session_id
                self.authorized_principals = authorized_principals
                return 1 if "b" * 32 in authorized_principals else 0

        links_module = type(sys)("mailbox_session_metadata")
        links_module.read_bindings = lambda _path: {"a" * 32: {}}
        store_module = type(sys)("notification_store")
        store_module.NotificationStore = FakeNotificationStore
        oauth_module = type(sys)("mailbox_oauth")
        oauth_module.EVENTS_DATABASE = "mailbox-events.db"
        oauth_module.EVENTS_PATH = "/events/mcp"
        oauth_module.event_grant_live_readonly = lambda db, resource, principal, *, enabled: (
            db == self.root / ".mailbox_oauth" / "mailbox.db"
            and resource == "https://mailbox.example.test/mcp"
            and principal == "b" * 32 and enabled
        )
        runtime = self.root / ".mailbox_runtime"
        runtime.mkdir(mode=0o700)
        origin_file = runtime / "ngrok-origin"
        origin_file.write_text("https://mailbox.example.test\n")
        origin_file.chmod(0o600)
        output = StringIO()
        args = parser().parse_args(["notifications", "status", "--session", "a" * 32])
        with patch.dict(sys.modules, {"mailbox_session_metadata": links_module,
                                      "notification_store": store_module,
                                      "mailbox_oauth": oauth_module}), redirect_stdout(output):
            from mailbox_manager import notification_command
            notification_command(args, self.root)
        self.assertIn("Eligible active subscriptions covering selected linked session: 1", output.getvalue())
        self.assertNotIn("callback", output.getvalue().lower())

    def test_notification_session_status_rejects_unlinked_id_without_echoing_it(self):
        class FakeNotificationStore:
            def __init__(self, database, migrate=True):
                pass

            def status(self):
                return {"enabled": False}

        links_module = type(sys)("mailbox_session_metadata")
        links_module.read_bindings = lambda _path: {}
        store_module = type(sys)("notification_store")
        store_module.NotificationStore = FakeNotificationStore
        args = parser().parse_args(["notifications", "status", "--session", "a" * 32])
        with patch.dict(sys.modules, {"mailbox_session_metadata": links_module,
                                      "notification_store": store_module}):
            from mailbox_manager import notification_command
            with self.assertRaisesRegex(CommandError, "not explicitly linked") as raised:
                notification_command(args, self.root)
        self.assertNotIn("a" * 32, str(raised.exception))

    def test_setup_reinstalls_idempotently_and_reuses_services(self):
        target = self.root / "bin" / "codex-mailbox"
        checks = Checks(self.registry, ("codex", "ngrok", "mailbox"))
        command = Namespace(command="setup", ngrok_origin=None)
        output = StringIO()
        with patch("mailbox_manager.ROOT", self.root), patch("mailbox_manager.RUNTIME", self.directory), \
                patch("mailbox_manager.install_launcher", partial(install_launcher, self.root, target)), \
                patch("mailbox_processes.ProcessRegistry", return_value=self.registry), \
                patch("mailbox_stack_checks.StackChecks", return_value=checks), redirect_stdout(output):
            run(command)
            inode = target.stat().st_ino
            run(command)
        self.assertEqual(target.stat().st_ino, inode)
        self.assertEqual(self.registry.actions, [("spawn", "adapter")])
        self.assertEqual(output.getvalue().count("Ready."), 2)

    def test_start_rolls_back_only_services_started_during_call(self):
        stack, checks = self.stack(("codex", "ngrok"))
        original = checks.start_command

        def fail_adapter(name):
            if name == "adapter":
                raise ValueError("fake secret must not leave this process")
            return original(name)

        checks.start_command = fail_adapter
        with self.assertRaises(ValueError):
            stack.start()
        self.assertEqual(self.registry.actions, [("spawn", "mailbox"), ("stop", "mailbox")])
        self.assertEqual(checks.reused, {"codex", "ngrok"})
        self.assertNotIn("fake secret", "\n".join(self.messages))

    def test_first_missing_tunnel_requires_known_domain(self):
        stack, _ = self.stack(("codex",))
        with self.assertRaises(ValueError):
            stack.start()
        self.assertEqual(self.registry.actions, [])
        stack.start("https://demo.ngrok-free.dev")
        self.assertEqual(self.registry.actions, [("spawn", "ngrok"), ("spawn", "mailbox"), ("spawn", "adapter")])
        with self.assertRaises(ValueError):
            stack.start("https://different.ngrok-free.dev")

    def test_restart_preserves_existing_local_state(self):
        state = []
        for name in (".mailbox_oauth", ".mailbox_messages", ".mailbox_adapter"):
            directory = self.root / name
            directory.mkdir()
            database = directory / "existing.db"
            database.write_bytes(b"existing-content")
            state.append(database)
        stack, _ = self.stack(("codex", "ngrok"))
        stack.start()
        stack.restart()
        self.assertEqual([path.read_bytes() for path in state], [b"existing-content"] * 3)
        self.assertEqual(self.registry.actions, [
            ("spawn", "mailbox"), ("spawn", "adapter"), ("stop", "adapter"), ("stop", "mailbox"),
            ("spawn", "mailbox"), ("spawn", "adapter"),
        ])

    def test_concurrent_starts_launch_each_isolated_process_once(self):
        from mailbox_processes import ProcessRegistry

        class ChildChecks(Checks):
            def probe(self, name):
                return "ready" if name in self.reused or self.registry.owned(name) else "absent"

            def start_command(self, name):
                return [sys.executable, "-c", "import time; time.sleep(30)"]

        gate = threading.Barrier(2)

        def start():
            registry = ProcessRegistry(self.directory)
            checks = ChildChecks(registry, ("codex", "ngrok"))
            gate.wait(timeout=5)
            with registry.locked():
                Stack(self.root, self.directory, registry, checks, self.messages.append).start()
            return registry

        cleanup = ProcessRegistry(self.directory)
        try:
            with ThreadPoolExecutor(max_workers=2) as workers:
                futures = [workers.submit(start) for _ in range(2)]
                registries = [future.result(timeout=10) for future in futures]
            starts = [line for line in cleanup.logs(20) if line.endswith(" started")]
            self.assertEqual(len(starts), 2)
            self.assertTrue(all(registry.owned("adapter") for registry in registries))
        finally:
            with cleanup.locked():
                for name in ("adapter", "mailbox"):
                    if cleanup.owned(name):
                        self.assertTrue(cleanup.stop(name))

    def test_launcher_install_is_idempotent_and_refuses_foreign_launcher(self):
        target = self.root / "bin" / "codex-mailbox"
        install_launcher(self.root, target)
        created = target.stat()
        install_launcher(self.root, target)
        self.assertEqual(target.stat().st_ino, created.st_ino)
        self.assertEqual(target.stat().st_mode & 0o777, 0o755)
        target.write_text("unrelated")
        with self.assertRaises(ValueError):
            install_launcher(self.root, target)
        self.assertEqual(target.read_text(), "unrelated")

    def test_origin_validation_omits_credentials(self):
        self.assertEqual(normalized_origin("https://demo.ngrok-free.dev/"), "https://demo.ngrok-free.dev")
        for value in ("https://owner:credential@example.test", "https://host/a/token", "http://example.test", "https://example.test?key=secret"):
            with self.assertRaises(ValueError) as raised:
                normalized_origin(value)
            self.assertNotIn(value, str(raised.exception))
