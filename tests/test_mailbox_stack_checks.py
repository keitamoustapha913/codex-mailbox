import fcntl
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
import sys
from unittest.mock import Mock
from unittest.mock import patch

from mailbox_stack_checks import StackCheckError, StackChecks


class FakeResponse:
    def __init__(self, status_code=200, payload=None, headers=None):
        self.status_code = status_code
        self.payload = payload or {}
        self.headers = headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise OSError("http failure")

    def json(self):
        return self.payload


class StackChecksTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_ngrok_start_command_pins_expected_origin_and_disables_inspection(self):
        checks = StackChecks(self.root, expected_origin="https://mail.example.test")

        command = checks.start_command("ngrok")

        self.assertEqual(command[:3], ["ngrok", "http", "http://127.0.0.1:30333"])
        self.assertIn("--url=https://mail.example.test", command)
        self.assertIn("--inspect=false", command)
        self.assertIn("--host-header=rewrite", command)

    def test_ngrok_start_requires_a_known_origin(self):
        checks = StackChecks(self.root, origin_reader=lambda: (_ for _ in ()).throw(ValueError("no tunnel")))

        with self.assertRaisesRegex(RuntimeError, "configure expected_origin"):
            checks.start_command("ngrok")

    def test_active_tunnel_can_supply_a_pinned_origin(self):
        checks = StackChecks(self.root, origin_reader=lambda: "https://mail.example.test")

        self.assertIn("--url=https://mail.example.test", checks.start_command("ngrok"))

    def test_current_origin_reports_active_tunnel_independent_of_pin(self):
        checks = StackChecks(self.root, origin_reader=lambda: "https://old.example.test")
        checks.expected_origin = "https://new.example.test"

        self.assertEqual(checks.current_origin(), "https://old.example.test")
        self.assertIn("--url=https://new.example.test", checks.start_command("ngrok"))

    def test_probe_accepts_codex_alias(self):
        self.assertEqual(StackChecks(self.root, socket_path=self.root / "codex.sock").probe("codex"), "absent")

    def test_service_commands_use_current_interpreter_and_repository_paths(self):
        checks = StackChecks(self.root, expected_origin="https://mail.example.test")

        mailbox = checks.start_command("mailbox")
        adapter = checks.start_command("adapter")

        self.assertEqual(mailbox[:2], [sys.executable, str(self.root / "server.py")])
        self.assertEqual(adapter[:2], [sys.executable, str(self.root / "codex_adapter.py")])
        self.assertIn("--origin", mailbox)

    def test_mailbox_probe_reads_oauth_metadata_without_creating_state(self):
        calls = []
        responses = [
            FakeResponse(
                status_code=401,
                headers={"www-authenticate": 'Bearer resource_metadata="https://mail.example.test/.well-known/oauth-protected-resource/mcp", scope="mailbox:tools"'},
            ),
            FakeResponse(payload={
                "resource": "https://mail.example.test/mcp",
                "authorization_servers": ["https://mail.example.test/"],
            }),
            FakeResponse(payload={
                "issuer": "https://mail.example.test/",
                "code_challenge_methods_supported": ["S256"],
                "client_id_metadata_document_supported": True,
            }),
        ]
        checks = StackChecks(
            self.root,
            http_get=lambda url, **kwargs: (calls.append(("GET", url, kwargs)) or responses.pop(0)),
            http_post=lambda url, **kwargs: (calls.append(("POST", url, kwargs)) or responses.pop(0)),
            expected_origin="https://mail.example.test",
        )

        self.assertEqual(checks.probe("mailbox"), "ready")
        self.assertEqual(calls[0][1], "http://127.0.0.1:30333/mcp")
        self.assertEqual(calls[1][1], "http://127.0.0.1:30333/.well-known/oauth-protected-resource/mcp")
        self.assertEqual(calls[2][1], "http://127.0.0.1:30333/.well-known/oauth-authorization-server")
        self.assertFalse((self.root / ".mailbox_messages").exists())
        self.assertFalse((self.root / ".mailbox_oauth").exists())

    def test_mailbox_probe_validates_combined_bootstrap_against_metadata(self):
        origin = "https://mail.example.test"
        for scope, advertised, result in (
            ("mailbox:tools mailbox:events", ["mailbox:tools", "mailbox:events"], "ready"),
            ("mailbox:tools mailbox:events", ["mailbox:tools"], "conflict"),
            ("mailbox:tools mailbox:arbitrary", ["mailbox:tools", "mailbox:arbitrary"], "conflict"),
            ("mailbox:events", ["mailbox:events"], "conflict"),
        ):
            with self.subTest(scope=scope, advertised=advertised):
                challenge = (f'Bearer resource_metadata="{origin}/.well-known/oauth-protected-resource/mcp", '
                             f'scope="{scope}"')
                responses = iter((
                    FakeResponse(payload={"resource": origin + "/mcp",
                                          "authorization_servers": [origin + "/"],
                                          "scopes_supported": advertised}),
                    FakeResponse(payload={"issuer": origin + "/", "code_challenge_methods_supported": ["S256"],
                                          "client_id_metadata_document_supported": True,
                                          "scopes_supported": advertised}),
                ))
                checks = StackChecks(
                    self.root, expected_origin=origin,
                    http_post=lambda *a, **k: FakeResponse(status_code=401, headers={"www-authenticate": challenge}),
                    http_get=lambda *a, **k: next(responses),
                )
                self.assertEqual(checks.probe("mailbox"), result)

    def test_mailbox_probe_requires_protected_oauth_challenge(self):
        checks = StackChecks(
            self.root,
            http_post=lambda *a, **k: FakeResponse(status_code=200),
        )

        self.assertEqual(checks.probe("mailbox"), "conflict")

    def test_adapter_probe_does_not_create_missing_state(self):
        checks = StackChecks(self.root)

        self.assertEqual(checks.probe("adapter"), "absent")
        self.assertFalse((self.root / ".mailbox_messages").exists())

    def test_adapter_probe_uses_existing_private_lock(self):
        state = self.root / ".mailbox_messages"
        state.mkdir(mode=0o700)
        lock = state / "adapter.lock"
        lock.touch(mode=0o600)
        fd = os.open(lock, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            self.assertEqual(StackChecks(self.root).probe("adapter"), "ready")
        finally:
            os.close(fd)

    def test_daemon_probe_distinguishes_absent_socket_without_starting_it(self):
        socket_path = self.root / "codex.sock"
        checks = StackChecks(self.root, socket_path=socket_path)

        self.assertEqual(checks.probe("daemon"), "absent")
        self.assertFalse(socket_path.exists())

    def test_daemon_probe_requires_private_socket_and_matching_app_server_identity(self):
        socket_path = self.root / "codex.sock"
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(socket_path))
        socket_path.chmod(0o600)
        daemon_version = "0.172.0"
        checks = StackChecks(
            self.root,
            socket_path=socket_path,
            command_runner=lambda command, **kwargs: Mock(
                returncode=0,
                stdout=("codex 0.172.0" if command[-1] == "--version" else json.dumps({
                    "cliVersion": "0.172.0", "daemonVersion": daemon_version, "socketPath": str(socket_path),
                })),
                stderr="",
            ),
        )
        try:
            for daemon_version, expected in (("0.172.0", "ready"), ("0.173.0", "ready"), ("0.174.0", "ready"), ("0.175.0", "qualification_pending")):
                with self.subTest(daemon_version=daemon_version):
                    self.assertEqual(checks.probe("daemon"), expected)
        finally:
            listener.close()

    def test_daemon_probe_returns_conflict_for_non_socket_path(self):
        socket_path = self.root / "codex.sock"
        socket_path.write_text("not a socket")

        self.assertEqual(StackChecks(self.root, socket_path=socket_path).probe("daemon"), "conflict")

    def test_start_daemon_checks_version_and_login_without_exposing_output(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            if command[-1] == "--version":
                return Mock(returncode=0, stdout="codex 0.172.0", stderr="")
            if command[-3:] == ["daemon", "version"]:
                return Mock(returncode=0, stdout=json.dumps({
                    "cliVersion": "0.172.0", "daemonVersion": "0.172.0",
                    "socketPath": str(self.root / "codex.sock"),
                }), stderr="")
            if command[-2:] == ["login", "status"]:
                return Mock(returncode=0, stdout="Logged in using ChatGPT", stderr="")
            return Mock(returncode=0, stdout="started", stderr="")

        checks = StackChecks(self.root, socket_path=self.root / "codex.sock", command_runner=runner)

        self.assertIsNone(checks.start_daemon())
        self.assertEqual(calls[-1][0], ["codex", "app-server", "daemon", "start"])
        self.assertTrue(all(call[1]["capture_output"] for call in calls))
        self.assertTrue(all(call[1]["stdin"] == -3 for call in calls))
        self.assertTrue(all("OPENAI_API_KEY" not in call[1]["env"] for call in calls))
        self.assertTrue(all("CODEX_API_KEY" not in call[1]["env"] for call in calls))

    def test_start_daemon_never_starts_without_login(self):
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            if command[-1] == "--version":
                return Mock(returncode=0, stdout="codex 0.172.0", stderr="")
            if command[-3:] == ["daemon", "version"]:
                return Mock(returncode=1, stdout="", stderr="sensitive detail")
            if command[-2:] == ["login", "status"]:
                return Mock(returncode=0, stdout="Logged in using API key", stderr="sensitive detail")
            return Mock(returncode=1, stdout="sensitive detail", stderr="sensitive detail")

        checks = StackChecks(self.root, socket_path=self.root / "codex.sock", command_runner=runner)

        with self.assertRaisesRegex(StackCheckError, "ChatGPT login"):
            checks.start_daemon()
        self.assertNotIn(["codex", "app-server", "daemon", "start"], calls)

    def test_preflight_validates_prerequisites_without_writing_state(self):
        calls = []
        responses = [
            FakeResponse(status_code=401, headers={
                "www-authenticate": 'Bearer resource_metadata="https://mail.example.test/.well-known/oauth-protected-resource/mcp", scope="mailbox:tools"',
            }),
            FakeResponse(payload={
                "resource": "https://mail.example.test/mcp",
                "authorization_servers": ["https://mail.example.test/"],
            }),
            FakeResponse(payload={
                "issuer": "https://mail.example.test/",
                "code_challenge_methods_supported": ["S256"],
                "client_id_metadata_document_supported": True,
            }),
        ]

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            if command[:3] == ["uv", "lock", "--check"]:
                return Mock(returncode=0, stdout="", stderr="")
            if command[-1] == "--version":
                return Mock(returncode=0, stdout="codex 0.172.0", stderr="")
            if command[-2:] == ["login", "status"]:
                return Mock(returncode=0, stdout="", stderr="Logged in using ChatGPT")
            return Mock(returncode=0, stdout="", stderr="")

        checks = StackChecks(
            self.root,
            expected_origin="https://mail.example.test",
            socket_path=self.root / "codex.sock",
            origin_reader=lambda: "https://mail.example.test",
            http_post=lambda *a, **k: responses.pop(0),
            http_get=lambda *a, **k: responses.pop(0),
            command_runner=runner,
            executable_finder=lambda name: "/usr/bin/" + name,
        )

        with patch.dict(os.environ, {"OPENAI_API_KEY": "fake", "CODEX_API_KEY": "fake"}):
            statuses = checks.preflight()

        self.assertEqual(statuses, {"ngrok": "ready", "mailbox": "ready", "daemon": "absent", "adapter": "absent"})
        self.assertFalse((self.root / ".mailbox_messages").exists())
        self.assertTrue(all(call_kwargs["capture_output"] for _, call_kwargs in calls))
        self.assertTrue(all(call_kwargs["cwd"] == self.root for command, call_kwargs in calls if command[0] == "uv"))

    def test_preflight_fails_with_sanitized_missing_executable_error(self):
        checks = StackChecks(self.root, executable_finder=lambda name: None)

        with self.assertRaisesRegex(StackCheckError, "Install the required executable") as raised:
            checks.preflight()

        self.assertNotIn("API_KEY", str(raised.exception))

    def test_unknown_component_is_rejected(self):
        with self.assertRaises(ValueError):
            StackChecks(self.root).probe("auth")


if __name__ == "__main__":
    unittest.main()
