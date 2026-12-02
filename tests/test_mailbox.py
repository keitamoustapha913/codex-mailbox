from concurrent.futures import ThreadPoolExecutor
import json
import logging
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
import unittest
import uuid

from starlette.testclient import TestClient

from adapter.journal import Journal, Link
from mailbox_store import Mailbox, MailboxError, mailbox_database
from oauth_server import build_app, SCOPE
from test_oauth import chatgpt_metadata, HEADERS, ORIGIN

PROJECT = Path(__file__).resolve().parent.parent


class MailboxTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(logging.disable, logging.root.manager.disable)
        logging.disable(logging.INFO)
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.oauth_db = self.directory / "oauth.db"
        self.messages_dir = self.directory / "messages"
        self.messages_db = mailbox_database(self.messages_dir)

    def cli(self, *args, input_text=None, success=True):
        result = subprocess.run(
            ["uv", "run", "--locked", "mailbox_cli.py", "--state-dir", str(self.messages_dir), *args],
            cwd=PROJECT, input=input_text, capture_output=True, text=True, timeout=10,
        )
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        return result.stderr

    def open_server(self):
        app, provider = build_app(ORIGIN, self.oauth_db, chatgpt_metadata, mailbox_db=self.messages_db)
        return TestClient(app, base_url=ORIGIN), provider

    def provision_test_token(self, provider):
        with provider.connect() as connection:
            token = provider.issue(connection, [SCOPE], uuid.uuid4().hex, int(time.time()), int(time.time()) + 600)
        return token.access_token

    def mcp(self, client, method, params=None, token=None):
        headers = HEADERS if token is None else {**HEADERS, "Authorization": f"Bearer {token}"}
        payload = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            payload["params"] = params
        return client.post("/mcp", json=payload, headers=headers)

    def call(self, client, token, name, **arguments):
        response = self.mcp(client, "tools/call", {"name": name, "arguments": arguments}, token)
        self.assertEqual(response.status_code, 200)
        return response.json()["result"]

    def value(self, client, token, name, **arguments):
        result = self.call(client, token, name, **arguments)
        self.assertFalse(result.get("isError", False))
        return result["structuredContent"]

    def test_authenticated_mcp_cli_workflow_survives_reopen(self):
        session = self.cli("register", "Simulated session")["session_id"]
        second = self.cli("register", "Other session")["session_id"]
        prompt = "Summarize a harmless test message."
        report = "Simulated report. No prompt was executed."

        client, provider = self.open_server()
        token = self.provision_test_token(provider)
        with client:
            self.assertEqual(self.mcp(client, "tools/list").status_code, 401)
            for name in ("list_sessions", "send_prompt", "get_status", "get_report"):
                self.assertEqual(self.mcp(client, "tools/call", {"name": name}).status_code, 401)
            descriptors = self.mcp(client, "tools/list", token=token).json()["result"]["tools"]
            self.assertEqual({tool["name"] for tool in descriptors},
                             {"ping", "echo", "list_sessions", "send_prompt", "get_status", "get_report", "list_tasks", "find_task"})
            for tool in descriptors:
                self.assertEqual(tool["annotations"]["readOnlyHint"], tool["name"] != "send_prompt")
                self.assertFalse(tool["annotations"]["openWorldHint"])
            sessions = self.value(client, token, "list_sessions")["result"]
            self.assertEqual({item["session_id"] for item in sessions}, {session, second})
            invalid = self.call(client, token, "send_prompt", session_id=uuid.uuid4().hex, prompt=prompt)
            self.assertTrue(invalid["isError"])

            sent = self.value(client, token, "send_prompt", session_id=session, prompt=prompt)
            task = sent["task_id"]
            self.assertFalse(sent["duplicate"])
            replay = self.value(client, token, "send_prompt", session_id=session, prompt=prompt)
            self.assertEqual(replay, {"task_id": task, "duplicate": True})
            status = self.value(client, token, "get_status", task_id=task)
            self.assertEqual(status["status"], "pending")
            self.assertTrue(status["created_at"].endswith("Z"))
            self.assertEqual(status["created_at"], status["updated_at"])
            self.assertFalse(self.value(client, token, "get_report", task_id=task)["ready"])
            self.assertEqual(self.cli("pending", second), [])
            self.assertEqual(self.cli("pending", session)[0]["task_id"], task)
            self.cli("claim", second, "--task-id", task, success=False)
            self.cli("set-status", session, task, "running", success=False)
            self.cli("submit-report", session, task, input_text=report, success=False)
            claimed = self.cli("claim", session, "--task-id", task)
            self.assertEqual(claimed["prompt"], prompt)
            self.assertEqual(claimed["status"], "claimed")
            self.cli("claim", session, "--task-id", task, success=False)
            self.cli("set-status", second, task, "running", success=False)
            self.cli("set-status", session, task, "running")
            self.assertEqual(self.value(client, token, "get_status", task_id=task)["status"], "running")
            self.cli("submit-report", second, task, input_text=report, success=False)
            self.cli("submit-report", session, task, input_text=report)
            self.cli("submit-report", session, task, input_text="different report", success=False)
            self.cli("set-status", session, task, "running", success=False)

        restarted, _ = self.open_server()
        with restarted:
            status = self.value(restarted, token, "get_status", task_id=task)
            self.assertEqual(status["status"], "completed")
            self.assertGreaterEqual(status["updated_at"], status["created_at"])
            self.assertEqual(self.value(restarted, token, "get_report", task_id=task),
                             {"task_id": task, "status": "completed", "ready": True, "report": report})
        self.assertEqual(stat.S_IMODE(self.messages_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.messages_db.stat().st_mode), 0o600)
        self.assertNotEqual(self.messages_db, self.oauth_db)

    def test_authenticated_listing_uses_only_registered_owner_links(self):
        mailbox = Mailbox(self.messages_db)
        linked = mailbox.register("Demo")
        unlinked = mailbox.register("Manual")
        hidden = mailbox.register("Hidden")
        cwd = self.directory / "demo-repo"
        cwd.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(cwd)], check=True, timeout=5)
        journal_dir = self.directory / "adapter"
        journal = Journal(journal_dir / "adapter.db")
        binding = Link(linked["session_id"], str(uuid.uuid4()), linked["name"], "/private/socket.sock", str(cwd), False)
        journal.link(binding)
        journal.record_thread_name(binding, "Review demo checkout")
        journal.record_health(binding.session_id, "connected")
        journal.link(Link(hidden["session_id"], str(uuid.uuid4()), hidden["name"], "/private/socket.sock", str(cwd), False))
        mailbox.unregister(hidden["session_id"])
        app, provider = build_app(ORIGIN, self.oauth_db, chatgpt_metadata, mailbox_db=self.messages_db,
                                  adapter_db=journal.path)
        with TestClient(app, base_url=ORIGIN) as client:
            token = self.provision_test_token(provider)
            self.assertEqual(self.mcp(client, "tools/call", {"name": "list_sessions"}).status_code, 401)
            result = self.value(client, token, "list_sessions", working_directory="/untrusted/caller/path")["result"]
        rows = {row["session_id"]: row for row in result}
        self.assertEqual(set(rows), {linked["session_id"], unlinked["session_id"]})
        item = rows[linked["session_id"]]
        self.assertEqual({field: item[field] for field in linked}, linked)
        self.assertEqual(item["working_directory"], str(cwd))
        self.assertEqual(item["repository_name"], "demo-repo")
        self.assertEqual(item["current_checkout_branch"], "main")
        self.assertEqual(item["link_state"], "linked")
        self.assertEqual(item["codex_thread_name"], "Review demo checkout")
        self.assertTrue(item["thread_name_observed_at"].endswith("Z"))
        self.assertEqual(item["connection_state"], "connected")
        self.assertEqual(rows[unlinked["session_id"]]["link_state"], "unlinked")
        self.assertEqual(rows[unlinked["session_id"]]["working_directory"], "unknown")
        self.assertTrue(all(isinstance(value, str) for row in rows.values() for value in row.values()))
        self.assertNotIn("socket.sock", json.dumps(rows))
        self.assertNotIn(binding.thread_id, json.dumps(rows))
        self.assertNotIn("/untrusted/caller/path", json.dumps(rows))

    def test_concurrent_submissions_and_claims(self):
        mailbox = Mailbox(self.messages_db)
        session = mailbox.register("Simulation")["session_id"]
        barrier = threading.Barrier(6)

        def send():
            barrier.wait(timeout=5)
            return mailbox.send_prompt(session, "Concurrent duplicate")

        with ThreadPoolExecutor(max_workers=6) as pool:
            submissions = [pool.submit(send) for _ in range(6)]
            results = [future.result(timeout=10) for future in submissions]
        self.assertEqual(len({result["task_id"] for result in results}), 1)
        self.assertEqual(sum(not result["duplicate"] for result in results), 1)
        task = results[0]["task_id"]

        def claim():
            barrier.wait(timeout=5)
            try:
                return mailbox.claim(session, task)
            except MailboxError:
                return None

        with ThreadPoolExecutor(max_workers=6) as pool:
            claims = [pool.submit(claim) for _ in range(6)]
            results = [future.result(timeout=10) for future in claims]
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertEqual(mailbox.get_status(task)["status"], "claimed")

    def test_unregistration_and_failed_report(self):
        mailbox = Mailbox(self.messages_db)
        session = mailbox.register("Simulation")["session_id"]
        task = mailbox.send_prompt(session, "Preserve existing work")["task_id"]
        mailbox.unregister(session)
        self.assertEqual(mailbox.list_sessions(), [])
        with self.assertRaises(MailboxError):
            mailbox.send_prompt(session, "Preserve existing work")
        claimed = mailbox.claim(session)
        self.assertEqual(claimed["task_id"], task)
        self.assertIsNone(mailbox.claim(session))
        mailbox.set_status(session, task, "running")
        mailbox.submit_report(session, task, "Simulated failure", failed=True)
        self.assertEqual(mailbox.get_report(task)["status"], "failed")
        self.assertEqual(mailbox.get_report(task)["report"], "Simulated failure")
