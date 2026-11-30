from pathlib import Path
import asyncio
import sqlite3
import os
import stat
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
import threading
import unittest

from mailbox_store import Mailbox, MailboxError
from mailbox_tools import register_tools
from mcp import types
from mcp.server.lowlevel import Server


class MailboxAdapterStoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.mailbox = Mailbox(self.directory / "messages.db")
        self.session = self.mailbox.register("Adapter test")["session_id"]

    def test_request_id_deduplicates_retries_but_allows_same_text_with_new_id(self):
        first = self.mailbox.send_prompt(self.session, "same prompt", "req-1")
        retry = self.mailbox.send_prompt(self.session, "same prompt", "req-1")
        other_request = self.mailbox.send_prompt(self.session, "same prompt", "req-2")

        self.assertEqual(retry, {"task_id": first["task_id"], "duplicate": True})
        self.assertNotEqual(other_request["task_id"], first["task_id"])
        self.assertFalse(other_request["duplicate"])

    def test_request_id_cannot_be_reused_for_different_text(self):
        self.mailbox.send_prompt(self.session, "first", "request-1")
        with self.assertRaisesRegex(MailboxError, "(?i)request ID"):
            self.mailbox.send_prompt(self.session, "second", "request-1")

    def test_omitted_request_id_keeps_exact_text_deduplication(self):
        first = self.mailbox.send_prompt(self.session, "same prompt")
        retry = self.mailbox.send_prompt(self.session, "same prompt")
        self.assertEqual(retry, {"task_id": first["task_id"], "duplicate": True})

    def test_mcp_send_prompt_exposes_optional_request_id_and_preserves_scope(self):
        server = Server("test")
        register_tools(server, self.mailbox, "mailbox:access")
        result = asyncio.run(server.get_request_handler("tools/list").handler(None, types.PaginatedRequestParams()))
        tool = next(tool for tool in result.tools if tool.name == "send_prompt")
        self.assertEqual(tool.input_schema["properties"]["request_id"]["anyOf"][0]["type"], "string")
        self.assertNotIn("request_id", tool.input_schema["required"])
        self.assertEqual(tool.meta["securitySchemes"][0]["scopes"], ["mailbox:access"])

    def test_adapter_claim_is_durable_and_human_claim_cannot_be_reclaimed(self):
        adapter_task = self.mailbox.send_prompt(self.session, "adapter work")["task_id"]
        human_task = self.mailbox.send_prompt(self.session, "human work")["task_id"]
        human_claim = self.mailbox.claim(self.session, human_task)
        self.assertEqual(human_claim["task_id"], human_task)

        claimed = self.mailbox.claim_for_adapter(self.session)
        self.assertEqual(claimed["task_id"], adapter_task)
        self.assertEqual(claimed["status"], "claimed")
        self.assertEqual(self.mailbox.adapter_active(self.session)["task_id"], adapter_task)
        self.assertEqual(self.mailbox.claim_for_adapter(self.session)["task_id"], adapter_task)
        self.assertEqual(self.mailbox.get_status(adapter_task)["status"], "claimed")
        with self.assertRaises(MailboxError):
            self.mailbox.set_status(self.session, adapter_task, "running")
        self.assertIsNone(self.mailbox.adapter_task(self.session, human_task))

    def test_dispatch_attempt_marker_is_durable_and_preserved_by_reopen(self):
        task_id = self.mailbox.send_prompt(self.session, "one dispatch attempt")["task_id"]
        claimed = self.mailbox.claim_for_adapter(self.session)
        self.assertEqual(claimed["dispatch_attempted"], 0)
        self.mailbox.mark_dispatch_attempted(self.session, task_id)
        self.mailbox.mark_dispatch_attempted(self.session, task_id)

        reopened = Mailbox(self.directory / "messages.db")
        self.assertEqual(reopened.adapter_active(self.session)["dispatch_attempted"], 1)
        self.assertEqual(reopened.adapter_task(self.session, task_id)["dispatch_attempted"], 1)
        self.assertEqual(reopened.claim_for_adapter(self.session)["dispatch_attempted"], 1)
        with self.assertRaises(MailboxError):
            reopened.mark_dispatch_attempted(self.session, task_id + "0")

    def test_adapter_task_transitions_and_terminal_retry(self):
        task_id = self.mailbox.send_prompt(self.session, "adapter work")["task_id"]
        self.mailbox.claim_for_adapter(self.session)
        self.mailbox.adapter_update(self.session, task_id, "running")
        waiting = self.mailbox.adapter_update(self.session, task_id, "awaiting_user_input")
        self.assertEqual(waiting["status"], "awaiting_user_input")
        self.mailbox.adapter_update(self.session, task_id, "running")
        completed = self.mailbox.adapter_update(self.session, task_id, "completed", report="done")
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(self.mailbox.adapter_update(self.session, task_id, "completed", report="done"), completed)
        with self.assertRaises(MailboxError):
            self.mailbox.adapter_update(self.session, task_id, "failed", report="different")
        self.assertEqual(self.mailbox.adapter_task(self.session, task_id)["prompt"], "adapter work")

    def test_adapter_recovery_transition_and_interrupted_terminal_reason(self):
        task_id = self.mailbox.send_prompt(self.session, "recoverable work")["task_id"]
        self.mailbox.claim_for_adapter(self.session)
        self.mailbox.adapter_update(self.session, task_id, "awaiting_approval")
        self.mailbox.adapter_update(self.session, task_id, "recovery_required")
        self.mailbox.adapter_update(self.session, task_id, "queued")
        self.mailbox.unregister(self.session)
        self.assertEqual(self.mailbox.claim_for_adapter(self.session)["task_id"], task_id)
        stopped = self.mailbox.adapter_update(self.session, task_id, "interrupted", report="stopped\x00 safely")
        self.assertEqual(stopped["report"], "stopped safely")
        self.assertEqual(self.mailbox.adapter_active(self.session), None)
        with self.assertRaises(MailboxError):
            self.mailbox.adapter_update(self.session, task_id, "running")

    def test_adapter_cannot_claim_human_owned_task_and_claim_is_atomic_across_instances(self):
        first = self.mailbox.send_prompt(self.session, "human work")["task_id"]
        self.mailbox.claim(self.session, first)
        self.assertIsNone(self.mailbox.claim_for_adapter(self.session))

        adapter_task = self.mailbox.send_prompt(self.session, "adapter work")["task_id"]
        second = Mailbox(self.directory / "messages.db")
        barrier = threading.Barrier(2)

        def claim(mailbox):
            barrier.wait(timeout=5)
            return mailbox.claim_for_adapter(self.session)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [future.result(timeout=10) for future in (
                pool.submit(claim, self.mailbox), pool.submit(claim, second)
            )]
        self.assertEqual([result["task_id"] for result in results], [adapter_task, adapter_task])

    def test_migration_preserves_old_tasks_and_removes_prompt_unique_constraint(self):
        database = self.directory / "old.db"
        connection = sqlite3.connect(database)
        connection.executescript("""
            CREATE TABLE sessions (
                session_id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, registered INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE tasks (
                task_id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(session_id),
                prompt TEXT NOT NULL, prompt_digest TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('pending', 'claimed', 'running', 'completed', 'failed')),
                report TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                UNIQUE (session_id, prompt_digest),
                CHECK ((report IS NOT NULL) = (status IN ('completed', 'failed')))
            );
            INSERT INTO sessions VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'old', 't', 't', 1);
            INSERT INTO tasks VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'old prompt', 'digest', 'pending', NULL, 't', 't');
        """)
        connection.close()
        os.chmod(database, stat.S_IRUSR | stat.S_IWUSR)

        migrated = Mailbox(database)
        self.assertEqual(migrated.get_status("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")["status"], "pending")
        next_task = migrated.send_prompt("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "old prompt", "explicit-id")
        self.assertNotEqual(next_task["task_id"], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

    def test_dispatch_marker_migration_preserves_existing_adapter_task_data(self):
        database = self.directory / "old-adapter.db"
        connection = sqlite3.connect(database)
        connection.executescript("""
            CREATE TABLE sessions (
                session_id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, registered INTEGER NOT NULL DEFAULT 1 CHECK (registered IN (0, 1))
            );
            CREATE TABLE tasks (
                task_id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(session_id),
                prompt TEXT NOT NULL, prompt_digest TEXT NOT NULL, request_id TEXT,
                adapter_owned INTEGER NOT NULL DEFAULT 0 CHECK (adapter_owned IN (0, 1)),
                status TEXT NOT NULL CHECK (status IN ('pending', 'claimed', 'queued', 'running',
                    'awaiting_approval', 'awaiting_user_input', 'interrupted', 'recovery_required',
                    'completed', 'failed')),
                report TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                CHECK (status != 'completed' OR report IS NOT NULL),
                CHECK (status IN ('completed', 'failed', 'interrupted') OR report IS NULL)
            );
            INSERT INTO sessions VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'old adapter', 'c', 'u', 1);
            INSERT INTO tasks VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'adapter prompt', 'digest', 'request-old', 1,
                'awaiting_user_input', NULL, 'c', 'u');
        """)
        connection.close()
        os.chmod(database, stat.S_IRUSR | stat.S_IWUSR)

        migrated = Mailbox(database)
        task = migrated.adapter_task(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        )
        self.assertEqual(task["prompt"], "adapter prompt")
        self.assertEqual(task["status"], "awaiting_user_input")
        self.assertEqual(task["dispatch_attempted"], 0)

    def test_registered_session_returns_active_metadata(self):
        session = self.mailbox.registered_session(self.session)
        self.assertEqual(session["session_id"], self.session)
        self.mailbox.unregister(self.session)
        self.assertIsNone(self.mailbox.registered_session(self.session))


if __name__ == "__main__":
    unittest.main()
