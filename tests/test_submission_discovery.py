import asyncio
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from mcp import types
from mcp.server.lowlevel import Server

from mailbox_store import Mailbox, MailboxError, mailbox_database
from mailbox_tools import register_tools


class SubmissionDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        self.path = mailbox_database(self.home / "state")
        self.box = Mailbox(self.path)
        self.session = self.box.register("Synthetic session")["session_id"]
        self.other = self.box.register("Separate session")["session_id"]
        self.server = Server("test")
        register_tools(self.server, self.box, "mailbox:tools")

    async def call(self, name, **args):
        handler = self.server.get_request_handler("tools/call").handler
        return await handler(None, types.CallToolRequestParams(name=name, arguments=args))

    async def test_recent_tasks_are_scoped_bounded_ordered_and_safe(self):
        self.assertEqual(self.box.list_tasks(self.session), {"tasks": [], "truncated": False})
        legacy = self.box.send_prompt(self.session, "fixture legacy")["task_id"]
        self.box.claim(self.session, legacy)
        self.box.set_status(self.session, legacy, "running")
        self.box.submit_report(self.session, legacy, "fixture report")
        new = self.box.send_prompt(self.session, "fixture private text", "fixture-key")["task_id"]
        self.box.send_prompt(self.other, "different session")
        result = await self.call("list_tasks", session_id=self.session, limit=1)
        self.assertFalse(result.is_error)
        self.assertTrue(result.structured_content["truncated"])
        self.assertEqual([x["task_id"] for x in result.structured_content["tasks"]], [new])
        tasks = self.box.list_tasks(self.session)["tasks"]
        self.assertEqual([x["task_id"] for x in tasks], [new, legacy])
        self.assertTrue(tasks[1]["report_ready"])
        self.assertIsNone(tasks[1]["request_id_sha256"])
        self.assertNotIn("fixture", json.dumps(tasks))
        for bad in (0, 101, True, None, "1"):
            with self.subTest(bad=bad), self.assertRaises(MailboxError):
                self.box.list_tasks(self.session, bad)

    async def test_exact_lookup_registration_and_reopen(self):
        row = self.box.send_prompt(self.session, "fixture", "Case sensitive")
        self.box = Mailbox(self.path)
        self.assertEqual(self.box.find_task(self.session, "Case sensitive")["task"]["task_id"], row["task_id"])
        self.assertEqual(self.box.find_task(self.session, "case sensitive"), {"found": False, "task": None})
        self.assertEqual(self.box.find_task(self.other, "Case sensitive"), {"found": False, "task": None})
        self.assertTrue((await self.call("find_task", session_id=self.session)).is_error)
        for key in ("", " ", "é" * 257, None):
            with self.subTest(key=key), self.assertRaises(MailboxError):
                self.box.find_task(self.session, key)
        for session in ("unknown", "f" * 32):
            with self.subTest(session=session), self.assertRaises(MailboxError):
                self.box.list_tasks(session)
        self.box.unregister(self.session)
        with self.assertRaises(MailboxError):
            self.box.find_task(self.session, "Case sensitive")

    async def test_same_request_key_in_two_registered_sessions_stays_scoped(self):
        key = "synthetic-shared-idempotency-key"
        left = self.box.send_prompt(self.session, "fixture left", key)["task_id"]
        right = self.box.send_prompt(self.other, "fixture right", key)["task_id"]
        self.assertNotEqual(left, right)
        for sid, expected in ((self.session, left), (self.other, right)):
            lookup = await self.call("find_task", session_id=sid, request_id=key)
            listing = await self.call("list_tasks", session_id=sid, limit=1)
            self.assertEqual(lookup.structured_content["task"]["task_id"], expected)
            self.assertEqual(listing.structured_content["tasks"][0]["task_id"], expected)

    async def test_commit_and_lost_ack_find_and_retry(self):
        # Drop the response on the caller side after a tool call completes.
        await self.call("send_prompt", session_id=self.session, prompt="lost ACK", request_id="once")
        self.box = Mailbox(self.path)
        task = self.box.find_task(self.session, "once")["task"]["task_id"]
        self.assertEqual(self.box.send_prompt(self.session, "lost ACK", "once"), {"task_id": task, "duplicate": True})
        with self.assertRaisesRegex(MailboxError, "different prompt"):
            self.box.send_prompt(self.session, "different", "once")
        self.assertEqual(len(self.box.list_tasks(self.session)["tasks"]), 1)

    async def test_concurrent_same_key_creates_one_task(self):
        loop = asyncio.get_running_loop()
        with ThreadPoolExecutor(8) as pool:
            calls = [loop.run_in_executor(pool, self.box.send_prompt, self.session, "fixture", "same")
                     for _ in range(16)]
            replies = await asyncio.gather(*calls)
        self.assertEqual(len({r["task_id"] for r in replies}), 1)
        self.assertEqual(sum(not r["duplicate"] for r in replies), 1)

    async def test_diagnostics_contain_no_input_and_distinguish_outcomes(self):
        args = dict(session_id=self.session, prompt="secret prompt\nline", request_id="Bearer secret identifier\n")
        first = await self.call("send_prompt", **args)
        await self.call("send_prompt", **args)
        await self.call("send_prompt", **(args | {"prompt": "changed prompt"}))
        await self.call("send_prompt", **(args | {"request_id": "oversized" * 100}))
        await self.call("send_prompt", **(args | {"session_id": "invalid secret session\n"}))
        log = self.path.with_name("submissions.jsonl")
        raw = log.read_text()
        for value in ("secret", "oversized", "changed prompt", "invalid"):
            self.assertNotIn(value, raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual({x["phase"] for x in records}, {"observed", "committed", "response_prepared",
                         "duplicate", "idempotency_conflict", "validation_rejected"})
        self.assertEqual(len({x["correlation_id"] for x in records}), 5)
        commit = next(x for x in records if x["phase"] == "committed")
        self.assertEqual(commit["task_id"], first.structured_content["task_id"])
        self.assertEqual(commit["request_id_sha256"], sha256(args["request_id"].encode()).hexdigest())
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)

    async def test_log_io_failure_does_not_change_success_or_repeat_task(self):
        # A symlink at the diagnostic path must not be followed or break tools.
        dest = self.home / "elsewhere"
        self.path.with_name("submissions.jsonl").symlink_to(dest)
        args = dict(session_id=self.session, prompt="fixture", request_id="once")
        first = await self.call("send_prompt", **args)
        second = await self.call("send_prompt", **args)
        self.assertEqual(first.structured_content["task_id"], second.structured_content["task_id"])
        self.assertTrue(second.structured_content["duplicate"])
        self.assertFalse(dest.exists())

    async def test_store_error_and_response_preparation_failure_are_distinct(self):
        args = dict(session_id=self.session, prompt="diagnostic fixture", request_id="once")
        with patch.object(self.box, "send_prompt", side_effect=sqlite3.OperationalError("sensitive exception")):
            self.assertTrue((await self.call("send_prompt", **args)).is_error)
        with patch("mailbox_tools.types.CallToolResult", side_effect=RuntimeError("sensitive response error")):
            with self.assertRaises(RuntimeError):
                await self.call("send_prompt", **args)
        self.assertTrue(self.box.find_task(self.session, "once")["found"])
        log = self.path.with_name("submissions.jsonl").read_text()
        self.assertNotIn("sensitive", log)
        phases = [json.loads(row)["phase"] for row in log.splitlines()]
        self.assertEqual(phases, ["observed", "store_error", "observed", "committed", "response_preparation_failed"])
        self.assertTrue((await self.call("send_prompt", **args)).structured_content["duplicate"])

    async def test_bounded_rotation_and_logging_exception(self):
        with patch("submission_log.MAX_LOG_BYTES", 1024):
            for i in range(9):
                await self.call("send_prompt", session_id=self.session, prompt="fixture", request_id=f"key-{i}")
        logs = sorted(self.path.parent.glob("submissions.jsonl*"))
        self.assertEqual([x.name for x in logs], ["submissions.jsonl", "submissions.jsonl.1"])
        for log in logs:
            self.assertLessEqual(log.stat().st_size, 1024)
            self.assertEqual(log.stat().st_mode & 0o777, 0o600)
            self.assertTrue(all(json.loads(line)["correlation_id"] for line in log.read_text().splitlines()))
        with patch("submission_log.append_record", side_effect=OSError("unavailable")):
            one = await self.call("send_prompt", session_id=self.session, prompt="fixture", request_id="another")
            two = await self.call("send_prompt", session_id=self.session, prompt="fixture", request_id="another")
        self.assertEqual(one.structured_content["task_id"], two.structured_content["task_id"])
        self.assertTrue(two.structured_content["duplicate"])
