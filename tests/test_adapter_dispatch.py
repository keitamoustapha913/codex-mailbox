import asyncio
import json
import os
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from adapter import provenance
from adapter.dispatcher import Attachment, Dispatcher
from adapter.journal import Journal, Link, journal_database
from adapter.service import AdapterService, ServiceControl
from mailbox_session_metadata import read_bindings
from mailbox_store import Mailbox, mailbox_database


class TestServer:
    def __init__(self, link):
        self.link = link
        self.socket = []
        self.events = asyncio.Queue()
        self.thread_status = {"type": "active", "activeFlags": []}
        self.thread_name = None
        self.connected = True
        self.queued = []
        self.items = []
        self.turns = []
        self.sent = 0
        self.disconnect = None
        home = Path(link.cwd)
        (home / "sessions").mkdir(exist_ok=True)
        self.rollout = home / "sessions" / (link.thread_id + ".jsonl")
        self.rollout.touch(mode=0o600)
        self.save("session_meta", id=link.thread_id)

    def save(self, kind, **payload):
        with self.rollout.open("a") as stream:
            stream.write(json.dumps({"type":kind, "payload":payload}) + "\n")

    async def call(self, method, params=None):
        params = params or {}
        self.socket.append(method)
        if method == "thread/read":
            return {"thread": {"id": self.link.thread_id, "cwd": self.link.cwd, "status": self.thread_status,
                               "name": self.thread_name, "path": str(self.rollout)}}
        if method == "thread/resume":
            self.thread_status = {"type": "idle"}
            return {"thread": {"id": self.link.thread_id, "cwd": self.link.cwd, "status": self.thread_status}}
        if method == "thread/queue/list":
            return {"data": self.queued, "nextCursor": None}
        if method == "thread/items/read":
            return {"data": [row for row in self.items
                             if row["turnId"] == params["turnId"] and row["item"]["id"] in params["itemIds"]]}
        if method == "thread/items/list":
            selected = params.get("turnId")
            return {"data": [item for item in self.items if selected is None or item["turnId"] == selected],
                    "nextCursor": None}
        if method == "thread/turns/list":
            return {"data": self.turns, "nextCursor": None}
        if method == "thread/queue/add":
            self.sent += 1
            if self.disconnect == "before_write":
                raise ConnectionError
            queued = {"id": uuid4().hex, "clientUserMessageId": params["clientUserMessageId"]}
            self.queued.append(queued)
            if self.disconnect == "after_write":
                raise ConnectionError
            return {"queuedSubmission": queued}
        raise AssertionError("Unexpected method")

    def start(self, task_id):
        self.queued.clear()
        self.thread_status = {"type": "active", "activeFlags": []}
        turn = uuid4().hex
        self.items.append({"turnId": turn, "item": {"type": "userMessage", "id": uuid4().hex, "clientId": task_id}})
        self.save("event_msg", type="task_started", turn_id=turn)
        self.turns.append({"id": turn, "status": "inProgress", "startedAt": 123})
        return turn

    def finish(self, turn, status, report=None):
        self.thread_status = {"type": "idle"}
        row = next(row for row in self.turns if row["id"] == turn)
        row.update(status=status, completedAt=124)
        self.items.append({"turnId": turn, "item": {
            "type": "agentMessage", "id": uuid4().hex, "phase": "commentary", "text": "Exclude this",
        }})
        if report is not None:
            item_id = uuid4().hex
            self.items.append({"turnId": turn, "item": {
                "type": "agentMessage", "id": item_id, "phase": "final_answer", "text": report,
            }})
            self.save("response_item", type="message", role="assistant", phase="final_answer", status="completed",
                      id=item_id, content=[{"type":"output_text", "text":report}])
        self.save("event_msg", type="task_complete", turn_id=turn, completed_at=124, last_agent_message=report)


class DispatchTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.dict("os.environ", {"CODEX_HOME": str(self.root)}))
        self.mailbox = Mailbox(mailbox_database(self.root / "messages"))
        self.journal = Journal(journal_database(self.root / "adapter"))
        self.dispatcher = Dispatcher(self.mailbox, self.journal)
        self.link, self.server = self.create_link("Disposable")

    def create_link(self, name, allow_resume=False):
        session = self.mailbox.register(name)["session_id"]
        link = Link(session, str(uuid4()), name, str(self.root / "test.sock"), str(self.root), allow_resume)
        self.journal.link(link)
        return link, TestServer(link)

    def enqueue(self, link, text="Harmless input"):
        return self.mailbox.send_prompt(link.session_id, text)["task_id"]

    async def test_idle_worker_refreshes_name_for_its_validated_binding(self):
        @asynccontextmanager
        async def client_factory(_):
            yield self.server

        async def wait_for_name(name):
            async with asyncio.timeout(2):
                while read_bindings(self.journal.path)[self.link.session_id].get("thread_name") != name:
                    await asyncio.sleep(0.005)

        service = AdapterService(self.dispatcher, ServiceControl(self.root / "messages"), client_factory)
        self.server.thread_name = "Original name"
        with patch("adapter.service.THREAD_NAME_REFRESH_SECONDS", 0.01), patch("adapter.service.POLL_SECONDS", 0.01):
            worker = asyncio.create_task(service.worker(self.link))
            try:
                await wait_for_name("Original name")
                self.server.thread_name = "Renamed thread"
                await wait_for_name("Renamed thread")
                self.assertEqual(set(self.server.socket), {"thread/read"})
            finally:
                worker.cancel()
                with suppress(asyncio.CancelledError):
                    await worker

    async def test_order_and_exact_report_while_prior_turn_is_busy(self):
        first = self.enqueue(self.link)
        second = self.enqueue(self.link, "Harmless input two")
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(first)["status"], "queued")
        self.assertEqual(self.mailbox.get_status(second)["status"], "pending")
        self.assertEqual(self.server.sent, 1)
        turn = self.server.start(first)
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(first)["status"], "running")
        self.server.thread_status["activeFlags"] = ["waitingOnApproval"]
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(first)["status"], "awaiting_approval")
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(first)["status"], "awaiting_approval")
        self.server.thread_status["activeFlags"] = ["waitingOnUserInput"]
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(first)["status"], "awaiting_user_input")
        final = "Exact assistant response.\n"
        self.server.finish(turn, "completed", final)
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_report(first)["report"], final)
        self.assertTrue(self.journal.get(first)["final_item_id"])
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(second)["status"], "queued")
        self.assertNotIn("turn/steer", self.server.socket)
        self.assertNotIn("turn/interrupt", self.server.socket)

    async def test_mislabeled_tool_items_do_not_hold_a_verified_completion(self):
        task = self.enqueue(self.link)
        await self.dispatcher.cycle(self.link, self.server)
        turn = self.server.start(task)
        await self.dispatcher.cycle(self.link, self.server)
        for label in ("tool-a", "tool-b"):
            self.server.save("response_item", type="function_call_output", call_id=label)
            self.server.items.append({"turnId": turn, "item": {
                "type": "agentMessage", "id": label, "phase": "final_answer", "text": "Tool output",
            }})
        self.server.finish(turn, "completed", "Original assistant message")
        self.assertEqual(await self.dispatcher.cycle(self.link, self.server), "completed")
        self.assertEqual(self.mailbox.get_report(task)["report"], "Original assistant message")
        self.assertEqual(self.server.sent, 1)

    async def test_writable_rollouts_have_a_durable_trust_rejection(self):
        for tool_count in (2, 3):
            with self.subTest(tool_count=tool_count):
                link, server = self.create_link("Synthetic incident")
                task = self.enqueue(link)
                await self.dispatcher.cycle(link, server)
                turn = server.start(task)
                for index in range(tool_count):
                    label = f"tool-{index}"
                    server.save("response_item", type="function_call_output", call_id=label)
                    server.items.append({"turnId": turn, "item": {
                        "type": "agentMessage", "id": label, "phase": "final_answer",
                        "text": "Untrusted tool output",
                    }})
                server.finish(turn, "completed", "Original report")
                server.rollout.chmod(0o664)
                with server.rollout.open("ab"):
                    self.assertEqual(await self.dispatcher.cycle(link, server), "recovery_required")
                reopened = Journal(self.journal.path)
                self.assertEqual(reopened.get(task)["recovery_state"], "saved_rollout_trust_rejected")
                self.assertIsNone(reopened.get(task)["final_item_id"])
                self.assertFalse(self.mailbox.get_report(task)["ready"])
                self.assertEqual(server.sent, 1)
                with self.mailbox.connect() as db:
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM notification_completion_intents").fetchone()[0], 0)

    async def test_retry_preserves_the_legacy_recovery_reason_bound_to_approval(self):
        task = self.enqueue(self.link)
        await self.dispatcher.cycle(self.link, self.server)
        turn = self.server.start(task)
        self.assertEqual(await self.dispatcher.cycle(self.link, self.server), "running")
        self.server.finish(turn, "completed", "Original report")
        self.server.rollout.chmod(0o664)
        self.mailbox.adapter_update(self.link.session_id, task, "recovery_required")
        self.journal.update(task, state="recovery_required", recovery_state="missing_or_ambiguous_final")
        self.assertEqual(await self.dispatcher.cycle(self.link, self.server), "recovery_required")
        self.assertEqual(self.journal.get(task)["recovery_state"], "missing_or_ambiguous_final")

    async def test_malformed_rollout_persists_a_reason_without_source_content(self):
        task = self.enqueue(self.link)
        await self.dispatcher.cycle(self.link, self.server)
        turn = self.server.start(task)
        self.server.finish(turn, "completed", "Original report")
        with self.server.rollout.open("ab") as stream:
            stream.write(b"PRIVATE-fixture-parser-input\n")
        self.assertEqual(await self.dispatcher.cycle(self.link, self.server), "recovery_required")
        self.assertEqual(self.journal.get(task)["recovery_state"], "saved_history_invalid")

    async def test_unstable_rollout_is_distinct_from_missing_assistant(self):
        task = self.enqueue(self.link)
        await self.dispatcher.cycle(self.link, self.server)
        turn = self.server.start(task)
        self.server.finish(turn, "completed", "Original report")
        real_parser = provenance._completed_message

        def parse_and_rewrite(*args):
            result = real_parser(*args)
            path = self.server.rollout
            info = path.stat()
            path.write_bytes(path.read_bytes().replace(b"Original", b"Replaced"))
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
            return result

        with patch.object(provenance, "_completed_message", side_effect=parse_and_rewrite):
            self.assertEqual(await self.dispatcher.cycle(self.link, self.server), "recovery_required")
        self.assertEqual(self.journal.get(task)["recovery_state"], "saved_rollout_unstable")

    async def test_lost_ack_recovered_across_adapter_reopen_without_resending(self):
        task = self.enqueue(self.link)
        self.server.disconnect = "after_write"
        with self.assertRaises(ConnectionError):
            await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.journal.get(task)["state"], "submitting")
        restarted = Dispatcher(Mailbox(self.mailbox.database), Journal(self.journal.path))
        self.server.disconnect = None
        await restarted.cycle(self.link, self.server)
        self.assertEqual(self.server.sent, 1)
        turn = self.server.start(task)
        self.server.finish(turn, "completed", "Recovered")
        await restarted.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_report(task)["report"], "Recovered")

    async def test_unknown_dispatch_needs_review_and_blocks_next_task(self):
        first = self.enqueue(self.link)
        second = self.enqueue(self.link, "Another harmless message")
        self.server.disconnect = "before_write"
        with self.assertRaises(ConnectionError):
            await self.dispatcher.cycle(self.link, self.server)
        self.server.disconnect = None
        await self.dispatcher.cycle(self.link, self.server)
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(first)["status"], "recovery_required")
        self.assertEqual(self.mailbox.get_status(second)["status"], "pending")
        self.assertEqual(self.server.sent, 1)
        self.journal.update(first, recovery_state="retry_requested")
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.server.sent, 2)
        self.assertEqual(self.mailbox.get_status(first)["status"], "queued")

    async def test_replaced_journal_cannot_trigger_automatic_resend(self):
        task = self.enqueue(self.link)
        self.server.disconnect = "before_write"
        with self.assertRaises(ConnectionError):
            await self.dispatcher.cycle(self.link, self.server)
        replacement = Journal(journal_database(self.root / "replacement"))
        replacement.link(self.link)
        restarted = Dispatcher(Mailbox(self.mailbox.database), replacement)
        self.server.disconnect = None
        await restarted.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(task)["status"], "recovery_required")
        self.assertEqual(self.server.sent, 1)

    async def test_acknowledged_queue_gap_does_not_immediately_require_review(self):
        task = self.enqueue(self.link)
        attachment = Attachment()
        await self.dispatcher.cycle(self.link, self.server, attachment)
        self.server.queued.clear()
        await self.dispatcher.cycle(self.link, self.server, attachment)
        self.assertEqual(self.mailbox.get_status(task)["status"], "queued")
        turn = self.server.start(task)
        self.server.finish(turn, "completed", "Stored output")
        await self.dispatcher.cycle(self.link, self.server, attachment)
        self.assertEqual(self.mailbox.get_report(task)["report"], "Stored output")

    async def test_nonterminal_failures_are_distinct_from_interruption(self):
        first = self.enqueue(self.link)
        self.server.thread_status = {"type": "notLoaded"}
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(first)["status"], "pending")
        self.assertNotIn("thread/resume", self.server.socket)
        self.server.thread_status = {"type": "idle"}
        await self.dispatcher.cycle(self.link, self.server)
        turn = self.server.start(first)
        self.server.finish(turn, "interrupted")
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_report(first)["status"], "interrupted")
        second = self.enqueue(self.link, "Second test")
        await self.dispatcher.cycle(self.link, self.server)
        turn = self.server.start(second)
        self.server.finish(turn, "failed")
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_report(second)["status"], "failed")

    async def test_missing_final_report_is_held_and_other_session_progresses(self):
        other, other_server = self.create_link("Independent")
        task = self.enqueue(self.link)
        other_task = self.enqueue(other)
        await asyncio.gather(self.dispatcher.cycle(self.link, self.server), self.dispatcher.cycle(other, other_server))
        failed = self.server.start(task)
        self.server.finish(failed, "completed")
        success = other_server.start(other_task)
        other_server.finish(success, "completed", "Independent result")
        await asyncio.gather(self.dispatcher.cycle(self.link, self.server), self.dispatcher.cycle(other, other_server))
        self.assertEqual(self.mailbox.get_status(task)["status"], "recovery_required")
        self.assertFalse(self.mailbox.get_report(task)["ready"])
        self.assertEqual(self.journal.get(task)["recovery_state"], "saved_final_missing_or_ambiguous")
        self.assertEqual(self.mailbox.get_report(other_task)["report"], "Independent result")
