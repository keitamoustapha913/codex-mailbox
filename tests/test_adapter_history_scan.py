"""Resumable correlation against synthetic bounded App Server pages."""

import asyncio
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

from websockets.asyncio.server import unix_serve

from adapter.dispatcher import Attachment, Dispatcher
from adapter.journal import Journal
from adapter.rpc_client import RpcError
import test_adapter_dispatch as fixtures


class ResumableHistoryTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.DispatchTests.setUp
    create_link = fixtures.DispatchTests.create_link
    enqueue = fixtures.DispatchTests.enqueue

    async def completed(self, pages, *, has_match=True):
        task = self.enqueue(self.link)
        await self.dispatcher.cycle(self.link, self.server)
        turn = self.server.start(task)
        self.server.finish(turn, "completed", "Original synthetic final")
        original = self.server.items.copy() if has_match else []
        # Servers may return short pages. This fixture uses one item per page.
        history = [{"turnId":"older", "item":{"id":f"older-{n}","type":"agentMessage"}}
                   for n in range(pages-len(original))]
        self.server.items = original + history
        self.requests = []
        self.failure = None
        call = self.server.call

        async def rpc(method, params=None):
            if method == "thread/items/list" and "turnId" not in params:
                self.requests.append(params.get("cursor"))
                if self.failure:
                    self.failure(params)
                data = self.server.items
                if params.get("sortDirection") == "desc":
                    data = data[::-1]
                offset = int(params["cursor"]) if "cursor" in params else 0
                next_offset = offset+1
                return {"data":data[offset:next_offset], "nextCursor":str(next_offset) if next_offset<len(data) else None}
            return await call(method, params)

        self.server.call = rpc
        return task,turn

    async def finish(self, task):
        for _ in range(160):
            await self.dispatcher.cycle(self.link,self.server)
            if self.mailbox.get_status(task)["status"] in ("completed","recovery_required"):
                return
        self.fail("Synthetic reconciliation did not finish within the test budget")

    async def test_resumes_histories_of_68_73_256_and_more_pages(self):
        for page_count in (68,73,256,309):
            with self.subTest(page_count=page_count):
                self.link,self.server=self.create_link(f"Synthetic {page_count}")
                task,turn=await self.completed(page_count)
                await self.dispatcher.cycle(self.link,self.server)
                self.assertLessEqual(len(self.requests),10)
                self.assertEqual(self.mailbox.get_status(task)["status"],"queued")
                self.assertEqual(self.journal.get(task)["turn_id"],None)
                self.dispatcher=Dispatcher(self.mailbox,Journal(self.journal.path))
                await self.finish(task)
                self.assertEqual(self.mailbox.get_report(task)["report"],"Original synthetic final")
                self.assertEqual(self.journal.get(task)["turn_id"],turn)
                self.assertLess(len(self.requests),page_count*2)
                self.assertEqual(self.server.sent,1)

    async def test_large_prefix_survives_cursor_checkpoint_and_publishes_once(self):
        from test_adapter_large_history import pad_rollout

        task, turn = await self.completed(21)
        pad_rollout(self.server.rollout, 140 * 1024**2)
        await self.dispatcher.cycle(self.link, self.server)
        self.assertTrue(self.journal.history_scan(task)["cursor"])
        self.assertFalse(self.mailbox.get_report(task)["ready"])
        self.dispatcher = Dispatcher(self.mailbox, Journal(self.journal.path))
        await self.finish(task)
        self.assertEqual(self.mailbox.get_report(task)["report"], "Original synthetic final")
        self.assertEqual(self.journal.get(task)["turn_id"], turn)
        self.assertEqual(self.server.sent, 1)

    async def test_older_journal_adds_checkpoint_table_without_losing_dispatch(self):
        task, _ = await self.completed(73)
        original = self.journal.get(task)
        with closing(sqlite3.connect(self.journal.path)) as conn:
            conn.execute("DROP TABLE history_scans")
        reopened = Journal(self.journal.path)
        self.assertEqual(reopened.get(task), original)
        self.assertIsNone(reopened.history_scan(task))
        self.dispatcher = Dispatcher(self.mailbox, reopened)
        await self.dispatcher.cycle(self.link, self.server)
        self.assertTrue(reopened.history_scan(task)["cursor"])

    async def test_checkpoint_survives_two_independent_adapter_processes(self):
        task, _ = await self.completed(73)

        async def handler(websocket):
            async for frame in websocket:
                rpc = json.loads(frame)
                if rpc["method"] == "initialize":
                    result = {"userAgent":"synthetic/0.173.0"}
                elif "id" not in rpc:
                    continue
                else:
                    result = await self.server.call(rpc["method"], rpc.get("params"))
                await websocket.send(json.dumps({"id":rpc["id"],"result":result}))

        child = """
import asyncio
from pathlib import Path
import sys
from adapter.dispatcher import Dispatcher
from adapter.journal import Journal
from adapter.rpc_client import RpcClient
from mailbox_store import Mailbox
async def cycle():
    journal = Journal(Path(sys.argv[1]))
    link = journal.get_link(sys.argv[3])
    async with RpcClient(link.socket_path) as client:
        await Dispatcher(Mailbox(Path(sys.argv[2])), journal).cycle(link, client)
asyncio.run(cycle())
"""
        async with unix_serve(handler,self.link.socket_path):
            Path(self.link.socket_path).chmod(0o600)
            for _ in range(2):
                proc = await asyncio.create_subprocess_exec(
                    sys.executable, "-B", "-c", child, str(self.journal.path),
                    str(self.mailbox.database), self.link.session_id,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                try:
                    stdout, stderr = await asyncio.wait_for(proc.communicate(),10)
                    self.assertEqual(proc.returncode,0,stderr.decode())
                finally:
                    if proc.returncode is None:
                        proc.terminate()
                        await proc.wait()
        self.assertEqual(len(self.journal.history_scan(task)["seen"]),16)
        self.assertEqual(self.requests.count("1"),1)
        self.assertIsNone(self.journal.get(task)["turn_id"])
        self.assertEqual(self.server.sent,1)

    async def test_known_items_are_read_exactly_without_a_thread_wide_scan(self):
        task=self.enqueue(self.link)
        await self.dispatcher.cycle(self.link,self.server)
        turn=self.server.start(task)
        self.assertEqual(await self.dispatcher.cycle(self.link,self.server),"running")
        self.server.socket.clear()
        self.assertEqual(await self.dispatcher.cycle(self.link,self.server),"running")
        self.assertIn("thread/items/read",self.server.socket)
        self.assertNotIn("thread/items/list",self.server.socket)
        self.assertEqual(self.journal.get(task)["turn_id"],turn)

    async def test_duplicate_after_restart_refuses_publishing(self):
        task,turn=await self.completed(73)
        await self.dispatcher.cycle(self.link,self.server)
        self.dispatcher=Dispatcher(self.mailbox,Journal(self.journal.path))
        self.server.items.append({"turnId":"unrelated", "item":{"id":uuid4().hex,"type":"userMessage","clientId":task}})
        with self.server.rollout.open("a") as out:
            out.write('{"type":"event_msg","payload":{"type":"synthetic_append"}}\n')
        await self.finish(task)
        self.assertEqual(self.journal.get(task)["recovery_state"],"duplicate_user_items")
        self.assertFalse(self.mailbox.get_report(task)["ready"])
        self.assertEqual(self.server.sent,1)

    async def test_safe_append_preserves_progress_and_final_result(self):
        task,turn=await self.completed(73)
        await self.dispatcher.cycle(self.link,self.server)
        self.server.items.append({"turnId":"unrelated", "item":{"id":"appended","type":"agentMessage"}})
        self.server.save("event_msg",type="synthetic_append")
        await self.finish(task)
        self.assertEqual(self.mailbox.get_report(task)["report"],"Original synthetic final")
        self.assertEqual(self.requests.count("1"),1)

    async def test_mode_change_keeps_cursor_and_accepts_bound_history(self):
        task, _ = await self.completed(73)
        self.server.rollout.chmod(0o666)
        await self.dispatcher.cycle(self.link, self.server)
        self.assertTrue(self.journal.history_scan(task)["cursor"])
        self.server.rollout.chmod(0o664)
        self.dispatcher = Dispatcher(self.mailbox, Journal(self.journal.path))
        await self.finish(task)
        self.assertEqual(self.mailbox.get_report(task)["report"], "Original synthetic final")
        self.assertEqual(self.requests.count("1"), 1)
        self.assertEqual(self.server.sent, 1)

    async def test_live_correlation_hint_is_persisted_without_authorizing_publication(self):
        task, turn = await self.completed(73)
        user = self.server.items[0]["item"]
        self.server.events.put_nowait({"method":"item/completed","params":{
            "threadId":self.link.thread_id,"turnId":turn,"item":user,
        }})
        await self.dispatcher.cycle(self.link, self.server)
        checkpoint = Journal(self.journal.path).history_scan(task)
        self.assertEqual(checkpoint["hint"], [turn,user["id"]])
        self.assertIsNone(self.journal.get(task)["turn_id"])
        self.assertFalse(self.mailbox.get_report(task)["ready"])

    async def test_mid_slice_append_does_not_certify_an_old_tail(self):
        task, _ = await self.completed(4)
        def append(params):
            self.failure = None
            self.server.save("event_msg", type="later")
            self.server.items.append({"turnId":"other","item":{
                "id":"different","clientId":task,"type":"userMessage",
            }})
        self.failure = append
        await self.finish(task)
        self.assertEqual(self.journal.get(task)["recovery_state"], "duplicate_user_items")
        self.assertFalse(self.mailbox.get_report(task)["ready"])

    async def test_rewrite_of_verified_prefix_and_append_invalidate_checkpoint(self):
        task, _ = await self.completed(73)
        await self.dispatcher.cycle(self.link,self.server)
        source = self.server.rollout
        source.write_bytes(source.read_bytes().replace(b"Original", b"Replaced"))
        self.server.save("event_msg", type="later")
        await self.dispatcher.cycle(self.link,self.server)
        checkpoint = self.journal.history_scan(task)
        self.assertEqual(checkpoint["invalidations"], 1)
        self.assertNotIn("cursor", checkpoint)
        self.assertFalse(self.mailbox.get_report(task)["ready"])

    async def test_total_budget_holds_even_an_owner_requested_uncertain_retry(self):
        task, _ = await self.completed(73, has_match=False)
        self.journal.update(task, state="recovery_required", recovery_state="retry_requested", queue_id=None)
        with patch("adapter.history_scan.MAX_SCAN_PAGES", 12):
            await self.finish(task)
            prior = len(self.requests)
            await self.dispatcher.cycle(self.link,self.server)
        self.assertEqual(self.journal.get(task)["recovery_state"],"history_scan_limit")
        self.assertEqual(len(self.requests),prior)
        self.assertEqual(self.server.sent,1)

    async def test_queue_conflict_prevents_partial_scan_from_publishing(self):
        task, _ = await self.completed(73)
        await self.dispatcher.cycle(self.link,self.server)
        self.server.queued.extend([{"id":key,"clientUserMessageId":task} for key in ("first","second")])
        await self.dispatcher.cycle(self.link,self.server)
        self.assertEqual(self.journal.get(task)["recovery_state"],"duplicate_queue_entries")
        self.assertFalse(self.mailbox.get_report(task)["ready"])
        self.assertEqual(self.server.sent,1)

    async def test_invalid_cursor_discards_checkpoint_without_resending(self):
        task,turn=await self.completed(73)
        await self.dispatcher.cycle(self.link,self.server)

        def reject_once(params):
            if "cursor" in params:
                self.failure=None
                raise RpcError(-32602,"synthetic invalid cursor")

        self.failure=reject_once
        await self.dispatcher.cycle(self.link,self.server)
        self.assertEqual(self.mailbox.get_status(task)["status"],"queued")
        await self.finish(task)
        self.assertEqual(self.mailbox.get_report(task)["report"],"Original synthetic final")
        self.assertEqual(self.server.sent,1)

    async def test_interrupted_scan_retains_accepted_progress_and_never_resends_on_partial_miss(self):
        task,turn=await self.completed(73,has_match=False)
        await self.dispatcher.cycle(self.link,self.server)
        def disconnect(params):
            self.failure=None
            raise ConnectionError("synthetic disconnect")
        self.failure=disconnect
        with self.assertRaises(ConnectionError):
            await self.dispatcher.cycle(self.link,self.server)
        self.dispatcher=Dispatcher(self.mailbox,Journal(self.journal.path))
        attached=Attachment()
        attached.observe(self.server,self.link,task).missing_since=-1
        await self.dispatcher.cycle(self.link,self.server,attached)
        self.assertEqual(self.mailbox.get_status(task)["status"],"queued")
        self.assertEqual(self.requests.count("1"),1)
        self.assertEqual(self.server.sent,1)
