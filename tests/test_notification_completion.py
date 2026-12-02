"""Exercise the existing Codex protocol fixture through the real report writer."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

from adapter.dispatcher import Dispatcher
from adapter.journal import Journal, Link, journal_database
from codex_adapter import run
from mailbox_store import Mailbox, mailbox_database
from notification_delivery import NotificationDispatcher
from notification_rpc import EventsRPC
from notification_store import NotificationStore
from notification_webhook import Webhook
from test_adapter_dispatch import TestServer


CALLBACK = "https://connectors.api.openai.com/fixture"
SECRET = "whsec_c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M="


class NotificationCompletionTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_the_correlated_success_creates_one_recoverable_event(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        database = mailbox_database(root / "messages")
        mailbox = Mailbox(database)
        journal = Journal(journal_database(root / "adapter"))
        dispatcher = Dispatcher(mailbox, journal)
        session = mailbox.register("Fixture")["session_id"]
        link = Link(session, str(uuid4()), "Fixture", str(root / "fixture.sock"), str(root), False)
        journal.link(link)
        self.enterContext(patch.dict("os.environ", {"CODEX_HOME": str(root)}))
        server = TestServer(link)

        async def running_task(prompt):
            task = mailbox.send_prompt(session, prompt)["task_id"]
            await dispatcher.cycle(link, server)
            self.assertEqual(mailbox.get_status(task)["status"], "queued")
            turn = server.start(task)
            await dispatcher.cycle(link, server)
            self.assertEqual(mailbox.get_status(task)["status"], "running")
            return task, turn

        old_task, old_turn = await running_task("Complete while disabled")
        server.finish(old_turn, "completed", "An earlier report")
        await dispatcher.cycle(link, server)

        signed_events = []

        async def resolve(_host, _port):
            return ["1.1.1.1"]

        async def receive(_url, _addresses, headers, body, _timeout, _response_limit):
            event = json.loads(body)
            if event.get("type") == "verification":
                return 200, json.dumps({"challenge": event["challenge"]}).encode()
            self.assertEqual(headers["webhook-id"], event["eventId"])
            signed_events.append(event)
            return 204, b""

        def eligible_sessions(_principal):
            return {session} if journal.get_link(session) else set()

        oauth = Mock()
        oauth.event_grant_live.side_effect = lambda principal: principal == "fixture-grant"
        webhook = Webhook({"connectors.api.openai.com"}, resolver=resolve, requester=receive)
        store = NotificationStore(database)
        store.set_enabled(True)
        events = EventsRPC(store, webhook, oauth, eligible_sessions=eligible_sessions)
        subscription = await events.subscribe("fixture-grant", {
            "name": "mailbox.report_ready", "arguments": {"session_id": session},
            "delivery": {"mode": "webhook", "url": CALLBACK, "secret": SECRET},
        })
        self.assertIn("refreshBefore", subscription)
        self.assertEqual(store.status()["pending"], 0)

        task, turn = await running_task("An internal fixture prompt")
        self.assertEqual(store.status()["pending"], 0)
        final = "An internal fixture report"
        server.finish(turn, "completed", final)
        server.rollout.parent.chmod(0o775)
        server.rollout.chmod(0o664)
        # Lose the final journal write after the report/outbox transaction.
        # Startup must reconcile the completed mailbox row without submitting again.
        update = journal.update
        def interrupted(task_id, **kwargs):
            if kwargs.get("state") == "completed":
                raise RuntimeError("Synthetic interruption after durable report")
            return update(task_id, **kwargs)

        with patch.object(journal, "update", side_effect=interrupted):
            with self.assertRaisesRegex(RuntimeError, "Synthetic interruption"):
                await dispatcher.cycle(link, server)
        # Repeated reconciliation and new objects model a process restart.
        reopened_dispatcher = Dispatcher(Mailbox(database), Journal(journal.path))
        await reopened_dispatcher.cycle(link, server)
        reopened_store = NotificationStore(database)
        self.assertEqual(reopened_store.status()["pending"], 1)
        self.assertEqual(Mailbox(database).get_report(task)["report"], final)
        self.assertEqual(Mailbox(database).get_report(old_task)["report"], "An earlier report")
        self.assertEqual(server.sent, 2)
        self.assertTrue(journal.get(task)["final_item_id"])
        self.assertEqual(journal.get(task)["state"], "completed")

        worker = NotificationDispatcher(reopened_store, oauth, webhook, eligible_sessions=eligible_sessions)
        self.assertEqual((await worker.dispatch_once())["delivered"], 1)
        self.assertEqual((await worker.dispatch_once())["attempted"], 0)
        self.assertEqual(len(signed_events), 1)
        event = signed_events[0]
        self.assertEqual(event["name"], "mailbox.report_ready")
        self.assertEqual(event["data"], {"task_id": task, "session_id": session, "status": "completed"})
        self.assertIn("timestamp", event)
        raw = json.dumps(event)
        self.assertNotIn(old_task, raw)
        self.assertNotIn(final, raw)
        self.assertNotIn("An internal fixture prompt", raw)

    async def test_standalone_unlink_cancels_prior_delivery_before_relink(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        database = mailbox_database(root / "messages")
        mailbox = Mailbox(database)
        journal = Journal(journal_database(root / "adapter"))
        session = mailbox.register("Fixture")["session_id"]
        link = Link(session, str(uuid4()), "Fixture", str(root / "fixture.sock"), str(root), False)
        journal.link(link)
        store = NotificationStore(database)
        store.set_enabled(True)
        oauth = Mock()
        oauth.event_grant_live.return_value = True
        webhook = Mock()
        webhook.validate = AsyncMock()
        webhook.verify = AsyncMock(return_value=True)
        events = EventsRPC(store, webhook, oauth, eligible_sessions=lambda _principal: {session})
        await events.subscribe("fixture-grant", {
            "name": "mailbox.report_ready", "arguments": {"session_id": session},
            "delivery": {"mode": "webhook", "url": CALLBACK, "secret": SECRET},
        })
        task = mailbox.send_prompt(session, "A fixture prompt")["task_id"]
        mailbox.claim_for_adapter(session)
        mailbox.adapter_update(session, task, "completed", report="A fixture report")
        self.assertEqual(store.status()["pending"], 1)

        args = SimpleNamespace(command="unlink", session_id=session, state_dir=root / "adapter",
                               mailbox_state_dir=root / "messages")
        self.assertEqual(await run(args), {"unlinked": session})
        self.assertIsNone(journal.get_link(session))
        self.assertIsNotNone(mailbox.registered_session(session))
        journal.link(link)
        self.assertEqual(store.claim_deliveries(), [])
        self.assertEqual(store.status()["disabled"], 1)
        self.assertEqual(mailbox.get_report(task)["report"], "A fixture report")
