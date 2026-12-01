from contextlib import asynccontextmanager, closing
from datetime import datetime
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from adapter.dispatcher import Attachment, Dispatcher
from adapter.journal import Journal, Link, journal_database
from adapter.recovery import HistoryLimit
from adapter.restore_report import CHECKPOINT, restore
from adapter.service import LockBusy, ServiceControl
from mailbox_store import Mailbox, MailboxError, mailbox_database
from test_adapter_dispatch import TestServer


class RestoreReportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        self.root = self.home / "state"
        self.root.mkdir()
        self.enterContext(patch.dict("os.environ", {"CODEX_HOME": str(self.home)}))
        self.mailbox = Mailbox(mailbox_database(self.root / ".mailbox_messages"))
        self.journal = Journal(journal_database(self.root / ".mailbox_adapter"))
        runtime = self.root / ".mailbox_runtime"
        runtime.mkdir(mode=0o700)
        (runtime / "registry.lock").touch(mode=0o600)
        oauth = self.root / ".mailbox_oauth"
        oauth.mkdir(mode=0o700)
        (oauth / "mailbox.db").touch(mode=0o600)
        with closing(sqlite3.connect(oauth / "mailbox.db")) as db, db:
            db.execute("CREATE TABLE fixture (id)")
        self.session = self.mailbox.register("Synthetic")["session_id"]
        self.link = Link(self.session, str(uuid4()), "Synthetic", str(self.home / "fake.sock"), str(self.home), False)
        self.journal.link(self.link)
        self.server = TestServer(self.link)
        self.dispatcher = Dispatcher(self.mailbox, self.journal)
        self.task = self.mailbox.send_prompt(self.session, "Synthetic request")["task_id"]
        await self.dispatcher.cycle(self.link, self.server)
        self.turn = self.server.start(self.task)
        await self.dispatcher.cycle(self.link, self.server)
        self.user_item = self.journal.get(self.task)["user_item_id"]
        self.mailbox.adapter_update(self.session, self.task, "recovery_required")
        self.journal.update(self.task, state="recovery_required", recovery_state="missing_or_ambiguous_final")
        self.report = "Exact synthetic answer\n"
        self.server.finish(self.turn, "completed", self.report)

        @asynccontextmanager
        async def rpc(_socket):
            yield self.server

        self.enterContext(patch("adapter.restore_report.RpcClient", rpc))
        self.args = SimpleNamespace(task_id=self.task, state_dir=self.journal.path.parent,
                                    mailbox_state_dir=self.mailbox.database.parent,
                                    turn=None, user_item=None, apply=None, backup_dir=None)

    async def approve(self, name="backup"):
        dry = await restore(self.args)
        self.assertNotIn("report", dry)
        self.args.apply = dry["evidence_sha256"]
        self.args.backup_dir = self.home / name
        return dry

    def assert_no_events(self):
        with self.mailbox.connect() as db:
            for table in ("notification_events", "notification_deliveries", "notification_completion_intents"):
                self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)

    async def test_report_and_verified_backups_are_durable_and_repeat_has_no_side_effects(self):
        draft = await self.approve()
        self.assertEqual(self.mailbox.get_status(self.task)["status"], "recovery_required")
        self.assertFalse(self.args.backup_dir.exists())
        result = await restore(self.args)
        self.assertEqual(result["verified_backups"], 3)
        self.assertEqual(self.mailbox.get_report(self.task)["report"], self.report)
        self.assertEqual(self.journal.get(self.task)["final_item_id"], draft["final_item"])
        self.assertEqual((await restore(self.args))["result"], "already_completed")
        for path in self.args.backup_dir.glob("*.db"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA quick_check").fetchone(), ("ok",))
        self.assert_no_events()
        self.assertEqual(self.server.sent, 1)
        later = self.mailbox.send_prompt(self.session, "Synthetic later request")["task_id"]
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(later)["status"], "queued")
        self.assertEqual(self.mailbox.get_report(self.task)["report"], self.report)

    async def test_crash_before_report_can_repeat_exact_approved_repair(self):
        await self.approve()
        with patch.object(Mailbox, "adapter_update", side_effect=RuntimeError("simulated crash")):
            with self.assertRaises(RuntimeError):
                await restore(self.args)
        self.assertEqual(self.journal.get(self.task)["recovery_state"], CHECKPOINT)
        self.assertEqual(self.mailbox.get_status(self.task)["status"], "recovery_required")
        self.args.backup_dir = self.home / "new-backup"
        self.assertEqual((await restore(self.args))["result"], "completed")
        self.assert_no_events()

    async def test_crash_after_report_keeps_exact_report_and_reconciles_metadata(self):
        await self.approve()
        update = Journal.update

        def fail_at_terminal(journal, task_id, **fields):
            if fields.get("state") == "completed":
                raise RuntimeError("simulated crash")
            return update(journal, task_id, **fields)

        with patch.object(Journal, "update", fail_at_terminal):
            with self.assertRaises(RuntimeError):
                await restore(self.args)
        self.assertEqual(self.mailbox.get_report(self.task)["report"], self.report)
        self.assertEqual(self.journal.get(self.task)["recovery_state"], CHECKPOINT)
        reopened = Dispatcher(Mailbox(self.mailbox.database), Journal(self.journal.path))
        await reopened.cycle(self.link, self.server)
        self.assertEqual(self.journal.get(self.task)["state"], "completed")
        self.assertEqual((await restore(self.args))["result"], "already_completed")
        self.assert_no_events()

    async def test_competing_session_and_changed_digest_are_rejected(self):
        await self.approve()
        control = ServiceControl(self.mailbox.database.parent)
        with control.session_lock(self.session), self.assertRaises(LockBusy):
            await restore(self.args)
        self.args.apply = "0" * 64
        with self.assertRaisesRegex(MailboxError, "approved digest"):
            await restore(self.args)
        self.assertFalse(self.args.backup_dir.exists())

    async def test_enabled_notifications_and_conflicting_identity_prevent_change(self):
        await self.approve()
        with self.mailbox.connect() as db:
            db.execute("UPDATE notification_settings SET enabled=1")
        with self.assertRaisesRegex(MailboxError, "disabled notifications"):
            await restore(self.args)
        with self.mailbox.connect() as db:
            db.execute("UPDATE notification_settings SET enabled=0")
        self.journal.update(self.task, final_item_id="different")
        with self.assertRaisesRegex(MailboxError, "conflicting"):
            await restore(self.args)
        self.assertFalse(self.args.backup_dir.exists())

    async def test_queue_orphan_requires_explicit_exact_unique_turn_and_user_item(self):
        self.mailbox.adapter_update(self.session, self.task, "queued")
        self.journal.update(self.task, state="queued", turn_id=None, user_item_id=None)
        with self.assertRaisesRegex(MailboxError, "Provide both"):
            await restore(self.args)
        self.args.turn, self.args.user_item = self.turn, self.user_item
        created = self.journal.get(self.task)["created_at"]
        self.server.turns[0]["startedAt"] = int(datetime.fromisoformat(created).timestamp())
        self.server.items.append({"turnId": "other", "item": {
            "type": "userMessage", "id": "different", "clientId": self.task,
        }})
        with self.assertRaisesRegex(MailboxError, "unique"):
            await restore(self.args)
        self.server.items.pop()
        await self.approve()
        self.assertEqual((await restore(self.args))["result"], "completed")
        self.assertEqual(self.journal.get(self.task)["turn_id"], self.turn)
        self.assertEqual(self.server.sent, 1)

    async def test_queue_orphan_unknown_does_not_resubmit(self):
        self.journal.update(self.task, state="queued", turn_id=None, user_item_id=None)
        self.server.items.clear()
        attach = Attachment()
        attach.observe(self.server, self.link, self.task).missing_since = -1
        await self.dispatcher.cycle(self.link, self.server, attach)
        self.assertEqual(self.journal.get(self.task)["recovery_state"], "accepted_queue_missing_from_history")
        self.assertEqual(self.server.sent, 1)


    async def test_history_bound_requires_review_and_does_not_resubmit(self):
        self.journal.update(self.task, state="queued", turn_id=None, user_item_id=None)
        with patch("adapter.dispatcher.find_user_items", side_effect=HistoryLimit("fixture limit")):
            await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.journal.get(self.task)["recovery_state"], "history_scan_limit")
        self.assertEqual(self.server.sent, 1)

    async def test_notification_race_cannot_write_report(self):
        await self.approve()
        real_update = Mailbox.adapter_update

        def enable_before_commit(mailbox, *args, **kwargs):
            with mailbox.connect() as db:
                db.execute("UPDATE notification_settings SET enabled=1")
            return real_update(mailbox, *args, **kwargs)

        with patch.object(Mailbox, "adapter_update", enable_before_commit):
            with self.assertRaisesRegex(MailboxError, "disabled notifications"):
                await restore(self.args)
        self.assertEqual(self.mailbox.get_status(self.task)["status"], "recovery_required")
        self.assert_no_events()

    async def test_unavailable_backup_source_prevents_any_repair_write(self):
        await self.approve()
        (self.root / ".mailbox_oauth/mailbox.db").unlink()
        with self.assertRaises(FileNotFoundError):
            await restore(self.args)
        self.assertEqual(self.mailbox.get_status(self.task)["status"], "recovery_required")
        self.assertIsNone(self.journal.get(self.task)["final_item_id"])
        self.assertFalse((self.args.backup_dir / "verified-evidence.json").exists())
