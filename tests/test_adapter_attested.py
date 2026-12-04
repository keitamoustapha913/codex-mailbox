from datetime import datetime
import json
from unittest.mock import patch
import unittest

from adapter.journal import Journal
import adapter.restore_report as recovery
from adapter.restore_report import CHECKPOINT, Evidence, _check_capture, load_state, restore
from adapter.service import LockBusy, ServiceControl
from mailbox_store import Mailbox, MailboxError
import test_adapter_restore_report as recovery_fixtures
from adapter.provenance import EvidenceError, attested_final, saved_final
import test_adapter_provenance as fixtures


class AttestedProvenanceTests(unittest.TestCase):
    setUp = fixtures.ProvenanceTests.setUp
    source = fixtures.ProvenanceTests.source
    def manual(self):
        return attested_final(self.path, self.thread, self.turn, self.candidates, codex_home=self.home)

    def test_group_write_and_open_writer_only_in_manual_path(self):
        self.source()
        self.path.chmod(0o664)
        with self.path.open("ab"):
            item, source = self.manual()
            self.assertEqual(item, self.final)
            self.assertEqual(source["source_mode"], "0664")
            self.assertEqual(source["trust"], "owner_attestation_required")
            with self.assertRaisesRegex(EvidenceError, "group- or other-writable"):
                saved_final(self.path, self.thread, self.turn, self.candidates, codex_home=self.home)

    def test_other_write_is_never_allowed(self):
        self.source()
        self.path.chmod(0o666)
        with self.assertRaisesRegex(EvidenceError, "other-writable"):
            self.manual()

    def test_append_can_retry_but_rewrite_and_rotation_fail(self):
        import adapter.provenance as provenance
        self.source()
        original = self.path.read_bytes()
        first = self.manual()[1]
        parser = provenance._completed_message

        for action in ("append", "rewrite", "rotate", "truncate"):
            with self.subTest(action=action):
                self.path.write_bytes(original)

                def changed(*args, **kwargs):
                    result = parser(*args, **kwargs)
                    if fake.call_count == 1:
                        if action == "append":
                            with self.path.open("ab") as stream:
                                stream.write(b'{"type":"event_msg","payload":{"type":"later"}}\n')
                        elif action == "rewrite":
                            self.path.write_bytes(original.replace(b'function_call_output', b'function_call_xutput'))
                        elif action == "rotate":
                            self.path.rename(self.path.with_suffix(".old"))
                            self.path.touch(mode=0o600)
                            self.path.write_bytes(original)
                        else:
                            self.path.write_bytes(b"")
                    return result

                with patch.object(provenance, "_completed_message", side_effect=changed) as fake:
                    if action == "append":
                        self.assertEqual(self.manual()[1], first)
                    else:
                        with self.assertRaises(EvidenceError):
                            self.manual()


class AttestedRecoveryTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = recovery_fixtures.RestoreReportTests.asyncSetUp
    assert_no_events = recovery_fixtures.RestoreReportTests.assert_no_events

    async def approved(self):
        self.server.rollout.chmod(0o664)
        self.args.owner_attested = True
        self.args.apply = self.args.backup_dir = None
        draft = await restore(self.args)
        self.args.apply = draft["evidence_sha256"]
        self.args.backup_dir = self.home / "attested-backup"
        return draft

    async def test_large_saved_response_uses_exact_approval_and_never_replays(self):
        from test_adapter_large_history import pad_rollout

        pad_rollout(self.server.rollout, 140 * 1024**2)
        draft = await self.approved()
        self.assertFalse(self.mailbox.get_report(self.task)["ready"])
        result = await restore(self.args)
        self.assertEqual(result["evidence_sha256"], draft["evidence_sha256"])
        self.assertEqual(result["result"], "completed")
        self.assertEqual(self.mailbox.get_report(self.task)["report"], self.report)
        self.assertEqual(self.server.sent, 1)
        self.assert_no_events()

    def begin_unrelated_turn(self):
        return self.server.start("synthetic-local-client")

    async def test_active_unrelated_turn_can_append_through_backup_and_keep_same_digest(self):
        draft = await self.approved()
        active_id = self.begin_unrelated_turn()
        self.server.socket.clear()
        real_backups = recovery.make_backups

        def backups_then_append(*args):
            count = real_backups(*args)
            self.server.save("event_msg", type="later", turn_id=active_id)
            return count

        with patch.object(recovery, "make_backups", side_effect=backups_then_append):
            result = await restore(self.args)
        self.assertEqual(result["evidence_sha256"], draft["evidence_sha256"])
        self.assertEqual(result["result"], "completed")
        self.assertEqual(self.mailbox.get_report(self.task)["report"], self.report)
        self.assertEqual(self.server.turns[-1]["status"], "inProgress")
        self.assertNotIn("thread/resume", self.server.socket)
        self.assertNotIn("thread/queue/add", self.server.socket)
        self.assertEqual(self.server.sent, 1)
        self.assert_no_events()

    async def test_active_status_without_evidence_of_a_different_turn_fails_closed(self):
        self.server.thread_status = {"type": "active", "activeFlags": []}
        with self.assertRaisesRegex(MailboxError, "distinct active turn"):
            await self.approved()

    async def test_target_cannot_also_be_reported_in_progress_on_later_turn_page(self):
        active = self.begin_unrelated_turn()
        original = self.server.call

        async def conflicting_turn_page(method, params=None):
            if method == "thread/turns/list":
                if "cursor" not in params:
                    return {"data": self.server.turns.copy(), "nextCursor":"next"}
                return {"data":[dict(id=self.turn,status="inProgress")], "nextCursor":None}
            return await original(method, params)

        self.assertNotEqual(active, self.turn)
        with patch.object(self.server, "call", side_effect=conflicting_turn_page):
            with self.assertRaisesRegex(MailboxError, "uniquely completed"):
                await self.approved()

    async def test_rejects_another_claimed_mailbox_task_in_the_same_session(self):
        await self.approved()
        self.begin_unrelated_turn()
        another = self.mailbox.send_prompt(self.session, "Synthetic conflicts")["task_id"]
        self.mailbox.claim(self.session, another)
        with self.assertRaisesRegex(MailboxError, "conflicting mailbox dispatch"):
            await restore(self.args)
        self.assertFalse(self.args.backup_dir.exists())
        self.assertIsNone(self.journal.get(self.task)["final_item_id"])

    async def test_rechecks_conflicting_work_created_during_backup(self):
        self.begin_unrelated_turn()
        await self.approved()
        another = self.mailbox.send_prompt(self.session, "Synthetic later claim")["task_id"]
        real_backups = recovery.make_backups

        def backups_then_claim(*args):
            count = real_backups(*args)
            self.mailbox.claim(self.session, another)
            return count

        with patch.object(recovery, "make_backups", side_effect=backups_then_claim):
            with self.assertRaisesRegex(MailboxError, "conflicting mailbox dispatch"):
                await restore(self.args)
        self.assertEqual(self.mailbox.get_status(another)["status"], "claimed")
        self.assertIsNone(self.journal.get(self.task)["final_item_id"])
        self.assert_no_events()

    async def test_active_history_scan_limit_task_accepts_explicit_orphan_ids(self):
        row = self.journal.update(self.task, recovery_state="history_scan_limit", turn_id=None, user_item_id=None)
        self.server.turns[0]["startedAt"] = int(datetime.fromisoformat(row["created_at"]).timestamp())
        self.begin_unrelated_turn()
        self.args.turn, self.args.user_item = self.turn, self.user_item
        draft = await self.approved()
        self.assertEqual((draft["turn"], draft["user_item"]), (self.turn, self.user_item))
        self.assertIsNone(self.journal.get(self.task)["turn_id"])
        self.assertIsNone(self.journal.get(self.task)["final_item_id"])

    async def test_rejects_approved_digest_if_historical_response_changes_during_active_turn(self):
        await self.approved()
        self.begin_unrelated_turn()
        updated = self.report.replace("Exact", "Alter", 1)
        self.assertEqual(len(updated), len(self.report))
        orig = self.server.rollout.read_bytes()
        revised = orig.replace(json.dumps(self.report).encode(), json.dumps(updated).encode())
        self.assertEqual(len(orig), len(revised))
        self.assertNotEqual(orig, revised)
        self.server.rollout.write_bytes(revised)
        for row in self.server.items:
            if row["turnId"] == self.turn and row["item"].get("phase") == "final_answer":
                row["item"]["text"] = updated
        with self.assertRaisesRegex(MailboxError, "approved digest"):
            await restore(self.args)
        self.assertFalse(self.args.backup_dir.exists())
        self.assertIsNone(self.journal.get(self.task)["final_item_id"])

    async def test_active_recovery_respects_target_session_lock(self):
        self.begin_unrelated_turn()
        await self.approved()
        control = ServiceControl(self.mailbox.database.parent)
        with control.session_lock(self.session), self.assertRaises(LockBusy):
            await restore(self.args)
        self.assertFalse(self.args.backup_dir.exists())
        self.assertIsNone(self.journal.get(self.task)["final_item_id"])

    async def test_strict_recovery_still_rejects_active_thread(self):
        self.begin_unrelated_turn()
        with self.assertRaisesRegex(MailboxError, "idle or saved"):
            await restore(self.args)

    async def test_exact_owner_attestation_receipt_and_independent_dispatch(self):
        other = self.mailbox.register("Other session")["session_id"]
        other_task = self.mailbox.send_prompt(other, "Other work")["task_id"]
        with self.server.rollout.open("ab"):
            draft = await self.approved()
            self.assertEqual(self.mailbox.get_status(self.task)["status"], "recovery_required")
            self.assertNotIn("report", draft)
            self.assertEqual(draft["owner_attested_capture"]["history_authenticity"],
                             "not_independently_authenticated")
            self.assertEqual((await restore(self.args))["result"], "completed")
        receipt_path = self.args.backup_dir / "verified-evidence.json"
        receipt = json.loads(receipt_path.read_text())
        self.assertEqual(receipt["owner_attestation"], "accepted_local_history_with_stated_limits")
        self.assertEqual(receipt["evidence_sha256"], draft["evidence_sha256"])
        self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.mailbox.get_report(self.task)["report"], self.report)
        self.assertEqual(self.mailbox.get_status(other_task)["status"], "pending")
        self.assert_no_events()
        self.assertEqual(self.server.sent, 1)
        followup = self.mailbox.send_prompt(self.session, "Follow-up")["task_id"]
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.mailbox.get_status(followup)["status"], "queued")

    async def test_attestation_can_review_a_new_trust_rejection(self):
        self.journal.update(self.task, recovery_state="saved_rollout_trust_rejected")
        draft = await self.approved()
        self.assertEqual(draft["result"], "dry_run")
        self.assertEqual(draft["owner_attested_capture"]["precondition"]["recovery_reason"],
                         "saved_rollout_trust_rejected")
        self.assertEqual((await restore(self.args))["result"], "completed")
        self.assertEqual(self.mailbox.get_report(self.task)["report"], self.report)
        self.assert_no_events()

    async def test_stale_digest_and_conflicting_report_are_refused(self):
        await self.approved()
        self.journal.update(self.task, recovery_state="final_report_rejected")
        with self.assertRaisesRegex(MailboxError, "approved digest"):
            await restore(self.args)
        self.assertFalse(self.args.backup_dir.exists())
        self.mailbox.adapter_update(self.session, self.task, "completed", report="Conflicting fixture report",
                                    recovered=True)
        self.journal.update(self.task, state="completed", recovery_state=None)
        with self.assertRaisesRegex(MailboxError, "conflicting report"):
            await restore(self.args)

    async def test_tampered_capture_is_rejected(self):
        task, dispatch, link = load_state(self.mailbox.database, self.journal.path, self.task)
        evidence = Evidence(task["task_id"], link.session_id, link.thread_id, dispatch["queue_id"],
                            self.turn, self.user_item, "final", 124, "prompt", "wrong", self.report)
        with self.assertRaisesRegex(MailboxError, "captured report digest"):
            _check_capture(evidence)

    async def test_manual_evidence_cannot_use_strict_approval_and_needs_recent_review_after_crash(self):
        self.args.apply = (await restore(self.args))["evidence_sha256"]
        self.args.backup_dir = self.home / "strict"
        self.args.owner_attested = True
        with self.assertRaisesRegex(MailboxError, "approved digest"):
            await restore(self.args)
        await self.approved()
        self.begin_unrelated_turn()
        with patch.object(Mailbox, "adapter_update", side_effect=RuntimeError("crash before report")):
            with self.assertRaises(RuntimeError):
                await restore(self.args)
        self.assertEqual(self.journal.get(self.task)["recovery_state"], CHECKPOINT)
        self.args.backup_dir = self.home / "new-backup"
        with self.assertRaisesRegex(MailboxError, "approved digest"):
            await restore(self.args)
        self.args.apply = self.args.backup_dir = None
        reviewed_checkpoint = await restore(self.args)
        self.args.apply = reviewed_checkpoint["evidence_sha256"]
        self.args.backup_dir = self.home / "resumed-backup"
        original_update = Journal.update

        def fail_terminal(journal, task_id, **fields):
            if fields.get("state") == "completed":
                raise RuntimeError("crash after report")
            return original_update(journal, task_id, **fields)

        with patch.object(Journal, "update", fail_terminal):
            with self.assertRaises(RuntimeError):
                await restore(self.args)
        self.assertEqual(self.mailbox.get_report(self.task)["report"], self.report)
        await self.dispatcher.cycle(self.link, self.server)
        self.assertEqual(self.journal.get(self.task)["state"], "completed")
        self.args.apply = self.args.backup_dir = None
        self.args.apply = (await restore(self.args))["evidence_sha256"]
        self.args.backup_dir = self.home / "unneeded-backup"
        self.assertEqual((await restore(self.args))["result"], "already_completed")
        self.assertFalse(self.args.backup_dir.exists())
        self.assert_no_events()
        self.assertEqual(self.server.sent, 1)

    async def test_post_backup_recheck_refuses_changed_saved_provenance(self):
        await self.approved()
        active = self.begin_unrelated_turn()
        original_backups = recovery.make_backups

        def backups_then_change(*args):
            count = original_backups(*args)
            rollout = self.server.rollout
            original = rollout.read_bytes()
            # Change a historical record without changing its size or the final text.
            revised = original.replace(b'"type": "task_started"', b'"type":  "task_started"', 1)
            revised = revised.replace(b'"turn_id": "', b'"turn_id":"', 1)
            self.assertEqual(len(revised), len(original))
            self.assertNotEqual(revised, original)
            rollout.write_bytes(revised)
            self.server.save("event_msg", type="later", turn_id=active)
            return count

        with patch.object(recovery, "make_backups", side_effect=backups_then_change):
            with self.assertRaisesRegex(MailboxError, "evidence changed during backup"):
                await restore(self.args)
        self.assertEqual(self.mailbox.get_status(self.task)["status"], "recovery_required")
        self.assertIsNone(self.journal.get(self.task)["final_item_id"])
        self.assert_no_events()
