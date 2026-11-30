import json
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from mailbox_store import Mailbox, mailbox_database
from notification_store import MAX_ATTEMPTS, NotificationStore


class NotificationStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.database = mailbox_database(Path(self.temporary.name) / "messages")
        self.mailbox = Mailbox(self.database)
        self.store = NotificationStore(self.database, max_outbox=2, retention_seconds=3600)
        self.session = self.mailbox.register("Isolated session")["session_id"]
        self.prompt_number = 0

    def tearDown(self):
        self.temporary.cleanup()

    def add_subscription(self, *, subscription_id="sub-test", session_filter=None, task_filter=None, expires_at=None, secret="synthetic-signing-secret"):
        if expires_at is None:
            expires_at = (datetime.now(UTC) + timedelta(days=10)).isoformat().replace("+00:00", "Z")
        self.store.set_enabled(True)
        return self.store.create_subscription(
            subscription_id, "grant-family", "https://callbacks.example/events", secret,
            session_filter=session_filter, task_filter=task_filter, expires_at=expires_at,
            challenge_verified=True,
        )

    def complete_adapter_task(self, *, report="synthetic report only"):
        self.prompt_number += 1
        task = self.mailbox.send_prompt(self.session, f"harmless synthetic prompt {self.prompt_number}")["task_id"]
        self.mailbox.claim_for_adapter(self.session)
        self.mailbox.adapter_update(self.session, task, "running")
        result = self.mailbox.adapter_update(self.session, task, "completed", report=report)
        return task, result

    def test_new_database_is_disabled_and_manual_report_does_not_create_event(self):
        state = self.store.status()
        self.assertFalse(state["enabled"])
        self.add_subscription()
        self.store.set_enabled(True)
        task = self.mailbox.send_prompt(self.session, "manual path")["task_id"]
        self.mailbox.claim(self.session, task)
        self.mailbox.set_status(self.session, task, "running")
        self.mailbox.submit_report(self.session, task, "manual report")
        self.assertEqual(self.store.status()["pending"], 0)

    def test_only_first_adapter_completion_atomically_creates_minimal_delivery(self):
        self.add_subscription(session_filter=self.session)
        self.store.set_enabled(True)
        task = self.mailbox.send_prompt(self.session, "private prompt content")["task_id"]
        self.mailbox.claim_for_adapter(self.session)
        self.mailbox.adapter_update(self.session, task, "running")
        self.assertEqual(self.store.status()["pending"], 0)
        self.mailbox.adapter_update(self.session, task, "completed", report="private report content")
        self.assertEqual(self.store.status()["pending"], 1)
        item = self.store.claim_deliveries()[0]
        payload = json.loads(item["payload_json"])
        self.assertEqual(payload, {"task_id": task, "session_id": self.session, "status": "completed"})
        self.assertNotIn("private", item["payload_json"])
        self.assertEqual(item["event_name"], "mailbox.report_ready")
        self.assertEqual(item["event_id"], self.store.event_id_for_task(task))

    def test_adapter_completion_is_not_backfilled_after_enable_or_subscription(self):
        task, _ = self.complete_adapter_task()
        self.store.set_enabled(True)
        self.add_subscription()
        self.assertEqual(self.store.status()["pending"], 0)
        self.assertIsNone(self.store.event_id_for_task(task))

    def test_adapter_failure_does_not_create_report_ready_event(self):
        self.add_subscription(session_filter=self.session)
        task = self.mailbox.send_prompt(self.session, "synthetic failure")["task_id"]
        self.mailbox.claim_for_adapter(self.session)
        self.mailbox.adapter_update(self.session, task, "running")
        self.mailbox.adapter_update(self.session, task, "failed", report="synthetic failure reason")
        self.assertIsNone(self.store.event_id_for_task(task))
        self.assertEqual(self.store.status()["pending"], 0)

    def test_filter_mismatch_and_expired_subscription_do_not_receive_event(self):
        other_session = self.mailbox.register("Another linked session")["session_id"]
        self.add_subscription(session_filter=other_session)
        self.store.set_enabled(True)
        self.complete_adapter_task()
        self.assertEqual(self.store.status()["pending"], 0)

    def test_disable_cancels_pending_and_fences_leased_delivery_across_reenable(self):
        self.add_subscription()
        self.store.set_enabled(True)
        self.complete_adapter_task()
        item = self.store.claim_deliveries()[0]
        self.store.set_enabled(False)
        self.store.set_enabled(True)
        self.assertFalse(self.store.complete_delivery(item["delivery_id"], item["lease_token"], item["epoch"]))
        self.assertEqual(self.store.status()["pending"], 0)
        self.assertEqual(self.store.status()["disabled"], 1)
        self.assertEqual(self.store.status()["subscriptions_active"], 0)
        self.assertFalse(self.store.list_subscriptions("grant-family")[0]["active"])

    def test_enable_is_idempotent_and_subscription_refresh_rotates_secret_safely(self):
        state = self.store.set_enabled(True)
        epoch = state["epoch"]
        self.assertEqual(self.store.set_enabled(True)["epoch"], epoch)
        self.add_subscription(secret="synthetic-signing-secret-v1")
        refreshed = self.store.create_subscription(
            "sub-test", "grant-family", "https://callbacks.example/events", "synthetic-signing-secret-v2",
            session_filter=self.session, expires_at=(datetime.now(UTC) + timedelta(days=7)).isoformat().replace("+00:00", "Z"),
            challenge_verified=True,
        )
        self.assertTrue(refreshed["active"])
        internal = self.store.get_subscription_internal("sub-test")
        self.assertEqual(internal["secret"], "synthetic-signing-secret-v2")
        self.assertEqual(internal["previous_secret"], "synthetic-signing-secret-v1")
        self.assertNotIn("secret", refreshed)

    def test_subscription_challenge_epoch_cas_rejects_disable_enable_race(self):
        epoch = self.store.set_enabled(True)["epoch"]
        self.store.set_enabled(False)
        self.store.set_enabled(True)
        with self.assertRaises(ValueError):
            self.store.create_subscription(
                "sub-stale-challenge", "grant-family", "https://callbacks.example/events", "synthetic-signing-secret",
                expires_at=(datetime.now(UTC) + timedelta(days=5)).isoformat().replace("+00:00", "Z"),
                challenge_verified=True, expected_epoch=epoch,
            )

    def test_expired_subscription_is_not_a_completion_recipient(self):
        self.add_subscription()
        with self.store.connect() as db:
            db.execute("UPDATE notification_subscriptions SET expires_at = '2000-01-01T00:00:00Z' WHERE subscription_id = 'sub-test'")
        task, result = self.complete_adapter_task()
        self.assertEqual(result["status"], "completed")
        self.assertIsNone(self.store.event_id_for_task(task))

    def test_unsubscribe_and_unlink_cancel_undelivered_rows(self):
        self.add_subscription()
        self.store.set_enabled(True)
        self.complete_adapter_task()
        self.assertTrue(self.store.unsubscribe("sub-test", "grant-family"))
        self.assertEqual(self.store.status()["pending"], 0)
        self.assertEqual(self.store.list_subscriptions("grant-family")[0]["active"], False)

    def test_unlink_deactivates_exact_session_and_task_filters_but_keeps_all_session_filter(self):
        self.store.set_enabled(True)
        exact_task = self.mailbox.send_prompt(self.session, "task-scoped prompt")["task_id"]
        self.add_subscription(subscription_id="sub-task", task_filter=exact_task)
        self.add_subscription(subscription_id="sub-session", session_filter=self.session)
        self.add_subscription(subscription_id="sub-all")
        self.mailbox.claim_for_adapter(self.session)
        self.mailbox.adapter_update(self.session, exact_task, "running")
        self.mailbox.adapter_update(self.session, exact_task, "completed", report="done")
        self.mailbox.unregister_if_idle(self.session)
        active = {sub["subscription_id"]: sub["active"] for sub in self.store.list_subscriptions("grant-family")}
        self.assertFalse(active["sub-task"])
        self.assertFalse(active["sub-session"])
        self.assertTrue(active["sub-all"])
        self.assertEqual(self.store.status()["pending"], 0)

    def test_task_filter_counts_only_the_task_owning_session(self):
        task = self.mailbox.send_prompt(self.session, "task count scope")["task_id"]
        self.add_subscription(subscription_id="sub-task", task_filter=task)
        other_session = self.mailbox.register("Another session")["session_id"]
        self.assertEqual(self.store.active_subscription_count(self.session), 1)
        self.assertEqual(self.store.active_subscription_count(other_session), 0)

    def test_per_session_coverage_counts_multiple_subscriptions_for_same_grant(self):
        self.add_subscription(subscription_id="sub-a", session_filter=self.session)
        self.add_subscription(subscription_id="sub-b", session_filter=self.session)
        self.assertEqual(self.store.active_subscription_count(self.session), 2)

    def test_expired_delivery_leases_cannot_bypass_attempt_limit_after_restarts(self):
        self.add_subscription()
        self.complete_adapter_task()
        for expected_attempt in range(1, MAX_ATTEMPTS + 1):
            item = self.store.claim_deliveries(limit=1)[0]
            self.assertEqual(item["attempts"], expected_attempt)
            with self.store.connect() as db:
                db.execute("UPDATE notification_deliveries SET lease_until = '2000-01-01T00:00:00Z' WHERE delivery_id = ?", (item["delivery_id"],))
        self.assertEqual(self.store.claim_deliveries(limit=1), [])
        self.assertEqual(self.store.status()["failed"], 1)

    def test_pre_send_lease_fence_rejects_unsubscribed_or_refreshed_old_lease(self):
        self.add_subscription()
        self.complete_adapter_task()
        item = self.store.claim_deliveries(limit=1)[0]
        self.assertTrue(self.store.delivery_lease_live(item["delivery_id"], item["lease_token"], item["epoch"]))
        self.store.unsubscribe("sub-test", "grant-family")
        self.add_subscription(secret="synthetic-signing-secret-v2")
        self.assertFalse(self.store.delivery_lease_live(item["delivery_id"], item["lease_token"], item["epoch"]))

    def test_queue_limit_drops_notifications_without_rolling_back_report(self):
        self.add_subscription()
        self.store.set_enabled(True)
        first, _ = self.complete_adapter_task()
        second, _ = self.complete_adapter_task()
        third, result = self.complete_adapter_task()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(self.store.status()["pending"], 2)
        self.assertEqual(self.store.status()["completion_intents_pending"], 1)
        self.assertEqual(self.store.status()["dropped"], 0)
        self.assertIsNone(self.store.event_id_for_task(third))
        self.assertIsNotNone(self.store.event_id_for_task(first))
        self.assertIsNotNone(self.store.event_id_for_task(second))
        leased = self.store.claim_deliveries(limit=1)[0]
        self.store.complete_delivery(leased["delivery_id"], leased["lease_token"], leased["epoch"])
        self.assertEqual(self.store.reconcile_completion_intents(), 1)
        self.assertIsNotNone(self.store.event_id_for_task(third))

    def test_completion_intent_survives_materialization_failure_and_report_commits(self):
        self.add_subscription(session_filter=self.session)
        task = self.mailbox.send_prompt(self.session, "recover synthetic task")["task_id"]
        self.mailbox.claim_for_adapter(self.session)
        self.mailbox.adapter_update(self.session, task, "running")
        with patch.object(NotificationStore, "materialize_completion_intent", side_effect=sqlite3.OperationalError("synthetic storage fault")):
            result = self.mailbox.adapter_update(self.session, task, "completed", report="report remains available")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(self.mailbox.get_report(task)["report"], "report remains available")
        self.assertEqual(self.store.status()["completion_intents_pending"], 1)
        self.assertEqual(self.store.reconcile_completion_intents(), 1)
        self.assertEqual(self.store.status()["pending"], 1)

    def test_additive_migration_preserves_existing_tasks_and_legacy_reader_compatibility(self):
        task = self.mailbox.send_prompt(self.session, "preserve existing task")["task_id"]
        with self.mailbox.connect() as db:
            for table in ("notification_deliveries", "notification_events", "notification_completion_intents",
                          "notification_subscriptions", "notification_settings"):
                db.execute(f"DROP TABLE {table}")
        readonly = NotificationStore(self.database, migrate=False)
        self.assertFalse(readonly.status()["enabled"])
        # A previous mailbox binary ignores additive notification tables and can still read core rows.
        self.assertEqual(self.mailbox.get_status(task)["task_id"], task)
        migrated = Mailbox(self.database)
        self.assertEqual(migrated.get_status(task)["task_id"], task)
        self.assertFalse(NotificationStore(self.database, migrate=False).status()["enabled"])

    def test_read_only_status_does_not_create_missing_state(self):
        missing = Path(self.temporary.name) / "not-created" / "messages.db"
        self.assertFalse(NotificationStore(missing, migrate=False).status()["enabled"])
        self.assertFalse(missing.parent.exists())

    def test_retry_requires_current_lease_and_unexpired_task(self):
        self.add_subscription()
        self.store.set_enabled(True)
        self.complete_adapter_task()
        item = self.store.claim_deliveries()[0]
        self.assertTrue(self.store.retry_delivery(
            item["delivery_id"], item["lease_token"], item["epoch"],
            next_attempt_at="2000-01-01T00:00:00Z", category="transient",
        ))
        retried = self.store.claim_deliveries()[0]
        self.assertNotEqual(item["lease_token"], retried["lease_token"])
        self.assertFalse(self.store.complete_delivery(item["delivery_id"], item["lease_token"], item["epoch"]))

    def test_unverified_challenge_and_invalid_filters_are_rejected(self):
        with self.assertRaises(ValueError):
            self.store.create_subscription(
                "sub-x", "principal", "https://callbacks.example/events", "secret",
                expires_at="2999-01-01T00:00:00Z", challenge_verified=False,
            )
        with self.assertRaises(ValueError):
            self.store.create_subscription(
                "sub-x", "principal", "https://callbacks.example/events", "secret",
                session_filter="../path", expires_at="2999-01-01T00:00:00Z", challenge_verified=True,
            )
        with self.assertRaisesRegex(ValueError, "Callback URL is invalid"):
            self.store.create_subscription(
                "sub-x", "principal", "https://[bad-input", "synthetic-signing-secret",
                expires_at=(datetime.now(UTC) + timedelta(days=5)).isoformat().replace("+00:00", "Z"),
                challenge_verified=True,
            )


if __name__ == "__main__":
    unittest.main()
