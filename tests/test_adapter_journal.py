from dataclasses import FrozenInstanceError
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
import uuid

from adapter.journal import Journal, Link, journal_database


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.path = journal_database(self.directory / ".mailbox_adapter")
        self.journal = Journal(self.path)
        self.addCleanup(self.journal.close)
        self.link = Link(
            session_id="mailbox-session",
            thread_id=str(uuid.uuid4()),
            name="Review session",
            socket_path="/run/codex.sock",
            cwd="/workspace/project",
            allow_resume=True,
        )

    def test_database_directory_and_file_are_private(self):
        self.assertEqual(self.path, self.directory / ".mailbox_adapter" / "adapter.db")
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.journal.link(self.link)

    def test_link_is_immutable_and_cannot_be_replaced_without_unlink(self):
        with self.assertRaises(FrozenInstanceError):
            self.link.name = "changed"
        self.journal.link(self.link)
        replacement = Link(**{**self.link.__dict__, "name": "replacement"})
        with self.assertRaises(ValueError):
            self.journal.link(replacement)
        self.assertEqual(self.journal.get_link(self.link.session_id), self.link)

    def test_thread_uuid_is_globally_unique_across_sockets(self):
        self.journal.link(self.link)
        duplicate_thread = Link(
            session_id="another-session", thread_id=self.link.thread_id, name="Elsewhere",
            socket_path="/run/another.sock", cwd="/other", allow_resume=False,
        )
        with self.assertRaises(ValueError):
            self.journal.link(duplicate_thread)

    def test_unlink_requires_all_dispatches_to_be_terminal(self):
        self.journal.link(self.link)
        self.journal.ensure_dispatch(self.link, "task-active")
        with self.assertRaises(ValueError):
            self.journal.unlink(self.link.session_id)
        self.journal.update("task-active", state="completed")
        self.journal.unlink(self.link.session_id)
        self.assertIsNone(self.journal.get_link(self.link.session_id))

    def test_ensure_dispatch_is_idempotent_and_keeps_only_metadata(self):
        self.journal.link(self.link)
        first = self.journal.ensure_dispatch(self.link, "task-1")
        second = self.journal.ensure_dispatch(self.link, "task-1")
        self.assertEqual(first, second)
        self.assertEqual(first["session_id"], self.link.session_id)
        self.assertEqual(first["thread_id"], self.link.thread_id)
        self.assertEqual(first["client_id"], "task-1")
        self.assertEqual(first["state"], "claimed")
        self.assertIn("created_at", first)
        self.assertEqual(first["created_at"], first["updated_at"])
        self.assertNotIn("prompt", first)
        self.assertNotIn("final_text", first)
        self.assertEqual(self.journal.get("task-1"), first)

    def test_dispatch_updates_are_whitelisted_and_filterable(self):
        self.journal.link(self.link)
        self.journal.ensure_dispatch(self.link, "task-1")
        updated = self.journal.update(
            "task-1", queue_id="q1", user_item_id="u1", turn_id="t1",
            final_item_id="f1", state="running", recovery_state="retry-safe",
        )
        self.assertEqual(updated["queue_id"], "q1")
        self.assertEqual(updated["state"], "running")
        self.assertGreaterEqual(updated["updated_at"], updated["created_at"])
        self.assertEqual(self.journal.dispatches(states=("claimed",)), [])
        self.assertEqual(self.journal.dispatches(states=("running",)), [updated])
        with self.assertRaises(ValueError):
            self.journal.update("task-1", prompt="must not persist")
        self.assertNotIn("prompt", self.journal.get("task-1"))
        with self.assertRaises(ValueError):
            self.journal.update("task-1", state="not-a-state")

    def test_unfinished_returns_only_the_sessions_nonterminal_dispatch(self):
        self.journal.link(self.link)
        self.assertIsNone(self.journal.unfinished(self.link.session_id))
        dispatch = self.journal.ensure_dispatch(self.link, "task-active")
        self.assertEqual(self.journal.unfinished(self.link.session_id), dispatch)
        self.journal.update("task-active", state="completed")
        self.assertIsNone(self.journal.unfinished(self.link.session_id))

    def test_session_cannot_have_two_nonterminal_dispatches(self):
        self.journal.link(self.link)
        self.journal.ensure_dispatch(self.link, "task-active")
        with self.assertRaises(ValueError):
            self.journal.ensure_dispatch(self.link, "task-second")
        self.journal.update("task-active", state="failed")
        self.journal.ensure_dispatch(self.link, "task-next")
        self.assertEqual(self.journal.unfinished(self.link.session_id)["task_id"], "task-next")

    def test_health_is_validated_metadata_and_removed_when_unlinked(self):
        self.assertEqual(self.journal.health(), [])
        self.journal.link(self.link)
        self.journal.record_health(self.link.session_id, "connected")
        health = self.journal.health()
        self.assertEqual(len(health), 1)
        self.assertEqual(health[0]["session_id"], self.link.session_id)
        self.assertEqual(health[0]["status"], "connected")
        self.assertTrue(health[0]["updated_at"].endswith("Z"))
        self.assertEqual(set(health[0]), {"session_id", "status", "updated_at"})
        with self.assertRaises(ValueError):
            self.journal.record_health(self.link.session_id, "raw exception: /private/path")
        self.assertEqual(self.journal.health()[0]["status"], "connected")
        self.journal.unlink(self.link.session_id)
        self.assertEqual(self.journal.health(), [])

    def test_dispatch_cannot_be_rebound_to_a_different_thread(self):
        self.journal.link(self.link)
        self.journal.ensure_dispatch(self.link, "task-1")
        other = Link(
            session_id="other-session", thread_id=str(uuid.uuid4()), name="Other",
            socket_path="/run/other.sock", cwd="/other", allow_resume=False,
        )
        self.journal.link(other)
        with self.assertRaises(ValueError):
            self.journal.ensure_dispatch(other, "task-1")


if __name__ == "__main__":
    unittest.main()
