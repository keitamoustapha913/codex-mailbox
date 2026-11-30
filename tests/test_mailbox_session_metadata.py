from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from adapter.journal import Journal, Link
from mailbox_session_metadata import enrich_sessions, read_bindings


class SessionMetadataTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.repo = self.root / "demo-repo"
        self.repo.mkdir()
        self.git(self.repo, "init", "-q", "-b", "main")
        self.git(self.repo, "commit", "-q", "--allow-empty", "-m", "fixture")
        self.session = {"session_id": uuid4().hex, "name": "Demo", "created_at": "2026-01-01T00:00:00Z"}
        self.journal = Journal(self.root / "journal" / "adapter.db")

    def git(self, cwd, *args):
        subprocess.run(["git", "-C", str(cwd), "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                        "-c", "commit.gpgsign=false", *args], check=True, timeout=5, capture_output=True)

    def link(self, cwd):
        binding = Link(self.session["session_id"], str(uuid4()), "Demo", "/private/example.sock", str(cwd), False)
        self.journal.link(binding)
        return binding

    def item(self):
        return enrich_sessions([self.session], read_bindings(self.journal.path))[0]

    def test_main_checkout_uses_bound_subdirectory_and_current_branch(self):
        subdir = self.repo / "src"
        subdir.mkdir()
        self.link(subdir)
        first = self.item()
        self.assertEqual(first["working_directory"], str(subdir))
        self.assertEqual(first["repository_name"], "demo-repo")
        self.assertEqual(first["repository_root"], str(self.repo))
        self.assertEqual(first["repository_common_dir"], str(self.repo / ".git"))
        self.assertEqual(first["worktree_path"], str(self.repo))
        self.assertEqual(first["worktree_name"], "demo-repo")
        self.assertEqual(first["worktree_kind"], "main")
        self.assertEqual(first["current_checkout_branch"], "main")
        self.git(self.repo, "switch", "-q", "-c", "next")
        with patch.dict("os.environ", {"GIT_DIR": "/untrusted", "GIT_WORK_TREE": "/untrusted"}):
            second = self.item()
        self.assertEqual(second["current_checkout_branch"], "next")
        self.assertEqual(second["current_checkout_head"], "branch")
        self.assertGreaterEqual(second["checkout_observed_at"], first["checkout_observed_at"])

    def test_linked_worktree_identifies_main_repository_and_its_own_checkout(self):
        worktree = self.root / "feature-worktree"
        self.git(self.repo, "worktree", "add", "-q", "-b", "feature", str(worktree))
        self.link(worktree)
        item = self.item()
        self.assertEqual(item["repository_name"], "demo-repo")
        self.assertEqual(item["repository_root"], str(self.repo))
        self.assertEqual(item["repository_common_dir"], str(self.repo / ".git"))
        self.assertEqual(item["worktree_path"], str(worktree))
        self.assertEqual(item["worktree_name"], "feature-worktree")
        self.assertEqual(item["worktree_kind"], "linked")
        self.assertEqual(item["current_checkout_branch"], "feature")

    def test_detached_head_has_no_branch_or_commit_data(self):
        self.git(self.repo, "switch", "-q", "--detach")
        self.link(self.repo)
        item = self.item()
        self.assertEqual(item["current_checkout_head"], "detached")
        self.assertEqual(item["current_checkout_branch"], "unknown")

    def test_non_git_is_distinct_from_unavailable_checkout(self):
        plain = self.root / "plain"
        plain.mkdir()
        self.link(plain)
        self.assertEqual(self.item()["worktree_kind"], "non_git")
        plain.rmdir()
        plain.symlink_to(self.repo, target_is_directory=True)
        item = self.item()
        self.assertEqual(item["working_directory"], str(plain))
        self.assertEqual(item["worktree_kind"], "unknown")
        self.assertEqual(item["checkout_observed_at"], "unknown")

    def test_missing_or_timed_out_git_degrades_without_hiding_the_link(self):
        self.link(self.repo)
        with patch("mailbox_session_metadata.shutil.which", return_value=None):
            self.assertEqual(self.item()["worktree_kind"], "unknown")
        with patch("mailbox_session_metadata.subprocess.run", side_effect=subprocess.TimeoutExpired("git", 0.25)):
            result = self.item()
        self.assertEqual(result["worktree_kind"], "unknown")
        self.assertEqual(result["link_state"], "linked")

    def test_stale_health_is_distinct_from_old_name_snapshot(self):
        binding = self.link(self.repo)
        self.journal.record_health(binding.session_id, "connected")
        self.journal.record_thread_name(binding, "Initial thread name")
        earlier = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
        with sqlite3.connect(self.journal.path) as db:
            db.execute("UPDATE health SET updated_at = ?", (earlier,))
            db.execute("UPDATE thread_metadata SET observed_at = ?", (earlier,))
        item = self.item()
        self.assertEqual(item["connection_state"], "stale")
        self.assertEqual(item["connection_observed_at"], earlier)
        self.assertEqual(item["codex_thread_name"], "Initial thread name")
        self.assertEqual(item["thread_name_observed_at"], earlier)

    def test_old_journal_schema_remains_readable_and_missing_state_is_not_created(self):
        self.link(self.repo)
        with sqlite3.connect(self.journal.path) as db:
            db.execute("DROP TABLE thread_metadata")
        self.assertEqual(self.item()["link_state"], "linked")
        self.assertEqual(self.item()["codex_thread_name"], "unknown")
        missing = self.root / "missing" / "adapter.db"
        self.assertEqual(read_bindings(missing), {})
        self.assertFalse(missing.parent.exists())
        self.journal.path.chmod(0o644)
        self.assertEqual(self.item()["link_state"], "unknown")

    def test_privacy_and_unlink_remove_binding_metadata(self):
        binding = self.link(self.repo)
        self.git(self.repo, "remote", "add", "origin", "https://user:fixture-secret@example.invalid/repo")
        (self.repo / "private.txt").write_text("private fixture file content")
        self.journal.record_thread_name(binding, "Private https://user:fixture-secret@example.invalid")
        item = self.item()
        self.assertEqual(item["codex_thread_name"], "unknown")
        for private_value in ("fixture-secret", "example.invalid", "private fixture file content", "example.sock", binding.thread_id):
            self.assertNotIn(private_value, json.dumps(item))
        self.journal.unlink(binding.session_id)
        self.journal.record_thread_name(binding, "Late stale name")
        item = self.item()
        self.assertEqual(item["link_state"], "unlinked")
        self.assertEqual(item["codex_thread_name"], "unknown")
        self.assertEqual(item["working_directory"], "unknown")
