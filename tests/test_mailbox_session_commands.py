import asyncio
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

from adapter.journal import Journal, Link
from adapter.service import ServiceControl
from mailbox_store import Mailbox
from mailbox_session_commands import SessionCommandError, link, unlink


class MailboxSessionCommandTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.mailbox = Mailbox(self.root / "messages.db")
        self.journal = Journal(self.root / "adapter.db")
        self.control = ServiceControl(self.root)
        self.cwd = self.root
        self.socket = self.root / "app-server.sock"
        self.thread_id = str(uuid4())

    def discovered(self, *rows):
        async def result(args):
            return list(rows)
        return result

    async def commit_link(self, args, mailbox, journal, control):
        binding = Link(args.session_id, str(args.thread_id), mailbox.registered_session(args.session_id)["name"],
                       str(args.socket.absolute()), str(args.cwd), args.allow_resume)
        journal.link(binding)
        return {"session_id": binding.session_id, "thread_id": binding.thread_id, "name": binding.name}

    def args(self, **overrides):
        values = dict(session_id=None, thread_id=None, name=None, cwd=None,
                      socket=self.socket, include_saved=False, allow_resume=False, yes=False)
        values.update(overrides)
        return Namespace(**values)

    def test_link_defaults_to_loaded_threads_and_registers_friendly_session(self):
        loaded = {"thread_id": self.thread_id, "name": "Project", "cwd": str(self.cwd), "loaded": True}
        saved = {"thread_id": str(uuid4()), "name": "Old", "cwd": str(self.cwd), "loaded": False}
        args = self.args(name="Mailbox project", thread_id=self.thread_id, yes=True)

        with patch("mailbox_session_commands.discover", self.discovered(loaded, saved)), \
             patch("mailbox_session_commands.make_link", self.commit_link):
            result = asyncio.run(link(args, self.mailbox, self.journal, self.control))

        self.assertEqual(result["thread_id"], self.thread_id)
        self.assertEqual(result["name"], "Mailbox project")
        self.assertEqual(len(self.mailbox.list_sessions()), 1)
        self.assertEqual(self.journal.get_link(result["session_id"]).thread_id, self.thread_id)

    def test_single_thread_picker_displays_sanitized_identity_and_runtime_details(self):
        unsafe_cwd = self.cwd / "danger\x1b[2J"
        unsafe_cwd.mkdir()
        thread = {"thread_id": self.thread_id, "name": "Project\x1b[31m",
                  "cwd": str(unsafe_cwd), "loaded": True}
        displayed = []
        args = self.args(name="Mailbox project")

        with patch("mailbox_session_commands.discover", self.discovered(thread)), \
             patch("mailbox_session_commands.make_link", self.commit_link):
            asyncio.run(link(args, self.mailbox, self.journal, self.control,
                             input_fn=lambda _: "y", output_fn=displayed.append))

        listing = "\n".join(displayed)
        self.assertIn(self.thread_id, listing)
        self.assertIn("danger\\x1b[2J", listing)
        self.assertIn("loaded", listing)
        self.assertNotIn("\x1b", listing)

    def test_explicit_exact_thread_name_selects_only_matching_loaded_thread(self):
        chosen = {"thread_id": self.thread_id, "name": "Project alpha", "cwd": str(self.cwd), "loaded": True}
        other = {"thread_id": str(uuid4()), "name": "Project beta", "cwd": str(self.cwd), "loaded": True}
        session = self.mailbox.register("Mailbox project")["session_id"]
        args = self.args(session_id=session, thread_id="Project alpha", yes=True)

        with patch("mailbox_session_commands.discover", self.discovered(chosen, other)), \
             patch("mailbox_session_commands.make_link", self.commit_link):
            result = asyncio.run(link(args, self.mailbox, self.journal, self.control))

        self.assertEqual(result["thread_id"], self.thread_id)
        self.assertEqual(len(self.mailbox.list_sessions()), 1)

    def test_saved_thread_requires_include_saved_but_remains_live_only_by_default(self):
        saved = {"thread_id": self.thread_id, "name": "Saved project", "cwd": str(self.cwd), "loaded": False}
        args = self.args(name="Saved mailbox", thread_id=self.thread_id, yes=True)

        with patch("mailbox_session_commands.discover", self.discovered(saved)):
            with self.assertRaisesRegex(SessionCommandError, "include-saved"):
                asyncio.run(link(args, self.mailbox, self.journal, self.control))

        self.assertEqual(self.mailbox.list_sessions(), [])
        self.assertIsNone(self.journal.get_link("00000000000000000000000000000000"))

        args.include_saved = True
        with patch("mailbox_session_commands.discover", self.discovered(saved)), \
             patch("mailbox_session_commands.make_link", self.commit_link):
            result = asyncio.run(link(args, self.mailbox, self.journal, self.control))
        self.assertFalse(self.journal.get_link(result["session_id"]).allow_resume)

    def test_saved_thread_is_linked_only_after_both_opt_ins(self):
        saved = {"thread_id": self.thread_id, "name": "Saved project", "cwd": str(self.cwd), "loaded": False}
        args = self.args(name="Saved mailbox", thread_id=self.thread_id,
                         include_saved=True, allow_resume=True, yes=True)

        with patch("mailbox_session_commands.discover", self.discovered(saved)), \
             patch("mailbox_session_commands.make_link", self.commit_link):
            result = asyncio.run(link(args, self.mailbox, self.journal, self.control))

        self.assertTrue(self.journal.get_link(result["session_id"]).allow_resume)

    def test_resume_confirmation_explains_that_saved_thread_can_be_opened(self):
        saved = {"thread_id": self.thread_id, "name": "Saved project", "cwd": str(self.cwd), "loaded": False}
        displayed = []
        prompts = []
        args = self.args(name="Saved mailbox", thread_id=self.thread_id,
                         include_saved=True, allow_resume=True)

        with patch("mailbox_session_commands.discover", self.discovered(saved)), \
             patch("mailbox_session_commands.make_link", self.commit_link):
            asyncio.run(link(args, self.mailbox, self.journal, self.control,
                             input_fn=lambda prompt: (prompts.append(prompt) or "y"), output_fn=displayed.append))

        self.assertIn("resume", prompts[-1].lower())

    def test_explicit_thread_and_yes_do_not_prompt_for_missing_name(self):
        thread = {"thread_id": self.thread_id, "name": None, "cwd": str(self.cwd), "loaded": True}
        args = self.args(thread_id=self.thread_id, yes=True)

        with patch("mailbox_session_commands.discover", self.discovered(thread)), \
             patch("mailbox_session_commands.make_link", self.commit_link):
            result = asyncio.run(link(args, self.mailbox, self.journal, self.control,
                                      input_fn=lambda _: self.fail("unexpected prompt")))

        self.assertIn(self.cwd.name, result["name"])
        self.assertIn(self.thread_id[:8], result["name"])

    def test_yes_without_explicit_thread_has_a_safe_diagnostic_type(self):
        with self.assertRaisesRegex(SessionCommandError, "--thread"):
            asyncio.run(link(self.args(yes=True), self.mailbox, self.journal, self.control))

    def test_failed_link_rolls_back_new_registration(self):
        loaded = {"thread_id": self.thread_id, "name": "Project", "cwd": str(self.cwd), "loaded": True}
        args = self.args(name="Temporary session", thread_id=self.thread_id, yes=True)

        async def fail_make_link(*_):
            raise ConnectionError("not reachable")

        with patch("mailbox_session_commands.discover", self.discovered(loaded)), \
             patch("mailbox_session_commands.make_link", fail_make_link):
            with self.assertRaisesRegex(SessionCommandError, "Codex link verification failed"):
                asyncio.run(link(args, self.mailbox, self.journal, self.control))

        self.assertEqual(self.mailbox.list_sessions(), [])
        self.assertEqual(self.journal.links(), [])

    def test_cancelled_link_rolls_back_new_registration(self):
        loaded = {"thread_id": self.thread_id, "name": "Project", "cwd": str(self.cwd), "loaded": True}
        args = self.args(name="Temporary session", thread_id=self.thread_id, yes=True)

        async def cancel_make_link(*_):
            raise asyncio.CancelledError

        with patch("mailbox_session_commands.discover", self.discovered(loaded)), \
             patch("mailbox_session_commands.make_link", cancel_make_link):
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(link(args, self.mailbox, self.journal, self.control))

        self.assertEqual(self.mailbox.list_sessions(), [])
        self.assertEqual(self.journal.links(), [])

    def test_unlink_requires_yes_for_explicit_session_and_preserves_history(self):
        session = self.mailbox.register("Project mailbox")["session_id"]
        self.journal.link(Link(session, self.thread_id, "Project mailbox", str(self.socket), str(self.cwd), False))
        task_id = self.mailbox.send_prompt(session, "Keep this history") ["task_id"]
        self.mailbox.claim(session, task_id)
        self.mailbox.set_status(session, task_id, "running")
        self.mailbox.submit_report(session, task_id, "Completed history")

        with patch("builtins.input", return_value="n"):
            with self.assertRaisesRegex(ValueError, "cancelled"):
                unlink(self.args(session_id=session), self.mailbox, self.journal, self.control)

        with self.assertRaisesRegex(ValueError, "--yes"):
            unlink(self.args(yes=True), self.mailbox, self.journal, self.control)

        with patch("builtins.input", return_value="y"):
            result = unlink(self.args(session_id=session), self.mailbox, self.journal, self.control)

        self.assertEqual(result["unlinked"], session)
        self.assertIsNone(self.journal.get_link(session))
        self.assertIsNone(self.mailbox.registered_session(session))
        self.assertEqual(self.mailbox.get_status(task_id)["status"], "completed")
        self.assertEqual(self.mailbox.get_report(task_id)["report"], "Completed history")

    def test_unlink_refuses_unfinished_dispatch_without_unregistering_or_removing_link(self):
        session = self.mailbox.register("Project mailbox")["session_id"]
        self.journal.link(Link(session, self.thread_id, "Project mailbox", str(self.socket), str(self.cwd), False))
        task_id = self.mailbox.send_prompt(session, "Do not abandon this") ["task_id"]
        self.mailbox.claim_for_adapter(session)
        self.journal.ensure_dispatch(self.journal.get_link(session), task_id)

        with self.assertRaisesRegex(ValueError, "unfinished"):
            unlink(self.args(session_id=session, yes=True), self.mailbox, self.journal, self.control)

        self.assertIsNotNone(self.mailbox.registered_session(session))
        self.assertIsNotNone(self.journal.get_link(session))
        self.assertEqual(self.mailbox.get_status(task_id)["status"], "claimed")

    def test_unlink_failure_after_unregister_keeps_link_for_safe_retry(self):
        session = self.mailbox.register("Project mailbox")["session_id"]
        self.journal.link(Link(session, self.thread_id, "Project mailbox", str(self.socket), str(self.cwd), False))

        with patch.object(self.journal, "unlink", side_effect=OSError("database unavailable")):
            with self.assertRaisesRegex(ValueError, "Retry unlink"):
                unlink(self.args(session_id=session, yes=True), self.mailbox, self.journal, self.control)

        self.assertIsNone(self.mailbox.registered_session(session))
        self.assertIsNotNone(self.journal.get_link(session))

    def test_unlink_reconciles_stale_journal_record_when_mailbox_task_is_terminal(self):
        session = self.mailbox.register("Project mailbox")["session_id"]
        binding = Link(session, self.thread_id, "Project mailbox", str(self.socket), str(self.cwd), False)
        self.journal.link(binding)
        task_id = self.mailbox.send_prompt(session, "Already complete") ["task_id"]
        self.mailbox.claim_for_adapter(session)
        self.journal.ensure_dispatch(binding, task_id)
        self.mailbox.adapter_update(session, task_id, "running")
        self.mailbox.adapter_update(session, task_id, "completed", report="done")

        result = unlink(self.args(session_id=session, yes=True), self.mailbox, self.journal, self.control)

        self.assertEqual(result["unlinked"], session)
        self.assertIsNone(self.journal.get_link(session))
        self.assertEqual(self.mailbox.get_report(task_id)["report"], "done")

    def test_unlink_refuses_pending_mailbox_task_and_keeps_registration_and_link(self):
        session = self.mailbox.register("Project mailbox")["session_id"]
        self.journal.link(Link(session, self.thread_id, "Project mailbox", str(self.socket), str(self.cwd), False))
        task_id = self.mailbox.send_prompt(session, "Pending mailbox task")["task_id"]

        with self.assertRaisesRegex(SessionCommandError, "tasks are unfinished"):
            unlink(self.args(session_id=session, yes=True), self.mailbox, self.journal, self.control)

        self.assertIsNotNone(self.mailbox.registered_session(session))
        self.assertEqual(self.mailbox.get_status(task_id)["status"], "pending")
        self.assertIsNotNone(self.journal.get_link(session))

    def test_unregister_if_idle_refuses_pending_task_without_changing_registration(self):
        session = self.mailbox.register("Project mailbox")["session_id"]
        self.journal.link(Link(session, self.thread_id, "Project mailbox", str(self.socket), str(self.cwd), False))
        task_id = self.mailbox.send_prompt(session, "Pending task") ["task_id"]

        with self.assertRaisesRegex(ValueError, "unfinished"):
            self.mailbox.unregister_if_idle(session)

        self.assertIsNotNone(self.mailbox.registered_session(session))
        self.assertEqual(self.mailbox.get_status(task_id)["status"], "pending")
        self.assertIsNotNone(self.journal.get_link(session))

        self.mailbox.claim(session, task_id)
        with self.assertRaisesRegex(ValueError, "unfinished"):
            self.mailbox.unregister_if_idle(session)
        self.assertEqual(self.mailbox.get_status(task_id)["status"], "claimed")

    def test_unregister_if_idle_is_idempotent_after_an_idle_session_is_inactive(self):
        session = self.mailbox.register("Project mailbox")["session_id"]
        self.mailbox.unregister(session)

        result = self.mailbox.unregister_if_idle(session)

        self.assertEqual(result, {"session_id": session, "registered": False})
        self.assertIsNone(self.mailbox.registered_session(session))

    def test_unregister_if_idle_serializes_with_concurrent_send(self):
        session = self.mailbox.register("Project mailbox")["session_id"]
        second_mailbox = Mailbox(self.root / "messages.db")
        barrier = threading.Barrier(2)

        def attempt_unregistration():
            barrier.wait(timeout=5)
            return self.mailbox.unregister_if_idle(session)

        def attempt_send():
            barrier.wait(timeout=5)
            return second_mailbox.send_prompt(session, "Concurrent task")

        with ThreadPoolExecutor(max_workers=2) as pool:
            unregistration = pool.submit(attempt_unregistration)
            submission = pool.submit(attempt_send)
            unregister_error = None
            submit_error = None
            try:
                unregister_result = unregistration.result(timeout=10)
            except ValueError as error:
                unregister_error = error
                unregister_result = None
            try:
                send_result = submission.result(timeout=10)
            except ValueError as error:
                submit_error = error
                send_result = None

        registered = self.mailbox.registered_session(session) is not None
        if registered:
            self.assertIsNotNone(unregister_error)
            self.assertIsNotNone(send_result)
            self.assertEqual(self.mailbox.get_status(send_result["task_id"])["status"], "pending")
        else:
            self.assertIsNone(unregister_error)
            self.assertEqual(unregister_result, {"session_id": session, "registered": False})
            self.assertIsNotNone(submit_error)
            self.assertIsNone(send_result)


if __name__ == "__main__":
    unittest.main()
