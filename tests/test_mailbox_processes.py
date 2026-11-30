from pathlib import Path
import json
import os
import subprocess
import stat
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from mailbox_processes import ProcessRegistry


class ProcessRegistryTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "run"
        self.registry = ProcessRegistry(self.directory)

    def test_run_directory_and_registry_files_are_private(self):
        with self.registry.locked():
            self.registry.event("worker", "started")
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        files = list(self.directory.iterdir())
        self.assertTrue(files)
        self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in files))

    def test_spawn_tracks_only_child_and_stop_signals_that_child(self):
        with self.registry.locked():
            self.registry.spawn("worker", [sys.executable, "-c", "import time; time.sleep(30)"], str(self.directory))
            self.assertTrue(self.registry.owned("worker"))
            metadata = self.registry.metadata("worker")
            self.assertEqual(metadata["status"], "running")
            self.assertIn("pid", metadata)
            self.assertTrue(self.registry.stop("worker"))
            self.assertFalse(self.registry.owned("worker"))
            self.assertEqual(self.registry.metadata("worker")["status"], "stopped")

    def test_spawned_child_does_not_inherit_owner_marker_in_parent_environment(self):
        with self.registry.locked():
            self.registry.spawn("worker", [sys.executable, "-c", "import time; time.sleep(30)"], str(self.directory))
            self.assertTrue(self.registry.owned("worker"))
            self.registry.stop("worker")
        self.assertFalse(any(key.startswith("CODEX_MAILBOX_OWNER_") for key in os.environ))

    def test_failed_spawn_is_recorded_without_raw_error_text(self):
        with self.registry.locked():
            with self.assertRaises(FileNotFoundError):
                self.registry.spawn("worker", ["/no/such/private-command"], str(self.directory))
            metadata = self.registry.metadata("worker")
            self.assertEqual(metadata["status"], "failed")
            self.assertNotIn("command", metadata)
            self.assertNotIn("error", metadata)
            logs = self.registry.logs(10)
        self.assertTrue(logs)
        self.assertTrue(all("private-command" not in line for line in logs))
        self.assertTrue(all(line.endswith(" worker failed") for line in logs))

    def test_events_are_fixed_and_logs_do_not_include_arbitrary_text(self):
        with self.registry.locked():
            self.registry.event("worker", "started")
            self.assertRegex(self.registry.logs(10)[0], r"^[0-9]+ worker started$")
            with self.assertRaises(ValueError):
                self.registry.event("worker", "secret prompt text")

    def test_stop_does_not_signal_process_without_matching_record(self):
        with self.registry.locked():
            self.assertFalse(self.registry.stop("missing"))
            self.assertFalse(self.registry.owned("missing"))

    def test_stop_refuses_pid_reuse_or_record_tampering(self):
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        def cleanup_other():
            if other.poll() is None:
                other.terminate()
                other.wait(timeout=2)
        self.addCleanup(cleanup_other)
        with self.registry.locked():
            self.registry.spawn("worker", [sys.executable, "-c", "import time; time.sleep(30)"], str(self.directory))
            state_path = self.directory / "processes.json"
            state = json.loads(state_path.read_text())
            original_record = dict(state["worker"])
            state["worker"]["pid"] = other.pid
            state_path.write_text(json.dumps(state))
            os.chmod(state_path, 0o600)
            self.assertFalse(self.registry.stop("worker"))
            self.assertIsNone(other.poll())
            state["worker"] = original_record
            state_path.write_text(json.dumps(state))
            os.chmod(state_path, 0o600)
            self.assertTrue(self.registry.stop("worker"))

    def test_read_only_registry_does_not_create_runtime_state(self):
        absent = self.directory / "absent"
        read_only = ProcessRegistry(absent, create=False)
        self.assertFalse(read_only.owned("worker"))
        self.assertEqual(read_only.logs(10), [])
        self.assertFalse(absent.exists())
        with self.assertRaises(PermissionError):
            read_only.event("worker", "started")

    def test_read_only_registry_rejects_unsafe_directory_without_chmod(self):
        unsafe = self.directory / "unsafe"
        unsafe.mkdir(mode=0o755)
        os.chmod(unsafe, 0o755)
        with self.assertRaises(PermissionError):
            ProcessRegistry(unsafe, create=False)
        self.assertEqual(stat.S_IMODE(unsafe.stat().st_mode), 0o755)

    def test_metadata_reports_crashed_child_as_stale(self):
        with self.registry.locked():
            self.registry.spawn("worker", [sys.executable, "-c", "import time; time.sleep(0.05)"], str(self.directory))
        time.sleep(0.1)
        self.assertFalse(self.registry.owned("worker"))
        self.assertEqual(self.registry.metadata("worker")["status"], "stale")



    def test_spawn_scrubs_api_keys_from_child_environment(self):
        result_path = self.directory / "environment-check"
        code = (
            "from pathlib import Path; import os; "
            f"Path({str(result_path)!r}).write_text(str(any(key in os.environ for key in ('OPENAI_API_KEY', 'CODEX_API_KEY')))); "
            "import time; time.sleep(30)"
        )
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-secret", "CODEX_API_KEY": "test-secret"}):
            with self.registry.locked():
                self.registry.spawn("worker", [sys.executable, "-c", code], str(self.directory))
                deadline = time.monotonic() + 2
                while not result_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(result_path.read_text(), "False")
                self.assertTrue(self.registry.stop("worker"))

    def test_create_does_not_repair_unsafe_directory_permissions(self):
        os.chmod(self.directory, 0o755)
        with self.assertRaises(PermissionError):
            ProcessRegistry(self.directory, create=True)
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o755)

    def test_registry_rejects_directory_symlink_without_touching_target(self):
        target = self.directory.parent / "target"
        target.mkdir(mode=0o700)
        link = self.directory.parent / "link"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(PermissionError):
            ProcessRegistry(link, create=True)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)

    def test_existing_lock_permissions_are_rejected_without_chmod(self):
        lock_path = self.directory / "registry.lock"
        lock_path.touch(mode=0o600)
        os.chmod(lock_path, 0o644)
        with self.assertRaises(PermissionError):
            with self.registry.locked():
                pass
        self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o644)

    def test_logs_discard_corrupted_or_unrecognized_records(self):
        with self.registry.locked():
            self.registry.event("worker", "started")
            with (self.directory / "events.log").open("a") as stream:
                stream.write("raw secret prompt data\n999999 other invented\n")
            logs = self.registry.logs(10)
        self.assertEqual(len(logs), 1)
        self.assertRegex(logs[0], r"^[0-9]+ worker started$")

    def test_child_gate_prevents_exec_when_state_commit_fails(self):
        marker_file = self.directory / "should-not-exist"
        command = [sys.executable, "-c", f"from pathlib import Path; Path({str(marker_file)!r}).write_text('ran')"]
        original_write = self.registry._write_state
        calls = 0
        def fail_once(state):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError("disk failure")
            return original_write(state)
        with self.registry.locked(), patch.object(self.registry, "_write_state", side_effect=fail_once):
            with self.assertRaisesRegex(OSError, "disk failure"):
                self.registry.spawn("worker", command, str(self.directory))
        self.assertFalse(marker_file.exists())
        self.assertEqual(self.registry.metadata("worker")["status"], "failed")


if __name__ == "__main__":
    unittest.main()
