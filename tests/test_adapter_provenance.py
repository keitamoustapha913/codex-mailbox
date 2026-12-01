import errno
import json
import os
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import adapter.provenance as provenance

from adapter.provenance import EvidenceError, saved_final


def record(kind, **payload):
    return {"type": kind, "payload": payload}


def write_rollout(path, thread, turn, final_id, text, *, extra=(), last=None):
    rows = [
        record("session_meta", id=thread),
        record("event_msg", type="task_started", turn_id=turn),
        record("response_item", type="function_call_output", call_id="tool-a"),
        record("response_item", type="custom_tool_call_output", call_id="tool-b"),
        record("response_item", type="message", role="assistant", phase="final_answer", status="completed",
               id=final_id, content=[{"type": "output_text", "text": text}]),
        *extra,
        record("event_msg", type="task_complete", turn_id=turn, completed_at=124,
               last_agent_message=text if last is None else last),
    ]
    path.touch(mode=0o600)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        (self.home / "sessions").mkdir()
        self.path = self.home / "sessions/rollout.jsonl"
        self.thread = "thread"
        self.turn = {"id": "turn", "status": "completed", "completedAt": 124}
        self.final = {"id": "actual", "type": "agentMessage", "phase": "final_answer", "text": "Original report\n"}
        self.candidates = [
            dict(self.final, id="tool-a", text="Fake assistant output"),
            self.final,
            dict(self.final, id="tool-b", text=self.final["text"]),
        ]

    def source(self, **kwargs):
        write_rollout(self.path, self.thread, self.turn["id"], self.final["id"], self.final["text"], **kwargs)

    def verify(self, candidates=None):
        return saved_final(self.path, self.thread, self.turn, self.candidates if candidates is None else candidates,
                           codex_home=self.home)

    def test_selects_saved_assistant_id_excluding_two_mislabeled_tool_outputs(self):
        self.source()
        self.assertEqual(self.verify(), self.final)

    def test_rejects_multiple_real_finals(self):
        self.source(extra=[record("response_item", type="message", role="assistant", phase="final_answer",
                                  id="another", content=[{"type": "output_text", "text": "Another"}])])
        with self.assertRaises(EvidenceError):
            self.verify()

    def test_rejects_mismatched_message_id_text_or_completion(self):
        self.source()
        with self.assertRaises(EvidenceError):
            self.verify([dict(self.final, id="wrong")])
        with self.assertRaises(EvidenceError):
            self.verify([dict(self.final, text="wrong")])
        self.source(last="mismatch")
        with self.assertRaises(EvidenceError):
            self.verify()

    def test_rejects_stale_incomplete_or_wrong_thread(self):
        self.source()
        self.turn["completedAt"] = 125
        with self.assertRaises(EvidenceError):
            self.verify()
        self.turn["status"] = "inProgress"
        with self.assertRaises(EvidenceError):
            self.verify()
        self.turn.update(status="completed", completedAt=124)
        self.thread = "another-thread"
        with self.assertRaises(EvidenceError):
            self.verify()

    def test_rejects_single_unverified_tool_and_outside_path(self):
        self.source()
        with self.assertRaises(EvidenceError):
            self.verify(self.candidates[:1])
        self.path = self.home / "outside.jsonl"
        self.source()
        with self.assertRaises(EvidenceError):
            self.verify()

    def test_group_writable_source_fails_even_with_matching_protocol_text(self):
        self.source()
        self.path.chmod(0o664)
        with self.assertRaisesRegex(EvidenceError, "group- or other-writable"):
            self.verify()

    @unittest.skipUnless(hasattr(os, "setxattr"), "requires POSIX ACL xattrs")
    def test_named_acl_writer_is_rejected_via_the_effective_write_mask(self):
        self.source()
        other_uid = 65534 if os.getuid() != 65534 else 65533
        acl = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", tag, permissions, identifier)
            for tag, permissions, identifier in (
                (1, 6, 0xFFFFFFFF),      # owner
                (2, 6, other_uid),       # named user
                (4, 4, 0xFFFFFFFF),      # owning group
                (16, 6, 0xFFFFFFFF),     # effective ACL mask
                (32, 4, 0xFFFFFFFF),     # other
            )
        )
        try:
            os.setxattr(self.path, "system.posix_acl_access", acl)
        except OSError as exc:
            if exc.errno not in (errno.EOPNOTSUPP, errno.EINVAL):
                raise
            self.skipTest("test filesystem or UID namespace cannot represent the named ACL")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o664)
        with self.assertRaises(provenance.EvidenceError) as failure:
            self.verify()
        self.assertEqual(failure.exception.reason, "saved_rollout_trust_rejected")

    def test_hard_link_is_rejected(self):
        self.source()
        os.link(self.path, self.path.with_name("another.jsonl"))
        with self.assertRaisesRegex(EvidenceError, "exactly one link"):
            self.verify()

    def test_symlink_parent_is_rejected_even_inside_history(self):
        self.source()
        real_parent = self.path.parent / "real"
        real_parent.mkdir()
        self.path.rename(real_parent / self.path.name)
        alias = self.path.parent / "alias"
        alias.symlink_to(real_parent, target_is_directory=True)
        self.path = alias / self.path.name
        with self.assertRaises(EvidenceError):
            self.verify()

    def test_partial_jsonl_record_is_not_accepted_as_complete(self):
        self.source()
        self.path.write_bytes(self.path.read_bytes().rstrip(b"\n"))
        with self.assertRaisesRegex(EvidenceError, "partial JSONL"):
            self.verify()

    def test_changed_rollout_is_rejected_after_parse(self):
        real_parser = provenance._completed_message

        def append(path):
            with path.open("ab") as file:
                file.write(b"{}\n")

        def rewrite(path):
            info = path.stat()
            contents = path.read_bytes()
            path.write_bytes(contents.replace(b"task_started", b"task_changed"))
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))

        def truncate(path):
            path.write_bytes(b"")

        def rotate(path):
            contents = path.read_bytes()
            path.rename(path.with_suffix(".old"))
            path.touch(mode=0o600)
            path.write_bytes(contents)

        for change in (append, rewrite, truncate, rotate):
            with self.subTest(change=change.__name__):
                self.source()

                def parse_then_change(*args):
                    item = real_parser(*args)
                    change(self.path)
                    return item

                with patch.object(provenance, "_completed_message", side_effect=parse_then_change):
                    with self.assertRaisesRegex(EvidenceError, "changed during verification"):
                        self.verify()

    def test_matching_id_and_text_with_wrong_item_type_is_rejected(self):
        self.source()
        with self.assertRaises(EvidenceError):
            self.verify([dict(self.final, type="functionCallOutput")])
