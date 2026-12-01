import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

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
