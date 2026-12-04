"""Large saved transcripts contain only synthetic records."""

import json
import os
import time
import unittest
from unittest.mock import patch

import adapter.provenance as provenance
from adapter.provenance import EvidenceError, attested_final, local_final, saved_final
import test_adapter_provenance as fixtures


def pad_rollout(path, target):
    meta, tail = path.read_bytes().split(b"\n", 1)
    filler = json.dumps(fixtures.record("event_msg", type="unrelated", data="x" * (512 * 1024))).encode() + b"\n"
    count, padding = divmod(target - len(meta) - 1 - len(tail), len(filler))
    with path.open("wb") as stream:
        stream.write(meta + b"\n")
        for _ in range(count):
            stream.write(filler)
        if padding:
            record = b'{"type":"event_msg","payload":{"type":"unrelated"}}'
            assert padding > len(record)
            stream.write(record + b" " * (padding - len(record) - 1) + b"\n")
        stream.write(tail)


class LargeHistoryTests(unittest.TestCase):
    setUp = fixtures.ProvenanceTests.setUp
    source = fixtures.ProvenanceTests.source

    def verify(self, operation=local_final):
        return operation(self.path, self.thread, self.turn, self.candidates, codex_home=self.home)

    def test_large_complete_history_across_all_paths(self):
        for size in (128 * 1024**2, 140 * 1024**2):
            with self.subTest(size=size):
                self.source()
                pad_rollout(self.path, size)
                self.assertEqual(self.path.stat().st_size, size)
                self.assertEqual(self.verify(), self.final)
                self.assertEqual(self.verify(saved_final), self.final)
                item, proof = self.verify(attested_final)
                self.assertEqual(item, self.final)
                self.assertEqual(proof["history_authenticity"], "not_independently_authenticated")

    def test_budget_exhaustion_is_incomplete_and_fresh_attempt_can_verify(self):
        self.source()
        with patch.object(provenance, "SCAN_SECONDS", 0):
            for operation in (local_final, saved_final, attested_final):
                with self.subTest(operation=operation.__name__), self.assertRaises(EvidenceError) as error:
                    self.verify(operation)
                self.assertEqual(error.exception.reason, "saved_history_incomplete")
        self.assertEqual(self.verify(), self.final)

    def test_late_malformed_oversized_and_duplicate_rows_fail_closed(self):
        suffixes = (
            (b'{"payload":xxx}\n', "saved_history_invalid"),
            (b" " * 1025 + b"\n", "saved_history_invalid"),
            (b'{"type":"event_msg"', "saved_history_incomplete"),
            (b'{"type":"event_msg","payload":{"type":"task_started","turn_id":"turn"}}\n', "saved_history_invalid"),
        )
        for suffix, reason in suffixes:
            with self.subTest(reason=reason):
                self.source()
                with self.path.open("ab") as stream:
                    stream.write(suffix)
                with patch.object(provenance, "MAX_LINE_BYTES", 1024), self.assertRaises(EvidenceError) as error:
                    self.verify()
                self.assertEqual(error.exception.reason, reason)

    def test_rewrite_after_confirming_read_invalidates_snapshot_even_with_mtime_restored(self):
        self.source()
        original_hash = provenance._prefix_hash
        prior = self.path.stat()

        def rewrite(*args):
            digest = original_hash(*args)
            # tmpfs can assign the same ctime to writes within one kernel tick.
            time.sleep(0.02)
            self.path.write_bytes(self.path.read_bytes().replace(b"Original", b"Tampered"))
            os.utime(self.path, ns=(prior.st_atime_ns, prior.st_mtime_ns))
            return digest

        with patch.object(provenance, "_prefix_hash", side_effect=rewrite), self.assertRaises(EvidenceError) as error:
            self.verify()
        self.assertEqual(error.exception.reason, "saved_rollout_unstable")
