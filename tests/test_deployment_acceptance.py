import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from deployment_acceptance import Acceptance, AcceptanceError


REVISION = "a" * 40
FAMILY = "b" * 32
CUTOVER = "c" * 32


def fixture_runtime(now=100):
    return {"mailbox": [101, Acceptance.boot(), 1001, now - 1],
            "adapter": [102, Acceptance.boot(), 1002, now - 1]}


def open_fixture_window(state, revision, runtime=None):
    with state.transaction() as db:
        db.execute("UPDATE cutover SET phase='local_checks', phase_deadline=? WHERE phase='prepared'",
                   (state.clock() + 60,))
        policy = state.policy(state.row(db))
    state.begin(revision, policy=policy, runtime=runtime)


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = 100
        self.path = root / "acceptance.db"
        self.state = Acceptance(self.path, clock=lambda: self.now)
        self.state.create(REVISION, CUTOVER, FAMILY)

    def test_round_trip_accepts_only_one_matching_acknowledgement(self):
        open_fixture_window(self.state, REVISION)
        challenge = self.state.exchange(REVISION, FAMILY)["challenge"]
        self.assertEqual(self.state.decision(), "waiting")
        with ThreadPoolExecutor(max_workers=8) as pool:
            def confirm(_):
                try:
                    self.state.exchange(REVISION, FAMILY, challenge, CUTOVER)
                    return True
                except AcceptanceError:
                    return False
            results = list(pool.map(confirm, range(16)))
        self.assertEqual(sum(results), 1)
        self.assertEqual(Acceptance(self.path, clock=lambda: self.now).decision(), "accepted")

    def test_wrong_grant_release_and_challenge_cannot_accept(self):
        open_fixture_window(self.state, REVISION)
        for revision, family in (("d" * 40, FAMILY), (REVISION, "e" * 32)):
            with self.assertRaises(AcceptanceError):
                self.state.exchange(revision, family)
        with self.assertRaises(AcceptanceError):
            self.state.exchange(REVISION, FAMILY, "f" * 64, CUTOVER)
        self.assertEqual(self.state.decision(), "waiting")

    def test_inactive_and_expired_fail_closed_after_restart(self):
        with self.assertRaises(AcceptanceError):
            self.state.exchange(REVISION, FAMILY)
        open_fixture_window(self.state, REVISION)
        nonce = self.state.exchange(REVISION, FAMILY)["challenge"]
        self.now += 900
        state = Acceptance(self.path, clock=lambda: self.now)
        with self.assertRaises(AcceptanceError):
            state.exchange(REVISION, FAMILY, nonce, CUTOVER)
        self.assertEqual(state.decision(), "expired")
        with self.assertRaises(AcceptanceError):
            state.begin(REVISION)

    def test_only_completed_local_check_can_open_remote_window(self):
        with self.assertRaises(AcceptanceError):
            self.state.begin(REVISION)
        self.assertFalse(self.state.admissions_closed())

    def test_wrong_cutover_and_early_system_reboot_fail_closed(self):
        from unittest.mock import patch

        open_fixture_window(self.state, REVISION)
        nonce = self.state.exchange(REVISION, FAMILY)["challenge"]
        with self.assertRaises(AcceptanceError):
            self.state.exchange(REVISION, FAMILY, nonce, "0" * 32)
        with patch.object(self.state, "boot", return_value="new-boot"):
            with self.assertRaises(AcceptanceError):
                self.state.exchange(REVISION, FAMILY, nonce, CUTOVER)
            self.assertEqual(self.state.decision(), "expired")

    def test_either_eligible_family_can_accept_only_its_own_challenge(self):
        for selected in (FAMILY, "d" * 32):
            with self.subTest(selected=selected):
                state = Acceptance(self.path.with_name(selected + ".db"), clock=lambda: self.now)
                state.create(REVISION, CUTOVER, [FAMILY, "d" * 32])
                open_fixture_window(state, REVISION)
                challenges = {family: state.exchange(REVISION, family)["challenge"]
                              for family in (FAMILY, "d" * 32)}
                other = next(family for family in challenges if family != selected)
                self.assertNotEqual(challenges[other], challenges[selected])
                with self.assertRaises(AcceptanceError):
                    state.exchange(REVISION, selected, challenges[other], CUTOVER)
                state.exchange(REVISION, selected, challenges[selected], CUTOVER)
                with state.transaction() as db:
                    self.assertEqual(state.row(db)["received_family"], selected)
