"""Private, one-cutover acceptance state shared by the guard and Tools server."""

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time


DEDICATED = "dedicated-v1"
ECHO_REQUIRED = "echo-probes-v1"
PROBE_SESSION = "b570197c7b724a8ea4d928154d756235"


def probe_request_id(cutover):
    return "phase6p-probe-" + cutover


def _json(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _timestamp(value):
    return type(value) in (float, int) and -math.inf < value < math.inf


class AcceptanceError(Exception):
    """The exchange is unavailable or invalid."""


class Acceptance:
    filename = "deployment-acceptance.db"
    window_seconds = 900

    def __init__(self, path: Path, *, clock=time.time, elapsed=time.monotonic):
        self.elapsed = elapsed
        self.path = path
        self.clock = clock

    @staticmethod
    def _private(path, mode, kind):
        info = path.lstat()
        if (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != mode
                or not kind(info.st_mode) or (kind is stat.S_ISREG and info.st_nlink != 1)):
            raise AcceptanceError()
        return info

    @contextmanager
    def locked(self):
        self._private(self.path.parent, 0o700, stat.S_ISDIR)
        lock = self.path.with_suffix(".lock")
        fd = os.open(lock, os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDWR, 0o600)
        try:
            info = os.fstat(fd)
            linked = self._private(lock, 0o600, stat.S_ISREG)
            if (info.st_dev, info.st_ino) != (linked.st_dev, linked.st_ino):
                raise AcceptanceError()
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    @contextmanager
    def transaction(self):
        self._private(self.path.parent, 0o700, stat.S_ISDIR)
        self._private(self.path, 0o600, stat.S_ISREG)
        conn = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=2)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            with conn:
                yield conn
        finally:
            conn.close()

    def create(self, revision, cutover, family, *, allow_echo=False):
        families = (family,) if isinstance(family, str) else tuple(family)
        if not (re.fullmatch(r"[a-f0-9]{40}", revision)
                and re.fullmatch(r"[a-f0-9]{32}", cutover)
                and 1 <= len(families) <= 2 and len(set(families)) == len(families)
                and all(re.fullmatch(r"[a-f0-9]{32}", item) for item in families)):
            raise AcceptanceError()
        self._private(self.path.parent, 0o700, stat.S_ISDIR)
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_WRONLY, 0o600)
        os.close(fd)
        with self.transaction() as db:
            db.execute("""CREATE TABLE cutover (
                id INTEGER PRIMARY KEY CHECK(id=1), revision TEXT NOT NULL, cutover TEXT NOT NULL,
                family TEXT NOT NULL, challenge TEXT, opened REAL, deadline REAL, received REAL,
                received_family TEXT, phase TEXT NOT NULL, phase_deadline REAL, wait_deadline REAL, boot TEXT, elapsed REAL,
                recovery_running INTEGER NOT NULL DEFAULT 0, recovery_restarts INTEGER NOT NULL DEFAULT 0,
                policy TEXT NOT NULL CHECK(policy IN ('dedicated-v1','echo-probes-v1')),
                received_path TEXT, receipt_proof TEXT
            )""")
            db.execute("CREATE TABLE echo_probes (family TEXT PRIMARY KEY, evidence TEXT NOT NULL)")
            db.execute("""INSERT INTO cutover (id, revision, cutover, family, phase, policy)
                          VALUES (1, ?, ?, ?, 'prepared', ?)""",
                       (revision, cutover, ":".join(sorted(families)), ECHO_REQUIRED if allow_echo is True else DEDICATED))
        fd = os.open(self.path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def row(db):
        row = db.execute("SELECT * FROM cutover WHERE id=1").fetchone()
        if row is None:
            raise AcceptanceError()
        return row

    @staticmethod
    def boot():
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()

    def window_valid(self, row, now):
        return (all(_timestamp(row[key]) for key in ("opened", "deadline", "elapsed"))
                and row["boot"] == self.boot() and row["deadline"] == row["opened"] + self.window_seconds
                and row["opened"] <= now < row["deadline"]
                and 0 <= self.elapsed() - row["elapsed"] < self.window_seconds)

    @staticmethod
    def policy(row):
        return row["policy"] if "policy" in row.keys() else None

    def set_wait_deadline(self, revision, deadline):
        with self.transaction() as db:
            row = self.row(db)
            if row["revision"] != revision:
                raise AcceptanceError()
            if row["wait_deadline"] is None and row["phase"] == "prepared":
                db.execute("UPDATE cutover SET wait_deadline=? WHERE id=1", (deadline,))
            elif row["wait_deadline"] != deadline:
                raise AcceptanceError()

    def begin(self, revision, *, policy=DEDICATED):
        with self.transaction() as db:
            row = self.row(db)
            now = self.clock()
            if (self.policy(row) != policy or row["revision"] != revision or row["phase"] != "local_checks"
                    or row["phase_deadline"] is None or now >= row["phase_deadline"]):
                raise AcceptanceError()
            db.execute("""UPDATE cutover SET phase='remote', challenge=?, opened=?, deadline=?, boot=?, elapsed=? WHERE id=1""",
                       (secrets.token_hex(32), now, now + self.window_seconds, self.boot(), self.elapsed()))

    @staticmethod
    def _sign(row, *fields):
        secret = row["challenge"]
        if not isinstance(secret, str) or not re.fullmatch(r"[a-f0-9]{64}", secret):
            raise AcceptanceError()
        return hmac.new(bytes.fromhex(secret), _json(fields).encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def _evidence(row, family, now):
        return {
            "revision": row["revision"], "cutover": row["cutover"], "family": family,
            "opened": row["opened"], "deadline": row["deadline"], "observed": now,
            "session_id": PROBE_SESSION, "list_limit": 1, "list_count": 1,
            "request_id": probe_request_id(row["cutover"]), "find_found": False,
        }

    def _probe_evidence(self, db, row, family, until):
        match = db.execute("SELECT evidence FROM echo_probes WHERE family=?", (family,)).fetchone()
        if match is None or len(match[0]) > 1024:
            raise AcceptanceError()
        try:
            proof = json.loads(match[0])
            observed = proof["observed"]
        except (ValueError, KeyError, TypeError, RecursionError):
            raise AcceptanceError() from None
        if (not _timestamp(observed) or not row["opened"] <= observed <= until
                or match[0] != _json(self._evidence(row, family, observed))):
            raise AcceptanceError()
        return match[0]

    def _challenge(self, row, family, policy, evidence):
        return self._sign(row, "challenge", policy, row["revision"], row["cutover"],
                          row["opened"], row["deadline"], family, evidence)

    def receipt_valid(self, db, row, policy):
        if (policy not in (DEDICATED, ECHO_REQUIRED) or self.policy(row) != policy
                or not {"receipt_proof", "received_path"}.issubset(row.keys()) or row["received_path"] != policy
                or not isinstance(row["receipt_proof"], str)):
            return False
        received, family = row["received"], row["received_family"]
        if (not all(_timestamp(row[key]) for key in ("opened", "deadline", "received"))
                or row["boot"] != self.boot() or row["deadline"] != row["opened"] + self.window_seconds
                or not row["opened"] <= received < row["deadline"] or received > self.clock()
                or family not in row["family"].split(":")):
            return False
        try:
            evidence = self._probe_evidence(db, row, family, received) if policy == ECHO_REQUIRED else None
            expected = self._challenge(row, family, policy, evidence)
            proof = self._sign(row, "receipt", expected, received)
        except (AcceptanceError, sqlite3.Error):
            return False
        return hmac.compare_digest(row["receipt_proof"].encode(), proof.encode())

    def exchange(self, revision, family, challenge=None, cutover=None, *, echo=False, probe=None):
        policy = ECHO_REQUIRED if echo else DEDICATED
        with self.transaction() as db:
            row = self.row(db)
            now = float(self.clock())
            if (self.policy(row) != policy or row["revision"] != revision or family not in row["family"].split(":")
                    or row["phase"] != "remote" or row["received"] is not None or not self.window_valid(row, now)
                    or ((echo or challenge is not None) and cutover != row["cutover"])):
                raise AcceptanceError()
            response = {"revision": row["revision"], "cutover": row["cutover"], "deadline_unix": row["deadline"]}
            evidence = None
            if echo:
                if challenge is None:
                    if probe is None:
                        raise AcceptanceError()
                    probe()
                    now = float(self.clock())
                    if not self.window_valid(row, now):
                        raise AcceptanceError()
                    evidence = _json(self._evidence(row, family, now))
                    db.execute("INSERT OR REPLACE INTO echo_probes VALUES (?,?)", (family, evidence))
                else:
                    evidence = self._probe_evidence(db, row, family, now)
            expected = self._challenge(row, family, policy, evidence)
            if challenge is None and (cutover is None or echo):
                return {**response, "challenge": expected}
            if (not isinstance(challenge, str) or not re.fullmatch(r"[a-f0-9]{64}", challenge)
                    or not hmac.compare_digest(challenge, expected)):
                raise AcceptanceError()
            received = float(self.clock())
            if received < now or not self.window_valid(row, received):
                raise AcceptanceError()
            proof = self._sign(row, "receipt", expected, received)
            db.execute("""UPDATE cutover SET received=?, received_family=?, received_path=?, receipt_proof=?
                          WHERE id=1""", (received, family, policy, proof))
            return {**response, "acknowledged": True}

    def decision(self):
        with self.transaction() as db:
            row = self.row(db)
            if self.receipt_valid(db, row, self.policy(row)):
                return "accepted"
            if row["deadline"] is not None and not self.window_valid(row, self.clock()):
                return "expired"
            return "waiting"

    def admissions_closed(self):
        try:
            self.path.lstat()
        except FileNotFoundError:
            return False
        with self.transaction() as db:
            return self.row(db)["phase"] not in {"prepared", "aborted", "accepted", "rolled_back"}
