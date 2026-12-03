"""Private, one-cutover acceptance state shared by the guard and Tools server."""

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time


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
                allow_echo INTEGER NOT NULL DEFAULT 0
            )""")
            db.execute("""INSERT INTO cutover (id, revision, cutover, family, phase, allow_echo)
                          VALUES (1, ?, ?, ?, 'prepared', ?)""",
                       (revision, cutover, ":".join(sorted(families)), int(allow_echo is True)))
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
        return (row["boot"] == self.boot() and row["opened"] <= now < row["deadline"]
                and 0 <= self.elapsed() - row["elapsed"] < self.window_seconds)

    def set_wait_deadline(self, revision, deadline):
        with self.transaction() as db:
            row = self.row(db)
            if row["revision"] != revision:
                raise AcceptanceError()
            if row["wait_deadline"] is None and row["phase"] == "prepared":
                db.execute("UPDATE cutover SET wait_deadline=? WHERE id=1", (deadline,))
            elif row["wait_deadline"] != deadline:
                raise AcceptanceError()

    def begin(self, revision):
        with self.transaction() as db:
            row = self.row(db)
            now = self.clock()
            if (row["revision"] != revision or row["phase"] != "local_checks"
                    or row["phase_deadline"] is None or now >= row["phase_deadline"]):
                raise AcceptanceError()
            db.execute("""UPDATE cutover SET phase='remote', challenge=?, opened=?, deadline=?, boot=?, elapsed=? WHERE id=1""",
                       (secrets.token_hex(32), now, now + self.window_seconds, self.boot(), self.elapsed()))

    def exchange(self, revision, family, challenge=None, cutover=None, *, echo=False):
        with self.transaction() as db:
            row = self.row(db)
            now = self.clock()
            if (row["revision"] != revision or family not in row["family"].split(":") or row["phase"] != "remote"
                    or row["received"] is not None or not self.window_valid(row, now)):
                raise AcceptanceError()
            response = {"revision": row["revision"], "cutover": row["cutover"], "deadline_unix": row["deadline"]}
            if echo and ("allow_echo" not in row.keys() or not row["allow_echo"] or cutover != row["cutover"]):
                raise AcceptanceError()
            # Separate the echo proof from ordinary discovery so echo ACK
            # can only use a challenge delivered after the fixed tool probes.
            context = ("echo-v1:" if echo else "") + family
            expected = hmac.new(bytes.fromhex(row["challenge"]), context.encode("ascii"), hashlib.sha256).hexdigest()
            if challenge is None and (cutover is None or echo):
                return {**response, "challenge": expected}
            if (cutover != row["cutover"] or not isinstance(challenge, str)
                    or not re.fullmatch(r"[a-f0-9]{64}", challenge)
                    or not hmac.compare_digest(challenge, expected)):
                raise AcceptanceError()
            db.execute("UPDATE cutover SET received=?, received_family=?, challenge=NULL WHERE id=1", (now, family))
            return {**response, "acknowledged": True}

    def decision(self):
        with self.transaction() as db:
            row = self.row(db)
            if row["received"] is not None and row["opened"] <= row["received"] < row["deadline"]:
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
