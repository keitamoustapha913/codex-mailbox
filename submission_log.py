"""Private, bounded acknowledgement diagnostics for the authenticated submit tool."""

import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from uuid import uuid4

from mailbox_store import ID_PATTERN, MailboxError, require_request_id, timestamp


LOG_NAME = "submissions.jsonl"
MAX_LOG_BYTES = 256 * 1024
PHASES = frozenset({
    "observed", "validation_rejected", "idempotency_conflict", "store_error",
    "committed", "duplicate", "response_prepared", "response_preparation_failed",
})


def append_record(directory: Path, line: bytes) -> None:
    """Append one record or drop it if the local diagnostic target is unavailable."""
    if len(line) > MAX_LOG_BYTES:
        return
    root = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(root)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            return
        fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for _ in range(2):
            fd = os.open(LOG_NAME, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600, dir_fd=root)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    return
                if info.st_size + len(line) <= MAX_LOG_BYTES:
                    os.write(fd, line)
                    return
            finally:
                os.close(fd)
            if info.st_size <= MAX_LOG_BYTES:
                os.replace(LOG_NAME, LOG_NAME + ".1", src_dir_fd=root, dst_dir_fd=root)
            else:
                # A pre-existing oversize file is outside the writer's retention contract.
                return
    finally:
        os.close(root)


class SubmissionTrace:
    def __init__(self, directory: Path, session_id, request_id):
        self.directory = directory
        self.fields = {"correlation_id": uuid4().hex}
        if isinstance(session_id, str) and ID_PATTERN.fullmatch(session_id):
            self.fields["session_id"] = session_id
        if request_id is not None:
            try:
                raw = require_request_id(request_id)
            except MailboxError:
                return
            self.fields["request_id_sha256"] = sha256(raw).hexdigest()

    def record(self, phase: str, task_id=None) -> None:
        if phase not in PHASES:
            return
        try:
            row = {**self.fields, "timestamp": timestamp(), "phase": phase}
            if isinstance(task_id, str) and ID_PATTERN.fullmatch(task_id):
                row["task_id"] = task_id
            line = (json.dumps(row, separators=(",", ":")) + "\n").encode("ascii")
            append_record(self.directory, line)
        except Exception:
            # Diagnostics must not change a successful commit or its acknowledgement.
            return
