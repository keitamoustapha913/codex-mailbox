"""Verify assistant provenance in the saved Codex 0.172.0 rollout."""

from contextlib import contextmanager
from enum import StrEnum
from hashlib import sha256
import json
import os
from pathlib import Path
import stat


MAX_ROLLOUT_BYTES = 128 * 1024 * 1024
MAX_LINE_BYTES = 8 * 1024 * 1024


class EvidenceReason(StrEnum):
    TRUST_REJECTED = "saved_rollout_trust_rejected"
    UNSTABLE = "saved_rollout_unstable"
    INVALID = "saved_history_invalid"
    COMPLETION_UNAVAILABLE = "saved_completion_unavailable"
    CORRELATION_MISMATCH = "saved_final_correlation_mismatch"
    MISSING_FINAL = "saved_final_missing_or_ambiguous"


class EvidenceError(ValueError):
    """The available saved records do not safely identify a final report."""

    def __init__(self, message, reason=EvidenceReason.INVALID):
        super().__init__(message)
        self.reason = reason


@contextmanager
def _open_rollout(path):
    """Walk the absolute path by descriptor, refusing symlinks at every component."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.anchor, directory_flags)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, directory_flags, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            yield stream
    finally:
        os.close(directory)


def _identity(info):
    return (
        info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_nlink,
        info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _source_path(path, codex_home, turn):
    if turn.get("status") != "completed" or not isinstance(turn.get("completedAt"), int):
        raise EvidenceError(
            "The exact turn has no saved completion.",
            EvidenceReason.COMPLETION_UNAVAILABLE,
        )
    if not isinstance(path, (str, Path)):
        raise EvidenceError("The App Server did not supply a saved rollout.")
    home = Path(codex_home or os.environ.get("CODEX_HOME") or Path.home() / ".codex").resolve()
    source = Path(path)
    if not source.is_absolute() or source.resolve() != source or not any(
        source.is_relative_to(home / name) for name in ("sessions", "archived_sessions")
    ):
        raise EvidenceError(
            "The saved rollout path is outside private Codex history.",
            EvidenceReason.TRUST_REJECTED,
        )
    return source


def _match_item(candidates, final_id, text):
    matching = [item for item in candidates if item.get("id") == final_id]
    if len(matching) != 1 or (
        matching[0].get("type"), matching[0].get("phase"), matching[0].get("text")
    ) != ("agentMessage", "final_answer", text):
        raise EvidenceError(
            "The saved assistant ID and text do not match one protocol item.",
            EvidenceReason.CORRELATION_MISMATCH,
        )
    return matching[0]


class _Prefix:
    """Hash only the bytes visible when this attempt opened the source."""

    def __init__(self, stream, size):
        self.stream = stream
        self.left = size
        self.digest = sha256()

    def readline(self, limit):
        data = self.stream.readline(min(self.left, limit))
        self.left -= len(data)
        self.digest.update(data)
        return data


def _prefix_hash(stream, size):
    digest = sha256()
    remaining = size
    while remaining:
        data = stream.read(min(remaining, 1024 * 1024))
        if not data:
            raise EvidenceError(
                "The saved rollout was truncated during verification.",
                EvidenceReason.UNSTABLE,
            )
        digest.update(data)
        remaining -= len(data)
    return digest.digest()


def attested_final(path, thread_id, turn, candidates, *, codex_home=None):
    """Correlate a stable saved completion without claiming historical authorship."""
    try:
        source = _source_path(path, codex_home, turn)
        for _attempt in range(3):
            with _open_rollout(source) as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_nlink != 1 or info.st_size > MAX_ROLLOUT_BYTES):
                    raise EvidenceError("The saved rollout identity, owner or size is unsupported.")
                if info.st_mode & 0o002:
                    raise EvidenceError("The saved rollout is other-writable.")
                prefix = _Prefix(stream, info.st_size)
                transcript = sha256()
                failure = None
                try:
                    final_id, text = _completed_message(prefix, thread_id, turn, transcript=transcript)
                except EvidenceError as exc:
                    # Only an append completing a partial final line is retryable.
                    if str(exc) != "The saved rollout ends in a partial JSONL record.":
                        raise
                    failure = exc
                with _open_rollout(source) as current:
                    current_info = os.fstat(current.fileno())
                    if (_identity(info)[:6] != _identity(current_info)[:6]
                            or current_info.st_size < info.st_size):
                        raise EvidenceError("The saved rollout was replaced or truncated.")
                    if prefix.left or _prefix_hash(current, info.st_size) != prefix.digest.digest():
                        raise EvidenceError("The saved rollout prefix changed during verification.")
                    end = os.fstat(current.fileno())
                    with _open_rollout(source) as final_path:
                        last = os.fstat(final_path.fileno())
                if _identity(end) != _identity(last) or _identity(end) != _identity(os.fstat(stream.fileno())):
                    raise EvidenceError("The saved rollout changed while its capture was being checked.")
                if _identity(info) != _identity(end):
                    if end.st_size <= info.st_size:
                        raise EvidenceError("The saved rollout was rewritten during verification.")
                    continue
                if failure:
                    raise failure
                return _match_item(candidates, final_id, text), {
                    "trust": "owner_attestation_required",
                    "history_authenticity": "not_independently_authenticated",
                    "protocol_evidence": "may_share_saved_rollout_source",
                    "source_mode": format(stat.S_IMODE(info.st_mode), "04o"),
                    "source_identity": sha256(json.dumps(
                        [str(source), *_identity(info)[:6]], separators=(",", ":")
                    ).encode()).hexdigest(),
                    "turn_records_sha256": transcript.hexdigest(),
                }
        raise EvidenceError("The saved rollout did not settle within the capture limit.")
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, KeyError, AttributeError):
        raise EvidenceError("The saved Codex evidence is unavailable or malformed.") from None


def saved_final(path, thread_id, turn, candidates, *, codex_home=None):
    """Require one typed assistant completion and match it to the App Server by ID."""
    try:
        source = _source_path(path, codex_home, turn)
        with _open_rollout(source) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise EvidenceError(
                    "The saved rollout must be a regular file owned by the current user.",
                    EvidenceReason.TRUST_REJECTED,
                )
            if info.st_mode & 0o022:
                raise EvidenceError(
                    "The saved rollout is group- or other-writable.",
                    EvidenceReason.TRUST_REJECTED,
                )
            if info.st_nlink != 1:
                raise EvidenceError(
                    "The saved rollout must have exactly one link.",
                    EvidenceReason.TRUST_REJECTED,
                )
            if info.st_size > MAX_ROLLOUT_BYTES:
                raise EvidenceError("The saved rollout exceeds the evidence scan limit.")
            prefix = _Prefix(stream, info.st_size)
            final_id, text = _completed_message(prefix, thread_id, turn)
            after = os.fstat(stream.fileno())
            # A renamed or replaced path may leave the original open inode unchanged.
            with _open_rollout(source) as current:
                current_info = os.fstat(current.fileno())
                if (prefix.left or _identity(info) != _identity(after)
                        or _identity(info) != _identity(current_info)
                        or _prefix_hash(current, info.st_size) != prefix.digest.digest()
                        or _identity(info) != _identity(os.fstat(current.fileno()))):
                    raise EvidenceError(
                        "The saved rollout changed during verification.",
                        EvidenceReason.UNSTABLE,
                    )
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, KeyError, AttributeError):
        raise EvidenceError("The saved Codex evidence is unavailable or malformed.") from None
    return _match_item(candidates, final_id, text)


def _completed_message(stream, thread_id, turn, *, transcript=None):
    size = 0
    active = False
    started = False
    completion = None
    assistant = []
    while line := stream.readline(MAX_LINE_BYTES + 1):
        size += len(line)
        if len(line) > MAX_LINE_BYTES or size > MAX_ROLLOUT_BYTES:
            raise EvidenceError("The saved rollout exceeds the evidence scan limit.")
        if not line.endswith(b"\n"):
            raise EvidenceError("The saved rollout ends in a partial JSONL record.")
        row = json.loads(line)
        payload = row["payload"]
        kind = row["type"]
        event = payload.get("type")
        if size == len(line) and (kind != "session_meta" or payload.get("id") != thread_id):
            raise EvidenceError(
                "The saved rollout does not belong to this thread.",
                EvidenceReason.CORRELATION_MISMATCH,
            )
        if transcript is not None and (
            size == len(line) or active or (
                kind == "event_msg" and event == "task_started" and payload.get("turn_id") == turn["id"]
            )
        ):
            transcript.update(line)
        if kind == "event_msg" and event == "task_started":
            if active or (started and payload.get("turn_id") == turn["id"]):
                raise EvidenceError("The saved turn boundaries are ambiguous.")
            active = payload.get("turn_id") == turn["id"]
            started |= active
        elif kind == "event_msg" and payload.get("turn_id") == turn["id"]:
            if event == "turn_aborted":
                raise EvidenceError("The saved turn was aborted.")
            if event == "task_complete":
                if not active or payload.get("completed_at") != turn["completedAt"]:
                    raise EvidenceError(
                        "The saved completion does not match the protocol turn.",
                        EvidenceReason.CORRELATION_MISMATCH,
                    )
                completion = payload.get("last_agent_message")
                active = False
        elif active and kind == "response_item" and event == "message" and (
            payload.get("role"), payload.get("phase")
        ) == ("assistant", "final_answer"):
            content = payload.get("content")
            if payload.get("status") != "completed" or not isinstance(payload.get("id"), str) or not (
                isinstance(content, list) and content and all(
                    part.get("type") == "output_text" and isinstance(part.get("text"), str) for part in content
                )
            ):
                raise EvidenceError("The saved assistant item is incomplete or malformed.")
            assistant.append((payload["id"], "".join(part["text"] for part in content)))
    if len(assistant) != 1 or not completion or assistant[0][1] != completion:
        raise EvidenceError(
            "The exact turn has no unique assistant message matching its completion.",
            EvidenceReason.MISSING_FINAL,
        )
    return assistant[0]
