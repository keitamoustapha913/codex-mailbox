"""Verify assistant provenance in the saved Codex 0.172.0 rollout."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat


MAX_ROLLOUT_BYTES = 128 * 1024 * 1024
MAX_LINE_BYTES = 8 * 1024 * 1024


class EvidenceError(ValueError):
    """The available saved records do not safely identify a final report."""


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


def saved_final(path, thread_id, turn, candidates, *, codex_home=None):
    """Require one typed assistant completion and match it to the App Server by ID."""
    if turn.get("status") != "completed" or not isinstance(turn.get("completedAt"), int):
        raise EvidenceError("The exact turn has no saved completion.")
    if not isinstance(path, (str, Path)):
        raise EvidenceError("The App Server did not supply a saved rollout.")
    home = Path(codex_home or os.environ.get("CODEX_HOME") or Path.home() / ".codex").resolve()
    source = Path(path)
    try:
        if not source.is_absolute() or source.resolve() != source or not any(
            source.is_relative_to(home / name) for name in ("sessions", "archived_sessions")
        ):
            raise EvidenceError("The saved rollout path is outside private Codex history.")
        with _open_rollout(source) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise EvidenceError("The saved rollout must be a regular file owned by the current user.")
            if info.st_mode & 0o022:
                raise EvidenceError("The saved rollout is group- or other-writable.")
            if info.st_nlink != 1:
                raise EvidenceError("The saved rollout must have exactly one link.")
            if info.st_size > MAX_ROLLOUT_BYTES:
                raise EvidenceError("The saved rollout exceeds the evidence scan limit.")
            final_id, text = _completed_message(stream, thread_id, turn)
            after = os.fstat(stream.fileno())
            # A renamed or replaced path may leave the original open inode unchanged.
            with _open_rollout(source) as current:
                current_info = os.fstat(current.fileno())
            if _identity(info) != _identity(after) or _identity(info) != _identity(current_info):
                raise EvidenceError("The saved rollout changed during verification.")
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, KeyError, AttributeError):
        raise EvidenceError("The saved Codex evidence is unavailable or malformed.") from None
    matching = [item for item in candidates if item.get("id") == final_id]
    if len(matching) != 1 or (
        matching[0].get("type"), matching[0].get("phase"), matching[0].get("text")
    ) != ("agentMessage", "final_answer", text):
        raise EvidenceError("The saved assistant ID and text do not match one protocol item.")
    return matching[0]


def _completed_message(stream, thread_id, turn):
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
            raise EvidenceError("The saved rollout does not belong to this thread.")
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
                    raise EvidenceError("The saved completion does not match the protocol turn.")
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
        raise EvidenceError("The exact turn has no unique assistant message matching its completion.")
    return assistant[0]
