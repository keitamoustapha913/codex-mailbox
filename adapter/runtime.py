"""Owner-local compatibility policy for a verified native App Server peer."""

from collections import OrderedDict
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from threading import Lock
import time

# Exact installed Linux releases exercised by the compatibility fixture suite.
VERIFIED = {
    "0.172.0": "ad83b94c093f0cdd8176a6bc8005a461bdf23a759863e157d40f562b8a9d664d",
    "0.173.0": "fd23df981d9e8453e0ce40dd40017ea0d171bc46d78e47dde3ce793ee31d9d63",
    "0.174.0": "3ad531ae35b6619a9a6545d8d337aefb6efe9a63c7595da813a2c1e837944c1f",
}
CONTRACT = "mailbox-app-server-v1"
MAX_EXECUTABLE = 512 * 1024 * 1024
MAX_EVIDENCE = 16 * 1024 * 1024


class QualificationRequired(ConnectionError):
    """The runtime is identity-verified but has no matching compatibility approval."""


class RuntimeIdentityChanged(ConnectionError):
    """A pinned runtime or socket identity is no longer present."""


class IncompatibleProtocol(ConnectionError):
    """The peer did not meet a required observed protocol invariant."""


def file_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def process_identity(pid):
    try:
        proc = Path("/proc") / str(pid)
        if pid <= 0 or proc.stat().st_uid != os.getuid():
            raise ValueError()
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        if fields[0] in {"Z", "X"}:
            raise ValueError()
        info = (proc / "exe").stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
                or info.st_mode & 0o002):
            raise ValueError()
        return int(fields[19]), file_identity(info)
    except (OSError, ValueError, IndexError):
        raise RuntimeIdentityChanged("The App Server process identity could not be verified.") from None


def _digest(stream, maximum, deadline):
    digest = sha256()
    remaining = maximum
    while remaining >= 0:
        if time.monotonic() >= deadline:
            break
        chunk = stream.read(min(1024 * 1024, remaining + 1))
        if time.monotonic() >= deadline:
            break
        if not chunk:
            return digest.hexdigest()
        digest.update(chunk)
        remaining -= len(chunk)
    raise RuntimeIdentityChanged("The compatibility fingerprint exceeded the local read budget.")


class RuntimePolicy:
    def __init__(self, directory):
        self.path = Path(directory) / "runtime-qualification.json"
        self._fingerprints = OrderedDict()
        self._lock = Lock()

    def fingerprint(self, pid, identity):
        key = pid, identity
        with self._lock:
            if process_identity(pid) != identity:
                raise RuntimeIdentityChanged("The App Server executable changed during qualification.")
            if key not in self._fingerprints:
                try:
                    with (Path("/proc") / str(pid) / "exe").open("rb") as stream:
                        before = file_identity(os.fstat(stream.fileno()))
                        if before != identity[1]:
                            raise RuntimeIdentityChanged("The App Server executable changed during qualification.")
                        if before[2] > MAX_EXECUTABLE:
                            raise RuntimeIdentityChanged("The App Server executable exceeds the fingerprint size budget.")
                        digest = _digest(stream, MAX_EXECUTABLE, time.monotonic() + 4)
                        if before != file_identity(os.fstat(stream.fileno())) or process_identity(pid) != identity:
                            raise RuntimeIdentityChanged("The App Server executable changed during qualification.")
                except OSError as error:
                    if isinstance(error, RuntimeIdentityChanged):
                        raise
                    raise RuntimeIdentityChanged("The App Server executable could not be fingerprinted.") from None
                if len(self._fingerprints) == 4:
                    self._fingerprints.popitem(last=False)
                self._fingerprints[key] = digest
            return self._fingerprints[key]

    def _private_directory(self):
        info = self.path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("The qualification directory is not owner-private.")

    def record(self):
        try:
            self._private_directory()
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 2048):
                    return None
                data = json.loads(stream.read(2049).decode())
                if file_identity(info) != file_identity(os.fstat(stream.fileno())):
                    return None
            if (not isinstance(data, dict) or set(data) != {"contract", "version", "sha256", "schema", "behavior"}
                    or data["contract"] != CONTRACT
                    or not isinstance(data["version"], str)
                    or not re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", data["version"])
                    or any(not isinstance(data[k], str) or not re.fullmatch(r"[a-f0-9]{64}", data[k])
                           for k in ("sha256", "schema", "behavior"))):
                return None
            return data
        except (OSError, ValueError, RecursionError):
            return None

    def approved(self, version, digest):
        if VERIFIED.get(version) == digest and digest:
            return True
        record = self.record()
        return bool(record and (record["version"], record["sha256"]) == (version, digest))

    def store(self, version, fingerprint, schema, behavior, *, recheck=None):
        """Record an explicit owner's offline qualification, not an automatic test result."""
        from mailbox_manager import write_atomic

        self._private_directory()
        evidence = {}
        for label, path in (("schema", schema), ("behavior", behavior)):
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_EVIDENCE:
                    raise ValueError("Invalid local qualification evidence file.")
                evidence[label] = _digest(stream, MAX_EVIDENCE, time.monotonic() + 2)
                if file_identity(info) != file_identity(os.fstat(stream.fileno())):
                    raise ValueError("The qualification evidence changed during review.")
        if recheck is not None:
            recheck()
        data = {"contract": CONTRACT, "version": version, "sha256": fingerprint, **evidence}
        write_atomic(self.path, json.dumps(data, sort_keys=True) + "\n", 0o600)
        return data


def check_probe(method, params, response=None):
    """The unqualified connection has no generic history or write surface."""
    keys = {
        "thread/read": {"threadId"},
        "thread/queue/list": {"threadId", "limit"},
        "thread/turns/list": {"threadId", "limit", "itemsView"},
    }.get(method)
    if (keys is None or not isinstance(params, dict) or set(params) != keys
            or not _identifier(params.get("threadId"))
            or ("limit" in keys and (type(params["limit"]) is not int or params["limit"] != 1))
            or ("itemsView" in keys and params["itemsView"] != "notLoaded")):
        raise QualificationRequired("Only bounded read-only compatibility probes are available.")
    if response is None:
        return
    if method == "thread/read":
        thread = response.get("thread")
        state = thread.get("status") if isinstance(thread, dict) else None
        if (not isinstance(state, dict) or thread.get("id") != params["threadId"]
                or not isinstance(thread.get("cwd"), str)
                or state.get("type") not in ("idle", "active", "notLoaded", "systemError")):
            raise IncompatibleProtocol("The App Server thread response violates the read-only contract.")
        return {"thread": {"id": thread["id"], "cwd": thread["cwd"], "status": {"type": state["type"]}}}
    data, cursor = response.get("data"), response.get("nextCursor")
    if (not isinstance(data, list) or len(data) > 1 or "nextCursor" not in response
            or (cursor is not None and (not isinstance(cursor, str) or not 0 < len(cursor) <= 4096 or not data))):
        raise IncompatibleProtocol("The App Server page violates the read-only contract.")
    fields = ("id", "status") if method == "thread/turns/list" else ("id", "clientUserMessageId")
    for item in data:
        if not isinstance(item, dict) or not all(_identifier(item.get(key)) for key in fields):
            raise IncompatibleProtocol("The App Server page is missing required identifiers.")
        if method == "thread/turns/list" and item["status"] not in ("inProgress", "completed", "interrupted", "failed"):
            raise IncompatibleProtocol("The App Server turn status is outside the read-only contract.")
    return {"data": [{key: item[key] for key in fields} for item in data], "nextCursor": cursor}


def _identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value) is not None
