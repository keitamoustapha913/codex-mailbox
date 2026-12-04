"""One fixed Bubblewrap command for a separately authorized native diagnostic."""

from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time

import websockets

from adapter.runtime import MAX_EXECUTABLE, file_identity


@contextmanager
def sealed_binary(source, fingerprint, *, expected_identity=None):
    """Copy one inspected inode, check the exact bytes, and seal the executable."""
    create = ctypes.CDLL(None, use_errno=True).memfd_create
    create.argtypes = (ctypes.c_char_p, ctypes.c_uint)
    create.restype = ctypes.c_int
    fd = create(b"mailbox-qualification", 3)  # Linux MFD_CLOEXEC | MFD_ALLOW_SEALING
    if fd < 0:
        raise OSError(ctypes.get_errno(), "sealed executable unavailable")
    try:
        with open(source, "rb") as binary:
            before = os.fstat(binary.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid not in (0, os.getuid())
                    or before.st_mode & 0o022 or not 0 < before.st_size <= MAX_EXECUTABLE
                    or (expected_identity is not None and file_identity(before) != expected_identity)):
                raise ValueError("untrusted executable")
            digest = hashlib.sha256()
            deadline = time.monotonic() + 6
            count = 0
            while chunk := binary.read(1024 * 1024):
                count += len(chunk)
                if count > before.st_size or time.monotonic() > deadline:
                    raise ValueError("executable copy exceeded budget")
                digest.update(chunk)
                if os.write(fd, chunk) != len(chunk):
                    raise OSError("short executable copy")
            if (count != before.st_size or digest.hexdigest() != fingerprint
                    or file_identity(os.fstat(binary.fileno())) != file_identity(before)):
                raise ValueError("executable identity changed")
        os.fchmod(fd, 0o500)
        # Linux F_ADD_SEALS and F_SEAL_{SEAL,SHRINK,GROW,WRITE}.
        fcntl.fcntl(fd, 1033, 0x0F)
        os.lseek(fd, 0, os.SEEK_SET)
        yield fd
    finally:
        os.close(fd)


def run_fixture(fd, version, fingerprint):
    """No production directory, environment, socket or callback is mapped."""
    fixture = Path(__file__).with_name("qualification_fixture.py").resolve()
    responder = fixture.with_name("qualification_responder.py")
    dependencies = Path(websockets.__file__).resolve().parent
    namespaces = {key: os.readlink(f"/proc/self/ns/{key}") for key in ("mnt", "pid", "net", "user", "ipc")}
    command = [
        "/usr/bin/unshare", "--user", "--map-root-user", "--net", "/bin/sh", "-ec",
        '/usr/sbin/ip link set lo up; exec "$@"', "qualification-network",
        "/usr/bin/bwrap", "--unshare-user", "--unshare-ipc", "--unshare-pid",
        "--unshare-uts", "--cap-drop", "ALL", "--new-session", "--die-with-parent", "--clearenv",
        "--ro-bind", "/usr/bin/python3.10", "/usr/bin/python3.10",
        "--ro-bind", "/usr/lib/python3.10", "/usr/lib/python3.10",
        "--ro-bind", "/usr/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
        "--symlink", "usr/lib", "/lib", "--symlink", "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "/lib64/ld-linux-x86-64.so.2",
        "--perms", "0500", "--ro-bind-data", str(fd), "/probe/codex",
        "--ro-bind", str(fixture), "/probe/fixture.py",
        "--ro-bind", str(responder), "/probe/qualification_responder.py",
        "--ro-bind", str(dependencies), "/probe/dependencies/websockets",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/work", "--tmpfs", "/tmp",
        "--setenv", "HOME", "/work/home", "--setenv", "CODEX_HOME", "/work/home",
        "--setenv", "TMPDIR", "/tmp", "--setenv", "PATH", "/usr/bin",
        "--chdir", "/work", "/usr/bin/python3.10", "-I", "-B", "/probe/fixture.py",
        version, json.dumps(namespaces), fingerprint,
    ]
    # The transient unit limits this file with LimitFSIZE. The parent
    # accepts at most one small, fixed-schema result from the harness.
    with tempfile.TemporaryFile() as output:
        reply = subprocess.run(command, env={}, pass_fds=(fd,), stdin=subprocess.DEVNULL,
                               stdout=output, stderr=subprocess.DEVNULL, timeout=38, check=False)
        output.seek(0)
        data = output.read(4097)
    if reply.returncode != 0 or len(data) > 4096:
        raise ValueError("sandbox or native fixture did not pass")
    return json.loads(data)
