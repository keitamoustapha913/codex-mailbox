"""Private, identity-checked lifecycle management for mailbox child processes."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
import errno
import fcntl
import json
import os
import platform
from pathlib import Path
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Iterator, Sequence


_NAME = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")
_ACTIONS = {"started", "stopped", "failed", "stop_refused", "stale"}
_LOG_RECORD = re.compile(r"^([0-9]{1,20}) ([a-zA-Z0-9_-]{1,48}) (started|stopped|failed|stop_refused|stale)$")
_OWNER_PREFIX = "CODEX_MAILBOX_OWNER_"
_OWNER_UID = os.geteuid()
_LINUX_SYSCALLS = {"x86_64": (434, 424), "aarch64": (434, 424)}
_LIBC = ctypes.CDLL(None, use_errno=True)


class ProcessRegistry:
    """Track only children launched by this registry in a private run directory.

    Call lifecycle operations inside ``locked()`` when coordinating multiple
    calls. ``create=False`` is strictly read-only and never repairs permissions.
    """

    def __init__(self, directory: str | os.PathLike[str], *, create: bool = True):
        self.directory = Path(directory)
        self.create = create
        if create:
            made = False
            try:
                self.directory.lstat()
            except FileNotFoundError:
                try:
                    self.directory.mkdir(mode=0o700, parents=True)
                    made = True
                except FileExistsError:
                    pass
            if made:
                os.chmod(self.directory, 0o700)
            self._check_directory()
        elif self._exists_no_follow(self.directory):
            self._check_directory()
        self._state_path = self.directory / "processes.json"
        self._log_path = self.directory / "events.log"
        self._lock_path = self.directory / "registry.lock"

    @contextmanager
    def locked(self, *, blocking: bool = True) -> Iterator[None]:
        self._ensure_writable()
        fd = self._open_private(self._lock_path, os.O_RDWR, create=True)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def spawn(self, name: str, argv: Sequence[str], cwd: str | os.PathLike[str]) -> None:
        self._ensure_writable()
        name = self._validate_name(name)
        if not argv or any(not isinstance(arg, str) for arg in argv):
            raise ValueError("argv must contain strings")
        state = self._read_state()
        prior = state.get(name)
        if prior and prior.get("status") in {"running", "stopping"}:
            if self._matches_process(prior):
                raise RuntimeError("tracked process is already running")
            prior["status"] = "stale"
            self._write_state(state)
            self.event(name, "stale")

        owner_key = _OWNER_PREFIX + secrets.token_hex(16).upper()
        owner_value = secrets.token_hex(32)
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(_OWNER_PREFIX) and key not in {"OPENAI_API_KEY", "CODEX_API_KEY"}
        }
        env[owner_key] = owner_value
        read_fd, write_fd = os.pipe()
        exec_read_fd, exec_write_fd = os.pipe()
        child: subprocess.Popen[bytes] | None = None
        identity: tuple[str, int] | None = None
        try:
            gate = (
                "import os,sys\n"
                "fd=int(sys.argv[1]); error_fd=int(sys.argv[2]); command=sys.argv[3:]\n"
                "ready=os.read(fd,1); os.close(fd); os.set_inheritable(error_fd,False)\n"
                "if ready != b'1':\n    sys.exit(125)\n"
                "os.write(error_fd,b'G')\n"
                "try:\n    os.execvpe(command[0],command,os.environ)\n"
                "except OSError as error:\n"
                "    os.write(error_fd,b'E'+str(error.errno or 0).encode('ascii'))\n"
                "    sys.exit(126)\n"
            )
            child = subprocess.Popen(
                [sys.executable, "-c", gate, str(read_fd), str(exec_write_fd), *argv],
                cwd=os.fspath(cwd),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
                close_fds=True,
                pass_fds=(read_fd, exec_write_fd),
                start_new_session=True,
            )
            os.close(read_fd)
            read_fd = -1
            os.close(exec_write_fd)
            exec_write_fd = -1
            for _ in range(100):
                identity = self._read_identity(child.pid, owner_key, owner_value)
                if identity:
                    break
                if child.poll() is not None:
                    break
                time.sleep(0.01)
            if not identity:
                raise RuntimeError("child identity could not be verified")

            now = time.time()
            record = {
                "status": "running",
                "pid": child.pid,
                "boot_id": identity[0],
                "starttime": identity[1],
                "owner_key": owner_key,
                "owner_value": owner_value,
                "created_at": now,
                "updated_at": now,
            }
            state[name] = record
            self._write_state(state)
            if os.write(write_fd, b"1") != 1:
                raise OSError("child startup gate failed")
            os.close(write_fd)
            write_fd = -1
            exec_status = bytearray()
            while len(exec_status) < 32:
                chunk = os.read(exec_read_fd, 32 - len(exec_status))
                if not chunk:
                    break
                exec_status.extend(chunk)
            os.close(exec_read_fd)
            exec_read_fd = -1
            if exec_status != b"G":
                error_number = errno.EIO
                if exec_status.startswith(b"GE"):
                    try:
                        error_number = int(exec_status[2:].decode("ascii"))
                    except ValueError:
                        pass
                raise OSError(error_number, "child exec failed")
            # The registry tracks this child by PID identity and pidfd, not Popen state.
            child.returncode = 0
        except BaseException:
            for fd in (read_fd, write_fd, exec_read_fd, exec_write_fd):
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            if child is not None:
                self._rollback_child(child, identity, owner_key, owner_value)
            try:
                failed_state = self._read_state()
                failed_state[name] = {"status": "failed", "updated_at": time.time()}
                self._write_state(failed_state)
                self.event(name, "failed")
            except BaseException:
                pass
            raise
        self.event(name, "started")

    def owned(self, name: str) -> bool:
        name = self._validate_name(name)
        record = self._read_state().get(name)
        return bool(record and record.get("status") in {"running", "stopping"} and self._matches_process(record))

    def stop(self, name: str) -> bool:
        name = self._validate_name(name)
        state = self._read_state()
        record = state.get(name)
        if not record or record.get("status") not in {"running", "stopping"}:
            return False
        try:
            pid = int(record["pid"])
            pidfd = self._pidfd_open(pid)
        except (OSError, TypeError, ValueError, KeyError):
            self.event(name, "stop_refused")
            return False
        try:
            if not self._matches_process(record):
                self.event(name, "stop_refused")
                return False
            # pidfd pins the process while /proc verifies marker, boot ID, and start time.
            self._pidfd_send_signal(pidfd, signal.SIGTERM)
            poller = select.poll()
            poller.register(pidfd, select.POLLIN)
            exited = bool(poller.poll(2000))
        except (OSError, ProcessLookupError):
            self.event(name, "stop_refused")
            return False
        finally:
            os.close(pidfd)

        state = self._read_state()
        current = state.get(name)
        if current and self._same_record(current, record):
            current["status"] = "stopped" if exited else "stopping"
            current["updated_at"] = time.time()
            self._write_state(state)
        if exited:
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass
            self.event(name, "stopped")
            return True
        self.event(name, "stop_refused")
        return False

    def event(self, name: str, action: str) -> None:
        self._ensure_writable()
        name = self._validate_name(name)
        if action not in _ACTIONS:
            raise ValueError("unsupported operational event")
        fd = self._open_private(self._log_path, os.O_APPEND | os.O_WRONLY, create=True)
        try:
            line = f"{time.time_ns()} {name} {action}\n".encode("ascii")
            if os.write(fd, line) != len(line):
                raise OSError("short lifecycle log write")
        finally:
            os.close(fd)

    def logs(self, lines: int) -> list[str]:
        if not isinstance(lines, int) or lines < 0:
            raise ValueError("lines must be a nonnegative integer")
        try:
            fd = self._open_private(self._log_path, os.O_RDONLY, create=False)
        except FileNotFoundError:
            return []
        try:
            with os.fdopen(fd, "r", encoding="ascii") as stream:
                safe_entries = []
                for raw in stream:
                    match = _LOG_RECORD.fullmatch(raw.rstrip("\n"))
                    if match and _NAME.fullmatch(match.group(2)) and match.group(3) in _ACTIONS:
                        safe_entries.append(f"{match.group(1)} {match.group(2)} {match.group(3)}")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        return safe_entries[-lines:] if lines else []

    def metadata(self, name: str) -> dict[str, object] | None:
        name = self._validate_name(name)
        record = self._read_state().get(name)
        if record is None:
            return None
        result = {key: record[key] for key in ("status", "pid", "boot_id", "starttime", "created_at", "updated_at") if key in record}
        if record.get("status") in {"running", "stopping"} and not self._matches_process(record):
            result["status"] = "stale"
            try:
                os.waitpid(int(record.get("pid", -1)), os.WNOHANG)
            except (ChildProcessError, OSError, TypeError, ValueError):
                pass
        return result

    def _validate_name(self, name: str) -> str:
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            raise ValueError("invalid process name")
        return name

    def _read_state(self) -> dict[str, dict[str, object]]:
        try:
            fd = self._open_private(self._state_path, os.O_RDONLY, create=False)
        except FileNotFoundError:
            return {}
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as stream:
                state = json.load(stream)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        if not isinstance(state, dict) or any(not isinstance(value, dict) for value in state.values()):
            raise RuntimeError("process registry state is invalid")
        return state

    def _write_state(self, state: dict[str, dict[str, object]]) -> None:
        self._ensure_writable()
        self._check_directory()
        fd, temporary = tempfile.mkstemp(prefix=".processes-", dir=self.directory)
        try:
            os.fchmod(fd, 0o600)
            self._check_private_fd(fd, Path(temporary).name)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(state, stream, sort_keys=True, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self._state_path)
            directory_fd = os.open(self.directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            try:
                self._check_private_fd(directory_fd, self.directory.name, directory=True)
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise

    def _read_identity(self, pid: int, owner_key: str, owner_value: str) -> tuple[str, int] | None:
        try:
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
            stat_line = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
            remainder = stat_line[stat_line.rfind(")") + 2:].split()
            starttime = int(remainder[19])
            environ = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
            marker = f"{owner_key}={owner_value}".encode("ascii")
            if marker not in environ:
                return None
            return boot_id, starttime
        except (OSError, ValueError, IndexError):
            return None

    def _matches_process(self, record: dict[str, object]) -> bool:
        try:
            pid = int(record["pid"])
            identity = self._read_identity(pid, str(record["owner_key"]), str(record["owner_value"]))
            return identity == (str(record["boot_id"]), int(record["starttime"]))
        except (KeyError, TypeError, ValueError):
            return False

    @staticmethod
    def _syscall(number: int, *arguments: object) -> int:
        result = _LIBC.syscall(ctypes.c_long(number), *arguments)
        if result == -1:
            error_number = ctypes.get_errno()
            raise OSError(error_number, os.strerror(error_number))
        return int(result)

    @classmethod
    def _pidfd_open(cls, pid: int) -> int:
        python_pidfd_open = getattr(os, "pidfd_open", None)
        if python_pidfd_open is not None:
            return python_pidfd_open(pid, 0)
        syscalls = _LINUX_SYSCALLS.get(platform.machine().lower()) if sys.platform == "linux" else None
        if syscalls is None:
            raise OSError(errno.ENOSYS, "pidfd_open is unavailable on this platform")
        return cls._syscall(syscalls[0], ctypes.c_int(pid), ctypes.c_uint(0))

    @classmethod
    def _pidfd_send_signal(cls, pidfd: int, signum: int) -> None:
        python_pidfd_signal = getattr(signal, "pidfd_send_signal", None)
        if python_pidfd_signal is not None:
            python_pidfd_signal(pidfd, signum, None, 0)
            return
        syscalls = _LINUX_SYSCALLS.get(platform.machine().lower()) if sys.platform == "linux" else None
        if syscalls is None:
            raise OSError(errno.ENOSYS, "pidfd_send_signal is unavailable on this platform")
        cls._syscall(
            syscalls[1],
            ctypes.c_int(pidfd),
            ctypes.c_int(signum),
            ctypes.c_void_p(),
            ctypes.c_uint(0),
        )

    def _rollback_child(
        self,
        child: subprocess.Popen[bytes],
        identity: tuple[str, int] | None,
        owner_key: str,
        owner_value: str,
    ) -> None:
        try:
            child.wait(timeout=1)
            return
        except subprocess.TimeoutExpired:
            pass
        if identity and self._signal_verified(child.pid, identity, owner_key, owner_value):
            try:
                child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        self._children.pop(child.pid, None)

    def _signal_verified(
        self,
        pid: int,
        identity: tuple[str, int],
        owner_key: str,
        owner_value: str,
    ) -> bool:
        try:
            pidfd = self._pidfd_open(pid)
        except OSError:
            return False
        try:
            current = self._read_identity(pid, owner_key, owner_value)
            if current != identity:
                return False
            self._pidfd_send_signal(pidfd, signal.SIGTERM)
            return True
        except OSError:
            return False
        finally:
            os.close(pidfd)

    @staticmethod
    def _same_record(left: dict[str, object], right: dict[str, object]) -> bool:
        return left.get("pid") == right.get("pid") and left.get("starttime") == right.get("starttime") and left.get("owner_value") == right.get("owner_value")

    def _ensure_writable(self) -> None:
        if not self.create:
            raise PermissionError("read-only process registry")
        self._check_directory()

    def _check_directory(self) -> None:
        self._check_private_path(self.directory, directory=True)

    @staticmethod
    def _exists_no_follow(path: Path) -> bool:
        try:
            path.lstat()
            return True
        except FileNotFoundError:
            return False

    @staticmethod
    def _check_private_path(path: Path, *, directory: bool = False) -> None:
        info = path.lstat()
        ProcessRegistry._check_private_stat(info, path.name, directory=directory)

    @staticmethod
    def _check_private_fd(fd: int, label: str, *, directory: bool = False) -> None:
        info = os.fstat(fd)
        ProcessRegistry._check_private_stat(info, label, directory=directory)

    @staticmethod
    def _check_private_stat(info: os.stat_result, label: str, *, directory: bool = False) -> None:
        expected_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        expected_mode = 0o700 if directory else 0o600
        if not expected_type or info.st_uid != _OWNER_UID or stat.S_IMODE(info.st_mode) != expected_mode:
            raise PermissionError(f"unsafe type, owner, or permissions on {label}")

    def _open_private(self, path: Path, flags: int, *, create: bool) -> int:
        self._check_directory()
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        if create:
            try:
                fd = os.open(path, flags | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
            except FileExistsError:
                fd = os.open(path, flags | nofollow)
            else:
                os.fchmod(fd, 0o600)
        else:
            fd = os.open(path, flags | nofollow)
        try:
            self._check_private_fd(fd, path.name)
        except BaseException:
            os.close(fd)
            raise
        return fd
