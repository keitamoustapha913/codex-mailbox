"""Read-only health and safe start prerequisites for the local mailbox stack."""

import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from typing import Callable

import httpx

from adapter.rpc_client import SUPPORTED_APP_SERVER_VERSIONS, SUPPORTED_VERSION, _validate_socket_path
from codex_adapter import default_socket
from mailbox_oauth import EVENT_SCOPE, SCOPE
from oauth_server import https_origin, get_tunnel_origin


class StackCheckError(RuntimeError):
    """A safe, actionable stack prerequisite error with no captured command output."""


class StackChecks:
    """Inspect the existing stack without creating state or revealing command output."""

    def __init__(self, root: Path, *, expected_origin: str | None = None,
                 socket_path: Path | None = None,
                 http_get: Callable = httpx.get,
                 http_post: Callable = httpx.post,
                 origin_reader: Callable = get_tunnel_origin,
                 command_runner: Callable = subprocess.run,
                 executable_finder: Callable = shutil.which):
        self.root = Path(root).resolve()
        self.expected_origin = expected_origin
        self.socket_path = Path(socket_path) if socket_path is not None else default_socket()
        self.http_get = http_get
        self.http_post = http_post
        self.origin_reader = origin_reader
        self.command_runner = command_runner
        self.executable_finder = executable_finder

    @property
    def expected_origin(self) -> str | None:
        return self._expected_origin

    @expected_origin.setter
    def expected_origin(self, value: str | None) -> None:
        self._expected_origin = https_origin(value) if value else None

    def current_origin(self) -> str | None:
        """Return the active mailbox tunnel origin, independent of the configured pin."""
        try:
            return https_origin(self.origin_reader())
        except (OSError, KeyError, TypeError, ValueError, httpx.HTTPError):
            return None

    def preflight(self) -> dict[str, str]:
        """Validate startup prerequisites and return current service health."""
        if sys.version_info[:2] != (3, 12):
            raise StackCheckError("Python 3.12 is required; launch the stack through its locked project environment.")
        missing = [name for name in ("uv", "ngrok", "codex") if self.executable_finder(name) is None]
        if missing:
            raise StackCheckError("Install the required executable(s): " + ", ".join(missing) + ".")
        lock_check = self._run_silently(["uv", "lock", "--check"], cwd=self.root)
        if lock_check is None or lock_check.returncode != 0:
            raise StackCheckError("Project dependencies are not locked; run `uv lock` in the project directory.")
        if not self._codex_version_supported():
            raise StackCheckError("The installed Codex CLI version is unsupported; install the project-pinned version.")
        if not self._chatgpt_login_available():
            raise StackCheckError("Codex is not logged in with a ChatGPT account; sign in locally before starting.")
        if self._probe_ngrok() != "ready":
            config_check = self._run_silently(["ngrok", "config", "check"])
            if config_check is None or config_check.returncode != 0:
                raise StackCheckError("ngrok is not configured; configure the existing pinned hostname and check its config.")
        unsafe_state = self._state_conflicts()
        if unsafe_state:
            raise StackCheckError("Private state has unsafe owner or permissions: " + ", ".join(unsafe_state) + ".")
        return {name: self.probe(name) for name in ("ngrok", "mailbox", "daemon", "adapter")}

    def probe(self, name: str) -> str:
        """Return ready, absent, or conflict without starting services or migrating databases."""
        probes = {
            "ngrok": self._probe_ngrok,
            "mailbox": self._probe_mailbox,
            "daemon": self._probe_daemon,
            "codex daemon": self._probe_daemon,
            "codex": self._probe_daemon,
            "adapter": self._probe_adapter,
        }
        try:
            probe = probes[name]
        except KeyError:
            raise ValueError(f"Unknown stack component: {name}") from None
        return probe()

    def start_command(self, name: str) -> list[str]:
        """Build a start command; this method never runs it."""
        if name == "ngrok":
            origin = self._known_origin()
            return [
                "ngrok", "http", "http://127.0.0.1:30333", f"--url={origin}",
                "--inspect=false", "--host-header=rewrite",
            ]
        if name == "mailbox":
            origin = self._known_origin()
            return [
                sys.executable, str(self.root / "server.py"), "serve", "--origin", origin,
                "--state-dir", str(self.root / ".mailbox_oauth"),
                "--mailbox-state-dir", str(self.root / ".mailbox_messages"),
            ]
        if name == "adapter":
            return [
                sys.executable, str(self.root / "codex_adapter.py"),
                "--mailbox-state-dir", str(self.root / ".mailbox_messages"), "start",
            ]
        raise ValueError(f"Component cannot be started with a command: {name}")

    def start_daemon(self) -> None:
        """Start Codex's managed daemon only after checking the CLI version and login."""
        status = self._probe_daemon()
        if status in {"ready", "qualification_pending"}:
            return None
        if status == "conflict":
            raise StackCheckError("The Codex daemon socket conflicts with the supported local setup.")
        if not self._codex_version_supported(clean_auth_env=True):
            raise StackCheckError("The installed Codex version is unsupported.")
        if not self._chatgpt_login_available(clean_auth_env=True):
            raise StackCheckError("Codex ChatGPT login is unavailable; sign in locally before starting the daemon.")
        started = self._run_silently(
            ["codex", "app-server", "daemon", "start"], clean_auth_env=True
        )
        if started is None or started.returncode != 0:
            raise StackCheckError("Codex daemon could not be started.")
        return None

    def _known_origin(self) -> str:
        origin = self.expected_origin or self.current_origin()
        if origin is None:
            raise StackCheckError(
                "No known ngrok hostname is available; configure expected_origin or start the existing pinned tunnel."
            ) from None
        return origin

    def _probe_ngrok(self) -> str:
        try:
            origin = https_origin(self.origin_reader())
        except httpx.HTTPError:
            return "absent"
        except OSError:
            return "absent"
        except (KeyError, TypeError, ValueError):
            # The local API responded but did not describe one usable mailbox tunnel.
            return "conflict"
        if self.expected_origin is not None and origin != self.expected_origin:
            return "conflict"
        return "ready"

    def _probe_mailbox(self) -> str:
        try:
            challenge_response = self.http_post(
                "http://127.0.0.1:30333/mcp",
                timeout=2,
                trust_env=False,
                headers={"Accept": "application/json, text/event-stream", "Content-Type": "application/json"},
                json={"jsonrpc": "2.0", "method": "initialize", "id": 1, "params": {}},
            )
        except (OSError, httpx.HTTPError):
            return "absent"
        if challenge_response.status_code != 401:
            return "conflict"
        challenge = challenge_response.headers.get("www-authenticate", "").lower()
        scopes = re.findall(r'(?:^|[\s,])scope="([^"]*)"', challenge)
        if not challenge.startswith("bearer ") or len(scopes) != 1:
            return "conflict"
        challenged = scopes[0].split()
        if challenged != [SCOPE] and (len(challenged) != 2 or set(challenged) != {SCOPE, EVENT_SCOPE}):
            return "conflict"
        challenge_target = re.search(r'resource_metadata="([^"]+)"', challenge)
        if challenge_target is None:
            return "conflict"
        try:
            protected = self.http_get(
                "http://127.0.0.1:30333/.well-known/oauth-protected-resource/mcp",
                timeout=2,
                trust_env=False,
            )
            if protected.status_code != 200:
                return "conflict"
            protected_resource = protected.json()
            resource = protected_resource["resource"]
            auth_servers = protected_resource["authorization_servers"]
            response = self.http_get(
                "http://127.0.0.1:30333/.well-known/oauth-authorization-server",
                timeout=2,
                trust_env=False,
            )
            if response.status_code != 200:
                return "conflict"
            authorization_metadata = response.json()
            issuer = https_origin(authorization_metadata["issuer"])
        except (OSError, httpx.HTTPError, KeyError, TypeError, ValueError):
            return "conflict"
        if EVENT_SCOPE in challenged:
            for metadata in (protected_resource, authorization_metadata):
                advertised = metadata.get("scopes_supported")
                if not isinstance(advertised, list) or SCOPE not in advertised or EVENT_SCOPE not in advertised:
                    return "conflict"
        issuer_url = issuer + "/"
        canonical_origin = self.expected_origin or self.current_origin()
        expected_resource_metadata = issuer + "/.well-known/oauth-protected-resource/mcp"
        challenge_methods = authorization_metadata.get("code_challenge_methods_supported")
        if (
            (canonical_origin is not None and issuer != canonical_origin)
            or challenge_target.group(1) != expected_resource_metadata
            or resource != issuer + "/mcp"
            or auth_servers != [issuer_url]
            or authorization_metadata.get("issuer") != issuer_url
            or not isinstance(challenge_methods, list)
            or "S256" not in challenge_methods
            or authorization_metadata.get("client_id_metadata_document_supported") is not True
        ):
            return "conflict"
        return "ready"

    def _probe_adapter(self) -> str:
        directory = self.root / ".mailbox_messages"
        lock_path = directory / "adapter.lock"
        try:
            directory_info = directory.lstat()
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "conflict"
        if (not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_uid != os.getuid()
                or stat.S_IMODE(directory_info.st_mode) != 0o700):
            return "conflict"
        try:
            lock_info = lock_path.lstat()
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "conflict"
        if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.getuid()
                or stat.S_IMODE(lock_info.st_mode) != 0o600):
            return "conflict"
        try:
            fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return "conflict"
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600):
                return "conflict"
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return "absent"
            except BlockingIOError:
                return "ready"
        finally:
            os.close(fd)

    def _probe_daemon(self) -> str:
        try:
            self.socket_path.lstat()
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "conflict"
        try:
            _validate_socket_path(self.socket_path)
        except (OSError, ConnectionError, ValueError):
            return "conflict"
        version = self._daemon_reported_version()
        if version is None:
            return "conflict"
        return "ready" if version in SUPPORTED_APP_SERVER_VERSIONS else "qualification_pending"

    def _codex_version_supported(self, *, clean_auth_env: bool = True) -> bool:
        result = self._run_silently(["codex", "--version"], clean_auth_env=clean_auth_env)
        if result is None or result.returncode != 0:
            return False
        match = re.search(r"(?<![0-9])([0-9]+\.[0-9]+\.[0-9]+)(?![0-9])", result.stdout or "")
        return match is not None and match.group(1) == SUPPORTED_VERSION

    def _chatgpt_login_available(self, *, clean_auth_env: bool = True) -> bool:
        result = self._run_silently(
            ["codex", "login", "status"], clean_auth_env=clean_auth_env
        )
        if result is None or result.returncode != 0:
            return False
        status = ((result.stdout or "") + "\n" + (result.stderr or "")).lower()
        return "logged in using chatgpt" in status or "logged in to chatgpt" in status

    def _daemon_reported_version(self) -> str | None:
        if not self._codex_version_supported():
            return None
        result = self._run_silently(["codex", "app-server", "daemon", "version"])
        if result is None or result.returncode != 0:
            return None
        try:
            payload = json.loads(result.stdout)
        except (TypeError, ValueError):
            return None
        if not isinstance(payload, dict):
            return None
        cli_version = payload.get("cliVersion", payload.get("cli_version"))
        daemon_version = payload.get(
            "daemonVersion", payload.get("appServerVersion", payload.get("daemon_version"))
        )
        socket_identity = payload.get("socketPath", payload.get("socket_path"))
        if (cli_version == SUPPORTED_VERSION and isinstance(socket_identity, str)
                and Path(socket_identity).resolve() == self.socket_path.resolve()):
            if isinstance(daemon_version, str) and re.fullmatch(
                r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", daemon_version
            ):
                return daemon_version
            return "unknown"
        return None

    def _state_conflicts(self) -> list[str]:
        directories = (".mailbox_oauth", ".mailbox_messages", ".mailbox_adapter")
        files = (
            (".mailbox_oauth/mailbox.db", 0o600),
            (".mailbox_messages/messages.db", 0o600),
            (".mailbox_messages/adapter.lock", 0o600),
            (".mailbox_adapter/adapter.db", 0o600),
        )
        conflicts = []
        for relative in directories:
            if self._private_path(self.root / relative, directory=True) == "conflict":
                conflicts.append(relative)
        for relative, mode in files:
            if self._private_path(self.root / relative, directory=False, mode=mode) == "conflict":
                conflicts.append(relative)
        return conflicts

    @staticmethod
    def _private_path(path: Path, *, directory: bool, mode: int | None = None) -> str:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "conflict"
        expected_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        expected_mode = 0o700 if directory else mode
        if (not expected_type or info.st_uid != os.getuid()
                or (expected_mode is not None and stat.S_IMODE(info.st_mode) != expected_mode)):
            return "conflict"
        return "ready"

    def _run_silently(self, command: list[str], *, cwd: Path | None = None,
                      clean_auth_env: bool = False):
        env = None
        if clean_auth_env:
            env = os.environ.copy()
            env.pop("OPENAI_API_KEY", None)
            env.pop("CODEX_API_KEY", None)
        try:
            return self.command_runner(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                cwd=cwd,
                env=env,
            )
        except (OSError, subprocess.SubprocessError):
            return None
