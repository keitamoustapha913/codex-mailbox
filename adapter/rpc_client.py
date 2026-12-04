"""Passive JSON-RPC client for a local Codex App Server WebSocket."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
from typing import Any

from websockets.asyncio.client import unix_connect
from websockets.exceptions import ConnectionClosed, WebSocketException


SUPPORTED_VERSION = "0.172.0"  # Standalone CLI used for local daemon management.
SUPPORTED_APP_SERVER_VERSIONS = (SUPPORTED_VERSION, "0.173.0", "0.174.0")
EVENT_METHODS = {
    "thread/queue/changed",
    "thread/status/changed",
    "turn/started",
    "turn/completed",
    "item/started",
    "item/completed",
    "serverRequest/resolved",
}
EVENT_FIELDS = {
    "thread/queue/changed": ("threadId",),
    "thread/status/changed": ("threadId", "status"),
    "turn/started": ("threadId", "turn"),
    "turn/completed": ("threadId", "turn"),
    "item/started": ("item", "threadId", "turnId", "startedAtMs"),
    "item/completed": ("item", "threadId", "turnId", "contentTokenCount", "completedAtMs"),
    "serverRequest/resolved": ("threadId", "requestId"),
}
SERVER_REQUEST_METHODS = {
    "item/commandExecution/requestApproval",
    "item/fileChange/requestApproval",
    "item/permissions/requestApproval",
    "item/tool/requestUserInput",
    "mcpServer/elicitation/request",
    "mcpServer/elicitation/request",
}
DISCONNECT_EVENT = {"method": "$disconnect"}


def _app_server_version(user_agent):
    match = re.match(
        r"^[A-Za-z0-9_.-]+/([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})(?:\s|$)",
        user_agent if isinstance(user_agent, str) else "",
    )
    return match.group(1) if match else None


class UnsupportedAppServerVersion(ConnectionError):
    """The handshake did not identify an explicitly supported daemon."""

    def __init__(self, version):
        supported = ", ".join(SUPPORTED_APP_SERVER_VERSIONS[:-1]) + " or " + SUPPORTED_APP_SERVER_VERSIONS[-1]
        detail = (f"Codex App Server version {version} is unsupported."
                  if version is not None else "Codex App Server did not report a recognized version.")
        super().__init__(f"{detail} Expected {supported}.")


class RpcError(Exception):
    """JSON-RPC failure with a safe diagnostic classification."""

    def __init__(self, code: int, message: str):
        super().__init__("Codex rejected the RPC request")
        self.code = code
        lowered = message.lower()
        if "already has an active writer" in lowered or (
            "writer" in lowered and ("another process" in lowered or "owned" in lowered or "lock" in lowered)
        ):
            self.kind = "writer_conflict"
        elif code in {-32700, -32600, -32601, -32602}:
            self.kind = "invalid_request"
        else:
            self.kind = "server_error"


async def verify_cli_version(expected: str = SUPPORTED_VERSION) -> str:
    """Read `codex --version` once and require the protocol-pinned CLI version."""
    try:
        process = await asyncio.create_subprocess_exec(
            "codex", "--version", stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=5)
    except (OSError, TimeoutError):
        raise ConnectionError("Could not verify the Codex CLI version") from None
    if process.returncode != 0:
        raise ConnectionError("Could not verify the Codex CLI version")
    match = re.search(rb"(?<![0-9])([0-9]+\.[0-9]+\.[0-9]+)(?![0-9])", stdout)
    if match is None:
        raise ConnectionError("Could not verify the Codex CLI version")
    version = match.group(1).decode("ascii")
    if version != expected:
        raise ConnectionError("The Codex CLI version is unsupported")
    return version


def _validate_canonical_socket_path(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts or str(path) != os.path.normpath(str(path)):
        raise ConnectionError("The Codex socket path is not canonical")
    uid = os.getuid()
    try:
        _validate_directory_ancestry(path.parent)
        socket_info = path.lstat()
        if stat.S_ISLNK(socket_info.st_mode) or not stat.S_ISSOCK(socket_info.st_mode):
            raise ConnectionError("The Codex socket path is not a Unix socket")
        if socket_info.st_uid != uid:
            raise ConnectionError("The Codex socket is not owned by this user")
        if stat.S_IMODE(socket_info.st_mode) & 0o077:
            raise ConnectionError("The Codex socket is accessible to other users")
    except ConnectionError:
        raise
    except OSError:
        raise ConnectionError("The Codex socket is unavailable") from None


def _validate_socket_path(path: Path) -> Path:
    """Validate an owner-controlled endpoint and return its current canonical target."""
    if not path.is_absolute() or ".." in path.parts or str(path) != os.path.normpath(str(path)):
        raise ConnectionError("The Codex socket path is not canonical")
    try:
        info = path.lstat()
    except OSError:
        raise ConnectionError("The Codex socket is unavailable") from None
    if stat.S_ISLNK(info.st_mode):
        # Codex publishes a stable advertised path as a symlink to a private
        # per-process socket. Keep that owner-configured alias, but connect to
        # the separately validated target resolved for this connection.
        if info.st_uid != os.getuid():
            raise ConnectionError("The Codex socket alias is not owned by this user")
        _validate_directory_ancestry(path.parent)
        try:
            link_target = Path(os.readlink(path))
            if not link_target.is_absolute():
                raise ConnectionError("The Codex socket alias target is not canonical")
            _validate_canonical_socket_path(link_target)
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError):
            raise ConnectionError("The Codex socket is unavailable") from None
        if resolved != link_target:
            raise ConnectionError("The Codex socket alias target is unsafe")
        return resolved
    _validate_canonical_socket_path(path)
    return path


def _validate_directory_ancestry(directory: Path) -> None:
    if not directory.is_absolute() or directory == Path("/"):
        raise ConnectionError("The Codex socket directory is not private")
    uid = os.getuid()
    current = Path("/")
    for part in directory.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except OSError:
            raise ConnectionError("The Codex socket directory is unavailable") from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ConnectionError("The Codex socket ancestry is unsafe")
        if current == directory and info.st_uid != uid:
            raise ConnectionError("The Codex socket directory is not owned by this user")
        if current != directory and info.st_uid not in {uid, 0}:
            raise ConnectionError("The Codex socket ancestry is unsafe")
        sticky_system_directory = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        # Some installations place their private socket directory below a group-writable
        # Codex home. The immediate directory is still protected, and on Linux we verify
        # the peer UID before sending RPC traffic even if an ancestor was replaced.
        group_writable_owner_ancestor = (
            current != directory and info.st_uid == uid and not (info.st_mode & 0o002)
            and hasattr(socket, "SO_PEERCRED")
        )
        if info.st_mode & 0o022 and not (sticky_system_directory or group_writable_owner_ancestor):
            raise ConnectionError("The Codex socket ancestry is writable by other users")


class RpcClient:
    """One WebSocket JSON-RPC connection that never answers server requests."""

    def __init__(self, socket_path: str | Path, *, request_timeout: float = 20.0):
        self.socket_path = Path(socket_path)
        self.request_timeout = request_timeout
        self.events: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=512)
        self.connected = False
        self.server_version: str | None = None
        self._resolved_socket_path: Path | None = None
        self._websocket = None
        self._reader_task: asyncio.Task | None = None
        self._next_id = 1
        self._pending: dict[int, asyncio.Future] = {}

    async def __aenter__(self) -> "RpcClient":
        self._resolved_socket_path = _validate_socket_path(self.socket_path)
        try:
            self._websocket = await unix_connect(
                path=str(self._resolved_socket_path), uri="ws://localhost", open_timeout=5,
                close_timeout=1, max_size=16 * 1024 * 1024,
            )
            self._verify_peer_uid()
            self.connected = True
            self._reader_task = asyncio.create_task(self._reader())
            result = await self._request(
                "initialize",
                {
                    "clientInfo": {"name": "codex-mailbox", "title": "Codex Mailbox", "version": "0.1.0"},
                    "capabilities": {"experimentalApi": True},
                },
            )
            user_agent = result.get("userAgent") if isinstance(result, dict) else None
            # On a shared server the first client may have selected the product name.
            version = _app_server_version(user_agent)
            if version not in SUPPORTED_APP_SERVER_VERSIONS:
                raise UnsupportedAppServerVersion(version)
            self.server_version = version
            await self._send({"method": "initialized", "params": {}})
            return self
        except (ConnectionError, RpcError):
            await self._close()
            raise
        except (OSError, TimeoutError, WebSocketException, ConnectionClosed):
            await self._close()
            raise ConnectionError("Could not connect to the Codex App Server") from None

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        await self._close()

    async def call(self, method: str, params: dict | None = None) -> dict:
        if not self.connected:
            raise ConnectionError("The Codex App Server is disconnected")
        if not isinstance(method, str) or not method:
            raise ValueError("An RPC method is required")
        return await self._request(method, params)

    def _verify_peer_uid(self) -> None:
        if not hasattr(socket, "SO_PEERCRED"):
            return
        transport_socket = self._websocket.transport.get_extra_info("socket")
        if transport_socket is None:
            raise ConnectionError("The Codex App Server peer could not be verified")
        try:
            _, peer_uid, _ = struct.unpack(
                "3i", transport_socket.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            )
        except (OSError, AttributeError):
            raise ConnectionError("The Codex App Server peer could not be verified") from None
        if peer_uid != os.getuid():
            raise ConnectionError("The Codex App Server peer is not owned by this user")

    async def _send(self, message: dict) -> None:
        if not self.connected or self._websocket is None:
            raise ConnectionError("The Codex App Server is disconnected")
        try:
            await self._websocket.send(json.dumps(message, separators=(",", ":")))
        except (OSError, WebSocketException, ConnectionClosed):
            self.connected = False
            raise ConnectionError("The Codex App Server is disconnected") from None

    async def _request(self, method: str, params: dict | None) -> dict:
        request_id = self._next_id
        self._next_id += 1
        future = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        request = {"id": request_id, "method": method}
        if params is not None:
            request["params"] = params
        try:
            await self._send(request)
            response = await asyncio.wait_for(asyncio.shield(future), timeout=self.request_timeout)
        except TimeoutError:
            raise ConnectionError("The Codex RPC request timed out") from None
        finally:
            self._pending.pop(request_id, None)
            if not future.done():
                future.cancel()
        if "error" in response:
            error = response.get("error") or {}
            code = error.get("code") if isinstance(error, dict) else None
            message = error.get("message") if isinstance(error, dict) else ""
            raise RpcError(code if isinstance(code, int) else -32603, message if isinstance(message, str) else "")
        result = response.get("result")
        if not isinstance(result, dict):
            raise ConnectionError("The Codex RPC response was invalid")
        return result

    async def _reader(self) -> None:
        try:
            async for raw_message in self._websocket:
                try:
                    message = json.loads(raw_message)
                except (json.JSONDecodeError, TypeError):
                    continue
                if not isinstance(message, dict):
                    continue
                if "id" in message and ("result" in message or "error" in message):
                    future = self._pending.get(message["id"])
                    if future is not None and not future.done():
                        future.set_result(message)
                    continue
                # Server-originated requests are deliberately observational only.
                # In particular, never acknowledge or resolve approval/user-input requests.
                method = message.get("method")
                params = message.get("params")
                if method in SERVER_REQUEST_METHODS and isinstance(params, dict):
                    # Expose only identifiers needed to notice a targeted checkpoint.
                    checkpoint = {key: params[key] for key in ("threadId", "turnId", "itemId") if key in params}
                    self._event({
                        "method": "$server_request",
                        "params": {"requestId": message.get("id"), "requestMethod": method, **checkpoint},
                    })
                    continue
                if method in EVENT_METHODS and isinstance(params, dict):
                    safe_params = {key: params[key] for key in EVENT_FIELDS[method] if key in params}
                    if "item" in safe_params:
                        item = safe_params["item"]
                        if not isinstance(item, dict):
                            continue
                        if item.get("type") == "userMessage":
                            fields = ("type", "id", "clientId")
                        elif method == "item/completed" and item.get("type") == "agentMessage" and item.get("phase") == "final_answer":
                            fields = ("type", "id", "phase", "text")
                        else:
                            continue
                        safe_params["item"] = {key: item[key] for key in fields if key in item}
                    if "turn" in safe_params:
                        turn = safe_params["turn"]
                        if not isinstance(turn, dict):
                            continue
                        fields = ("id", "status", "startedAt", "completedAt")
                        safe_params["turn"] = {key: turn[key] for key in fields if key in turn}
                    self._event({"method": method, "params": safe_params})
        except (ConnectionClosed, OSError, WebSocketException):
            pass
        finally:
            self.connected = False
            for future in tuple(self._pending.values()):
                if not future.done():
                    future.set_exception(ConnectionError("The Codex App Server disconnected"))
            self._event(DISCONNECT_EVENT.copy())

    def _event(self, event: dict) -> None:
        if self.events.full():
            # Queue and history requests recover notifications missed by a slow worker.
            self.events.get_nowait()
        self.events.put_nowait(event)

    async def _close(self) -> None:
        self.connected = False
        if self._websocket is not None:
            try:
                await self._websocket.close()
            except (OSError, WebSocketException):
                pass
        if self._reader_task is not None and self._reader_task is not asyncio.current_task():
            try:
                await asyncio.wait_for(self._reader_task, timeout=2)
            except (TimeoutError, asyncio.CancelledError):
                self._reader_task.cancel()
        self._websocket = None
