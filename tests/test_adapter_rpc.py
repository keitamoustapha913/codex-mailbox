import asyncio
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import unittest
from unittest.mock import patch

from websockets.asyncio.server import unix_serve
from websockets.exceptions import ConnectionClosed

from adapter.rpc_client import RpcClient, RpcError, UnsupportedAppServerVersion, verify_cli_version
import codex_adapter


class RpcClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.directory = Path(self.tempdir.name)
        self.directory.chmod(0o700)
        self.socket_path = self.directory / "app-server.sock"
        self.requests = []
        self.server = None

    async def start_server(self, handler):
        self.server = await unix_serve(handler, str(self.socket_path))
        self.socket_path.chmod(0o600)
        self.addAsyncCleanup(self.server.wait_closed)
        self.addAsyncCleanup(self.server.close)

    async def initialize(self, websocket, user_agent="codex-mailbox/0.172.0 (Linux; x86_64)"):
        request = json.loads(await websocket.recv())
        self.requests.append(request)
        await websocket.send(json.dumps({
            "id": request["id"],
            "result": {
                "userAgent": user_agent,
                "codexHome": "/tmp/codex-test",
                "platformFamily": "unix",
                "platformOs": "linux",
            },
        }))
        notification = json.loads(await websocket.recv())
        self.requests.append(notification)

    async def test_context_initializes_experimental_api_without_approval_capability(self):
        async def handler(websocket):
            await self.initialize(websocket, "codex-tui/0.172.0 (Linux; x86_64)")
            await websocket.wait_closed()

        await self.start_server(handler)
        async with RpcClient(self.socket_path) as client:
            self.assertEqual(client.server_version, "0.172.0")
        init = self.requests[0]
        self.assertEqual(init["method"], "initialize")
        self.assertEqual(init["params"]["capabilities"], {"experimentalApi": True})
        self.assertEqual(self.requests[1]["method"], "initialized")

    async def test_accepts_app_server_0_173_0(self):
        async def handler(websocket):
            await self.initialize(websocket, "codex-tui/0.173.0")
            await websocket.wait_closed()

        await self.start_server(handler)
        async with RpcClient(self.socket_path) as client:
            self.assertEqual(client.server_version, "0.173.0")
        self.assertEqual(self.requests[1]["method"], "initialized")

    async def test_accepts_app_server_0_174_0(self):
        async def handler(websocket):
            await self.initialize(websocket, "codex-tui/0.174.0")
            await websocket.wait_closed()

        await self.start_server(handler)
        async with RpcClient(self.socket_path) as client:
            self.assertEqual(client.server_version, "0.174.0")
        self.assertEqual(self.requests[1]["method"], "initialized")

    async def test_future_app_server_version_fails_closed_with_sanitized_message(self):
        async def handler(websocket):
            request = json.loads(await websocket.recv())
            self.requests.append(request)
            await websocket.send(json.dumps({
                "id": request["id"],
                "result": {"userAgent": "codex-tui/0.175.0 private fixture suffix"},
            }))
            await websocket.wait_closed()

        await self.start_server(handler)
        with self.assertRaisesRegex(ConnectionError, r"App Server version 0\.175\.0") as error:
            async with RpcClient(self.socket_path):
                self.fail("An untested daemon version was accepted")
        self.assertNotIn("private fixture suffix", str(error.exception))
        self.assertEqual([r["method"] for r in self.requests], ["initialize"])

    async def test_rpc_call_returns_result_and_surfaces_only_safe_error(self):
        async def handler(websocket):
            await self.initialize(websocket)
            request = json.loads(await websocket.recv())
            self.requests.append(request)
            await websocket.send(json.dumps({"id": request["id"], "result": {"queuedSubmission": {"id": "q1"}}}))
            request = json.loads(await websocket.recv())
            self.requests.append(request)
            await websocket.send(json.dumps({
                "id": request["id"],
                "error": {"code": -32600, "message": "Thread already has an active writer"},
            }))
            await websocket.wait_closed()

        await self.start_server(handler)
        async with RpcClient(self.socket_path) as client:
            result = await client.call("thread/queue/add", {"threadId": "t1", "input": []})
            self.assertEqual(result, {"queuedSubmission": {"id": "q1"}})
            with self.assertRaises(RpcError) as raised:
                await client.call("thread/queue/add", {"threadId": "t1", "input": []})
            self.assertEqual(raised.exception.code, -32600)
            self.assertEqual(raised.exception.kind, "writer_conflict")
            self.assertEqual(str(raised.exception), "Codex rejected the RPC request")
            self.assertNotIn("active writer", str(raised.exception))
        self.assertEqual(self.requests[2]["method"], "thread/queue/add")

    async def test_reader_routes_relevant_notifications_and_ignores_sensitive_unrelated_events(self):
        async def handler(websocket):
            await self.initialize(websocket)
            await websocket.send(json.dumps({
                "method": "thread/queue/changed",
                "params": {"threadId": "thread-a", "unexpected": "ignored"},
                "event": "untrusted-envelope-field",
            }))
            await websocket.send(json.dumps({
                "method": "account/updated",
                "params": {"accessToken": "secret"},
            }))
            await websocket.wait_closed()

        await self.start_server(handler)
        async with RpcClient(self.socket_path) as client:
            event = await asyncio.wait_for(client.events.get(), 1)
            self.assertEqual(event, {"method": "thread/queue/changed", "params": {"threadId": "thread-a"}})
            self.assertTrue(client.connected)

    async def test_server_approval_and_user_input_requests_are_never_answered(self):
        request_observed = asyncio.Event()

        async def handler(websocket):
            await self.initialize(websocket)
            await websocket.send(json.dumps({
                "id": 44,
                "method": "item/commandExecution/requestApproval",
                "params": {"threadId": "thread-a", "turnId": "turn-a", "itemId": "item-a", "command": "private command"},
            }))
            await websocket.send(json.dumps({
                "id": 45,
                "method": "item/tool/requestUserInput",
                "params": {"threadId": "thread-a", "turnId": "turn-a", "itemId": "item-b"},
            }))
            request_observed.set()
            try:
                self.requests.append(json.loads(await asyncio.wait_for(websocket.recv(), 0.05)))
            except (TimeoutError, ConnectionClosed):
                pass
            await websocket.wait_closed()

        await self.start_server(handler)
        async with RpcClient(self.socket_path) as client:
            await asyncio.wait_for(request_observed.wait(), 1)
            events = [await asyncio.wait_for(client.events.get(), 1) for _ in range(2)]
            self.assertTrue(client.connected)
            self.assertEqual(events[0], {
                "method": "$server_request",
                "params": {"requestId": 44, "requestMethod": "item/commandExecution/requestApproval", "threadId": "thread-a", "turnId": "turn-a", "itemId": "item-a"},
            })
            self.assertNotIn("private command", repr(events))
        self.assertEqual(len(self.requests), 2)

    async def test_owner_private_symlink_alias_is_resolved_and_connected(self):
        async def handler(websocket):
            await self.initialize(websocket)
            await websocket.wait_closed()

        link = self.directory / "alias.sock"
        link.symlink_to(self.socket_path)
        await self.start_server(handler)
        async with RpcClient(link) as client:
            self.assertEqual(client.server_version, "0.172.0")
            self.assertEqual(client.socket_path, link)
            self.assertEqual(client._resolved_socket_path, self.socket_path)

    async def test_symlinked_ancestor_is_rejected(self):
        await self.start_server(lambda websocket: websocket.wait_closed())
        linked_directory = self.directory / "linked"
        linked_directory.symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises(ConnectionError):
            async with RpcClient(linked_directory / self.socket_path.name):
                self.fail("symlinked ancestor connected")

    async def test_socket_accessible_to_other_users_is_rejected(self):
        await self.start_server(lambda websocket: websocket.wait_closed())
        self.socket_path.chmod(0o666)
        with self.assertRaises(ConnectionError):
            async with RpcClient(self.socket_path):
                self.fail("world-accessible socket connected")

    async def test_socket_in_other_writable_directory_is_rejected(self):
        await self.start_server(lambda websocket: websocket.wait_closed())
        self.directory.chmod(0o770)
        with self.assertRaises(ConnectionError):
            async with RpcClient(self.socket_path):
                self.fail("socket in group-writable directory connected")

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux peer UID verification is required")
    async def test_private_socket_below_owner_group_writable_codex_home(self):
        parent = self.directory / "codex-home"
        parent.mkdir()
        parent.chmod(0o775)
        private = parent / "app-server-control"
        private.mkdir(mode=0o700)
        self.socket_path = private / "app-server.sock"

        async def handler(websocket):
            await self.initialize(websocket)
            await websocket.wait_closed()

        await self.start_server(handler)
        async with RpcClient(self.socket_path) as client:
            self.assertTrue(client.connected)

    async def test_disconnect_wakes_event_consumer(self):
        async def handler(websocket):
            await self.initialize(websocket)

        await self.start_server(handler)
        client = RpcClient(self.socket_path)
        await client.__aenter__()
        await asyncio.wait_for(client._reader_task, 1)
        self.assertFalse(client.connected)
        self.assertEqual(await asyncio.wait_for(client.events.get(), 1), {"method": "$disconnect"})
        await client.__aexit__(None, None, None)

    async def test_cli_version_check_requires_exact_supported_version(self):
        binary_dir = self.directory / "bin"
        binary_dir.mkdir(mode=0o700)
        codex = binary_dir / "codex"
        codex.write_text("#!/bin/sh\nprintf 'codex-cli 0.172.0\\n'\n")
        codex.chmod(0o700)
        with patch.dict(os.environ, {"PATH": str(binary_dir)}):
            version = await verify_cli_version(expected="0.172.0")
        self.assertEqual(version, "0.172.0")


class AdapterCliVersionTests(unittest.TestCase):
    def test_cli_surfaces_the_app_server_version_mismatch(self):
        with patch("codex_adapter.parse_args"), patch(
            "codex_adapter.run", side_effect=UnsupportedAppServerVersion("0.175.0")
        ):
            with self.assertRaises(SystemExit) as result:
                codex_adapter.main()
        self.assertEqual(
            result.exception.code,
            "Codex App Server version 0.175.0 is unsupported. Expected 0.172.0, 0.173.0 or 0.174.0.",
        )


if __name__ == "__main__":
    unittest.main()
