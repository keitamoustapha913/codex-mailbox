"""Runtime compatibility through a real synthetic Unix WebSocket."""

import json
from pathlib import Path
import tempfile
import unittest

from websockets.asyncio.server import unix_serve

from adapter.rpc_client import RpcClient
from adapter.runtime import RuntimePolicy, QualificationRequired


class RuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def test_unqualified_peer_can_only_read_bounded_metadata(self):
        with tempfile.TemporaryDirectory() as path:
            endpoint = Path(path) / "daemon.sock"
            methods = []

            async def server(ws):
                async for frame in ws:
                    message = json.loads(frame)
                    method = message["method"]
                    methods.append(method)
                    if method == "initialized":
                        continue
                    result = {"userAgent": "fixture/0.199.0"} if method == "initialize" else {"data": [], "nextCursor": None}
                    await ws.send(json.dumps({"id": message["id"], "result": result}))

            async with unix_serve(server, endpoint):
                endpoint.chmod(0o600)
                policy = RuntimePolicy(Path(path))
                async with RpcClient(endpoint, runtime_policy=policy) as client:
                    self.assertFalse(client.dispatch_ready)
                    result = await client.call("thread/queue/list", {"threadId": "fixture", "limit": 1})
                    self.assertEqual(result["data"], [])
                    for method in ("thread/queue/add", "thread/resume", "turn/start"):
                        with self.assertRaises(QualificationRequired):
                            await client.call(method, {})
                self.assertEqual(methods, ["initialize", "initialized", "thread/queue/list"])

    async def test_same_version_different_binary_stays_read_only_until_exact_local_approval(self):
        with tempfile.TemporaryDirectory() as path:
            directory = Path(path)
            endpoint = directory / "daemon.sock"
            methods = []

            async def server(ws):
                async for frame in ws:
                    message = json.loads(frame)
                    method = message["method"]
                    methods.append(method)
                    if method == "initialized":
                        continue
                    result = {"userAgent": "fixture/0.174.0"} if method == "initialize" else {"queuedSubmission": {}}
                    await ws.send(json.dumps({"id": message["id"], "result": result}))

            async with unix_serve(server, endpoint):
                endpoint.chmod(0o600)
                policy = RuntimePolicy(directory)
                async with RpcClient(endpoint, runtime_policy=policy) as client:
                    digest = client.runtime_fingerprint
                    self.assertFalse(client.dispatch_ready)
                schema = directory / "schema"
                behavior = directory / "behavior"
                schema.write_text("synthetic schema evidence")
                behavior.write_text("synthetic behavioral evidence")
                policy.store("0.173.0", digest, schema, behavior)
                async with RpcClient(endpoint, runtime_policy=RuntimePolicy(directory)) as client:
                    self.assertFalse(client.dispatch_ready)
                policy.store("0.174.0", digest, schema, behavior)
                async with RpcClient(endpoint, runtime_policy=RuntimePolicy(directory)) as client:
                    self.assertTrue(client.dispatch_ready)
                    await client.call("thread/queue/add", {})
                    policy.path.unlink()
                    with self.assertRaises(QualificationRequired):
                        await client.call("thread/queue/add", {})
                self.assertEqual(methods.count("thread/queue/add"), 1)

    async def test_alias_change_during_probe_drops_result_from_old_peer(self):
        from adapter.runtime import RuntimeIdentityChanged

        with tempfile.TemporaryDirectory() as path:
            directory = Path(path)
            endpoint = directory / "daemon.sock"
            alias = directory / "control.sock"
            alias.symlink_to(endpoint)

            async def server(ws):
                async for frame in ws:
                    message = json.loads(frame)
                    if message["method"] == "initialized":
                        continue
                    if message["method"] == "initialize":
                        result = {"userAgent": "fixture/0.199.0"}
                    else:
                        alias.unlink()
                        alias.symlink_to(endpoint)
                        result = {"data": [], "nextCursor": None}
                    await ws.send(json.dumps({"id": message["id"], "result": result}))

            async with unix_serve(server, endpoint):
                endpoint.chmod(0o600)
                async with RpcClient(alias, runtime_policy=RuntimePolicy(directory)) as client:
                    with self.assertRaises(RuntimeIdentityChanged):
                        await client.call("thread/queue/list", {"threadId": "fixture", "limit": 1})

    async def test_unknown_peer_malformed_metadata_and_unsupported_method_are_distinct(self):
        from adapter.runtime import IncompatibleProtocol

        with tempfile.TemporaryDirectory() as path:
            directory = Path(path)
            endpoint = directory / "daemon.sock"

            async def server(ws):
                async for frame in ws:
                    message = json.loads(frame)
                    method = message["method"]
                    if method == "initialized":
                        continue
                    reply = {"id": message["id"]}
                    if method == "initialize":
                        reply["result"] = {"userAgent": "fixture/0.199.0"}
                    elif method == "thread/queue/list":
                        reply["result"] = {"data": [{"id": "missing-client-id"}], "nextCursor": None}
                    else:
                        reply["error"] = {"code": -32601, "message": "fixture private text"}
                    await ws.send(json.dumps(reply))

            async with unix_serve(server, endpoint):
                endpoint.chmod(0o600)
                async with RpcClient(endpoint, runtime_policy=RuntimePolicy(directory)) as client:
                    for method, params in (
                        ("thread/queue/list", {"threadId": "fixture", "limit": 1}),
                        ("thread/turns/list", {"threadId": "fixture", "limit": 1, "itemsView": "notLoaded"}),
                    ):
                        with self.assertRaises(IncompatibleProtocol) as error:
                            await client.call(method, params)
                        self.assertNotIn("fixture private text", str(error.exception))


import test_adapter_dispatch as fixtures


class RuntimeDispatchTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.DispatchTests.setUp
    create_link = fixtures.DispatchTests.create_link
    enqueue = fixtures.DispatchTests.enqueue

    async def test_quarantine_keeps_assigned_and_pending_work_then_recovers_without_resending(self):
        import asyncio
        from contextlib import suppress
        from unittest.mock import patch
        from adapter.service import AdapterService, ServiceControl
        from notification_store import NotificationStore
        from runtime_notifications import RuntimeAlerts

        first = self.enqueue(self.link)
        later = self.enqueue(self.link, "Pending synthetic work")
        self.server.thread_status = {"type": "idle"}
        await self.dispatcher.cycle(self.link, self.server)
        running = self.server.start(first)
        await self.dispatcher.cycle(self.link, self.server)
        assignment = self.journal.get(first)
        self.server.finish(running, "completed", "Original synthetic response")
        endpoint = Path(self.link.socket_path)

        async def handler(ws):
            async for frame in ws:
                message = json.loads(frame)
                method = message["method"]
                if "id" not in message:
                    continue
                params = message.get("params")
                if method == "initialize":
                    result = {"userAgent": "fixture/0.199.0"}
                else:
                    result = await self.server.call(method, params)
                    if method in {"thread/queue/list", "thread/turns/list"} and params.get("limit") == 1:
                        result = {**result, "data": result["data"][:1]}
                await ws.send(json.dumps({"id": message["id"], "result": result}))

        async def wait_for(predicate):
            async with asyncio.timeout(3):
                while not predicate():
                    await asyncio.sleep(.01)

        async with unix_serve(handler, endpoint):
            endpoint.chmod(0o600)
            policy = RuntimePolicy(self.root / "adapter")
            store = NotificationStore(self.root / "messages" / "messages.db")
            store.set_enabled(True)
            alerts = RuntimeAlerts(store)
            from datetime import UTC, datetime, timedelta
            alerts.create_subscription("runtime-fixture", "fixture", "https://example.test/fixture", "a" * 24,
                                       expires_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                                       challenge_verified=True)
            service = AdapterService(self.dispatcher, ServiceControl(self.root / "messages"),
                                     lambda path: RpcClient(path, runtime_policy=policy), runtime_alerts=alerts)
            with patch("adapter.service.RECONNECT_SECONDS", .05), patch("adapter.service.POLL_SECONDS", .05):
                worker = asyncio.create_task(service.worker(self.link))
                try:
                    await wait_for(lambda: self.journal.health() and self.journal.health()[0]["status"] == "connection_unavailable")
                    self.assertEqual(self.journal.get(first), assignment)
                    self.assertFalse(self.mailbox.get_report(first)["ready"])
                    self.assertEqual(alerts.status()["pending"], 1)
                    self.assertEqual(self.mailbox.get_status(later)["status"], "pending")
                    self.assertEqual(self.server.sent, 1)
                    self.assertNotIn("thread/resume", self.server.socket)
                    async with RpcClient(endpoint, runtime_policy=policy) as client:
                        digest = client.runtime_fingerprint
                    schema = self.root / "schema"
                    behavior = self.root / "behavior"
                    schema.write_text("synthetic schema evidence")
                    behavior.write_text("synthetic behavioral evidence")
                    policy.store("0.199.0", digest, schema, behavior)
                    await wait_for(lambda: self.mailbox.get_report(first)["ready"])
                    self.assertEqual(self.mailbox.get_report(first)["report"], "Original synthetic response")
                    self.assertEqual(self.journal.get(first)["turn_id"], running)
                    await wait_for(lambda: self.mailbox.get_status(later)["status"] == "queued")
                    self.assertEqual(self.server.sent, 2)
                    with alerts.connect() as db:
                        self.assertEqual(db.execute("SELECT COUNT(*) FROM runtime_incidents").fetchone()[0], 0)
                    self.assertEqual(alerts.status()["pending"], 1)
                finally:
                    worker.cancel()
                    with suppress(asyncio.CancelledError):
                        await worker

    async def test_unqualified_queued_assignment_is_preserved(self):
        from adapter.dispatcher import probe_runtime_binding

        task = self.enqueue(self.link)
        self.server.thread_status = {"type": "idle"}
        await self.dispatcher.cycle(self.link, self.server)
        saved = self.journal.get(task)
        endpoint = Path(self.link.socket_path)

        async def handler(ws):
            async for frame in ws:
                message = json.loads(frame)
                if "id" not in message:
                    continue
                method = message["method"]
                result = ({"userAgent": "fixture/0.199.0"} if method == "initialize"
                          else await self.server.call(method, message.get("params")))
                await ws.send(json.dumps({"id": message["id"], "result": result}))

        async with unix_serve(handler, endpoint):
            endpoint.chmod(0o600)
            async with RpcClient(endpoint, runtime_policy=RuntimePolicy(self.root / "adapter")) as client:
                self.assertEqual((await probe_runtime_binding(client, self.link))["queue_sample"][0]["id"],
                                 saved["queue_id"])
                with self.assertRaises(QualificationRequired):
                    await self.dispatcher.cycle(self.link, client)
        self.assertEqual(self.journal.get(task), saved)
        self.assertEqual(self.mailbox.get_status(task)["status"], "queued")
        self.assertEqual(self.server.sent, 1)
