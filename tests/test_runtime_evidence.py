"""Private diagnostics policy, bounded job state and read-only access contracts."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from mcp import types
from starlette.testclient import TestClient

from mailbox_oauth import DedicatedEventsOAuth, MailboxOAuth, SCOPE, EVENT_SCOPE
from mailbox_tools import RUNTIME_EVIDENCE_TOOLS
from oauth_server import build_production_app
from runtime_evidence import EvidenceError, EvidenceStore, Runtime, identity


class EvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = 100
        self.store = EvidenceStore(self.root / "evidence.db", clock=lambda: self.now)
        self.runtime = Runtime("0.200.1", "f" * 64, "e" * 64)
        self.family = "a" * 32

    def enabled(self):
        self.store.enable(self.family, self.runtime.version, self.runtime.sha256, 2000)

    def test_default_disabled_and_strict_exact_input(self):
        with self.assertRaises(EvidenceError):
            self.store.authorize(self.family, self.runtime)
        self.enabled()
        for family, candidate in (("b" * 32, self.runtime),
                                   (self.family, self.runtime._replace(sha256="0" * 64))):
            with self.assertRaises(EvidenceError):
                self.store.request(family, candidate)
        with self.assertRaises(EvidenceError):
            identity({**self.runtime._asdict(), "path": "/synthetic"})
        self.assertEqual(self.store.local_status()["delegated_approval"], "unavailable")

    def test_atomic_duplicate_concurrency_and_interruption(self):
        self.enabled()
        with ThreadPoolExecutor(max_workers=4) as threads:
            results = list(threads.map(lambda _: self.store.request(self.family, self.runtime), range(4)))
        self.assertEqual(len({result[0] for result in results}), 1)
        self.assertEqual(sum(fresh for _, fresh in results), 1)
        job = results[0][0]
        self.store.claim(job)
        with self.assertRaises(EvidenceError):
            self.store.claim(job)
        self.now += 90
        self.assertEqual(self.store.result(self.family, job)["state"], "interrupted")
        new, fresh = self.store.request(self.family, self.runtime)
        self.assertTrue(fresh)
        self.assertNotEqual(job, new)

    def test_inconclusive_seal_expiry_and_revocation(self):
        self.enabled()
        job, _ = self.store.request(self.family, self.runtime)
        self.store.claim(job)
        self.store.finish(job, {"result": "synthetic-only"})
        self.assertFalse(self.store.result(self.family, job)["write_eligible"])
        with self.store.transaction() as db:
            db.execute("UPDATE job SET evidence='{}'")
        with self.assertRaises(EvidenceError):
            self.store.result(self.family, job)
        self.store.revoke()
        with self.assertRaises(EvidenceError):
            self.store.result(self.family, job)
        self.enabled()
        self.now += 31
        new, _ = self.store.request(self.family, self.runtime)
        self.assertNotEqual(job, new)
        self.now += 2001
        with self.assertRaises(EvidenceError):
            self.store.authorize(self.family, self.runtime)


    def test_stale_runtime_is_refused_and_launch_failure_seals_inconclusive(self):
        from runtime_evidence import evidence_store, start_request

        adapter = self.root / ".mailbox_adapter"
        adapter.mkdir(mode=0o700)
        store = evidence_store(self.root)
        store.enable(self.family, self.runtime.version, self.runtime.sha256, 2000)
        exact = {**self.runtime._asdict(), "state": "read_only"}
        with patch("runtime_evidence.observe", AsyncMock(return_value={**exact, "incarnation_sha256": "a" * 64})), \
             patch("runtime_evidence.launch") as launch:
            with self.assertRaises(EvidenceError):
                asyncio.run(start_request(self.root, adapter/"adapter.db", self.family, self.runtime._asdict()))
            launch.assert_not_called()
        with patch("runtime_evidence.observe", AsyncMock(return_value=exact)), \
             patch("runtime_evidence.launch", side_effect=OSError("synthetic launcher error")) as launch:
            first = asyncio.run(start_request(self.root, adapter/"adapter.db", self.family, self.runtime._asdict()))
            repeat = asyncio.run(start_request(self.root, adapter/"adapter.db", self.family, self.runtime._asdict()))
        launch.assert_called_once()
        self.assertEqual(first, repeat)
        self.assertEqual(first["state"], "inconclusive")
        self.assertFalse(first["write_eligible"])
        self.assertNotIn("synthetic launcher error", repr(first))


class EvidenceWireTests(unittest.TestCase):
    def test_authenticated_tools_status_works_without_adapter_and_events_has_no_tools(self):
        import time

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        adapter = root / ".mailbox_adapter"
        adapter.mkdir(mode=0o700)
        oauth = root / "oauth.db"
        app, events, provider = build_production_app("https://fixture.example", oauth,
                                                    adapter_db=adapter / "adapter.db", evidence_root=root)
        tools = MailboxOAuth(oauth, "https://fixture.example/mcp", None)
        now = int(time.time())
        with tools.connect() as db:
            token = tools.issue(db, [SCOPE], "a" * 32, now, now + 300).access_token
        with provider.connect() as db:
            event_token = provider.issue(db, [EVENT_SCOPE], "b" * 32, now, now + 300).access_token
        events.state.notification_dispatcher.start = AsyncMock()
        client = self.enterContext(TestClient(app, base_url="https://fixture.example"))

        def call(name, arguments, owner=token):
            headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
            if owner:
                headers["Authorization"] = "Bearer " + owner
            return client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                             "params": {"name": name, "arguments": arguments}})

        self.assertEqual(call("runtime_status", {}, owner=None).status_code, 401)
        self.assertEqual(call("runtime_status", {}, owner=event_token).status_code, 401)
        mock = AsyncMock(return_value={"state": "read_only"})
        with patch("runtime_evidence.observe", mock):
            for _ in range(2):
                response = call("runtime_status", {}).json()["result"]
                self.assertEqual(response["structuredContent"], {"state": "read_only"})
            self.assertEqual(mock.await_count, 1)
            self.assertTrue(call("runtime_status", {"path": "/arbitrary"}).json()["result"]["isError"])
            arguments = {"version": "0.200.1", "sha256": "a" * 64, "incarnation_sha256": "b" * 64}
            self.assertTrue(call("request_runtime_qualification", arguments).json()["result"]["isError"])
            self.assertTrue(call("runtime_qualification_result", {"job_id": "c" * 32}).json()["result"]["isError"])
        names = {tool.name for tool in RUNTIME_EVIDENCE_TOOLS}
        self.assertEqual(names, {"runtime_status", "request_runtime_qualification", "runtime_qualification_result"})
        handler = events.state.mcp_server.get_request_handler("tools/list")
        self.assertEqual(asyncio.run(handler.handler(None, types.PaginatedRequestParams())).tools, [])
        self.assertIsInstance(provider, DedicatedEventsOAuth)
