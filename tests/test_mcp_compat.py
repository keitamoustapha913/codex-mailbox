import json
import os
import sqlite3
import time
import unittest
import uuid
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp import types
from mcp.server.lowlevel import Server
from starlette.testclient import TestClient

from mailbox_oauth import EVENT_SCOPE, SCOPE
from mailbox_store import Mailbox
from mailbox_tools import register_tools
from oauth_server import build_app


class MCPCompatibilityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.mailbox = Mailbox(Path(self.directory.name) / "messages.db")
        self.server = Server("test")
        register_tools(self.server, self.mailbox, "mailbox:tools")

    async def test_v1_tool_catalog_is_preserved_on_mcp_2(self):
        handler = self.server.get_request_handler("tools/list").handler
        listed = await handler(None, types.PaginatedRequestParams())
        tools = {tool.name: tool for tool in listed.tools}
        self.assertEqual(set(tools), {"ping", "echo", "list_sessions", "send_prompt", "get_status", "get_report", "list_tasks", "find_task"})

        send_prompt = tools["send_prompt"]
        self.assertEqual(send_prompt.input_schema["properties"]["request_id"]["anyOf"],
                         [{"type": "string"}, {"type": "null"}])
        self.assertEqual(send_prompt.input_schema["required"], ["session_id", "prompt"])
        self.assertEqual(send_prompt.meta["securitySchemes"][0]["scopes"], ["mailbox:tools"])
        self.assertFalse(send_prompt.annotations.read_only_hint)
        self.assertTrue(send_prompt.annotations.idempotent_hint)

        for name in ("ping", "echo", "list_sessions", "get_status", "get_report", "list_tasks", "find_task"):
            self.assertTrue(tools[name].annotations.read_only_hint)
            self.assertFalse(tools[name].annotations.open_world_hint)
            self.assertEqual(tools[name].meta["securitySchemes"][0]["scopes"], ["mailbox:tools"])

    async def test_registered_tools_keep_structured_results(self):
        session = self.mailbox.register("MCP test")["session_id"]
        handler = self.server.get_request_handler("tools/call").handler
        result = await handler(None, types.CallToolRequestParams(name="list_sessions", arguments={}))
        self.assertFalse(result.is_error)
        self.assertEqual(result.structured_content["result"][0]["session_id"], session)

        ping = await handler(None, types.CallToolRequestParams(name="ping", arguments={}))
        self.assertFalse(ping.is_error)
        self.assertEqual(ping.structured_content, {"result": "Local Codex Mailbox is online."})
        self.assertEqual([item.text for item in ping.content], ["Local Codex Mailbox is online."])
        self.assertEqual([item.text for item in result.content],
                         [json.dumps(result.structured_content["result"][0], ensure_ascii=False)])


class MCPHTTPCompatibilityTests(unittest.TestCase):
    origin = "https://mailbox.example.test"

    async def metadata(self):
        return {
            "client_id": "https://chatgpt.com/oauth/client.json",
            "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
            "token_endpoint_auth_methods_supported": ["none"],
            "response_types": ["code"], "grant_types": ["authorization_code", "refresh_token"],
        }

    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.app, self.provider = build_app(self.origin, self.directory / "oauth.db", self.metadata,
                                            mailbox_db=self.directory / "messages.db")
        self.client = self.enterContext(TestClient(self.app, base_url=self.origin))

    def token(self, *scopes):
        now = int(time.time())
        with self.provider.connect() as db:
            result = self.provider.issue(db, list(scopes), uuid.uuid4().hex, now, now + 600)
        return result.access_token

    def rpc(self, method, params=None, *, token=None, modern=True, method_header=None):
        headers = {"Accept": "application/json, text/event-stream"}
        if modern:
            headers.update({"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method_header or method})
            if method == "tools/call" and isinstance(params, dict) and isinstance(params.get("name"), str):
                headers["Mcp-Name"] = params["name"]
            params = {**(params or {}), "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {"name": "fixture", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {},
            }}
        else:
            headers["MCP-Protocol-Version"] = "2025-11-25"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return self.client.post("/mcp", headers=headers,
                                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})

    def test_bootstrap_scope_changes_without_widening_operation_scopes(self):
        old_tools = self.token(SCOPE)
        bootstrap = (
            ("initialize", False, {"protocolVersion": "2025-11-25", "capabilities": {},
                                  "clientInfo": {"name": "fixture", "version": "1"}}),
            ("server/discover", True, {}),
        )
        for enabled in (False, True):
            self.app.state.notification_store.set_enabled(enabled)
            expected = f"{SCOPE} {EVENT_SCOPE}" if enabled else SCOPE
            for method, modern, params in bootstrap:
                for bearer in (None, "invalid-fixture-token"):
                    with self.subTest(enabled=enabled, method=method, bearer_present=bool(bearer)):
                        response = self.rpc(method, params, token=bearer, modern=modern)
                        self.assertEqual(response.status_code, 401)
                        self.assertIn(f'scope="{expected}"', response.headers["www-authenticate"])
                self.assertEqual(self.rpc(method, params, token=old_tools, modern=modern).status_code, 200)

        for method, scope in (("tools/list", SCOPE), ("events/list", SCOPE), ("events/subscribe", EVENT_SCOPE)):
            response = self.rpc(method)
            self.assertEqual(response.status_code, 401)
            self.assertIn(f'scope="{scope}"', response.headers["www-authenticate"])

    def test_feature_flag_controls_modern_and_legacy_discovery(self):
        tools = self.token(SCOPE)
        modern = self.rpc("server/discover", token=tools).json()["result"]["capabilities"]
        self.assertNotIn("events", modern)

        self.app.state.notification_store.set_enabled(True)
        modern = self.rpc("server/discover", token=tools).json()["result"]["capabilities"]
        self.assertEqual(modern["events"], {})
        self.assertEqual(modern["extensions"]["io.modelcontextprotocol/events"], {})
        legacy = self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                          "clientInfo": {"name": "fixture", "version": "1"}},
                          token=tools, modern=False)
        self.assertEqual(legacy.status_code, 200)
        self.assertEqual(legacy.json()["result"]["capabilities"]["events"], {})

    def test_events_list_uses_existing_tools_grant_but_subscription_steps_up(self):
        self.app.state.notification_store.set_enabled(True)
        tools = self.token(SCOPE)
        event_only = self.token(EVENT_SCOPE)

        listed = self.rpc("events/list", token=tools)
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()["result"]["events"][0]["name"], "mailbox.report_ready")

        subscribe = self.rpc("events/subscribe", {"name": "mailbox.report_ready"}, token=tools)
        self.assertEqual(subscribe.status_code, 403)
        self.assertIn('scope="mailbox:events"', subscribe.headers["www-authenticate"])

        tools_call = self.rpc("tools/call", {"name": "ping", "arguments": {}}, token=event_only)
        self.assertEqual(tools_call.status_code, 403)
        self.assertIn('scope="mailbox:tools"', tools_call.headers["www-authenticate"])

    def test_modern_method_header_must_match_body(self):
        token = self.token(SCOPE)
        response = self.rpc("server/discover", token=token, method_header="tools/list")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"]["code"], -32020)

    def test_form_limit_stays_64_kib_while_mcp_uses_larger_bounded_body(self):
        oversized_form = self.client.post("/token", content=b"x" * (64 * 1024 + 1),
                                          headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(oversized_form.status_code, 413)

        token = self.token(SCOPE)
        session = Mailbox(self.directory / "messages.db").register("Large prompt fixture")["session_id"]
        prompt = "a" * (256 * 1024)
        result = self.rpc("tools/call", {"name": "send_prompt", "arguments": {
            "session_id": session, "prompt": prompt,
        }}, token=token)
        self.assertEqual(result.status_code, 200)
        self.assertFalse(result.json()["result"]["isError"])

    def test_invalid_or_duplicate_origin_is_rejected_before_bearer_challenge(self):
        invalid = self.client.post("/mcp", headers={"Origin": "https://attacker.example"}, json={})
        self.assertEqual(invalid.status_code, 403)
        duplicate = self.client.post("/mcp", headers=[("Origin", self.origin), ("Origin", self.origin)], json={})
        self.assertEqual(duplicate.status_code, 403)

    def test_exact_task_filter_requires_live_task_on_explicit_link(self):
        mailbox_path = self.directory / "linked-messages.db"
        mailbox = Mailbox(mailbox_path)
        linked = mailbox.register("Linked fixture")["session_id"]
        unlinked = mailbox.register("Unlinked fixture")["session_id"]
        task_id = mailbox.send_prompt(linked, "harmless isolated fixture")["task_id"]
        adapter_dir = self.directory / "adapter"
        adapter_dir.mkdir(mode=0o700)
        adapter_db = adapter_dir / "adapter.db"
        with sqlite3.connect(adapter_db) as db:
            db.execute("""CREATE TABLE links (
                session_id TEXT PRIMARY KEY, name TEXT NOT NULL, thread_id TEXT NOT NULL,
                cwd TEXT NOT NULL, socket_path TEXT NOT NULL, allow_resume INTEGER NOT NULL
            )""")
            db.execute("INSERT INTO links VALUES (?, ?, ?, ?, ?, 0)",
                       (linked, "Linked fixture", uuid.uuid4().hex, "/tmp/work", "/tmp/codex.sock"))
        os.chmod(adapter_db, 0o600)

        app, _provider = build_app(self.origin, self.directory / "linked-oauth.db", self.metadata,
                                   mailbox_db=mailbox_path, adapter_db=adapter_db)
        rpc = app.state.events_rpc
        self.assertTrue(rpc.authorize_subscription("owner", None, task_id))
        self.assertFalse(rpc.authorize_subscription("owner", None, "f" * 32))
        self.assertFalse(rpc.authorize_subscription("owner", unlinked, task_id))

        mailbox.claim(linked, task_id)
        mailbox.set_status(linked, task_id, "running")
        mailbox.submit_report(linked, task_id, "isolated result")
        self.assertFalse(rpc.authorize_subscription("owner", None, task_id))


if __name__ == "__main__":
    unittest.main()
