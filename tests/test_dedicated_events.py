"""HTTP protocol and lifecycle fixtures. All clients and callbacks are local fixtures."""

import base64
from contextlib import redirect_stdout
import hashlib
import hmac
import json
from io import StringIO
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from starlette.testclient import TestClient

from adapter.journal import Journal, Link, journal_database
from mailbox_manager import notification_command, parser
from mailbox_oauth import CHATGPT_CLIENT, CHATGPT_REDIRECT, EVENT_SCOPE, EVENTS_DATABASE, EVENTS_PATH, SCOPE, MailboxOAuth
from mailbox_store import Mailbox
from notification_store import NotificationStore
from notification_webhook import Webhook
from oauth_server import build_app, build_production_app
from test_deployment_acceptance import fixture_runtime, open_fixture_window

ORIGIN = "https://mailbox.example.test"
KEY = b"fixture01234567890123456789012345"
SIGNING_SECRET = "whsec_" + base64.b64encode(KEY).decode()


async def metadata():
    return {
        "client_id": CHATGPT_CLIENT, "redirect_uris": [CHATGPT_REDIRECT],
        "token_endpoint_auth_methods_supported": ["none"],
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
    }


class DedicatedEventsTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(Webhook, "_request", side_effect=AssertionError("External HTTP is disabled in this fixture.")))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.oauth_db = self.root / ".mailbox_oauth" / "mailbox.db"
        self.messages = self.root / ".mailbox_messages" / "messages.db"
        self.oauth_db.parent.mkdir(mode=0o700)
        self.messages.parent.mkdir(mode=0o700)
        self.mailbox = Mailbox(self.messages)
        self.store = NotificationStore(self.messages)
        self.adapter = journal_database(self.root / ".mailbox_adapter")
        self.journal = Journal(self.adapter)
        self.session = self.link("Dedicated fixture")
        self.other = self.link("Other fixture")
        legacy = MailboxOAuth(self.oauth_db, ORIGIN + "/mcp", metadata, events_enabled=lambda: True)
        now = int(time.time())
        with legacy.connect() as db:
            self.old = legacy.issue(db, [SCOPE], uuid4().hex, now, now + 900)
            self.legacy_events = legacy.issue(db, [SCOPE, EVENT_SCOPE], uuid4().hex, now, now + 900)
        self.start_server()

    def link(self, name):
        sid = self.mailbox.register(name)["session_id"]
        self.journal.link(Link(sid, str(uuid4()), name, str(self.root / "fixture.sock"), str(self.root), False))
        return sid

    def start_server(self):
        app, events, provider = build_production_app(
            ORIGIN, self.oauth_db, metadata, mailbox_db=self.messages, adapter_db=self.adapter)
        self.app, self.events, self.provider = app, events, provider
        # Dispatch only when the test explicitly invokes it with a controlled receiver.
        if self.events is not None:
            self.events.state.notification_dispatcher.start = AsyncMock()
        self.client = self.enterContext(TestClient(app, base_url=ORIGIN))

    def rpc(self, path, method, params=None, *, token=None, modern=True):
        params = dict(params or {})
        v = "2026-07-28" if modern else "2025-11-25"
        headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": v}
        if token:
            headers["Authorization"] = "Bearer " + token
        if modern:
            headers["Mcp-Method"] = method
            if method == "tools/call":
                headers["Mcp-Name"] = params["name"]
            params["_meta"] = {"io.modelcontextprotocol/protocolVersion": v,
                               "io.modelcontextprotocol/clientInfo": {"name": "fixture", "version": "1"},
                               "io.modelcontextprotocol/clientCapabilities": {}}
        elif method == "initialize":
            params.update(protocolVersion=v, capabilities={}, clientInfo={"name": "fixture", "version": "1"})
        return self.client.post(path, headers=headers,
                                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})

    def begin(self, scope=None, prefix="/events", resource=None):
        verifier = "v" * 43
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = {"client_id": CHATGPT_CLIENT, "resource": resource or ORIGIN + prefix + "/mcp",
                  "redirect_uri": CHATGPT_REDIRECT, "response_type": "code", "state": "fixture",
                  "code_challenge": challenge, "code_challenge_method": "S256"}
        if scope is not None:
            params["scope"] = scope
        r = self.client.get(prefix + "/authorize", params=params, follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        return urlsplit(r.headers["location"]), verifier

    def code(self, scope=None, action="continue"):
        route, verifier = self.begin(scope)
        self.assertTrue(route.path.startswith("/events/oauth/approve/"))
        page = self.client.get(route.path)
        self.assertEqual(page.status_code, 200)
        self.assertIn("Authorize Codex Mailbox Notifications", page.text)
        self.assertIn("report-ready notifications", page.text)
        self.assertNotIn("mailbox tools", page.text)
        if action == "continue":
            self.assertEqual(self.client.post(route.path, data={"action": action},
                                             headers={"Origin": ORIGIN}).status_code, 403)
            self.assertTrue(self.provider.approve(route.path.rsplit("/", 1)[1]))
        r = self.client.post(route.path, data={"action": action}, headers={"Origin": ORIGIN}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        values = parse_qs(urlsplit(r.headers["location"]).query)
        self.assertEqual(values["iss"], [ORIGIN + "/events"])
        return values, verifier

    def token(self, code, verifier, prefix="/events", resource=None):
        return self.client.post(prefix + "/token", data={
            "grant_type": "authorization_code", "client_id": CHATGPT_CLIENT,
            "redirect_uri": CHATGPT_REDIRECT, "code": code, "code_verifier": verifier,
            "resource": resource or ORIGIN + prefix + "/mcp",
        })

    def authorize(self, scope=None):
        params, verifier = self.code(scope)
        r = self.token(params["code"][0], verifier)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["scope"], EVENT_SCOPE)
        return r.json()

    def refresh(self, token, prefix="", scope=None):
        form = {"client_id": CHATGPT_CLIENT, "grant_type": "refresh_token", "resource": ORIGIN + prefix + "/mcp",
                "refresh_token": token}
        if scope is not None:
            form["scope"] = scope
        return self.client.post(prefix + "/token", data=form)

    def test_exact_metadata_and_both_transport_generations(self):
        for enabled in (False, True):
            self.store.set_enabled(enabled)
            for path, scope, issuer_path in (("/mcp", SCOPE, ""), (EVENTS_PATH, EVENT_SCOPE, "/events")):
                resource = "/.well-known/oauth-protected-resource" + path
                authority = "/.well-known/oauth-authorization-server" + issuer_path
                issuer = ORIGIN + (issuer_path or "/")
                prm = self.client.get(resource).json()
                self.assertEqual(prm["resource"], ORIGIN + path)
                self.assertEqual(prm["authorization_servers"], [issuer])
                self.assertEqual(prm["scopes_supported"], [scope])
                asm = self.client.get(authority).json()
                self.assertEqual(asm["issuer"], issuer)
                self.assertEqual(asm["scopes_supported"], [scope])
                self.assertEqual(asm["token_endpoint"], ORIGIN + issuer_path + "/token")
                self.assertEqual(asm["code_challenge_methods_supported"], ["S256"])
                self.assertTrue(asm["client_id_metadata_document_supported"])
                for method, modern in (("initialize", False), ("server/discover", True)):
                    response = self.rpc(path, method, modern=modern)
                    self.assertEqual(response.status_code, 401)
                    self.assertIn(f'scope="{scope}"', response.headers["www-authenticate"])
                    self.assertIn(f'resource_metadata="{ORIGIN}{resource}"', response.headers["www-authenticate"])
        self.assertEqual(self.client.get("/events/.well-known/oauth-authorization-server").status_code, 404)
        self.assertEqual(self.rpc(EVENTS_PATH + "/", "server/discover").status_code, 404)

    def test_existing_tools_and_legacy_events_grants_stay_unmodified(self):
        self.store.set_enabled(True)
        for token in (self.old.access_token, self.legacy_events.access_token):
            for method, modern in (("initialize", False), ("server/discover", True)):
                result = self.rpc("/mcp", method, modern=modern, token=token).json()["result"]
                self.assertNotIn("events", result["capabilities"])
            catalog = self.rpc("/mcp", "tools/list", token=token).json()["result"]["tools"]
            self.assertEqual({tool["name"] for tool in catalog},
                             {"ping", "echo", "list_sessions", "send_prompt", "get_status", "get_report", "list_tasks", "find_task"})
            self.assertNotIn("result", self.rpc("/mcp", "events/list", token=token).json())
        self.assertEqual(self.refresh(self.old.refresh_token, scope=EVENT_SCOPE).status_code, 400)
        self.assertEqual(self.refresh(self.old.refresh_token).json()["scope"], SCOPE)
        self.assertEqual(set(self.refresh(self.legacy_events.refresh_token).json()["scope"].split()), {SCOPE, EVENT_SCOPE})

    def test_events_approval_and_cross_resource_code_and_refresh(self):
        refused, _ = self.begin()
        self.assertEqual(parse_qs(refused.query).get("error"), ["invalid_scope"])
        self.store.set_enabled(True)
        for scope in (SCOPE, f"{SCOPE} {EVENT_SCOPE}"):
            denied, _ = self.begin(scope)
            self.assertEqual(parse_qs(denied.query).get("error"), ["invalid_scope"])
        for prefix, resource in (("", ORIGIN + EVENTS_PATH), ("/events", ORIGIN + "/mcp")):
            mismatch, _ = self.begin(prefix=prefix, resource=resource)
            self.assertEqual(parse_qs(mismatch.query).get("error"), ["invalid_target"])
        denied, _ = self.code(action="deny")
        self.assertEqual(denied["error"], ["access_denied"])
        self.assertNotIn("code", denied)
        values, verifier = self.code(EVENT_SCOPE)
        code, = values["code"]
        self.assertGreaterEqual(self.token(code, verifier, prefix="").status_code, 400)
        self.assertGreaterEqual(self.token(code, verifier, resource=ORIGIN + "/mcp").status_code, 400)
        self.assertGreaterEqual(self.token(code, "z" * 43).status_code, 400)
        token = self.token(code, verifier)
        self.assertEqual(token.status_code, 200)
        refresh = token.json()["refresh_token"]
        self.assertGreaterEqual(self.refresh(refresh).status_code, 400)
        self.assertGreaterEqual(self.refresh(self.old.refresh_token, "/events").status_code, 400)
        self.assertGreaterEqual(self.refresh(refresh, "/events", f"{EVENT_SCOPE} {SCOPE}").status_code, 400)
        self.assertEqual(self.refresh(refresh, "/events").json()["scope"], EVENT_SCOPE)

        path, verifier = self.begin(SCOPE, prefix="")
        legacy = MailboxOAuth(self.oauth_db, ORIGIN + "/mcp", metadata)
        self.assertFalse(self.provider.approve(path.path.rsplit("/", 1)[1]))
        self.assertTrue(legacy.approve(path.path.rsplit("/", 1)[1]))
        response = self.client.post(path.path, data={"action": "continue"}, headers={"Origin": ORIGIN},
                                    follow_redirects=False)
        query = parse_qs(urlsplit(response.headers["location"]).query)
        self.assertEqual(query["iss"], [ORIGIN + "/"])
        self.assertGreaterEqual(self.token(query["code"][0], verifier).status_code, 400)
        self.assertEqual(self.token(query["code"][0], verifier, prefix="").json()["scope"], SCOPE)

    def test_submission_discovery_is_authorized_only_on_tools_resource(self):
        self.store.set_enabled(True)
        wrong_scope = MailboxOAuth(self.oauth_db, ORIGIN + "/mcp", metadata, events_enabled=lambda: True)
        now = int(time.time())
        with wrong_scope.connect() as db:
            scope_only = wrong_scope.issue(db, [EVENT_SCOPE], uuid4().hex, now, now + 900)
        event_only = self.authorize()["access_token"]
        task_id = self.mailbox.send_prompt(self.session, "Synthetic report input", "synthetic-id")["task_id"]
        for modern in (False, True):
            with self.subTest(modern=modern):
                for name, args in (
                    ("list_tasks", {"session_id": self.session}),
                    ("find_task", {"session_id": self.session, "request_id": "synthetic-id"}),
                ):
                    params = {"name": name, "arguments": args}
                    response = self.rpc("/mcp", "tools/call", params, token=self.old.access_token, modern=modern)
                    self.assertEqual(response.status_code, 200)
                    output = response.json()["result"]["structuredContent"]
                    item = output["tasks"][0] if name == "list_tasks" else output["task"]
                    self.assertEqual(item["task_id"], task_id)
                    self.assertFalse(any(k in item for k in ("prompt", "report", "request_id")))
                    self.assertEqual(self.rpc("/mcp", "tools/call", params, modern=modern).status_code, 401)
                    self.assertEqual(self.rpc("/mcp", "tools/call", params, token=scope_only.access_token,
                                              modern=modern).status_code, 403)
                    self.assertEqual(self.rpc("/mcp", "tools/call", params, token=event_only,
                                              modern=modern).status_code, 401)
                    self.assertNotIn("result", self.rpc(EVENTS_PATH, "tools/call", params,
                                                        token=event_only, modern=modern).json())
        submit = {"name": "send_prompt", "arguments": {"session_id": self.session, "prompt": "Not accepted"}}
        self.assertEqual(self.rpc("/mcp", "tools/call", submit).status_code, 401)
        self.assertFalse(self.messages.with_name("submissions.jsonl").exists())

    def test_event_discovery_exposes_zero_tools_in_both_generations(self):
        self.store.set_enabled(True)
        token = self.authorize()["access_token"]
        for modern, discovery in ((False, "initialize"), (True, "server/discover")):
            result = self.rpc(EVENTS_PATH, discovery, token=token, modern=modern).json()["result"]
            self.assertIn("events", result["capabilities"])
            identity = (result.get("_meta", {}).get("io.modelcontextprotocol/serverInfo") if modern
                        else result.get("serverInfo"))
            # The modern SDK may put identity on the subsequent catalog response.
            if identity is None:
                catalog = self.rpc(EVENTS_PATH, "events/list", token=token).json()["result"]
                identity = catalog["_meta"]["io.modelcontextprotocol/serverInfo"]
            self.assertEqual((identity["name"], identity["version"]), ("Codex Mailbox Notifications", "1.0.0"))
            listed = self.rpc(EVENTS_PATH, "events/list", token=token, modern=modern).json()["result"]["events"]
            self.assertEqual(set(listed[0]["inputSchema"]["properties"]), {"session_id", "task_id", "all_sessions"})
            self.assertEqual(self.rpc(EVENTS_PATH, "tools/list", token=token, modern=modern).json()["result"]["tools"], [])
            for name in ("ping", "send_prompt", "list_sessions", "get_report", "list_tasks", "find_task"):
                r = self.rpc(EVENTS_PATH, "tools/call", {"name": name, "arguments": {}}, token=token, modern=modern)
                self.assertNotIn("result", r.json())
            self.assertEqual(self.rpc("/mcp", "tools/list", token=token, modern=modern).status_code, 401)
            self.assertEqual(self.rpc(EVENTS_PATH, "events/list", token=self.old.access_token, modern=modern).status_code, 401)

    def receiver(self, *, match=True, public=True, delivery_status=None):
        records = {"verified": [], "deliveries": []}

        async def resolve(_host, _port):
            return ["1.1.1.1" if public else "127.0.0.1"]

        async def receive(_url, _addresses, headers, body, _timeout, _response_limit):
            signed = (headers["webhook-id"] + "." + headers["webhook-timestamp"] + ".").encode() + body
            signature = "v1," + base64.b64encode(hmac.digest(KEY, signed, "sha256")).decode()
            self.assertTrue(any(hmac.compare_digest(signature, part)
                                for part in headers["webhook-signature"].split()))
            event = json.loads(body)
            if event.get("type") == "verification":
                records["verified"].append(True)
                return 200, json.dumps({"challenge": event["challenge"] if match else "different"}).encode()
            records["deliveries"].append(event)
            return (delivery_status(event) if delivery_status else 204), b""

        webhook = Webhook({"connectors.api.openai.com"}, resolver=resolve, requester=receive)
        self.events.state.events_rpc.webhook = webhook
        self.events.state.notification_dispatcher.webhook = webhook
        return webhook, records

    def subscribe(self, access, filters=None, *, target="fixture"):
        request = {"name": "mailbox.report_ready", "delivery": {
            "mode": "webhook", "url": "https://connectors.api.openai.com/" + target, "secret": SIGNING_SECRET}}
        if filters is not None:
            request["arguments"] = filters
        return self.rpc(EVENTS_PATH, "events/subscribe", request, token=access)

    def complete(self, session, prompt):
        task = self.mailbox.send_prompt(session, prompt, uuid4().hex)["task_id"]
        self.assertEqual(self.mailbox.claim_for_adapter(session)["task_id"], task)
        self.mailbox.adapter_update(session, task, "completed", report="Internal fixture report")
        return task

    def test_runtime_event_wire_signing_isolated_routing_and_restart(self):
        from runtime_notifications import RUNTIME_EVENT

        self.store.set_enabled(True)
        access = self.authorize()["access_token"]
        runtime = self.events.state.runtime_alerts
        runtime.observe("/synthetic", "0.200.0", "b" * 64, qualified=False)
        outcomes = iter((503, 204))
        webhook, observations = self.receiver(
            delivery_status=lambda event: next(outcomes) if event["name"] == RUNTIME_EVENT else 204)
        worker = self.events.state.notification_dispatcher
        worker.companion.webhook = webhook
        self.events.state.runtime_events_rpc.webhook = webhook
        self.assertIn("result", self.subscribe(access, {"all_sessions": True}).json())
        request = {"name": RUNTIME_EVENT, "arguments": {"runtime_alerts": True}, "delivery": {
            "mode": "webhook", "url": "https://connectors.api.openai.com/fixture", "secret": SIGNING_SECRET}}
        defs = self.rpc(EVENTS_PATH, "events/list", token=access).json()["result"]["events"]
        self.assertEqual([d["name"] for d in defs], ["mailbox.report_ready", RUNTIME_EVENT])
        self.assertEqual(self.rpc(EVENTS_PATH, "events/subscribe", request, token=self.old.access_token).status_code, 401)
        self.assertNotIn("result", self.rpc(EVENTS_PATH, "events/subscribe",
                                             {**request, "arguments": {"all_sessions": True}}, token=access).json())
        sub = self.rpc(EVENTS_PATH, "events/subscribe", request, token=access).json()["result"]["id"]
        self.assertEqual(self.rpc(EVENTS_PATH, "events/subscribe", request, token=access).json()["result"]["id"], sub)
        self.assertEqual(len(observations["verified"]), 3)
        runtime.observe("/synthetic", "0.200.0", "b" * 64, qualified=False)
        self.assertEqual(runtime.status()["pending"], 0)  # No backfill on subscribe.
        runtime.observe("/synthetic", "0.200.0", "a" * 64, qualified=False)
        self.complete(self.session, "Synthetic report")
        self.assertEqual(runtime.status()["pending"], 1)
        self.start_server()
        worker = self.events.state.notification_dispatcher
        worker.webhook = worker.companion.webhook = webhook
        runtime = self.events.state.runtime_alerts
        runtime.observe("/synthetic", "0.200.0", "a" * 64, qualified=False)
        self.assertEqual(self.client.portal.call(worker.dispatch_once)["delivered"], 1)
        self.assertEqual(self.client.portal.call(worker.companion.dispatch_once)["retrying"], 1)
        with runtime.connect() as db:
            db.execute("UPDATE notification_deliveries SET next_attempt_at='2000-01-01T00:00:00.000Z'")
        self.assertEqual(self.client.portal.call(worker.companion.dispatch_once)["delivered"], 1)
        self.assertEqual([x["name"] for x in observations["deliveries"]],
                         ["mailbox.report_ready", RUNTIME_EVENT, RUNTIME_EVENT])
        self.assertEqual(observations["deliveries"][1]["eventId"], observations["deliveries"][2]["eventId"])
        alert = observations["deliveries"][1]
        self.assertEqual(alert["data"]["fingerprint"], "a" * 64)
        self.assertEqual(alert["data"]["execution_held"], True)
        self.assertEqual(self.client.portal.call(worker.companion.dispatch_once)["attempted"], 0)
        runtime.observe("/synthetic", "0.200.0", "a" * 64, qualified=True)
        runtime.observe("/synthetic", "0.200.0", "a" * 64, qualified=False)
        self.assertEqual(runtime.status()["pending"], 1)
        self.store.set_enabled(False)
        self.assertEqual(self.client.portal.call(worker.companion.dispatch_once)["attempted"], 0)
        self.store.set_enabled(True)
        self.assertEqual(self.client.portal.call(worker.companion.dispatch_once)["attempted"], 0)

    def test_exact_task_and_all_filters_and_callback_safety(self):
        self.store.set_enabled(True)
        access = self.authorize()["access_token"]
        task = self.mailbox.send_prompt(self.session, "fixture pending task")["task_id"]
        _, observations = self.receiver()
        for filters in ({"session_id": self.session}, {"task_id": task},
                        {"session_id": self.session, "task_id": task}, {"all_sessions": True}):
            result = self.subscribe(access, filters)
            self.assertTrue("result" in result.json(), result.json().get("error"))
        rows = self.store.list_subscriptions(include_principal=True)
        self.assertEqual({(row["session_filter"], row["task_filter"]) for row in rows},
                         {(self.session, None), (None, task), (self.session, task), (None, None)})
        self.assertTrue(all(row["principal"].startswith("events:") for row in rows))
        self.assertEqual(len(observations["verified"]), 4)
        self.assertNotIn("result", self.subscribe(access, {"session_id": self.other, "task_id": task}).json())
        self.assertNotIn("result", self.subscribe(access, {"session_id": "f" * 32}).json())
        for ambiguous in (None, {}, {"session_id": None}, {"all_sessions": False},
                          {"session_id": self.session, "all_sessions": True}):
            self.assertNotIn("result", self.subscribe(access, ambiguous).json())
        self.assertEqual(len(observations["verified"]), 4)
        self.receiver(match=False)
        self.assertNotIn("result", self.subscribe(access, {"all_sessions": True}, target="wrong-echo").json())
        _, refused = self.receiver(public=False)
        self.assertNotIn("result", self.subscribe(access, {"all_sessions": True}, target="unsafe-dns").json())
        self.assertEqual(len(refused["verified"]), 0)
        self.assertEqual(len(self.store.list_subscriptions()), 4)

    def test_shared_outbox_after_restart_delivers_only_dedicated_match_once(self):
        self.complete(self.session, "Before opt-in")
        self.store.set_enabled(True)
        access = self.authorize()["access_token"]
        self.receiver()
        self.assertIn("result", self.subscribe(access, {"session_id": self.session}).json())
        self.complete(self.other, "Wrong linked session")
        task = self.complete(self.session, "Future exact match")
        self.assertEqual(self.store.status()["pending"], 1)
        self.client.portal.call(self.events.state.notification_dispatcher.stop)
        self.start_server()
        worker = self.events.state.notification_dispatcher
        self.client.portal.call(worker.stop)
        _, observations = self.receiver()
        self.assertEqual(self.client.portal.call(worker.dispatch_once)["delivered"], 1)
        self.assertEqual(self.client.portal.call(worker.dispatch_once)["attempted"], 0)
        row, = observations["deliveries"]
        self.assertEqual(row["data"], {"task_id": task, "session_id": self.session, "status": "completed"})
        self.assertEqual(self.mailbox.get_report(task)["report"], "Internal fixture report")

    def test_disable_and_revoke_cancel_only_resource_scoped_rows(self):
        self.store.set_enabled(True)
        auth = self.authorize()
        self.receiver()
        self.assertIn("result", self.subscribe(auth["access_token"], {"session_id": self.session}).json())
        self.complete(self.session, "Before disable")
        self.assertEqual(self.store.status()["pending"], 1)
        self.store.set_enabled(False)
        self.assertEqual(self.store.status()["pending"], 0)
        self.assertEqual(self.rpc(EVENTS_PATH, "events/list", token=auth["access_token"]).status_code, 404)
        self.store.set_enabled(True)
        self.assertEqual(self.store.status()["subscriptions_active"], 0)
        self.assertIn("result", self.subscribe(auth["access_token"], {"session_id": self.session}).json())
        self.complete(self.session, "Before revocation")
        self.assertEqual(self.store.status()["pending"], 1)
        form = {"client_id": CHATGPT_CLIENT, "token": auth["refresh_token"]}
        self.assertEqual(self.client.post("/revoke", data=form).status_code, 200)
        self.assertEqual(self.store.status()["subscriptions_active"], 1)
        self.assertEqual(self.client.post("/events/revoke", data=form).status_code, 200)
        self.assertEqual(self.store.status()["subscriptions_active"], 0)
        self.assertEqual(self.store.status()["pending"], 0)
        self.assertEqual(self.rpc("/mcp", "tools/list", token=self.old.access_token).status_code, 200)

    def test_retire_legacy_subscriptions_preserving_ledger_and_tools(self):
        self.store.set_enabled(True)
        legacy = MailboxOAuth(self.oauth_db, ORIGIN + "/mcp", metadata, events_enabled=lambda: True)
        family = legacy.event_principal(self.legacy_events.access_token)
        self.store.create_subscription("legacy", family, "https://connectors.api.openai.com/legacy",
                                       SIGNING_SECRET, expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                                       session_filter=self.session, challenge_verified=True)
        task = self.complete(self.session, "Legacy pending event")
        self.assertEqual(self.store.status()["pending"], 1)
        self.start_server()
        record, = self.store.list_subscriptions()
        self.assertFalse(record["active"])
        self.assertEqual(self.store.status()["pending"], 0)
        self.assertEqual(self.store.status()["disabled"], 1)
        self.assertTrue(self.mailbox.get_report(task)["ready"])
        self.assertTrue(legacy.event_grant_live(family))
        self.assertEqual(self.rpc("/mcp", "tools/list", token=self.legacy_events.access_token).status_code, 200)

    def test_bad_events_oauth_storage_leaves_pull_available(self):
        self.oauth_db.with_name(EVENTS_DATABASE).chmod(0o644)
        with patch("oauth_server.logging.getLogger"):
            self.start_server()
        self.assertIsNone(self.events)
        self.assertEqual(self.rpc(EVENTS_PATH, "server/discover").status_code, 503)
        self.assertEqual(self.rpc("/mcp", "tools/list", token=self.old.access_token).status_code, 200)

    def test_expired_dedicated_grant_and_unlinked_session_fence_delivery(self):
        self.store.set_enabled(True)
        auth = self.authorize()
        _, observations = self.receiver()
        token = auth["access_token"]
        self.assertIn("result", self.subscribe(token, {"session_id": self.session}).json())
        self.complete(self.session, "Before grant expiry")
        with self.provider.connect() as db:
            db.execute("UPDATE credentials SET expires=1 WHERE kind='refresh'")
        worker = self.events.state.notification_dispatcher
        self.assertEqual(self.client.portal.call(worker.dispatch_once)["delivered"], 0)
        self.assertEqual(observations["deliveries"], [])
        self.assertNotIn("result", self.subscribe(token, {"session_id": self.session}).json())

        fresh = self.authorize()["access_token"]
        self.assertIn("result", self.subscribe(fresh, {"session_id": self.session}).json())
        task = self.complete(self.session, "Before unlink")
        self.mailbox.unregister_if_idle(self.session)
        self.journal.unlink(self.session)
        self.assertEqual(self.store.status()["pending"], 0)
        self.assertEqual(self.client.portal.call(worker.dispatch_once)["delivered"], 0)
        self.assertEqual(observations["deliveries"], [])
        self.assertTrue(self.mailbox.get_report(task)["ready"])

    def test_status_distinguishes_exact_coverage_from_all_sessions(self):
        self.store.set_enabled(True)
        access = self.authorize()["access_token"]
        self.receiver()
        self.assertIn("result", self.subscribe(access, {"session_id": self.session}).json())
        self.assertIn("result", self.subscribe(access, {"all_sessions": True}).json())
        runtime = self.root / ".mailbox_runtime"
        runtime.mkdir(mode=0o700)
        pinned = runtime / "ngrok-origin"
        pinned.write_text(ORIGIN + "\n")
        pinned.chmod(0o600)
        args = parser().parse_args(["notifications", "status", "--session", self.session])
        output = StringIO()
        with redirect_stdout(output):
            notification_command(args, self.root)
        self.assertIn("Eligible active subscriptions covering selected linked session: 2", output.getvalue())
        self.assertIn("Eligible subscriptions restricted to this session without a task filter: 1", output.getvalue())
        self.assertNotIn("connectors.api.openai.com", output.getvalue())
        self.assertNotIn(SIGNING_SECRET, output.getvalue())

    def test_software_rollback_keeps_reports_without_reviving_dedicated_deliveries(self):
        self.store.set_enabled(True)
        access = self.authorize()["access_token"]
        self.receiver()
        self.assertIn("result", self.subscribe(access, {"session_id": self.session}).json())
        task = self.complete(self.session, "Before rollback")
        self.assertEqual(self.store.status()["pending"], 1)
        self.store.set_enabled(False)
        previous, _ = build_app(ORIGIN, self.oauth_db, metadata, mailbox_db=self.messages,
                                adapter_db=self.adapter)
        self.enterContext(patch.object(previous.state.notification_dispatcher, "start", new_callable=AsyncMock))
        self.client = self.enterContext(TestClient(previous, base_url=ORIGIN))
        self.assertEqual(self.rpc(EVENTS_PATH, "server/discover", token=access).status_code, 404)
        self.assertEqual(self.rpc("/mcp", "tools/list", token=access).status_code, 401)
        self.assertEqual(self.rpc("/mcp", "tools/list", token=self.old.access_token).status_code, 200)
        self.assertTrue(self.mailbox.get_report(task)["ready"])
        self.assertEqual(self.store.status()["subscriptions_active"], 0)
        self.assertEqual(self.store.status()["pending"], 0)
        self.assertTrue(self.oauth_db.with_name(EVENTS_DATABASE).is_file())


class DeploymentToolWireTests(unittest.TestCase):
    rpc = DedicatedEventsTests.rpc

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        database = self.root / "oauth.db"
        self.revision = "a" * 40
        self.family = uuid4().hex
        self.cutover = uuid4().hex
        from deployment_acceptance import Acceptance
        self.state = Acceptance(self.root / Acceptance.filename)
        self.adapter = self.root / "adapter" / "adapter.db"
        self.adapter.parent.mkdir(mode=0o700)
        self.runtime_identity = fixture_runtime()
        self.state.create(self.revision, self.cutover, self.family)
        self.app, events, provider = build_production_app(
            ORIGIN, database, metadata, acceptance=self.state, revision=self.revision,
            adapter_db=self.adapter, runtime=lambda: self.runtime_identity)
        self.events_server = events.state.mcp_server
        events.state.notification_dispatcher.start = AsyncMock()
        tools = MailboxOAuth(database, ORIGIN + "/mcp", metadata)
        now = int(time.time())
        with tools.connect() as db:
            self.token = tools.issue(db, [SCOPE], self.family, now, now + 900).access_token
            self.other = tools.issue(db, [SCOPE], uuid4().hex, now, now + 900).access_token
            self.wrong_scope = tools.issue(db, [EVENT_SCOPE], self.family, now, now + 900).access_token
        with provider.connect() as db:
            self.event_token = provider.issue(db, [EVENT_SCOPE], self.family, now, now + 900).access_token
        events.state.notification_store.set_enabled(True)
        self.client = self.enterContext(TestClient(self.app, base_url=ORIGIN))

    def call(self, token, arguments=None, *, path="/mcp", modern=True):
        return self.rpc(path, "tools/call", {"name": "deployment_acceptance", "arguments": arguments or {}},
                        token=token, modern=modern)

    def test_roundtrip_on_both_protocols_and_resource_isolation(self):
        open_fixture_window(self.state, self.revision)
        self.assertEqual(self.call(None).status_code, 401)
        self.assertEqual(self.call(self.wrong_scope).status_code, 403)
        self.assertTrue(self.call(self.other).json()["result"]["isError"])
        wrong_resource = self.call(self.event_token).status_code
        self.assertEqual(wrong_resource, 401)
        events = self.rpc(EVENTS_PATH, "tools/list", token=self.event_token).json()["result"]
        self.assertEqual(events["tools"], [])
        self.assertIn("error", self.call(self.event_token, path=EVENTS_PATH).json())
        for modern in (False, True):
            catalog = self.rpc("/mcp", "tools/list", token=self.token, modern=modern).json()["result"]
            self.assertIn("deployment_acceptance", {tool["name"] for tool in catalog["tools"]})
            response = self.call(self.token, modern=modern)
            self.assertEqual(response.headers["cache-control"], "no-store")
            challenge = response.json()["result"]["structuredContent"]
            self.assertEqual(challenge["revision"], self.revision)
            self.assertEqual(self.state.decision(), "waiting")
        args = {key: challenge[key] for key in ("cutover", "challenge")}
        self.assertTrue(self.call(self.other, args).json()["result"]["isError"])
        self.assertEqual(self.state.decision(), "waiting")
        result = self.call(self.token, args).json()["result"]["structuredContent"]
        self.assertTrue(result["acknowledged"])
        self.assertNotIn("challenge", result)
        self.assertEqual(self.state.decision(), "accepted")
        self.assertTrue(self.call(self.token, args).json()["result"]["isError"])

    def test_verification_admission_fence_prevents_new_tasks(self):
        open_fixture_window(self.state, self.revision)
        response = self.rpc("/mcp", "tools/call", {"name": "send_prompt", "arguments": {}}, token=self.token)
        self.assertIn("paused during deployment verification", response.json()["result"]["content"][0]["text"])

    def echo_call(self, message, token=None, *, path="/mcp", modern=True):
        return self.rpc(path, "tools/call", {"name": "echo", "arguments": {"message": message}},
                        token=token, modern=modern)

    def enable_fixture_echo(self):
        import sqlite3
        from adapter.journal import Journal
        from deployment_observations import LINKS

        self.message_store = Mailbox(self.root / "messages.db")
        with self.message_store.connect() as db:
            db.executemany("INSERT INTO sessions (session_id,name,created_at,updated_at) VALUES (?,?,?,?)",
                           [(sid, "Fixture mailbox", "2026-01-01", "2026-01-01") for sid in LINKS])
        self.message_store.send_prompt(next(iter(LINKS)), "synthetic sensitive-looking prompt", "synthetic-other-request")
        Journal(self.adapter)
        self.adapter.chmod(0o600)
        with sqlite3.connect(self.adapter) as db:
            db.executemany("INSERT INTO links VALUES (?,?,?,?,?,?)",
                           [(sid, thread, "Fixture", "/socket", str(self.root), 0) for sid, thread in LINKS.items()])
        with self.state.transaction() as db:
            from deployment_acceptance import ECHO_REQUIRED
            db.execute("UPDATE cutover SET policy=? WHERE id=1", (ECHO_REQUIRED,))

    def observe_fixture(self, token=None, exclude=()):
        import sqlite3
        from datetime import UTC, datetime
        from deployment_observations import LINKS, MARKER

        now = self.state.clock()
        # The real tool enrichment uses wall clock; for fake-window fixtures use
        # the same clock in that function while still exercising the real DB and handler.
        current = datetime.fromtimestamp(now, UTC)
        at = current.isoformat(timespec="microseconds")
        with sqlite3.connect(self.adapter) as db:
            db.executemany("INSERT OR REPLACE INTO health VALUES (?,?,?)", [(sid, "connected", at) for sid in LINKS])
        with patch("mailbox_session_metadata.datetime", wraps=datetime) as wall:
            wall.now.return_value = current
            for name in ("ping", "list_sessions", "echo"):
                if name in exclude:
                    continue
                args = {"message": MARKER + self.cutover} if name == "echo" else {}
                result = self.rpc("/mcp", "tools/call", {"name": name, "arguments": args}, token=token or self.token)
                self.assertFalse(result.json()["result"].get("isError", False))

    def open_echo_window(self):
        self.runtime_identity = fixture_runtime(self.state.clock())
        open_fixture_window(self.state, self.revision, self.runtime_identity)
        self.observe_fixture()

    def echo_message(self, op="probe", **changes):
        from deployment_echo import PREFIX
        args = {"op": op, "revision": self.revision, "cutover": self.cutover, **changes}
        return PREFIX + json.dumps(args, separators=(",", ":"))

    def test_exact_original_descriptors_and_stale_catalog_echo_roundtrip(self):
        self.enable_fixture_echo()
        self.open_echo_window()
        provider_catalog = self.rpc("/mcp", "tools/list", token=self.token).json()["result"]["tools"]
        cache = provider_catalog[:6]
        expected = "7e9f2eb42164c71266603731ba2770ada4be938af4d53a9ae55bb2023434e780"
        self.assertEqual([x["name"] for x in cache],
                         ["ping", "echo", "list_sessions", "send_prompt", "get_status", "get_report"])
        self.assertEqual(hashlib.sha256(json.dumps(cache, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                         expected)
        for modern in (False, True):
            outcome = self.echo_call(self.echo_message(), self.token, modern=modern)
            self.assertEqual(outcome.headers["cache-control"], "no-store")
            result = outcome.json()["result"]
            self.assertEqual(set(result["structuredContent"]), {"result"})
            value = json.loads(result["structuredContent"]["result"])
            self.assertEqual(value["checks"]["list_count"], 1)
            self.assertFalse(value["checks"]["find_found"])
            self.assertNotIn("synthetic", result["structuredContent"]["result"])
            self.assertEqual(self.state.decision(), "waiting")
        confirmed = self.echo_call(self.echo_message("ack", challenge=value["challenge"]), self.token).json()["result"]
        self.assertTrue(json.loads(confirmed["structuredContent"]["result"])["acknowledged"])
        self.assertNotIn("challenge", confirmed["structuredContent"]["result"])
        self.assertEqual(self.state.decision(), "accepted")
        self.assertTrue(self.echo_call(self.echo_message("ack", challenge=value["challenge"]), self.token)
                        .json()["result"]["isError"])
        with self.message_store.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM notification_events").fetchone()[0], 0)

    def test_echo_opt_in_scope_errors_and_lookalikes(self):
        from deployment_echo import PREFIX
        open_fixture_window(self.state, self.revision)
        self.assertTrue(self.echo_call(self.echo_message(), self.token).json()["result"]["isError"])
        self.enable_fixture_echo()
        self.assertEqual(self.echo_call(self.echo_message()).status_code, 401)
        self.assertEqual(self.echo_call(self.echo_message(), self.wrong_scope).status_code, 403)
        self.assertEqual(self.echo_call(self.echo_message(), self.event_token).status_code, 401)
        self.assertIn("error", self.echo_call(self.echo_message(), self.event_token, path=EVENTS_PATH).json())
        for data in (PREFIX + "x" * 520, self.echo_message(session_id="f"*32), self.echo_message(cutover="f"*32),
                     self.echo_message(revision="f"*40), PREFIX + '{"op":"probe","op":"ack"}', PREFIX + "[]"):
            self.assertTrue(self.echo_call(data, self.token).json()["result"]["isError"])
        for message in ("a normal echo", " " + self.echo_message(), PREFIX.replace(":v1", ":v2") + "{}",
                        PREFIX.rstrip(), "text " + PREFIX):
            x = self.echo_call(message, self.token).json()["result"]["structuredContent"]["result"]
            self.assertEqual(x, "Message received locally: " + message)
        self.assertTrue(self.echo_call(self.echo_message(), self.other).json()["result"]["isError"])

    def test_echo_ack_requires_echo_probe_and_rejects_failed_fixed_lookup(self):
        from deployment_echo import PROBE_SESSION
        self.enable_fixture_echo()
        self.open_echo_window()
        self.assertTrue(self.call(self.token).json()["result"]["isError"])
        self.assertTrue(self.echo_call(self.echo_message("ack", challenge="f" * 64), self.token)
                        .json()["result"]["isError"])
        self.message_store.send_prompt(PROBE_SESSION, "Synthetic collision", "phase6p-probe-" + self.cutover)
        self.assertTrue(self.echo_call(self.echo_message(), self.token).json()["result"]["isError"])
        self.assertEqual(self.state.decision(), "waiting")

    def test_echo_challenge_is_not_valid_for_the_other_eligible_grant_or_after_deadline(self):
        self.enable_fixture_echo()
        self.state.clock = lambda: self.echo_now
        self.echo_now = 100
        self.open_echo_window()
        oauth = MailboxOAuth(self.root / "oauth.db", ORIGIN + "/mcp", metadata)
        other_family = uuid4().hex
        now = int(time.time())
        with oauth.connect() as db:
            other = oauth.issue(db, [SCOPE], other_family, now, now + 900).access_token
        with self.state.transaction() as db:
            db.execute("UPDATE cutover SET family=family || ':' || ? WHERE id=1", (other_family,))
        proof = self.echo_call(self.echo_message(), self.token).json()["result"]["structuredContent"]
        challenge = json.loads(proof["result"])["challenge"]
        self.assertTrue(self.echo_call(self.echo_message("ack", challenge=challenge), other).json()["result"]["isError"])
        self.echo_now += 900
        self.assertTrue(self.echo_call(self.echo_message("ack", challenge=challenge), self.token)
                        .json()["result"]["isError"])
        self.assertEqual(self.state.decision(), "expired")

    def test_echo_concurrent_ack_creates_one_receipt_reopened_from_disk(self):
        from concurrent.futures import ThreadPoolExecutor
        from deployment_acceptance import Acceptance

        self.enable_fixture_echo()
        self.open_echo_window()
        proof = self.echo_call(self.echo_message(), self.token).json()["result"]["structuredContent"]
        challenge = json.loads(proof["result"])["challenge"]
        self.assertTrue(self.call(self.token, {"cutover": self.cutover, "challenge": challenge})
                        .json()["result"]["isError"])

        def acknowledge(_):
            result = self.echo_call(self.echo_message("ack", challenge=challenge), self.token).json()["result"]
            return not result.get("isError", False)

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(acknowledge, range(8))), 1)
        self.assertEqual(Acceptance(self.state.path).decision(), "accepted")

    def start_echo_guard(self):
        from test_deployment_guard import FixtureMaintenance

        self.enable_fixture_echo()
        self.echo_now = 100
        self.state.clock = lambda: self.echo_now
        self.maintenance = FixtureMaintenance(self.root)
        self.maintenance.quiet = True
        self.maintenance.acceptance_runtime = lambda: self.runtime_identity
        verify = self.maintenance.verify_target
        self.maintenance.verify_target = lambda: verify() or self.runtime_identity
        self.assertEqual(self.reopen_guard().step(), "remote")
        self.observe_fixture()

    def reopen_guard(self):
        from deployment_acceptance import Acceptance
        from deployment_guard import Guard

        state = Acceptance(self.state.path, clock=lambda: self.echo_now)
        return Guard(state, self.maintenance, self.revision, wait_until=300,
                     cutover_seconds=60, recovery_seconds=60, echo_required=True, cutover=self.cutover)

    def test_guard_rejects_dedicated_route_without_consuming_echo_receipt(self):
        self.start_echo_guard()
        self.assertTrue(self.call(self.token).json()["result"]["isError"])
        bad = {"cutover": self.cutover, "challenge": "a"*64}
        self.assertTrue(self.call(self.token, bad).json()["result"]["isError"])
        self.assertEqual(self.reopen_guard().step(), "remote")
        receipt = self.echo_call(self.echo_message(), self.token).json()["result"]["structuredContent"]
        challenge = json.loads(receipt["result"])["challenge"]
        ack = self.echo_call(self.echo_message("ack", challenge=challenge), self.token).json()["result"]
        self.assertTrue(json.loads(ack["structuredContent"]["result"])["acknowledged"])
        self.echo_now += 901
        self.assertEqual(self.reopen_guard().step(), "accepted")

    def test_guard_rejects_persisted_dedicated_or_missing_receipt_and_rolls_back(self):
        self.start_echo_guard()
        with self.state.transaction() as db:
            db.execute("""UPDATE cutover SET received=100, received_family=?,
                          received_path='dedicated-v1', receipt_proof=?""", (self.family, "1"*64))
        self.maintenance.add_row("newer")
        self.assertEqual(self.reopen_guard().step(), "remote")
        self.echo_now += 900
        self.assertEqual(self.reopen_guard().step(), "rolled_back")
        import sqlite3
        with sqlite3.connect(self.maintenance.records) as db:
            self.assertEqual(db.execute("SELECT report FROM reports ORDER BY rowid").fetchall(),
                             [("original",), ("newer",)])

    def test_guard_rejects_corrupted_or_incomplete_echo_evidence(self):
        cases = {
            "missing": None, "malformed": '{"bad":',
            "only_list": {"find_found": "remove"}, "only_find": {"list_count": "remove"},
            "failed_find": {"find_found": True}, "failed_list": {"list_count": 0},
            "other_cutover": {"cutover": "f"*32}, "other_revision": {"revision": "f"*40},
            "other_family": {"family": "f"*32}, "different_session": {"session_id": "f"*32},
            "stale_probe": {"observed": 99.0}, "late_probe": {"observed": 101.0},
        }
        self.start_echo_guard()
        challenge = json.loads(self.echo_call(self.echo_message(), self.token)
                               .json()["result"]["structuredContent"]["result"])["challenge"]
        self.echo_call(self.echo_message("ack", challenge=challenge), self.token)
        with self.state.transaction() as db:
            original = db.execute("SELECT evidence FROM echo_probes WHERE family=?", (self.family,)).fetchone()[0]
        for kind, change in cases.items():
            with self.subTest(kind=kind):
                with self.state.transaction() as db:
                    if change is None:
                        db.execute("DELETE FROM echo_probes WHERE family=?", (self.family,))
                    else:
                        value = json.loads(original)
                        if isinstance(change, dict):
                            for key, update in change.items():
                                if update == "remove":
                                    del value[key]
                                else:
                                    value[key] = update
                            text = json.dumps(value, separators=(",", ":"), sort_keys=True)
                        else:
                            text = change
                        db.execute("INSERT OR REPLACE INTO echo_probes VALUES (?,?)", (self.family, text))
                self.assertEqual(self.reopen_guard().step(), "remote")
        with self.state.transaction() as db:
            db.execute("UPDATE cutover SET received_path=NULL")
        self.echo_now += 900
        self.assertEqual(self.reopen_guard().step(), "rolled_back")

    def test_failed_probe_saves_no_evidence_and_does_not_dispatch(self):
        from deployment_echo import PROBE_SESSION, probe_request_id

        self.start_echo_guard()
        # A conflicting existing ID represents a failed expected-miss check.
        self.message_store.send_prompt(PROBE_SESSION, "Synthetic collision", probe_request_id(self.cutover))
        self.assertTrue(self.echo_call(self.echo_message(), self.token).json()["result"]["isError"])
        with self.state.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM echo_probes").fetchone()[0], 0)
        self.assertEqual(self.reopen_guard().step(), "remote")
        self.echo_now += 900
        self.assertEqual(self.reopen_guard().step(), "rolled_back")

    def test_interrupted_receipt_transaction_can_be_retried_after_restart(self):
        from contextlib import contextmanager

        self.start_echo_guard()
        challenge = json.loads(self.echo_call(self.echo_message(), self.token)
                               .json()["result"]["structuredContent"]["result"])["challenge"]
        original = self.state.transaction

        @contextmanager
        def interrupted():
            with original() as db:
                yield db
                raise RuntimeError()

        with patch.object(self.state, "transaction", interrupted), self.assertRaises(RuntimeError):
            self.state.exchange(self.revision, self.family, challenge, self.cutover, echo=True,
                                runtime=lambda: self.runtime_identity)
        self.assertEqual(self.reopen_guard().step(), "remote")
        ack = self.echo_call(self.echo_message("ack", challenge=challenge), self.token).json()["result"]
        self.assertTrue(json.loads(ack["structuredContent"]["result"])["acknowledged"])
        self.assertEqual(self.reopen_guard().step(), "accepted")

    def test_guard_does_not_infer_legacy_or_drifted_receipt_policy(self):
        self.start_echo_guard()
        challenge = json.loads(self.echo_call(self.echo_message(), self.token)
                               .json()["result"]["structuredContent"]["result"])["challenge"]
        ack = self.echo_call(self.echo_message("ack", challenge=challenge), self.token).json()["result"]
        self.assertTrue(json.loads(ack["structuredContent"]["result"])["acknowledged"])
        with self.state.transaction() as db:
            db.execute("ALTER TABLE cutover DROP COLUMN policy")
        self.assertEqual(self.reopen_guard().step(), "remote")
        self.echo_now += 900
        self.assertEqual(self.reopen_guard().step(), "rolled_back")

    def test_failed_fixed_list_saves_no_evidence(self):
        self.start_echo_guard()
        with self.message_store.connect() as db:
            db.execute("DELETE FROM tasks")
        self.assertTrue(self.echo_call(self.echo_message(), self.token).json()["result"]["isError"])
        with self.state.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM echo_probes").fetchone()[0], 0)
        self.echo_now += 900
        self.assertEqual(self.reopen_guard().step(), "rolled_back")

    def test_guard_rechecks_evidence_after_local_verification(self):
        self.start_echo_guard()
        challenge = json.loads(self.echo_call(self.echo_message(), self.token)
                               .json()["result"]["structuredContent"]["result"])["challenge"]
        ack = self.echo_call(self.echo_message("ack", challenge=challenge), self.token).json()["result"]
        self.assertTrue(json.loads(ack["structuredContent"]["result"])["acknowledged"])

        def local_verification():
            with self.state.transaction() as db:
                db.execute("DELETE FROM echo_probes")

        self.maintenance.verify_target = local_verification
        self.assertEqual(self.reopen_guard().step(), "rolled_back")

    def test_handler_observation_omissions_and_bad_results_prevent_receipt(self):
        for kind in ("ping", "list_sessions", "echo"):
            with self.subTest(kind=kind):
                if kind == "ping":
                    self.start_echo_guard()
                with self.state.transaction() as db:
                    db.execute("DELETE FROM observations")
                self.observe_fixture(exclude=(kind,))
                result = self.echo_call(self.echo_message(), self.token).json()["result"]
                self.assertTrue(result["isError"])
                self.assertEqual(self.reopen_guard().step(), "remote")
        self.echo_now += 899
        self.assertEqual(self.reopen_guard().step(), "remote")
        self.echo_now += 1
        self.assertEqual(self.reopen_guard().step(), "rolled_back")

    def test_old_health_and_stale_observations_do_not_issue_challenge(self):
        self.enable_fixture_echo()
        self.echo_now = 100
        self.state.clock = lambda: self.echo_now
        self.runtime_identity = fixture_runtime(200)
        open_fixture_window(self.state, self.revision, self.runtime_identity)
        self.observe_fixture()
        self.assertTrue(self.echo_call(self.echo_message(), self.token).json()["result"]["isError"])
        self.echo_now = 201
        self.observe_fixture()
        value = self.echo_call(self.echo_message(), self.token).json()["result"]["structuredContent"]
        self.assertEqual(len(json.loads(value["result"])["observations"]["list_sessions"]["value"]), 4)
        self.echo_now += 91
        self.assertTrue(self.echo_call(self.echo_message(), self.token).json()["result"]["isError"])

    def test_guard_detects_replaced_adapter_after_valid_ack(self):
        self.start_echo_guard()
        probe = json.loads(self.echo_call(self.echo_message(), self.token)
                           .json()["result"]["structuredContent"]["result"])
        self.assertTrue(json.loads(self.echo_call(self.echo_message("ack", challenge=probe["challenge"]), self.token)
                                   .json()["result"]["structuredContent"]["result"])["acknowledged"])
        self.runtime_identity["adapter"][2] += 1
        self.assertEqual(self.reopen_guard().step(), "rolled_back")

    def test_registry_and_negative_handler_results_are_mandatory(self):
        from unittest.mock import patch
        from mcp import types
        from mailbox_store import Mailbox

        self.start_echo_guard()
        with patch.object(Mailbox, "find_task", return_value={"found": False, "task": None}):
            self.assertTrue(self.echo_call(self.echo_message(), self.token).json()["result"]["isError"])
        self.events_server.add_request_handler("tools/list", types.PaginatedRequestParams,
                                               AsyncMock(return_value=types.ListToolsResult(
                                                   tools=[types.Tool(name="fixture", inputSchema={"type":"object"})])))
        self.assertTrue(self.echo_call(self.echo_message(), self.token).json()["result"]["isError"])
        self.echo_now += 900
        self.assertEqual(self.reopen_guard().step(), "rolled_back")
