import base64
import hashlib
import json
import re
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4
from urllib.parse import parse_qs, urlsplit

from mcp.server.auth.provider import AuthorizationParams, AuthorizeError, TokenError
from starlette.testclient import TestClient

from adapter.journal import Journal, Link, journal_database
from mailbox_store import Mailbox
from mailbox_oauth import (
    CHATGPT_CLIENT,
    CHATGPT_REDIRECT,
    EVENT_SCOPE,
    SCOPE,
    MailboxOAuth,
    event_grant_live_readonly,
)
from oauth_server import build_app
from notification_webhook import Webhook


RESOURCE = "https://mailbox.example.test/mcp"


async def metadata():
    return {
        "client_id": CHATGPT_CLIENT,
        "redirect_uris": [CHATGPT_REDIRECT],
        "token_endpoint_auth_methods_supported": ["none"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }


class MailboxOAuthEventGrantTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "oauth.db"
        self.enabled = False
        self.provider = MailboxOAuth(
            self.db, RESOURCE, metadata, events_enabled=lambda: self.enabled
        )
        self.client = await self.provider.get_client(CHATGPT_CLIENT)
        self.verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(self.verifier.encode()).digest()
        ).decode().rstrip("=")
        self.base_params = {
            "state": "local-test-state",
            "code_challenge": challenge,
            "redirect_uri": CHATGPT_REDIRECT,
            "redirect_uri_provided_explicitly": True,
            "resource": RESOURCE,
        }

    def params(self, scopes):
        return AuthorizationParams(scopes=scopes, **self.base_params)

    async def issue(self, scopes):
        redirect = await self.provider.authorize(self.client, self.params(scopes))
        parsed = urlsplit(redirect)
        reference = parsed.path.rsplit("/", 1)[1]
        key = parse_qs(parsed.query)["key"][0]
        self.assertTrue(self.provider.approve(reference))
        approval = self.provider.finish(reference, key, True)
        self.assertEqual(approval.status, "granted")
        code = await self.provider.load_authorization_code(self.client, approval.code)
        self.assertIsNotNone(code)
        return await self.provider.exchange_authorization_code(self.client, code)

    async def test_event_scopes_require_explicit_enabled_consent(self):
        self.assertEqual(SCOPE, "mailbox:tools")
        self.assertEqual(EVENT_SCOPE, "mailbox:events")

        # Existing tool grants retain the old behavior while event support is off.
        await self.provider.authorize(self.client, self.params([SCOPE]))
        for requested in ([EVENT_SCOPE], [SCOPE, EVENT_SCOPE]):
            with self.assertRaises(AuthorizeError):
                await self.provider.authorize(self.client, self.params(requested))

    async def test_approval_scopes_exposes_only_live_allowlisted_scope_labels(self):
        async def pending(scopes):
            redirect = await self.provider.authorize(self.client, self.params(scopes))
            parsed = urlsplit(redirect)
            return parsed.path.rsplit("/", 1)[1]

        tool_ref = await pending([SCOPE])
        self.assertEqual(self.provider.approval_scopes(tool_ref), (SCOPE,))
        self.assertIsNone(self.provider.approval_scopes("../bad"))
        self.assertTrue(self.provider.approve(tool_ref))
        self.assertIsNone(self.provider.approval_scopes(tool_ref))

        self.enabled = True
        event_ref = await pending([EVENT_SCOPE])
        self.assertEqual(self.provider.approval_scopes(event_ref), (EVENT_SCOPE,))
        union_ref = await pending([EVENT_SCOPE, SCOPE])
        self.assertEqual(self.provider.approval_scopes(union_ref), (SCOPE, EVENT_SCOPE))
        with self.provider.connect() as db:
            db.execute("UPDATE approvals SET expires = 1 WHERE reference = ?", (union_ref,))
        self.assertIsNone(self.provider.approval_scopes(union_ref))
        self.enabled = True
        for requested in ([EVENT_SCOPE], [SCOPE, EVENT_SCOPE]):
            await self.provider.authorize(self.client, self.params(requested))
        for requested in (["unknown:scope"], [SCOPE, "unknown:scope"],
                          [SCOPE, SCOPE, EVENT_SCOPE]):
            with self.assertRaises(AuthorizeError):
                await self.provider.authorize(self.client, self.params(requested))

    def begin_authorize_http(self, client, scope):
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()
        ).decode().rstrip("=")
        params = {
            "response_type": "code", "client_id": CHATGPT_CLIENT,
            "redirect_uri": CHATGPT_REDIRECT, "resource": RESOURCE,
            "code_challenge_method": "S256", "code_challenge": challenge, "state": "asgi-flow",
        }
        if scope is not None:
            params["scope"] = scope
        response = client.get("/authorize", params=params, follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        return urlsplit(response.headers["location"]), verifier

    def authorize_http(self, client, provider, scope):
        approval, verifier = self.begin_authorize_http(client, scope)
        approval_path = approval.path
        self.assertTrue(approval_path.startswith("/oauth/approve/"))
        reference = approval_path.rsplit("/", 1)[1]
        screen = client.get(approval_path)
        self.assertEqual(screen.status_code, 200)
        for permission, label in ((SCOPE, "mailbox tools"), (EVENT_SCOPE, "report-ready notifications")):
            self.assertEqual(label in screen.text, permission in (scope or SCOPE).split())
        callback = client.post(approval_path, data={"action": "continue"},
                               headers={"Origin": RESOURCE.removesuffix("/mcp")},
                               follow_redirects=False)
        self.assertEqual(callback.status_code, 403)
        self.assertTrue(provider.approve(reference))
        callback = client.post(approval_path, data={"action": "continue"},
                               headers={"Origin": RESOURCE.removesuffix("/mcp")},
                               follow_redirects=False)
        self.assertEqual(callback.status_code, 303)
        code = parse_qs(urlsplit(callback.headers["location"]).query)["code"][0]
        token_response = client.post("/token", data={
            "grant_type": "authorization_code", "client_id": CHATGPT_CLIENT,
            "code": code, "redirect_uri": CHATGPT_REDIRECT,
            "code_verifier": verifier, "resource": RESOURCE,
        })
        self.assertEqual(token_response.status_code, 200)
        return token_response.json()

    async def test_actual_asgi_authorization_issues_only_explicit_requested_scopes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            app, provider = build_app(
                RESOURCE.removesuffix("/mcp"), root / "oauth.db", metadata,
                mailbox_db=root / "messages.db",
            )
            app.state.notification_store.set_enabled(True)
            with TestClient(app, base_url=RESOURCE.removesuffix("/mcp")) as client:
                tools = self.authorize_http(client, provider, SCOPE)
                events = self.authorize_http(client, provider, EVENT_SCOPE)
                union = self.authorize_http(client, provider, f"{SCOPE} {EVENT_SCOPE}")

                self.assertEqual(tools["scope"], SCOPE)
                self.assertIsNone(provider.event_principal(tools["access_token"]))
                self.assertEqual(events["scope"], EVENT_SCOPE)
                event_principal = provider.event_principal(events["access_token"])
                self.assertIsNotNone(event_principal)
                self.assertEqual(set(union["scope"].split()), {SCOPE, EVENT_SCOPE})
                self.assertIsNotNone(provider.event_principal(union["access_token"]))

                event_rpc = {"jsonrpc": "2.0", "id": 71,
                             "method": "events/unsubscribe", "params": {}}
                event_response = client.post("/mcp", json=event_rpc, headers={
                    "Authorization": f"Bearer {events['access_token']}",
                    "Accept": "application/json, text/event-stream",
                })
                self.assertEqual(event_response.status_code, 200)
                self.assertEqual(event_response.json()["result"], {})

                tool_response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 72,
                    "method": "tools/list", "params": {}}, headers={
                    "Authorization": f"Bearer {events['access_token']}",
                    "Accept": "application/json, text/event-stream",
                })
                self.assertEqual(tool_response.status_code, 403)
                self.assertIn(f'scope="{SCOPE}"', tool_response.headers["www-authenticate"])

                denied_event_response = client.post("/mcp", json=event_rpc, headers={
                    "Authorization": f"Bearer {tools['access_token']}",
                    "Accept": "application/json, text/event-stream",
                })
                self.assertEqual(denied_event_response.status_code, 403)
                self.assertIn(f'scope="{EVENT_SCOPE}"',
                              denied_event_response.headers["www-authenticate"])

    async def test_fresh_bootstrap_scope_can_be_consented_and_verify_callback(self):
        origin = RESOURCE.removesuffix("/mcp")
        checks = []

        async def resolve(_host, _port):
            return ["1.1.1.1"]

        async def receive(_url, _addresses, headers, body, _timeout, _response_limit):
            data = json.loads(body)
            self.assertEqual(data["type"], "verification")
            self.assertTrue(headers["webhook-signature"].startswith("v1,"))
            checks.append(True)
            return 200, json.dumps({"challenge": data["challenge"]}).encode()

        with TemporaryDirectory() as directory:
            root = Path(directory)
            mailbox_db = root / "messages.db"
            sid = Mailbox(mailbox_db).register("Disposable fixture")["session_id"]
            adapter_db = journal_database(root / "adapter")
            Journal(adapter_db).link(Link(sid, str(uuid4()), "Disposable fixture",
                                          str(root / "fixture.sock"), str(root), False))
            app, provider = build_app(origin, root / "oauth.db", metadata,
                                      mailbox_db=mailbox_db, adapter_db=adapter_db)
            app.state.events_rpc.webhook = Webhook({"connectors.api.openai.com"}, resolver=resolve, requester=receive)
            with TestClient(app, base_url=origin) as client:
                old = self.authorize_http(client, provider, None)
                denied, _ = self.begin_authorize_http(client, f"{SCOPE} {EVENT_SCOPE}")
                self.assertEqual(parse_qs(denied.query).get("error"), ["invalid_scope"])

                app.state.notification_store.set_enabled(True)
                self.assertEqual(self.authorize_http(client, provider, None)["scope"], SCOPE)
                headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28"}
                bootstrap = client.post("/mcp", headers={**headers, "Mcp-Method": "server/discover"},
                                        json={"jsonrpc": "2.0", "id": 8, "method": "server/discover"})
                self.assertEqual(bootstrap.status_code, 401)
                wanted = re.search(r'scope="([^"]+)"', bootstrap.headers["www-authenticate"])[1]
                self.assertEqual(wanted, f"{SCOPE} {EVENT_SCOPE}")
                approval, _ = self.begin_authorize_http(client, wanted)
                rejection = client.post(approval.path, data={"action": "deny"}, headers={"Origin": origin},
                                        follow_redirects=False)
                fields = parse_qs(urlsplit(rejection.headers["location"]).query)
                self.assertEqual(fields.get("error"), ["access_denied"])
                self.assertNotIn("code", fields)
                self.assertEqual(app.state.notification_store.list_subscriptions(), [])

                refresh = {"grant_type": "refresh_token", "client_id": CHATGPT_CLIENT,
                           "resource": RESOURCE, "refresh_token": old["refresh_token"]}
                elevated = client.post("/token", data={**refresh, "scope": wanted})
                self.assertEqual(elevated.json().get("error"), "invalid_scope")
                rotated = client.post("/token", data=refresh)
                self.assertEqual(rotated.status_code, 200)
                self.assertEqual(rotated.json()["scope"], SCOPE)
                union = self.authorize_http(client, provider, wanted)
                self.assertEqual(union["scope"], wanted)

                request = {"jsonrpc": "2.0", "id": 9, "method": "events/subscribe", "params": {
                    "name": "mailbox.report_ready", "arguments": {"session_id": sid},
                    "delivery": {"mode": "webhook", "url": "https://connectors.api.openai.com/fixture",
                                 "secret": "whsec_" + base64.b64encode(b"a" * 32).decode()},
                    "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                              "io.modelcontextprotocol/clientInfo": {"name": "fixture", "version": "1"},
                              "io.modelcontextprotocol/clientCapabilities": {}},
                }}
                headers["Mcp-Method"] = "events/subscribe"
                tools = client.post("/mcp", json=request, headers={
                    **headers, "Authorization": "Bearer " + rotated.json()["access_token"]})
                self.assertEqual(tools.status_code, 403)
                self.assertEqual(tools.json()["error"], "insufficient_scope")
                self.assertIn(f'scope="{EVENT_SCOPE}"', tools.headers["www-authenticate"])
                self.assertEqual(checks, [])
                allowed = client.post("/mcp", json=request,
                                      headers={**headers, "Authorization": "Bearer " + union["access_token"]})
                self.assertEqual(allowed.status_code, 200, allowed.json().get("error"))
                self.assertTrue("result" in allowed.json(), "Fixture subscription was rejected.")
                self.assertEqual(checks, [True])
                record, = app.state.notification_store.list_subscriptions()
                self.assertEqual(record["session_filter"], sid)
                self.assertIsNone(record["task_filter"])

    async def test_disabling_events_during_consent_prevents_code_issuance(self):
        self.enabled = True
        redirect = await self.provider.authorize(self.client, self.params([EVENT_SCOPE]))
        parsed = urlsplit(redirect)
        reference = parsed.path.rsplit("/", 1)[1]
        key = parse_qs(parsed.query)["key"][0]
        self.assertTrue(self.provider.approve(reference))
        self.enabled = False
        result = self.provider.finish(reference, key, True)
        self.assertEqual(result.status, "unavailable")

    async def test_code_exchange_cannot_change_consented_scopes(self):
        self.enabled = True
        redirect = await self.provider.authorize(self.client, self.params([EVENT_SCOPE]))
        parsed = urlsplit(redirect)
        reference = parsed.path.rsplit("/", 1)[1]
        key = parse_qs(parsed.query)["key"][0]
        self.assertTrue(self.provider.approve(reference))
        approval = self.provider.finish(reference, key, True)
        code = await self.provider.load_authorization_code(self.client, approval.code)
        altered = code.model_copy(update={"scopes": [SCOPE]})
        with self.assertRaises(TokenError):
            await self.provider.exchange_authorization_code(self.client, altered)
        self.assertIsNone(self.provider.event_principal(approval.code))

    async def test_event_principal_is_scoped_expiring_and_revocable(self):
        self.enabled = True
        tokens = await self.issue([EVENT_SCOPE])
        principal = self.provider.event_principal(tokens.access_token)
        self.assertIsNotNone(principal)
        self.assertTrue(self.provider.event_grant_live(principal))
        self.assertIsNone(self.provider.event_principal("malformed"))
        self.assertIsNone(self.provider.event_principal(None))
        self.assertFalse(self.provider.event_grant_live("../not-a-family"))
        self.assertFalse(self.provider.event_grant_live(object()))

        # A tools-only grant must never authorize event subscription.
        tool_tokens = await self.issue([SCOPE])
        self.assertIsNone(self.provider.event_principal(tool_tokens.access_token))

        # Access expiry and family revocation invalidate the event principal.
        with self.provider.connect() as db:
            db.execute("UPDATE credentials SET expires = 1 WHERE kind = 'access' AND family = ?",
                       (principal,))
        self.assertIsNone(self.provider.event_principal(tokens.access_token))
        refresh = await self.provider.load_refresh_token(self.client, tokens.refresh_token)
        self.assertIsNotNone(refresh)
        await self.provider.revoke_token(refresh)
        self.assertFalse(self.provider.event_grant_live(principal))

    async def test_readonly_grant_check_matches_provider_without_writing(self):
        self.enabled = True
        tokens = await self.issue([EVENT_SCOPE])
        principal = self.provider.event_principal(tokens.access_token)
        before = hashlib.sha256(self.db.read_bytes()).digest()

        self.assertTrue(event_grant_live_readonly(self.db, RESOURCE, principal, enabled=True))
        self.assertFalse(event_grant_live_readonly(self.db, RESOURCE, principal, enabled=False))
        self.assertFalse(event_grant_live_readonly(self.db, "https://other.example.test/mcp", principal, enabled=True))
        self.assertFalse(event_grant_live_readonly(self.db, "https://other.example.test/token", principal, enabled=True))
        self.assertFalse(event_grant_live_readonly(self.db, RESOURCE, "../bad", enabled=True))
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).digest(), before)

        tool_tokens = await self.issue([SCOPE])
        tool_principal = self.provider.event_principal(tool_tokens.access_token)
        self.assertIsNone(tool_principal)
        self.assertFalse(event_grant_live_readonly(self.db, RESOURCE, "0" * 32, enabled=True))

    async def test_readonly_grant_check_fails_closed_for_unsafe_or_missing_state(self):
        missing = Path(self.temp.name) / "missing" / "oauth.db"
        self.assertFalse(event_grant_live_readonly(missing, RESOURCE, "0" * 32, enabled=True))

        self.enabled = True
        tokens = await self.issue([EVENT_SCOPE])
        principal = self.provider.event_principal(tokens.access_token)
        os.chmod(self.db, 0o644)
        self.assertFalse(event_grant_live_readonly(self.db, RESOURCE, principal, enabled=True))

    async def test_union_grant_refresh_preserves_scope_and_disable_fails_closed(self):
        self.enabled = True
        tokens = await self.issue([SCOPE, EVENT_SCOPE])
        principal = self.provider.event_principal(tokens.access_token)
        self.assertIsNotNone(principal)

        refresh = await self.provider.load_refresh_token(self.client, tokens.refresh_token)
        rotated = await self.provider.exchange_refresh_token(
            self.client, refresh, refresh.scopes
        )
        self.assertEqual(rotated.scope, f"{SCOPE} {EVENT_SCOPE}")
        self.assertIsNotNone(self.provider.event_principal(rotated.access_token))
        self.assertTrue(self.provider.event_grant_live(principal))

        # The refresh API cannot add a scope that the owner did not consent to.
        current_refresh = await self.provider.load_refresh_token(self.client, rotated.refresh_token)
        with self.assertRaises(TokenError):
            await self.provider.exchange_refresh_token(
                self.client, current_refresh, [SCOPE, EVENT_SCOPE, "unexpected"]
            )
        self.assertTrue(self.provider.event_grant_live(principal))

        self.enabled = False
        self.assertIsNone(self.provider.event_principal(rotated.access_token))
        self.assertFalse(self.provider.event_grant_live(principal))

    async def test_event_grant_survives_provider_reopen_but_not_wrong_resource(self):
        self.enabled = True
        tokens = await self.issue([EVENT_SCOPE])
        principal = self.provider.event_principal(tokens.access_token)
        reopened = MailboxOAuth(
            self.db, RESOURCE, metadata, events_enabled=lambda: True
        )
        self.assertEqual(reopened.event_principal(tokens.access_token), principal)
        self.assertTrue(reopened.event_grant_live(principal))

        wrong_resource = MailboxOAuth(
            self.db, "https://other.example.test/mcp", metadata,
            events_enabled=lambda: True,
        )
        self.assertIsNone(wrong_resource.event_principal(tokens.access_token))
        self.assertFalse(wrong_resource.event_grant_live(principal))

    async def test_revocation_hook_runs_after_commit_for_revoke_scope_loss_and_replay(self):
        self.enabled = True
        notifications = []
        provider = None

        def on_revoked(principal):
            notifications.append((principal, provider.event_grant_live(principal)))

        provider = MailboxOAuth(
            self.db, RESOURCE, metadata, events_enabled=lambda: self.enabled,
            on_event_revoked=on_revoked,
        )
        self.provider = provider
        self.client = await provider.get_client(CHATGPT_CLIENT)

        event_tokens = await self.issue([EVENT_SCOPE])
        event_principal = provider.event_principal(event_tokens.access_token)
        event_refresh = await provider.load_refresh_token(self.client, event_tokens.refresh_token)
        await provider.revoke_token(event_refresh)
        self.assertEqual(notifications, [(event_principal, False)])

        notifications.clear()
        union_tokens = await self.issue([SCOPE, EVENT_SCOPE])
        union_principal = provider.event_principal(union_tokens.access_token)
        union_refresh = await provider.load_refresh_token(self.client, union_tokens.refresh_token)
        reduced = await provider.exchange_refresh_token(self.client, union_refresh, [SCOPE])
        self.assertEqual(reduced.scope, SCOPE)
        self.assertEqual(notifications, [(union_principal, False)])

        notifications.clear()
        replay_tokens = await self.issue([EVENT_SCOPE])
        replay_principal = provider.event_principal(replay_tokens.access_token)
        replay_refresh = await provider.load_refresh_token(self.client, replay_tokens.refresh_token)
        await provider.exchange_refresh_token(self.client, replay_refresh, replay_refresh.scopes)
        with self.assertRaises(TokenError):
            await provider.exchange_refresh_token(self.client, replay_refresh, replay_refresh.scopes)
        self.assertEqual(notifications, [(replay_principal, False)])

    async def test_revoke_all_cancels_event_families_after_commit_and_isolates_hook_failure(self):
        self.enabled = True
        notifications = []
        provider = MailboxOAuth(
            self.db, RESOURCE, metadata, events_enabled=lambda: self.enabled,
            on_event_revoked=lambda principal: notifications.append(principal),
        )
        self.provider = provider
        self.client = await provider.get_client(CHATGPT_CLIENT)
        event_tokens = await self.issue([EVENT_SCOPE])
        event_principal = provider.event_principal(event_tokens.access_token)
        await self.issue([SCOPE])
        self.assertEqual(provider.revoke_all(), 1)
        self.assertEqual(notifications, [event_principal])
        self.assertFalse(provider.event_grant_live(event_principal))

        failing = MailboxOAuth(
            self.db, RESOURCE, metadata, events_enabled=lambda: self.enabled,
            on_event_revoked=lambda _principal: (_ for _ in ()).throw(RuntimeError("cleanup")),
        )
        self.provider = failing
        self.client = await failing.get_client(CHATGPT_CLIENT)
        fresh = await self.issue([EVENT_SCOPE])
        principal = failing.event_principal(fresh.access_token)
        self.assertEqual(failing.revoke_all(), 1)
        self.assertFalse(failing.event_grant_live(principal))

    async def test_expired_or_consumed_refresh_credential_is_not_live(self):
        self.enabled = True
        tokens = await self.issue([EVENT_SCOPE])
        principal = self.provider.event_principal(tokens.access_token)
        with self.provider.connect() as db:
            db.execute("UPDATE credentials SET expires = 1 WHERE kind = 'refresh' AND family = ?",
                       (principal,))
        self.assertFalse(self.provider.event_grant_live(principal))


if __name__ == "__main__":
    unittest.main()
