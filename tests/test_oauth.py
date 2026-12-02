import base64
import hashlib
import logging
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

from starlette.testclient import TestClient
from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse
import uvicorn
from playwright.sync_api import TimeoutError as BrowserTimeout, sync_playwright

from oauth_server import CHATGPT_CLIENT, CHATGPT_REDIRECT, SCOPE, build_app

ORIGIN = "https://mailbox.example.test"
RESOURCE = ORIGIN + "/mcp"
HEADERS = {"Accept": "application/json, text/event-stream"}
PING = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "ping", "arguments": {}}}


async def chatgpt_metadata():
    return {
        "client_id": CHATGPT_CLIENT,
        "redirect_uris": [CHATGPT_REDIRECT],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }


def approve_in_terminal(database, reference):
    return subprocess.run(
        ["uv", "run", "--locked", "server.py", "approve", "--origin", ORIGIN,
         "--state-dir", str(database.parent)],
        cwd=Path(__file__).resolve().parent.parent,
        input=reference + "\n",
        text=True, capture_output=True, timeout=10,
    )


class MailboxOAuthTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(logging.disable, logging.root.manager.disable)
        logging.disable(logging.INFO)
        directory = self.enterContext(TemporaryDirectory())
        self.database = Path(directory) / "mailbox.db"
        self.client = self.open_client()
        self.verifier = secrets.token_urlsafe(32)

    def open_client(self):
        self.app, self.provider = build_app(ORIGIN, self.database, chatgpt_metadata)
        return self.enterContext(TestClient(self.app, base_url=ORIGIN))

    def request_mcp(self, token=None, payload=PING):
        headers = {} if token is None else {"Authorization": f"Bearer {token}"}
        return self.client.post("/mcp", json=payload, headers={**HEADERS, **headers})

    def authorize(self, **overrides):
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest())
        params = {
            "response_type": "code", "client_id": CHATGPT_CLIENT,
            "redirect_uri": CHATGPT_REDIRECT, "resource": RESOURCE,
            "code_challenge_method": "S256", "code_challenge": challenge.decode().rstrip("="),
            "scope": SCOPE, "state": "test-client-state",
        }
        return self.client.get("/authorize", params={**params, **overrides}, follow_redirects=False)

    def consent(self, location, action="continue"):
        return self.client.post(location, data={"action": action},
                                headers={"Origin": ORIGIN}, follow_redirects=False)

    def approved_code(self):
        start = self.authorize()
        self.assertEqual(start.status_code, 302)
        location = start.headers["location"]
        request_id = location.rsplit("/", 1)[1]
        self.assertEqual(self.client.get(location).status_code, 200)
        self.assertEqual(self.consent(location).status_code, 403)
        self.assertTrue(self.provider.approve(request_id))
        callback = self.consent(location)
        self.assertEqual(callback.status_code, 303)
        query = parse_qs(urlsplit(callback.headers["location"]).query)
        self.assertEqual(query["state"], ["test-client-state"])
        self.assertEqual(query["iss"], [ORIGIN + "/"])
        return query["code"][0]

    def exchange(self, code, **overrides):
        params = {
            "grant_type": "authorization_code", "client_id": CHATGPT_CLIENT, "code": code,
            "redirect_uri": CHATGPT_REDIRECT, "code_verifier": self.verifier, "resource": RESOURCE,
        }
        return self.client.post("/token", data={**params, **overrides})

    def issue(self):
        result = self.exchange(self.approved_code())
        self.assertEqual(result.status_code, 200)
        return result.json()

    def test_discovery_and_missing_or_invalid_token(self):
        for token in (None, secrets.token_urlsafe(32)):
            response = self.request_mcp(token)
            self.assertEqual(response.status_code, 401)
            challenge = response.headers["www-authenticate"]
            self.assertIn('scope="mailbox:tools"', challenge)
            self.assertIn("/.well-known/oauth-protected-resource/mcp", challenge)
        resource = self.client.get("/.well-known/oauth-protected-resource/mcp").json()
        self.assertEqual(resource["resource"], RESOURCE)
        self.assertEqual(resource["authorization_servers"], [ORIGIN + "/"])
        metadata = self.client.get("/.well-known/oauth-authorization-server").json()
        self.assertEqual(metadata["issuer"], ORIGIN + "/")
        self.assertEqual(metadata["code_challenge_methods_supported"], ["S256"])
        self.assertTrue(metadata["client_id_metadata_document_supported"])
        self.assertTrue(metadata["authorization_response_iss_parameter_supported"])

    def test_owner_pkce_audience_and_one_time_code(self):
        for overrides in (
            {"code_challenge_method": "plain"}, {"code_challenge_method": ""},
            {"resource": "https://another.example/mcp"}, {"scope": "unapproved"},
        ):
            response = self.authorize(**overrides)
            self.assertEqual(response.status_code, 302)
            query = parse_qs(urlsplit(response.headers["location"]).query)
            self.assertIn("error", query)
            self.assertEqual(query["iss"], [ORIGIN + "/"])
        invalid_callback = self.authorize(redirect_uri="https://another.example/callback")
        self.assertEqual(invalid_callback.status_code, 400)
        self.assertNotIn("location", invalid_callback.headers)
        code = self.approved_code()
        for overrides in (
            {"code_verifier": secrets.token_urlsafe(32)}, {"resource": ""},
            {"resource": "https://another.example/mcp"},
        ):
            self.assertEqual(self.exchange(code, **overrides).status_code, 400)
        response = self.exchange(code)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.exchange(code).status_code, 400)
        token = response.json()["access_token"]
        self.assertEqual(self.request_mcp(token).status_code, 200)
        listed = self.request_mcp(token, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = listed.json()["result"]["tools"]
        self.assertEqual({tool["name"] for tool in tools},
                         {"ping", "echo", "list_sessions", "send_prompt", "get_status", "get_report", "list_tasks", "find_task"})
        for tool in tools:
            self.assertEqual(tool["_meta"]["securitySchemes"], [{"type": "oauth2", "scopes": [SCOPE]}])
        echo = {**PING, "params": {"name": "echo", "arguments": {"message": "verification"}}}
        result = self.request_mcp(token, echo).json()["result"]["structuredContent"]
        self.assertEqual(result["result"], "Message received locally: verification")
        echo["params"]["arguments"]["message"] = "x" * (70 * 1024)
        self.assertEqual(self.request_mcp(token, echo).status_code, 200)

    def test_persistence_expiry_permissions_audience_and_revocation(self):
        tokens = self.issue()
        access = tokens["access_token"]
        self.client = self.open_client()
        self.assertEqual(self.request_mcp(access).status_code, 200)
        with sqlite3.connect(self.database) as db:
            db.execute("UPDATE credentials SET resource = ? WHERE kind = 'access'", ("https://other.test/mcp",))
        self.assertEqual(self.request_mcp(access).status_code, 401)
        with sqlite3.connect(self.database) as db:
            db.execute("UPDATE credentials SET resource = ?, scopes = '' WHERE kind = 'access'", (RESOURCE,))
        self.assertEqual(self.request_mcp(access).status_code, 403)
        with sqlite3.connect(self.database) as db:
            db.execute("UPDATE credentials SET expires = 1 WHERE kind = 'access'")
        self.assertEqual(self.request_mcp(access).status_code, 401)
        fresh = self.issue()
        response = self.client.post("/revoke", data={"client_id": CHATGPT_CLIENT, "token": fresh["refresh_token"]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.request_mcp(fresh["access_token"]).status_code, 401)

    def test_refresh_rotates_and_replay_revokes_grant(self):
        tokens = self.issue()
        request = {"client_id": CHATGPT_CLIENT, "grant_type": "refresh_token",
                   "refresh_token": tokens["refresh_token"], "resource": RESOURCE}
        response = self.client.post("/token", data=request)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.request_mcp(tokens["access_token"]).status_code, 401)
        current = response.json()["access_token"]
        self.assertEqual(self.request_mcp(current).status_code, 200)
        self.assertEqual(self.client.post("/token", data=request).status_code, 400)
        self.assertEqual(self.request_mcp(current).status_code, 401)

    def test_consent_is_source_and_browser_bound_and_denial_has_issuer(self):
        response = self.authorize()
        path = response.headers["location"]
        cookie = response.headers["set-cookie"]
        for flag in ("Secure", "HttpOnly", "SameSite=lax"):
            self.assertIn(flag, cookie)
        self.assertEqual(self.client.get(path).headers["referrer-policy"], "strict-origin")
        reference = path.rsplit("/", 1)[1]
        self.assertTrue(self.provider.approve(reference))
        self.assertEqual(self.client.post(path, data={"action": "continue"}).status_code, 403)
        other_browser = TestClient(self.app, base_url=ORIGIN)
        self.addCleanup(other_browser.close)
        self.assertEqual(other_browser.post(path, data={"action": "continue"},
                                            headers={"Origin": ORIGIN}).status_code, 404)
        callback = self.consent(path, action="deny")
        self.assertEqual(callback.status_code, 303)
        query = parse_qs(urlsplit(callback.headers["location"]).query)
        self.assertEqual(query, {"error": ["access_denied"], "state": ["test-client-state"], "iss": [ORIGIN + "/"]})

    def approve_in_terminal(self, path):
        return approve_in_terminal(self.database, path.rsplit("/", 1)[1])

    def test_browser_can_retry_after_separate_terminal_approval(self):
        path = self.authorize().headers["location"]
        self.assertEqual(self.client.get(path).status_code, 200)
        self.assertEqual(self.consent(path).status_code, 403)

        result = self.approve_in_terminal(path)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Request approved", result.stdout)
        with sqlite3.connect(self.database) as db:
            self.assertEqual(db.execute("SELECT approved FROM approvals").fetchone(), (1,))

        first = self.consent(path)
        self.assertEqual(first.status_code, 303)
        retry = self.consent(path)
        self.assertEqual(retry.status_code, 303)
        self.assertTrue(first.headers["location"] == retry.headers["location"], "The retry changed the callback")
        code = parse_qs(urlsplit(first.headers["location"]).query)["code"][0]
        self.assertEqual(self.exchange(code).status_code, 200)
        self.assertEqual(self.exchange(code).status_code, 400)
        consumed = self.consent(path)
        self.assertEqual(consumed.status_code, 409)
        self.assertNotIn("location", consumed.headers)

    def test_browser_rejects_expired_and_denied_requests_after_terminal_workflow(self):
        expired_path = self.authorize().headers["location"]
        self.assertEqual(self.approve_in_terminal(expired_path).returncode, 0)
        with sqlite3.connect(self.database) as db:
            db.execute("UPDATE approvals SET expires = unixepoch() - 1")
        self.assertEqual(self.consent(expired_path).status_code, 404)
        self.assertNotEqual(self.approve_in_terminal(expired_path).returncode, 0)

        denied_path = self.authorize().headers["location"]
        self.assertEqual(self.approve_in_terminal(denied_path).returncode, 0)
        denied = self.consent(denied_path, action="deny")
        self.assertEqual(denied.status_code, 303)
        self.assertEqual(parse_qs(urlsplit(denied.headers["location"]).query)["error"], ["access_denied"])
        self.assertEqual(self.consent(denied_path).status_code, 409)
        self.assertNotEqual(self.approve_in_terminal(denied_path).returncode, 0)


class ChromiumApprovalTest(unittest.TestCase):
    def test_owner_form_follows_chatgpt_callback_in_chromium(self):
        browser_path = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
        if browser_path is None or shutil.which("openssl") is None:
            self.skipTest("A system Chromium browser and OpenSSL are required")
        directory = Path(self.enterContext(TemporaryDirectory()))
        database = directory / "mailbox.db"
        cert, key = directory / "cert.pem", directory / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=mailbox.example.test", "-keyout", str(key), "-out", str(cert)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10,
        )
        mailbox, _ = build_app(ORIGIN, database, chatgpt_metadata)

        async def test_app(scope, receive, send):
            # Chromium resolves both origins to this local TLS socket, so no test code goes to ChatGPT.
            if scope["type"] == "http" and Headers(scope=scope).get("host") == "chatgpt.com":
                response = PlainTextResponse("Callback reached")
                await response(scope, receive, send)
                return
            await mailbox(scope, receive, send)

        listener = self.enterContext(socket.socket())
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(
            test_app, ssl_certfile=str(cert), ssl_keyfile=str(key), access_log=False, log_config=None,
        ))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()

        def stop_server():
            server.should_exit = True
            thread.join(timeout=5)

        self.addCleanup(stop_server)
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        self.assertTrue(server.started, "The local TLS test server did not start")

        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        query = urlencode({
            "client_id": CHATGPT_CLIENT, "redirect_uri": CHATGPT_REDIRECT, "resource": RESOURCE,
            "response_type": "code", "code_challenge_method": "S256", "code_challenge": challenge,
            "scope": SCOPE, "state": "chromium-test-state",
        })
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=browser_path, args=[
                "--no-proxy-server",
                f"--host-resolver-rules=MAP mailbox.example.test 127.0.0.1:{port}, MAP chatgpt.com 127.0.0.1:{port}",
            ])
            try:
                page = browser.new_page(ignore_https_errors=True)
                page.goto(ORIGIN + "/authorize?" + query)
                reference = page.locator("strong").inner_text(timeout=3000)
                self.assertEqual(approve_in_terminal(database, reference).returncode, 0)
                page.get_by_role("button", name="Continue").click(timeout=3000)
                page.get_by_text("Callback reached").wait_for(timeout=3000)
                self.assertTrue(page.url.startswith(CHATGPT_REDIRECT + "?"), "Unexpected callback destination")
            except BrowserTimeout:
                raise self.failureException("Chromium did not complete the approval form and follow its callback") from None
            finally:
                browser.close()
