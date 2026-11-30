"""OAuth-protected Codex Mailbox and local owner commands."""

import argparse
import logging
import os
from pathlib import Path
import re
import sqlite3
import stat
from urllib.parse import parse_qs, urlsplit

import httpx
from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.provider import construct_redirect_uri
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import RequestBodyLimitMiddleware, TransportSecuritySettings
from starlette.datastructures import MutableHeaders
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
import uvicorn

from mailbox_oauth import (
    APPROVAL_TTL,
    CHATGPT_CLIENT,
    CHATGPT_REDIRECT,
    CODE_TTL,
    MailboxOAuth,
    MetadataLoader,
    SCOPE,
    load_chatgpt_metadata,
)
from mailbox_store import STATE_DIRECTORY as MESSAGE_STATE_DIRECTORY, Mailbox, mailbox_database
from mailbox_session_metadata import ADAPTER_STATE_DIRECTORY
from mailbox_tools import register_tools

BIND = "127.0.0.1"
PORT = 30333
STATE_DIRECTORY = Path(__file__).resolve().parent / ".mailbox_oauth"
COOKIE = "__Secure-mailbox_approval"
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache", "Referrer-Policy": "no-referrer"}
FORM_HEADERS = {
    **NO_STORE,
    "Referrer-Policy": "strict-origin",
    # Chromium also applies form-action to the redirect after the same-origin POST.
    "Content-Security-Policy": (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
        f"form-action 'self' {CHATGPT_REDIRECT}"
    ),
    "X-Content-Type-Options": "nosniff",
}


def https_origin(value: str) -> str:
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.path not in ("", "/") or parts.query or parts.fragment):
        raise ValueError("The OAuth public origin must be an HTTPS origin")
    return f"https://{parts.netloc.lower()}"


def get_tunnel_origin() -> str:
    response = httpx.get("http://127.0.0.1:4040/api/tunnels", timeout=4, trust_env=False)
    response.raise_for_status()
    origins = {
        https_origin(tunnel["public_url"])
        for tunnel in response.json()["tunnels"]
        if tunnel["public_url"].startswith("https://")
        and tunnel["config"]["addr"] in (f"http://{BIND}:{PORT}", f"{BIND}:{PORT}")
        and tunnel["config"]["inspect"] is False
    }
    if len(origins) != 1:
        raise ValueError("Expected one HTTPS ngrok tunnel to the mailbox with inspection disabled")
    return origins.pop()


def invalid_request(error: str = "invalid_request", status: int = 400) -> JSONResponse:
    return JSONResponse({"error": error}, status_code=status, headers=NO_STORE)


class MailboxHTTPPolicy:
    def __init__(self, app):
        self.app = app
        self.limited = RequestBodyLimitMiddleware(app, max_body_size=64 * 1024)

    async def __call__(self, scope, receive, send):
        async def send_challenge(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                if "www-authenticate" in headers:
                    headers["www-authenticate"] += f', scope="{SCOPE}"'
            await send(message)

        path = scope.get("path", "")
        if path == "/mcp":
            await self.app(scope, receive, send_challenge)
        elif scope.get("method") == "POST" and (
            path in ("/token", "/revoke") or path.startswith("/oauth/approve/")
        ):
            await self.limited(scope, receive, send)
        else:
            await self.app(scope, receive, send)


def build_app(origin: str, database: Path, metadata_loader: MetadataLoader = load_chatgpt_metadata,
              *, mailbox_db: Path | None = None, adapter_db: Path | None = None):
    origin = https_origin(origin)
    issuer = origin + "/"
    resource = origin + "/mcp"
    mailbox_db = mailbox_db if mailbox_db is not None else database.with_name("messages.db")
    if mailbox_db.resolve() == database.resolve():
        raise ValueError("OAuth credentials and mailbox messages require separate databases.")
    provider = MailboxOAuth(database, resource, metadata_loader)
    client_auth = ClientAuthenticator(provider)
    authorize_handler = AuthorizationHandler(provider)
    token_handler = TokenHandler(provider, client_auth)
    mcp = FastMCP(
        "Codex Mailbox",
        host=BIND,
        port=PORT,
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        token_verifier=provider,
        auth=AuthSettings(issuer_url=issuer, resource_server_url=resource,
                          required_scopes=[SCOPE], validate_token_resource=True),
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[urlsplit(origin).netloc, f"{BIND}:*"],
            allowed_origins=[origin],
        ),
    )
    register_tools(mcp, Mailbox(mailbox_db), SCOPE, adapter_db)

    @mcp.custom_route("/.well-known/oauth-authorization-server", methods=["GET"])
    async def authorization_metadata(request: Request) -> Response:
        return JSONResponse({
            "issuer": issuer,
            "authorization_endpoint": origin + "/authorize",
            "token_endpoint": origin + "/token",
            "revocation_endpoint": origin + "/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "revocation_endpoint_auth_methods_supported": ["none"],
            "authorization_response_iss_parameter_supported": True,
            "client_id_metadata_document_supported": True,
            "scopes_supported": [SCOPE],
        })

    @mcp.custom_route("/authorize", methods=["GET"])
    async def authorize(request: Request) -> Response:
        params = request.query_params
        if any(len(params.getlist(field)) != 1 for field in params):
            return invalid_request()
        if params.get("client_id") != CHATGPT_CLIENT or params.get("redirect_uri") != CHATGPT_REDIRECT:
            return invalid_request()
        if params.get("code_challenge_method") != "S256":
            return RedirectResponse(construct_redirect_uri(
                CHATGPT_REDIRECT, error="invalid_request", state=params.get("state"), iss=issuer,
            ), status_code=302, headers=NO_STORE)
        if params.get("resource") != resource:
            return RedirectResponse(construct_redirect_uri(
                CHATGPT_REDIRECT, error="invalid_target", state=params.get("state"), iss=issuer,
            ), status_code=302, headers=NO_STORE)
        result = await authorize_handler.handle(request)
        location = result.headers.get("location")
        if not location:
            return invalid_request()
        target = urlsplit(location)
        if target.path.startswith("/oauth/approve/") and not target.netloc:
            key = parse_qs(target.query)["key"][0]
            response = RedirectResponse(target.path, status_code=302, headers=NO_STORE)
            response.set_cookie(COOKIE, key, path=target.path, max_age=APPROVAL_TTL,
                                secure=True, httponly=True, samesite="lax")
            return response
        result.headers["location"] = construct_redirect_uri(location, iss=issuer)
        result.headers.update(NO_STORE)
        return result

    @mcp.custom_route("/oauth/approve/{reference}", methods=["GET", "POST"])
    async def owner_consent(request: Request) -> Response:
        reference = request.path_params["reference"]
        key = request.cookies.get(COOKIE, "")
        unavailable = "This approval request is missing or expired. Start a new connection in ChatGPT."
        if request.method == "GET":
            if not provider.approval_available(reference, key):
                return Response(unavailable, status_code=404, headers=FORM_HEADERS)
            # The storage layer accepts only hexadecimal references.
            return HTMLResponse(f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Authorize Codex Mailbox</title>
<main><h1>Authorize Codex Mailbox</h1><p>ChatGPT is requesting permission to list registered sessions, submit prompts, read task status and reports, and use ping and echo.</p>
<p>On the mailbox host, run <code>uv run server.py approve</code> and enter this request reference:</p>
<p><strong>{reference}</strong></p>
<form method="post"><button name="action" value="continue">Continue</button>
<button name="action" value="deny">Deny</button></form></main></html>""", headers=FORM_HEADERS)
        if request.headers.get("origin") != origin:
            return Response("Invalid approval origin.", status_code=403, headers=FORM_HEADERS)
        form = await request.form()
        action = form.get("action")
        if action not in ("continue", "deny"):
            return invalid_request()
        outcome = provider.finish(reference, key, approve=action == "continue")
        if outcome.status == "unavailable":
            return Response(unavailable, status_code=404, headers=FORM_HEADERS)
        if outcome.status == "pending":
            return Response("Approve the request on the mailbox host, then try again.", status_code=403,
                            headers=FORM_HEADERS)
        if outcome.status == "completed":
            return Response("This authorization has already finished. Return to ChatGPT.", status_code=409,
                            headers=FORM_HEADERS)
        callback = construct_redirect_uri(
            CHATGPT_REDIRECT, code=outcome.code, error="access_denied" if outcome.status == "denied" else None,
            state=outcome.state, iss=issuer,
        )
        response = RedirectResponse(callback, status_code=303, headers=NO_STORE)
        response.set_cookie(COOKIE, key, path=request.url.path, max_age=CODE_TTL,
                            secure=True, httponly=True, samesite="lax")
        return response

    async def public_client_form(request: Request):
        if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/x-www-form-urlencoded":
            return None
        form = await request.form()
        if ("authorization" in request.headers
                or {"client_secret", "client_assertion", "client_assertion_type"}.intersection(form)
                or any(len(form.getlist(field)) != 1 for field in form)):
            return None
        return form

    @mcp.custom_route("/token", methods=["POST"])
    async def token(request: Request) -> Response:
        form = await public_client_form(request)
        if form is None:
            return invalid_request()
        if form.get("resource") != resource:
            return invalid_request("invalid_target")
        if form.get("grant_type") == "authorization_code":
            verifier = form.get("code_verifier", "")
            if not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier):
                return invalid_request()
            if form.get("redirect_uri") != CHATGPT_REDIRECT:
                return invalid_request()
        result = await token_handler.handle(request)
        if result.status_code == 401:
            return invalid_request("invalid_client", 401)
        return result

    @mcp.custom_route("/revoke", methods=["POST"])
    async def revoke(request: Request) -> Response:
        form = await public_client_form(request)
        if form is None or not isinstance(value := form.get("token"), str) or not value:
            return invalid_request()
        try:
            client = await client_auth.authenticate_request(request)
        except AuthenticationError:
            return invalid_request("invalid_client", 401)
        found = await provider.load_access_token(value) or await provider.load_refresh_token(client, value)
        if found is not None and found.client_id == client.client_id:
            await provider.revoke_token(found)
        return Response(status_code=200, headers=NO_STORE)

    app = mcp.streamable_http_app()
    app.router.redirect_slashes = False
    app.add_middleware(MailboxHTTPPolicy)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[BIND, urlsplit(origin).hostname])
    return app, provider


def private_database(directory: Path) -> Path:
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
        raise PermissionError("The OAuth state directory must be private")
    return directory.resolve() / "mailbox.db"


class OperationalFormatter(logging.Formatter):
    def formatException(self, exc_info):
        return type(exc_info[1]).__name__


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("serve", "approve", "revoke-all"), nargs="?", default="serve")
    parser.add_argument("--origin", help="Public HTTPS origin (defaults to the existing ngrok tunnel)")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--state-dir", type=Path, default=STATE_DIRECTORY)
    parser.add_argument("--mailbox-state-dir", type=Path, default=MESSAGE_STATE_DIRECTORY)
    parser.add_argument("--adapter-state-dir", type=Path, default=ADAPTER_STATE_DIRECTORY,
                        help="Read linked session metadata from this private journal directory")
    args = parser.parse_args()
    try:
        origin = https_origin(args.origin) if args.origin else get_tunnel_origin()
        database = private_database(args.state_dir)
        if args.command == "serve":
            app, provider = build_app(origin, database, mailbox_db=mailbox_database(args.mailbox_state_dir),
                                      adapter_db=args.adapter_state_dir / "adapter.db")
        else:
            provider = MailboxOAuth(database, origin + "/mcp", load_chatgpt_metadata)
    except (OSError, ValueError, sqlite3.Error, httpx.HTTPError) as error:
        raise SystemExit(f"Mailbox setup failed ({type(error).__name__}).") from None

    if args.command == "approve":
        reference = input("Approval request reference: ").strip()
        if not provider.approve(reference):
            raise SystemExit("No matching unexpired request awaits approval.")
        print("Request approved. Return to the browser and continue.")
        return
    if args.command == "revoke-all":
        with provider.connect() as db:
            db.execute("DELETE FROM approvals")
            db.execute("DELETE FROM credentials")
        print("Revoked all mailbox OAuth grants and pending approvals.")
        return

    handler = logging.StreamHandler()
    # Protocol-level logs can include arbitrary client-supplied names and validation context.
    handler.addFilter(lambda record: record.name.startswith("uvicorn.") or record.name == "uvicorn")
    handler.setFormatter(OperationalFormatter("%(levelname)s: %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    uvicorn.run(app, host=BIND, port=args.port, access_log=False, log_config=None,
                log_level="info", proxy_headers=False)


if __name__ == "__main__":
    main()
