"""OAuth-protected Codex Mailbox and local owner commands."""

import argparse
import getpass
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import time
from urllib.parse import parse_qs, urlsplit
from contextvars import ContextVar
from contextlib import AsyncExitStack, asynccontextmanager

import httpx
from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.provider import construct_redirect_uri
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.datastructures import MutableHeaders
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.routing import Route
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
    EVENT_SCOPE,
    EVENTS_DATABASE,
    EVENTS_PATH,
    EVENTS_PREFIX,
    EVENTS_PRINCIPAL_PREFIX,
    DedicatedEventsOAuth,
)
from mailbox_store import STATE_DIRECTORY as MESSAGE_STATE_DIRECTORY, Mailbox, mailbox_database
from mailbox_session_metadata import ADAPTER_STATE_DIRECTORY, read_bindings
from deployment_acceptance import Acceptance, AcceptanceError
from deployment_observations import MARKER, release_registry, runtime as deployment_runtime
from deployment_echo import reserved_echo
from mailbox_tools import DEPLOYMENT_TOOL, RUNTIME_EVIDENCE_NAMES, register_tools
from notification_store import NotificationStore, RUNTIME_EVENT
from runtime_notifications import RuntimeAlerts
from notification_webhook import Webhook
from notification_rpc import EventsRPC, EventError
from notification_delivery import NotificationDispatcher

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
current_tools_family: ContextVar[str | None] = ContextVar("mailbox_tools_family", default=None)
current_principal: ContextVar[str | None] = ContextVar("mailbox_oauth_principal", default=None)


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


def _permission_labels(scopes) -> str:
    if not isinstance(scopes, (tuple, list)) or not scopes or len(scopes) != len(set(scopes)):
        return "unrecognized mailbox permissions"
    labels = {SCOPE: "mailbox tools (sessions, prompts, task status, and reports)",
              EVENT_SCOPE: "report-ready notifications"}
    if set(scopes) - set(labels):
        return "unrecognized mailbox permissions"
    return " and ".join(labels[scope] for scope in (SCOPE, EVENT_SCOPE) if scope in scopes)


class MailboxHTTPPolicy:
    """Authenticate each MCP operation against its least-privilege OAuth scope."""

    MAX_MCP_BODY = 2 * 1024 * 1024
    MAX_FORM_BODY = 64 * 1024
    EVENT_WRITES = {"events/subscribe", "events/unsubscribe"}
    BOOTSTRAP_METHODS = {"initialize", "server/discover"}
    DISCOVERY_METHODS = BOOTSTRAP_METHODS | {"events/list", "notifications/initialized"}

    def __init__(self, app, provider: MailboxOAuth, origin: str, enabled, mcp_path="/mcp", auth_prefix="",
                 events_supported=True):
        self.app = app
        self.provider = provider
        self.origin = origin
        self.enabled = enabled
        self.mcp_path = mcp_path
        self.auth_prefix = auth_prefix
        self.events_supported = events_supported

    def _challenge(self, status: int, error: str, scope: str) -> JSONResponse:
        metadata = self.origin + "/.well-known/oauth-protected-resource" + self.mcp_path
        challenge = f'Bearer resource_metadata="{metadata}", scope="{scope}"'
        if error != "unauthorized":
            challenge += f', error="{error}"'
        return JSONResponse({"error": error}, status_code=status, headers={
            **NO_STORE, "WWW-Authenticate": challenge,
        })

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        if path != self.mcp_path:
            if scope.get("method") != "POST" or not (
                path in {self.auth_prefix + "/token", self.auth_prefix + "/revoke"}
                or path.startswith(self.auth_prefix + "/oauth/approve/")
            ):
                await self.app(scope, receive, send)
                return
            maximum = self.MAX_FORM_BODY
        else:
            maximum = self.MAX_MCP_BODY

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message.get("body", b""))
            if len(body) > maximum:
                response = JSONResponse({"error": "request_too_large"}, status_code=413, headers=NO_STORE)
                await response(scope, receive, send)
                return
            if not message.get("more_body", False):
                break

        if path != self.mcp_path:
            delivered = False

            async def replay_form():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": bytes(body), "more_body": False}
                return await receive()

            await self.app(scope, replay_form, send)
            return

        request_headers = Request(scope).headers
        origins = request_headers.getlist("origin")
        if len(origins) > 1 or (origins and origins[0] != self.origin):
            response = JSONResponse({"error": "origin_not_allowed"}, status_code=403, headers=NO_STORE)
            await response(scope, receive, send)
            return

        try:
            document = json.loads(body) if body else {}
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError, ValueError):
            document = {}
        body_method = document.get("method") if isinstance(document, dict) else None
        headers = request_headers
        method_values = headers.getlist("mcp-method")
        if len(method_values) > 1:
            response = JSONResponse({"error": {"code": -32020, "message": "Duplicate MCP method header"}},
                                    status_code=400, headers=NO_STORE)
            await response(scope, receive, send)
            return
        header_method = method_values[0] if method_values else None
        if header_method and body_method and header_method != body_method:
            response = JSONResponse({"error": {"code": -32020, "message": "MCP method header mismatch"}},
                                    status_code=400, headers=NO_STORE)
            await response(scope, receive, send)
            return
        method = header_method or body_method
        if not isinstance(method, str):
            method = ""
        event_write = self.events_supported and method in self.EVENT_WRITES
        if self.mcp_path == EVENTS_PATH:
            required_scope = EVENT_SCOPE
            allowed = {EVENT_SCOPE}
        elif event_write:
            required_scope = EVENT_SCOPE
            allowed = {EVENT_SCOPE}
        elif self.events_supported and method in self.DISCOVERY_METHODS:
            required_scope = SCOPE
            allowed = {SCOPE, EVENT_SCOPE}
        else:
            required_scope = SCOPE
            allowed = {SCOPE}

        # Guide fresh clients at discovery while preserving authorization for
        # clients that already have a valid tool or Events grant.
        bootstrap_scope = required_scope
        if self.mcp_path == "/mcp" and method in self.BOOTSTRAP_METHODS and self.enabled():
            bootstrap_scope = f"{SCOPE} {EVENT_SCOPE}"

        auth_values = headers.getlist("authorization")
        token = auth_values[0][7:].strip() if len(auth_values) == 1 and auth_values[0].lower().startswith("bearer ") else ""
        if not token:
            response = self._challenge(401, "unauthorized", bootstrap_scope)
            await response(scope, receive, send)
            return
        try:
            access = await self.provider.verify_token(token)
        except Exception:
            access = None
        if access is None or access.resource != self.provider.resource:
            response = self._challenge(401, "invalid_token", bootstrap_scope)
            await response(scope, receive, send)
            return
        granted = set(access.scopes)
        if self.mcp_path == EVENTS_PATH and (granted != {EVENT_SCOPE} or not self.enabled()):
            response = (self._challenge(403, "insufficient_scope", EVENT_SCOPE) if self.enabled() else
                        JSONResponse({"error": "events_disabled"}, status_code=404, headers=NO_STORE))
            await response(scope, receive, send)
            return
        principal = None
        if event_write:
            principal = self.provider.event_principal(token)
            if principal is None:
                if EVENT_SCOPE not in granted:
                    response = self._challenge(403, "insufficient_scope", EVENT_SCOPE)
                    await response(scope, receive, send)
                    return
                if not self.enabled():
                    response = JSONResponse({"error": "events_disabled"}, status_code=404, headers=NO_STORE)
                    await response(scope, receive, send)
                    return
                response = self._challenge(401, "invalid_token", EVENT_SCOPE)
                await response(scope, receive, send)
                return
        elif not (granted & allowed):
            response = self._challenge(403, "insufficient_scope", required_scope)
            await response(scope, receive, send)
            return

        delivered = False

        async def replay_body():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        async def send_private(message):
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        family = None
        params = document.get("params") if isinstance(document, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        name = params.get("name") if isinstance(params, dict) else None
        message = arguments.get("message") if name == "echo" and isinstance(arguments, dict) else None
        echo_acceptance = reserved_echo(message) or (isinstance(message, str)
                          and len(message) == len(MARKER) + 32 and message.startswith(MARKER))
        if (self.mcp_path == "/mcp" and method == "tools/call" and SCOPE in granted
                and isinstance(name, str)
                and (name in {DEPLOYMENT_TOOL, "ping", "list_sessions"} or name in RUNTIME_EVIDENCE_NAMES or echo_acceptance)):
            try:
                row = self.provider.lookup(token, "access")
                if row is not None and row["resource"] == self.provider.resource and SCOPE in row["scopes"].split():
                    family = row["family"]
            except (OSError, sqlite3.Error):
                pass
        tools_marker = current_tools_family.set(family)
        marker = current_principal.set(principal)
        try:
            await self.app(scope, replay_body, send_private)
        finally:
            current_principal.reset(marker)
            current_tools_family.reset(tools_marker)


def build_app(origin: str, database: Path, metadata_loader: MetadataLoader = load_chatgpt_metadata,
              *, mailbox_db: Path | None = None, adapter_db: Path | None = None,
              notification_store: NotificationStore | None = None, events_rpc: EventsRPC | None = None,
              profile: str = "legacy", acceptance: Acceptance | None = None, revision: str | None = None,
              runtime=None, events_catalog=None, event_definitions=None, evidence_root=None):
    origin = https_origin(origin)
    if profile not in {"legacy", "tools", "events"}:
        raise ValueError("Unknown mailbox profile")
    dedicated = profile == "events"
    auth_prefix = EVENTS_PREFIX if dedicated else ""
    mcp_path = EVENTS_PATH if dedicated else "/mcp"
    issuer = origin + (auth_prefix or "/")
    resource = origin + mcp_path
    owner_path = auth_prefix + "/oauth/approve/"
    service_name = "Codex Mailbox Notifications" if dedicated else "Codex Mailbox"
    mailbox_db = mailbox_db if mailbox_db is not None else database.with_name("messages.db")
    if mailbox_db.resolve() == database.resolve():
        raise ValueError("OAuth credentials and mailbox messages require separate databases.")
    mailbox = Mailbox(mailbox_db)
    notification_store = notification_store or NotificationStore(mailbox_db)
    runtime_alerts = None
    if dedicated:
        try:
            runtime_alerts = RuntimeAlerts(notification_store)
        except (OSError, sqlite3.Error, ValueError):
            logging.getLogger("uvicorn.error").warning("Runtime qualification alerts unavailable.")

    def enabled() -> bool:
        try:
            return profile != "tools" and notification_store.status().get("enabled") is True
        except Exception:
            return False

    def cancel_event_family(principal: str) -> None:
        try:
            notification_store.cancel_principal(principal)
            if runtime_alerts is not None:
                runtime_alerts.cancel_principal(principal)
        except Exception:
            # Revocation remains committed; dispatch rechecks grant liveness.
            return

    provider_class = DedicatedEventsOAuth if dedicated else MailboxOAuth
    provider = provider_class(database, resource, metadata_loader, events_enabled=enabled,
                              on_event_revoked=cancel_event_family)
    client_auth = ClientAuthenticator(provider)
    authorize_handler = AuthorizationHandler(provider)
    token_handler = TokenHandler(provider, client_auth)
    async def no_tools(_context, _params):
        return types.ListToolsResult(tools=[])

    mcp = Server(service_name, version="1.0.0" if dedicated else "0.1.0",
                 on_list_tools=no_tools if dedicated else None)
    if not dedicated:
        register_tools(mcp, mailbox, SCOPE, adapter_db,
                       acceptance=acceptance if profile == "tools" else None,
                       revision=revision, family=current_tools_family.get, runtime=runtime,
                       events_catalog=events_catalog, event_definitions=event_definitions, evidence_root=evidence_root)
    webhook = Webhook({"connectors.api.openai.com"})
    eligible_sessions = lambda _principal: _eligible_linked_sessions(mailbox, adapter_db)

    def authorize_subscription(_principal: str, session_filter: str | None,
                               task_filter: str | None) -> bool:
        eligible = eligible_sessions("")
        if not eligible or (session_filter is not None and session_filter not in eligible):
            return False
        if task_filter is None:
            return True
        try:
            task = mailbox.get_status(task_filter)
        except Exception:
            return False
        return (task["session_id"] in eligible
                and (session_filter is None or session_filter == task["session_id"])
                and task["status"] not in {"completed", "failed", "interrupted"})

    events_rpc = events_rpc or EventsRPC(
        notification_store, webhook, provider,
        authorize_subscription=authorize_subscription,
        eligible_sessions=eligible_sessions,
        require_explicit_all=dedicated,
    )

    runtime_rpc = EventsRPC(runtime_alerts, webhook, provider, runtime_only=True) if runtime_alerts is not None else None

    def event_rpc(arguments):
        return runtime_rpc if runtime_rpc is not None and arguments.get("name") == RUNTIME_EVENT else events_rpc

    class EventParams(types.RequestParams):
        model_config = {"extra": "allow"}

    def event_params(params):
        return params.model_dump(by_alias=True, exclude={"meta"}, exclude_unset=True)

    async def list_events(_context, params):
        if not enabled():
            raise MCPError(code=-32601, message="Method not found")
        try:
            listed = await events_rpc.list_events(current_principal.get() or "", event_params(params))
            if runtime_rpc is not None:
                listed["events"].append(runtime_rpc.definition())
            return listed
        except EventError as error:
            raise MCPError(code=error.code, message=error.message, data=error.data) from None

    async def subscribe(_context, params):
        if not enabled():
            raise MCPError(code=-32601, message="Method not found")
        try:
            arguments = event_params(params)
            return await event_rpc(arguments).subscribe(current_principal.get() or "", arguments)
        except EventError as error:
            raise MCPError(code=error.code, message=error.message, data=error.data) from None

    async def unsubscribe(_context, params):
        if not enabled():
            raise MCPError(code=-32601, message="Method not found")
        try:
            arguments = event_params(params)
            return await event_rpc(arguments).unsubscribe(current_principal.get() or "", arguments)
        except EventError as error:
            raise MCPError(code=error.code, message=error.message, data=error.data) from None

    for method, handler in (("events/list", list_events), ("events/subscribe", subscribe),
                            ("events/unsubscribe", unsubscribe)):
        if profile != "tools":
            mcp.add_request_handler(method, EventParams, handler)

    async def advertise_events(context, proceed):
        result = await proceed(context)
        if context.method not in {"initialize", "server/discover"} or not enabled():
            return result
        data = result.model_dump(by_alias=True, mode="json", exclude_none=True) if hasattr(result, "model_dump") else result
        if not isinstance(data, dict):
            return result
        capabilities = data.get("capabilities")
        if isinstance(capabilities, dict):
            capabilities["events"] = {}
            capabilities.setdefault("extensions", {})["io.modelcontextprotocol/events"] = {}
        return data

    mcp.middleware.append(advertise_events)

    async def authorization_metadata(request: Request) -> Response:
        return JSONResponse({
            "issuer": issuer,
            "authorization_endpoint": origin + auth_prefix + "/authorize",
            "token_endpoint": origin + auth_prefix + "/token",
            "revocation_endpoint": origin + auth_prefix + "/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "revocation_endpoint_auth_methods_supported": ["none"],
            "authorization_response_iss_parameter_supported": True,
            "client_id_metadata_document_supported": True,
            "scopes_supported": provider.supported_scopes(),
        })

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
            public_path = auth_prefix + target.path
            response = RedirectResponse(public_path, status_code=302, headers=NO_STORE)
            response.set_cookie(COOKIE, key, path=public_path, max_age=APPROVAL_TTL,
                                secure=True, httponly=True, samesite="lax")
            return response
        result.headers["location"] = construct_redirect_uri(location, iss=issuer)
        result.headers.update(NO_STORE)
        return result

    async def owner_consent(request: Request) -> Response:
        reference = request.path_params["reference"]
        key = request.cookies.get(COOKIE, "")
        unavailable = "This approval request is missing or expired. Start a new connection in ChatGPT."
        if request.method == "GET":
            scopes = provider.approval_scopes(reference)
            if scopes is None or not provider.approval_available(reference, key):
                return Response(unavailable, status_code=404, headers=FORM_HEADERS)
            labels = _permission_labels(scopes)
            scope_notice = ("<p>This permission covers explicitly linked sessions. Monitoring all links requires an explicit subscription request.</p>"
                            if dedicated else "")
            return HTMLResponse(f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Authorize {service_name}</title>
<main><h1>Authorize {service_name}</h1><p>ChatGPT is requesting: {labels}</p>
{scope_notice}
<p>On the mailbox host, run <code>uv run server.py approve{" --events" if dedicated else ""}</code> and enter this request reference:</p>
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

    async def protected_resource_metadata(request: Request) -> Response:
        return JSONResponse({
            "resource": resource,
            "authorization_servers": [issuer],
            "scopes_supported": provider.supported_scopes(),
            "bearer_methods_supported": ["header"],
        })

    routes = [
        Route("/.well-known/oauth-authorization-server" + auth_prefix, authorization_metadata, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource" + mcp_path, protected_resource_metadata, methods=["GET"]),
        Route(auth_prefix + "/authorize", authorize, methods=["GET"]),
        Route(owner_path + "{reference}", owner_consent, methods=["GET", "POST"]),
        Route(auth_prefix + "/token", token, methods=["POST"]),
        Route(auth_prefix + "/revoke", revoke, methods=["POST"]),
    ]
    app = mcp.streamable_http_app(
        streamable_http_path=mcp_path, json_response=True, stateless_http=True, host=BIND,
        max_request_body_size=MailboxHTTPPolicy.MAX_MCP_BODY,
        custom_starlette_routes=routes,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[urlsplit(origin).netloc, f"{BIND}:*"],
            allowed_origins=[origin],
        ),
    )
    app.router.redirect_slashes = False
    app.add_middleware(MailboxHTTPPolicy, provider=provider, origin=origin, enabled=enabled,
                       mcp_path=mcp_path, auth_prefix=auth_prefix, events_supported=profile != "tools")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[BIND, urlsplit(origin).hostname])
    app.state.notification_store = notification_store
    app.state.events_rpc = events_rpc
    app.state.runtime_alerts = runtime_alerts
    app.state.runtime_events_rpc = runtime_rpc
    app.state.notification_webhook = webhook
    app.state.mcp_server = mcp
    if profile == "tools":
        return app, provider
    dispatcher = NotificationDispatcher(notification_store, provider, webhook,
                                        eligible_sessions=eligible_sessions)
    if runtime_alerts is not None:
        dispatcher.companion = NotificationDispatcher(runtime_alerts, provider, webhook,
                                                      eligible_sessions=eligible_sessions)
    app.state.notification_dispatcher = dispatcher
    underlying_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def app_lifespan(application):
        async with underlying_lifespan(application) as state:
            await dispatcher.start()
            try:
                yield state
            finally:
                await dispatcher.stop()

    app.router.lifespan_context = app_lifespan
    return app, provider



def build_production_app(origin: str, database: Path, metadata_loader: MetadataLoader = load_chatgpt_metadata,
                         *, mailbox_db: Path | None = None, adapter_db: Path | None = None,
                         acceptance: Acceptance | None = None, revision: str | None = None,
                         runtime=None, dispatcher_pulse=None, registry_reporter=None, evidence_root=None):
    """Route two exact resources and issuers on one listener, with one dispatcher."""
    if mailbox_db is None:
        mailbox_db = database.with_name("messages.db")
    async def events_catalog():
        if events is None:
            raise AcceptanceError()
        handler = events.state.mcp_server.get_request_handler("tools/list")
        if handler is None:
            raise AcceptanceError()
        return await handler.handler(None, types.PaginatedRequestParams())

    async def event_definitions():
        if events is None:
            raise AcceptanceError()
        handler = events.state.mcp_server.get_request_handler("events/list")
        if handler is None:
            raise AcceptanceError()
        try:
            catalog = await handler.handler(None, types.RequestParams())
        except MCPError:
            raise AcceptanceError() from None
        if not isinstance(catalog, dict) or set(catalog) != {"events", "nextCursor"} or catalog["nextCursor"] is not None:
            raise AcceptanceError()
        definitions = catalog["events"]
        if not isinstance(definitions, list) or not all(isinstance(item, dict) and "name" in item for item in definitions):
            raise AcceptanceError()
        return definitions

    tools, _ = build_app(origin, database, metadata_loader, mailbox_db=mailbox_db,
                         adapter_db=adapter_db, profile="tools", acceptance=acceptance, revision=revision,
                         runtime=runtime, events_catalog=events_catalog, event_definitions=event_definitions,
                         evidence_root=evidence_root)
    events_database = database.with_name(EVENTS_DATABASE)
    try:
        tools.state.notification_store.retire_legacy_subscriptions(EVENTS_PRINCIPAL_PREFIX)
        if events_database.exists() and events_database.samefile(database):
            raise ValueError("Events and pull OAuth require separate databases.")
        events, provider = build_app(origin, events_database, metadata_loader, mailbox_db=mailbox_db,
                                     adapter_db=adapter_db, profile="events",
                                     notification_store=tools.state.notification_store)
        async def attest_registry():
            if dispatcher_pulse is not None:
                dispatcher_pulse()
            if registry_reporter is None or acceptance is None or runtime is None:
                return
            cutover = acceptance.registry_observation_target(revision)
            identity = runtime()
            if cutover is None or identity is None:
                return
            handler = tools.state.mcp_server.get_request_handler("tools/list")
            listed = await handler.handler(None, types.PaginatedRequestParams())
            catalog = release_registry(listed, await events_catalog(), await event_definitions())
            if identity == runtime() and cutover == acceptance.registry_observation_target(revision):
                registry_reporter({"cutover": cutover, "revision": revision, "runtime": identity,
                                   "at": time.time(), "registry": catalog})

        events.state.notification_dispatcher.pulse = attest_registry
    except (OSError, sqlite3.Error, ValueError):
        logging.getLogger("uvicorn.error").warning("Dedicated Events resource unavailable. Check its private OAuth database.")
        events, provider = None, None

    @asynccontextmanager
    async def lifespan(_application):
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(tools.router.lifespan_context(tools))
            if events is not None:
                await stack.enter_async_context(events.router.lifespan_context(events))
            yield

    lifecycle = Starlette(lifespan=lifespan)
    event_metadata = {
        "/.well-known/oauth-protected-resource" + EVENTS_PATH,
        "/.well-known/oauth-authorization-server" + EVENTS_PREFIX,
    }

    async def route(scope, receive, send):
        if scope["type"] == "lifespan":
            await lifecycle(scope, receive, send)
        elif scope["path"].startswith(EVENTS_PREFIX + "/") or scope["path"] in event_metadata:
            target = events if events is not None else Response("Notifications unavailable.", status_code=503)
            await target(scope, receive, send)
        else:
            await tools(scope, receive, send)

    return route, events, provider


def _eligible_linked_sessions(mailbox: Mailbox, adapter_db: Path | None) -> set[str]:
    if adapter_db is None:
        return set()
    bindings = read_bindings(adapter_db)
    if bindings is None:
        return set()
    registered = {row["session_id"] for row in mailbox.list_sessions()}
    return registered & set(bindings)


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
    parser.add_argument("--events", action="store_true", help="Select the dedicated Events OAuth state for owner commands")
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
            if args.events:
                parser.error("--events selects the OAuth resource for approve or revoke-all")
            try:
                revision = subprocess.check_output(
                    ["git", "rev-parse", "--verify", "HEAD"], cwd=Path(__file__).resolve().parent,
                    stderr=subprocess.DEVNULL, timeout=3, text=True,
                ).strip()
            except (OSError, subprocess.SubprocessError):
                revision = None
            runtime_dir = Path(__file__).resolve().parent / ".mailbox_runtime"

            def runtime():
                identity = deployment_runtime(runtime_dir)
                return identity if identity and identity["mailbox"][0] == os.getpid() else None

            def dispatcher_pulse():
                from mailbox_manager import write_atomic

                identity = runtime()
                if identity is not None:
                    write_atomic(runtime_dir / "dispatcher-health.json",
                                 json.dumps({"http": identity["mailbox"], "at": time.time()}) + "\n", 0o600)

            def registry_reporter(observation):
                from mailbox_manager import write_atomic

                write_atomic(runtime_dir / "registry-health.json", json.dumps(observation) + "\n", 0o600)

            app, _, _ = build_production_app(
                origin, database, mailbox_db=mailbox_database(args.mailbox_state_dir),
                adapter_db=args.adapter_state_dir / "adapter.db",
                acceptance=Acceptance(database.with_name(Acceptance.filename)), revision=revision,
                runtime=runtime, dispatcher_pulse=dispatcher_pulse, registry_reporter=registry_reporter,
                evidence_root=Path(__file__).resolve().parent,
            )
        else:
            messages_db = mailbox_database(args.mailbox_state_dir)
            notification_store = NotificationStore(messages_db) if messages_db.exists() else None

            def enabled() -> bool:
                try:
                    return notification_store is not None and notification_store.status().get("enabled") is True
                except Exception:
                    return False

            def cancel_event_family(principal: str) -> None:
                try:
                    if notification_store is not None:
                        notification_store.cancel_principal(principal)
                except Exception:
                    return

            provider_class = DedicatedEventsOAuth if args.events else MailboxOAuth
            provider = provider_class(database.with_name(EVENTS_DATABASE) if args.events else database,
                                      origin + (EVENTS_PATH if args.events else "/mcp"), load_chatgpt_metadata,
                                      events_enabled=enabled if args.events else None,
                                      on_event_revoked=cancel_event_family)
    except (OSError, ValueError, sqlite3.Error, httpx.HTTPError) as error:
        raise SystemExit(f"Mailbox setup failed ({type(error).__name__}).") from None

    if args.command == "approve":
        reference = getpass.getpass("Approval request reference: ").strip()
        scopes = provider.approval_scopes(reference)
        if scopes is None:
            raise SystemExit("No matching unexpired request awaits approval.")
        print(f"Requested permission: {_permission_labels(scopes)}")
        if args.events:
            print("This permission covers explicit local links. All-session monitoring requires an explicit request.")
        if EVENT_SCOPE in scopes and input("Grant report-ready notification permission? Type YES to approve: ") != "YES":
            raise SystemExit("Request was not approved.")
        if not provider.approve(reference):
            raise SystemExit("No matching unexpired request awaits approval.")
        print("Request approved. Return to the browser and continue.")
        return
    if args.command == "revoke-all":
        provider.revoke_all()
        print("Revoked grants and pending approvals for the " + ("Events" if args.events else "pull") + " OAuth resource.")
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
