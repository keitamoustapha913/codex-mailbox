"""MCP Events catalog and owner-authorized subscription operations."""

import asyncio
import hashlib
import inspect
import json
import re
import time
from datetime import UTC, datetime
from typing import Any, Callable


EVENT_NAME = "mailbox.report_ready"
CALLBACK_HOST = "connectors.api.openai.com"
DEFAULT_TTL_SECONDS = 6 * 60 * 60
MIN_TTL_SECONDS = 5 * 60
MAX_TTL_SECONDS = 24 * 60 * 60
_ID = re.compile(r"[0-9a-f]{32}\Z")
_MISSING = object()


from runtime_notifications import DEFINITION as RUNTIME_DEFINITION


class EventError(Exception):
    """Protocol-safe error suitable for conversion to an MCP JSON-RPC error."""

    def __init__(self, code: int, message: str, data: dict[str, str] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def _utc(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, UnicodeError):
        raise EventError(-32602, "Invalid event arguments.") from None


class EventsRPC:
    """Validate Events RPC calls and persist only callback-verified subscriptions.

    ``eligible_sessions`` must return the local owner's explicitly linked session
    IDs. MCP callers never supply paths, socket names, or other local bindings.
    """

    def __init__(self, store, webhook, oauth, *, authorize_subscription=None,
                 eligible_sessions: Callable[[str], Any] | None = None, clock=time.time,
                 require_explicit_all: bool = False, runtime_only=False):
        self.store = store
        self.runtime_only = runtime_only
        self.event_name = RUNTIME_DEFINITION["name"] if runtime_only else EVENT_NAME
        self.webhook = webhook
        self.oauth = oauth
        self.authorize_subscription = authorize_subscription
        self.eligible_sessions = eligible_sessions or (lambda principal: set())
        self.clock = clock
        self.require_explicit_all = require_explicit_all
        self._challenge_semaphore = asyncio.Semaphore(2)
        self._pending_challenges = 0
        self._verifications: dict[str, object] = {}

    async def _grant_live(self, principal: str) -> bool:
        if not isinstance(principal, str) or not principal or len(principal) > 256:
            return False
        try:
            result = self.oauth.event_grant_live(principal)
            if inspect.isawaitable(result):
                result = await result
            return result is True
        except Exception:
            return False

    async def _enabled(self) -> bool:
        try:
            status = self.store.status()
            if inspect.isawaitable(status):
                status = await status
            return isinstance(status, dict) and status.get("enabled") is True
        except Exception:
            return False

    async def _sessions(self, principal: str) -> set[str]:
        try:
            result = self.eligible_sessions(principal)
            if inspect.isawaitable(result):
                result = await result
            if not isinstance(result, (set, frozenset, list, tuple)):
                return set()
            return {item for item in result if isinstance(item, str) and _ID.fullmatch(item)}
        except Exception:
            return set()

    async def _authorize(self, principal: str) -> int:
        if not await self._grant_live(principal):
            raise EventError(-32001, "A current owner Events grant is required.")
        status = self.store.status()
        if inspect.isawaitable(status):
            status = await status
        if not isinstance(status, dict) or status.get("enabled") is not True or type(status.get("epoch")) is not int:
            raise EventError(-32001, "Local notifications are disabled.")
        return status["epoch"]

    @staticmethod
    def _definition() -> dict[str, Any]:
        return {
            "name": EVENT_NAME,
            "description": "A successfully completed linked Codex task is ready. The event includes opaque task and session IDs, status, and timestamp only.",
            "delivery": ["webhook"],
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                    "task_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                },
                "additionalProperties": False,
            },
            "payloadSchema": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                    "session_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                    "status": {"type": "string", "enum": ["completed"]},
                },
                "required": ["task_id", "session_id", "status"],
                "additionalProperties": False,
            },
        }

    async def list_events(self, principal: str, params: dict[str, Any] | None) -> dict[str, Any]:
        # Discovery uses the ordinary authenticated MCP connection. The
        # separate Events scope is checked only before subscription mutation.
        if not await self._enabled():
            raise EventError(-32001, "Local notifications are disabled.")
        if params is not None and (not isinstance(params, dict) or set(params) - {"cursor"}):
            raise EventError(-32602, "Invalid event list request.")
        if params and params.get("cursor") is not None:
            raise EventError(-32602, "Event history is not available.")
        return {"events": [self.definition()], "nextCursor": None}

    def definition(self):
        if self.runtime_only:
            return RUNTIME_DEFINITION
        definition = self._definition()
        if self.require_explicit_all:
            schema = definition["inputSchema"]
            schema["properties"]["all_sessions"] = {
                "type": "boolean", "const": True,
                "description": "Set true only when the owner explicitly requests every linked session. Omit for an exact filter.",
            }
            schema["anyOf"] = [
                {"required": ["session_id"], "not": {"required": ["all_sessions"]}},
                {"required": ["task_id"], "not": {"required": ["all_sessions"]}},
                {"required": ["all_sessions"], "maxProperties": 1},
            ]
        return definition

    def _filters(self, arguments: Any) -> tuple[str | None, str | None]:
        if self.runtime_only:
            if isinstance(arguments, dict) and set(arguments) == {"runtime_alerts"} and arguments["runtime_alerts"] is True:
                return None, None
            raise EventError(-32602, "Explicitly request runtime alerts without task or session filters.")
        if self.require_explicit_all:
            if isinstance(arguments, dict) and set(arguments) == {"all_sessions"} and arguments["all_sessions"] is True:
                return None, None
            if (not isinstance(arguments, dict) or not arguments
                    or any(value is None for value in arguments.values())):
                raise EventError(-32602, "Supply an exact filter or explicitly request all linked sessions.")
        elif arguments is _MISSING:
            return None, None
        if not isinstance(arguments, dict) or set(arguments) - {"session_id", "task_id"}:
            raise EventError(-32602, "Invalid event filters.")
        session_id, task_id = arguments.get("session_id"), arguments.get("task_id")
        if session_id is not None and (not isinstance(session_id, str) or not _ID.fullmatch(session_id)):
            raise EventError(-32602, "Invalid session filter.")
        if task_id is not None and (not isinstance(task_id, str) or not _ID.fullmatch(task_id)):
            raise EventError(-32602, "Invalid task filter.")
        return session_id, task_id

    async def _authorize_filter(self, principal: str, session_id: str | None, task_id: str | None) -> bool:
        if self.authorize_subscription is None:
            return task_id is None
        try:
            allowed = self.authorize_subscription(principal, session_id, task_id)
            if inspect.isawaitable(allowed):
                allowed = await allowed
            return allowed is True
        except Exception:
            return False

    async def _verify_callback(self, callback_url: str, secret: str, subscription_id: str) -> bool:
        if self._pending_challenges >= 4:
            raise EventError(-32000, "Callback verification capacity is busy.")
        self._pending_challenges += 1
        try:
            async with self._challenge_semaphore:
                return await self.webhook.verify(callback_url, secret, subscription_id)
        finally:
            self._pending_challenges -= 1

    def _subscription_id(self, principal: str, session_id: str | None, task_id: str | None,
                         callback_url: str) -> str:
        identity = _canonical({"principal": principal, "event": self.event_name, "session_id": session_id,
                               "task_id": task_id, "callback_url": callback_url})
        return "sub_" + hashlib.sha256(identity.encode("utf-8")).hexdigest()

    @staticmethod
    def _safe_callback_diagnostic(error: Exception, reason: str) -> dict[str, Any]:
        safe = {"reason": reason}
        values = getattr(error, "diagnostic", None)
        if not isinstance(values, dict):
            return safe
        status = values.get("http_status")
        if type(status) is int and 100 <= status <= 599:
            safe["http_status"] = status
        categories = {
            "content_type": {"missing", "json", "json_suffix", "html", "text", "other"},
            "content_encoding": {"identity", "gzip", "br", "deflate", "zstd", "other"},
            "response_size_category": {"empty", "within_limit", "over_limit", "truncated"},
            "json_shape": {"not_checked", "malformed", "not_object", "object"},
        }
        for key, allowed in categories.items():
            value = values.get(key)
            if isinstance(value, str) and value in allowed:
                safe[key] = values[key]
        for key in ("challenge_present", "challenge_matches"):
            if type(values.get(key)) is bool:
                safe[key] = values[key]
        return safe

    async def subscribe(self, principal: str, params: dict[str, Any]) -> dict[str, Any]:
        expected_epoch = await self._authorize(principal)
        allowed = {"name", "arguments", "delivery", "cursor", "ttlMs"}
        if not isinstance(params, dict) or set(params) - allowed:
            raise EventError(-32602, "Invalid subscription request.")
        if params.get("name") != self.event_name:
            raise EventError(-32602, "Unknown event name.")
        if params.get("cursor") is not None:
            raise EventError(-32602, "Event history is not available.")
        session_filter, task_filter = self._filters(params.get("arguments", _MISSING))
        eligible = await self._sessions(principal) if not self.runtime_only else set()
        if not self.runtime_only and (not eligible or (session_filter is not None and session_filter not in eligible)):
            raise EventError(-32602, "Event filter does not identify an explicitly linked session.")
        if not await self._authorize_filter(principal, session_filter, task_filter):
            raise EventError(-32602, "Event filter does not identify an eligible linked task.")

        delivery = params.get("delivery")
        if not isinstance(delivery, dict) or set(delivery) != {"mode", "url", "secret"}:
            raise EventError(-32602, "Invalid webhook delivery settings.")
        callback_url, secret = delivery.get("url"), delivery.get("secret")
        if delivery.get("mode") != "webhook" or not isinstance(callback_url, str) or not isinstance(secret, str):
            raise EventError(-32602, "Invalid webhook delivery settings.")
        if not callback_url.startswith(f"https://{CALLBACK_HOST}/"):
            raise EventError(-32602, "Webhook callback host is not approved.")

        ttl = params.get("ttlMs", DEFAULT_TTL_SECONDS * 1000)
        if isinstance(ttl, bool) or (ttl is not None and not isinstance(ttl, int)):
            raise EventError(-32602, "Invalid subscription lifetime.")
        if ttl is not None and ttl <= 0:
            raise EventError(-32602, "Invalid subscription lifetime.")
        duration = min(max(DEFAULT_TTL_SECONDS * 1000 if ttl is None else ttl,
                           MIN_TTL_SECONDS * 1000), MAX_TTL_SECONDS * 1000) // 1000
        now = int(self.clock())
        expires_at = now + duration
        expires_text = _utc(expires_at)
        subscription_id = self._subscription_id(principal, session_filter, task_filter, callback_url)
        if subscription_id in self._verifications or len(self._verifications) >= 4:
            raise EventError(-32000, "Subscription verification is busy.")
        verification = object()
        self._verifications[subscription_id] = verification
        try:
            try:
                challenge_verified = await self._verify_callback(callback_url, secret, subscription_id)
                if challenge_verified is not True:
                    raise EventError(-32015, "Webhook callback verification failed.")
            except EventError:
                raise
            except Exception as error:
                reason = getattr(error, "reason", "callback_unavailable")
                allowed_reasons = {"invalid_url", "invalid_secret", "callback_host_untrusted",
                                   "callback_address_unavailable", "callback_address_unsafe", "timeout",
                                   "challenge_failed", "response_invalid", "payload_invalid",
                                   "callback_unavailable"}
                if not isinstance(reason, str) or reason not in allowed_reasons:
                    reason = "callback_unavailable"
                code = -32602 if reason in {"invalid_url", "invalid_secret", "callback_host_untrusted"} else -32015
                data = self._safe_callback_diagnostic(error, reason)
                raise EventError(code, "Webhook callback verification failed.", data) from None

            current = self.store.status()
            if inspect.isawaitable(current):
                current = await current
            if (not await self._grant_live(principal) or not isinstance(current, dict)
                    or current.get("enabled") is not True or current.get("epoch") != expected_epoch):
                raise EventError(-32001, "The Events grant or local notification setting changed.")
            if session_filter is not None and session_filter not in await self._sessions(principal):
                raise EventError(-32602, "The linked session is no longer available.")
            if not await self._authorize_filter(principal, session_filter, task_filter):
                raise EventError(-32001, "The local owner has not authorized this subscription.")

            if self._verifications.get(subscription_id) is not verification:
                raise EventError(-32001, "Subscription verification was cancelled.")

            try:
                saved = self.store.create_subscription(
                    subscription_id, principal, callback_url, secret,
                    session_filter=session_filter, task_filter=task_filter,
                    expires_at=expires_text, challenge_verified=True, expected_epoch=expected_epoch,
                )
                if inspect.isawaitable(saved):
                    saved = await saved
            except Exception:
                raise EventError(-32603, "Could not persist the verified subscription.") from None
            return {"id": subscription_id, "refreshBefore": expires_text, "cursor": None,
                    "truncated": False}
        finally:
            if self._verifications.get(subscription_id) is verification:
                self._verifications.pop(subscription_id)

    async def unsubscribe(self, principal: str, params: dict[str, Any]) -> dict[str, Any]:
        if not await self._grant_live(principal):
            raise EventError(-32001, "A current owner Events grant is required.")
        if not isinstance(params, dict) or set(params) - {"name", "arguments", "delivery"}:
            raise EventError(-32602, "Invalid unsubscribe request.")
        if params.get("name") != self.event_name:
            return {}
        session_filter, task_filter = self._filters(params.get("arguments", _MISSING))
        delivery = params.get("delivery")
        if not isinstance(delivery, dict) or set(delivery) - {"mode", "url"}:
            return {}
        callback_url = delivery.get("url")
        if delivery.get("mode") != "webhook" or not isinstance(callback_url, str):
            return {}
        if not callback_url.startswith(f"https://{CALLBACK_HOST}/"):
            return {}
        subscription_id = self._subscription_id(principal, session_filter, task_filter, callback_url)
        self._verifications.pop(subscription_id, None)
        try:
            result = self.store.unsubscribe(subscription_id, principal=principal)
            if inspect.isawaitable(result):
                await result
        except Exception:
            raise EventError(-32603, "Could not unsubscribe from the event.") from None
        return {}
