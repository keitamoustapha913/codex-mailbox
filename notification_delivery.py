"""Bounded in-process delivery worker for durable report-ready notifications."""

import asyncio
from datetime import UTC, datetime
import hmac
import inspect
import json
import re
import time

from notification_store import parse_timestamp
from runtime_notifications import valid_payload
from notification_webhook import CallbackError


MAX_BATCH_SIZE = 1
MAX_CONCURRENT_DELIVERIES = 1
MAX_ATTEMPTS = 6
RETRY_DELAYS_SECONDS = (5, 30, 120, 600, 1200)
DEFAULT_INTERVAL_SECONDS = 5.0
STOP_GRACE_SECONDS = 1.0
EVENT_NAME = "mailbox.report_ready"
_ID = re.compile(r"[0-9a-f]{32}\Z")


def _utc_epoch(value: float) -> str:
    return datetime.fromtimestamp(value, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class NotificationDispatcher:
    """Poll only the local transactional outbox and deliver bounded batches.

    A worker can be running while notifications are disabled. The persisted
    enable flag and epoch are checked both before claiming and immediately
    before the HTTP request is written. No prompts, reports, callback details,
    or authentication values are logged.
    """

    def __init__(self, store, oauth, webhook, *, eligible_sessions, interval_seconds=DEFAULT_INTERVAL_SECONDS,
                 batch_size=MAX_BATCH_SIZE, max_concurrency=MAX_CONCURRENT_DELIVERIES, clock=time.time):
        if not isinstance(batch_size, int) or not 1 <= batch_size <= MAX_BATCH_SIZE:
            raise ValueError("Notification delivery batch size is invalid.")
        if not isinstance(max_concurrency, int) or not 1 <= max_concurrency <= MAX_CONCURRENT_DELIVERIES:
            raise ValueError("Notification delivery concurrency is invalid.")
        if not isinstance(interval_seconds, (int, float)) or not 0.1 <= interval_seconds <= 60:
            raise ValueError("Notification delivery interval is invalid.")
        self.store = store
        self.oauth = oauth
        self.webhook = webhook
        self.eligible_sessions = eligible_sessions
        self.interval_seconds = float(interval_seconds)
        self.batch_size = batch_size
        self.clock = clock
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self.pulse = None
        self.companion = None
        self.event_name = getattr(type(store), "event_name", EVENT_NAME)
        self._stop_event: asyncio.Event | None = None
        self._task: asyncio.Task | None = None
        self._last = {"attempted": 0, "delivered": 0, "retrying": 0, "failed": 0}
        self._last_http_outcome = "none"

    def status(self) -> dict:
        return {"running": self._task is not None and not self._task.done(),
                "last_http_outcome": self._last_http_outcome, **self._last}

    async def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self.run_forever(self._stop_event), name="codex-mailbox-notifications")

    async def stop(self) -> None:
        if self._task is None:
            return
        task = self._task
        if self._stop_event is not None:
            self._stop_event.set()
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=STOP_GRACE_SECONDS)
        except asyncio.TimeoutError:
            # A cancelled request may already have reached the callback. Keep
            # its durable lease for normal expiry/reconciliation rather than
            # replaying it during shutdown.
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        finally:
            self._task = None
            self._stop_event = None

    async def run_forever(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            try:
                await self.dispatch_once()
                if self.companion is not None:
                    try:
                        await self.companion.dispatch_once()
                    except Exception:
                        self.companion._last = {"attempted": 0, "delivered": 0, "retrying": 0, "failed": 1}
                if self.pulse is not None:
                    pulse = self.pulse()
                    if inspect.isawaitable(pulse):
                        await pulse
            except asyncio.CancelledError:
                raise
            except Exception:
                # Durable rows remain untouched. Expose only a sanitized count.
                self._last = {"attempted": 0, "delivered": 0, "retrying": 0, "failed": 1}
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                pass

    async def dispatch_once(self) -> dict[str, int]:
        prune = getattr(self.store, "prune", None)
        if prune is not None:
            pruned = prune(limit=100)
            if inspect.isawaitable(pruned):
                await pruned
        status = self.store.status()
        if not isinstance(status, dict) or status.get("enabled") is not True:
            result = {"attempted": 0, "delivered": 0, "retrying": 0, "failed": 0}
            self._last = result
            return result
        epoch = status.get("epoch")
        if type(epoch) is not int:
            return {"attempted": 0, "delivered": 0, "retrying": 0, "failed": 0}
        reconcile = getattr(self.store, "reconcile_completion_intents", None)
        if reconcile is not None:
            reconciled = reconcile(limit=100)
            if inspect.isawaitable(reconciled):
                await reconciled
        rows = self.store.claim_deliveries(limit=self.batch_size, lease_seconds=60)
        if inspect.isawaitable(rows):
            rows = await rows
        if not rows:
            result = {"attempted": 0, "delivered": 0, "retrying": 0, "failed": 0}
            self._last = result
            return result
        outcomes = await asyncio.gather(*(self._dispatch_one(row, epoch) for row in rows), return_exceptions=True)
        result = {"attempted": 0, "delivered": 0, "retrying": 0, "failed": 0}
        for outcome in outcomes:
            if isinstance(outcome, dict):
                for key in result:
                    result[key] += int(outcome.get(key, 0))
            elif isinstance(outcome, Exception):
                result["failed"] += 1
        self._last = result
        return result

    async def _grant_live(self, principal: str) -> bool:
        try:
            result = self.oauth.event_grant_live(principal)
            if inspect.isawaitable(result):
                result = await result
            return result is True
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

    async def _authorized_before_send(self, row: dict, expected_epoch: int, payload: dict) -> bool:
        lease_live = self.store.delivery_lease_live(
            row["delivery_id"], row["lease_token"], expected_epoch,
        )
        if inspect.isawaitable(lease_live):
            lease_live = await lease_live
        if lease_live is not True:
            return False
        settings = self.store.status()
        if (not isinstance(settings, dict) or settings.get("enabled") is not True
                or settings.get("epoch") != expected_epoch or row.get("epoch") != expected_epoch):
            return False
        principal = row.get("principal")
        if not await self._grant_live(principal):
            return False
        data = payload.get("data")
        if not isinstance(data, dict):
            return False
        session_id = data.get("session_id")
        if self.event_name == EVENT_NAME and session_id not in await self._sessions(principal):
            return False
        try:
            subscription = self.store.get_subscription_internal(row["subscription_id"])
            if inspect.isawaitable(subscription):
                subscription = await subscription
            if (not isinstance(subscription, dict) or not subscription.get("active")
                    or subscription.get("principal") != principal
                    or parse_timestamp(subscription["expires_at"]) <= datetime.fromtimestamp(self.clock(), UTC)):
                return False
            if subscription.get("callback_url") != row.get("callback_url"):
                return False
            stored_secret = subscription.get("secret")
            previous_secret = subscription.get("previous_secret")
            previous_until = subscription.get("previous_secret_until")
            if not isinstance(stored_secret, str):
                return False
            if not hmac.compare_digest(stored_secret, row.get("secret", "")):
                if not isinstance(previous_secret, str) or not hmac.compare_digest(previous_secret, row.get("secret", "")):
                    return False
                if not previous_until or parse_timestamp(previous_until) <= datetime.fromtimestamp(self.clock(), UTC):
                    return False
            if (subscription.get("session_filter") is not None
                    and subscription["session_filter"] != session_id):
                return False
            if (subscription.get("task_filter") is not None
                    and subscription["task_filter"] != data.get("task_id")):
                return False
        except (KeyError, TypeError, ValueError, OSError):
            return False
        return True

    async def _mark_terminal(self, row: dict, category: str) -> bool:
        result = self.store.retry_delivery(
            row["delivery_id"], row["lease_token"], row["epoch"],
            next_attempt_at=_utc_epoch(self.clock()), category=category, permanent=True,
        )
        if inspect.isawaitable(result):
            result = await result
        return bool(result)

    async def _retry(self, row: dict, category: str, *, permanent=False) -> dict[str, int]:
        attempt = int(row.get("attempts", 1))
        delay = RETRY_DELAYS_SECONDS[min(max(attempt - 1, 0), len(RETRY_DELAYS_SECONDS) - 1)]
        changed = self.store.retry_delivery(
            row["delivery_id"], row["lease_token"], row["epoch"],
            next_attempt_at=_utc_epoch(self.clock() + delay), category=category,
            permanent=permanent or attempt >= MAX_ATTEMPTS,
        )
        if inspect.isawaitable(changed):
            changed = await changed
        if not changed:
            return {"attempted": 0, "delivered": 0, "retrying": 0, "failed": 0}
        terminal = permanent or attempt >= MAX_ATTEMPTS
        return {"attempted": 1, "delivered": 0, "retrying": 0 if terminal else 1,
                "failed": 1 if terminal else 0}

    async def _dispatch_one(self, row: dict, expected_epoch: int) -> dict[str, int]:
        async with self._semaphore:
            if row.get("event_name") != self.event_name or row.get("epoch") != expected_epoch:
                await self._mark_terminal(row, "other")
                return {"attempted": 0, "delivered": 0, "retrying": 0, "failed": 0}
            try:
                data = json.loads(row["payload_json"])
                valid = (isinstance(data, dict) and set(data) == {"task_id", "session_id", "status"}
                         and data["status"] == "completed") if self.event_name == EVENT_NAME else valid_payload(data)
                if not valid:
                    return await self._retry(row, "other", permanent=True)
                event_time = parse_timestamp(row["event_time"]).isoformat(timespec="seconds").replace("+00:00", "Z")
                payload = {"eventId": row["event_id"], "name": self.event_name, "timestamp": event_time,
                           "data": data, "cursor": None}
                try:
                    expires_at = parse_timestamp(row["expires_at"])
                except (KeyError, TypeError, ValueError):
                    return await self._retry(row, "other", permanent=True)
                if expires_at <= datetime.fromtimestamp(self.clock(), UTC):
                    return await self._retry(row, "expired", permanent=True)
                if not await self._authorized_before_send(row, expected_epoch, payload):
                    return await self._retry(row, "other", permanent=True)
                previous_secret = row.get("previous_secret")
                until = row.get("previous_secret_until")
                if previous_secret and until:
                    try:
                        if parse_timestamp(until) <= datetime.fromtimestamp(self.clock(), UTC):
                            previous_secret = None
                    except (TypeError, ValueError):
                        previous_secret = None

                async def before_send() -> bool:
                    return await self._authorized_before_send(row, expected_epoch, payload)

                async with asyncio.timeout(7.0):
                    status = await self.webhook.send(
                        row["callback_url"], row["secret"], row["subscription_id"], payload,
                        previous_secret, before_send=before_send,
                    )
                if type(status) is not int or not 100 <= status <= 599:
                    self._last_http_outcome = "invalid_status"
                    return await self._retry(row, "callback")
                if 200 <= status < 300:
                    self._last_http_outcome = "success"
                    changed = self.store.complete_delivery(row["delivery_id"], row["lease_token"], expected_epoch)
                    if inspect.isawaitable(changed):
                        changed = await changed
                    return {"attempted": 1, "delivered": 1 if changed else 0,
                            "retrying": 0, "failed": 0}
                if status in {408, 425, 429} or status >= 500:
                    self._last_http_outcome = "retryable"
                    return await self._retry(row, "http")
                self._last_http_outcome = "permanent"
                return await self._retry(row, "http", permanent=True)
            except asyncio.CancelledError:
                raise
            except CallbackError as error:
                self._last_http_outcome = "not_available"
                if error.reason == "delivery_not_authorized":
                    return await self._retry(row, "other", permanent=True)
                category = "timeout" if error.reason == "timeout" else "connect"
                return await self._retry(row, category)
            except (asyncio.TimeoutError, TimeoutError):
                return await self._retry(row, "timeout")
            except Exception:
                return await self._retry(row, "other")
