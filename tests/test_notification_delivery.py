import asyncio
from datetime import datetime, timezone
import json
import unittest

from notification_delivery import NotificationDispatcher


class Store:
    def __init__(self):
        self.enabled = True
        self.epoch = 4
        self.rows = [{
            "delivery_id": "delivery-1", "subscription_id": "sub-1", "principal": "family-1",
            "callback_url": "https://connectors.api.openai.com/hook", "secret": "secret",
            "event_id": "evt-1", "event_name": "mailbox.report_ready",
            "event_time": "2026-11-30T00:00:00Z",
            "payload_json": json.dumps({"task_id": "a" * 32, "session_id": "b" * 32,
                                         "status": "completed"}),
            "attempts": 1, "expires_at": "2099-01-01T00:00:00Z", "lease_token": "lease", "epoch": 4,
        }]
        self.completed = []
        self.retried = []
        self.lease_live = True

    def status(self):
        return {"enabled": self.enabled, "epoch": self.epoch}

    def claim_deliveries(self, limit=20, lease_seconds=60):
        rows, self.rows = self.rows[:limit], self.rows[limit:]
        return rows

    def complete_delivery(self, delivery_id, lease_token, epoch):
        self.completed.append((delivery_id, lease_token, epoch))
        return True

    def delivery_lease_live(self, delivery_id, lease_token, epoch):
        return self.lease_live and (delivery_id, lease_token, epoch) == ("delivery-1", "lease", 4)

    def retry_delivery(self, delivery_id, lease_token, epoch, *, next_attempt_at, category, permanent=False):
        self.retried.append((delivery_id, category, permanent, next_attempt_at))
        return True

    def unsubscribe(self, subscription_id, principal=None):
        return True

    def get_subscription_internal(self, subscription_id):
        return {"active": True, "principal": "family-1", "expires_at": "2099-01-01T00:00:00Z",
                "callback_url": "https://connectors.api.openai.com/hook", "secret": "secret",
                "session_filter": None, "task_filter": None}


class OAuth:
    def __init__(self, live=True):
        self.live = live

    def event_grant_live(self, principal):
        return self.live and principal == "family-1"


class Webhook:
    def __init__(self, status=200):
        self.status = status
        self.sent = []

    async def send(self, url, secret, subscription_id, event, previous_secret=None, *, before_send=None):
        if before_send is not None and not await before_send():
            from notification_webhook import CallbackError
            raise CallbackError("delivery_not_authorized")
        self.sent.append((url, subscription_id, event))
        return self.status


class BlockingWebhook(Webhook):
    def __init__(self):
        super().__init__()
        self.started = asyncio.Event()
        self.cancelled = False

    async def send(self, url, secret, subscription_id, event, previous_secret=None, *, before_send=None):
        if before_send is not None and not await before_send():
            from notification_webhook import CallbackError
            raise CallbackError("delivery_not_authorized")
        self.started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled = True
            raise


class DispatcherTests(unittest.IsolatedAsyncioTestCase):
    async def test_valid_completion_delivers_minimal_payload_and_marks_done(self):
        store, webhook = Store(), Webhook()
        dispatcher = NotificationDispatcher(store, OAuth(), webhook,
                                            eligible_sessions=lambda principal: {"b" * 32})

        summary = await dispatcher.dispatch_once()

        self.assertEqual(summary["delivered"], 1)
        self.assertEqual(store.completed, [("delivery-1", "lease", 4)])
        self.assertEqual(webhook.sent[0][2]["data"], {
            "task_id": "a" * 32, "session_id": "b" * 32, "status": "completed"})
        self.assertEqual(webhook.sent[0][2]["eventId"], "evt-1")

    async def test_revoked_grant_prevents_callback(self):
        store, webhook = Store(), Webhook()
        dispatcher = NotificationDispatcher(store, OAuth(live=False), webhook,
                                            eligible_sessions=lambda principal: {"b" * 32})

        await dispatcher.dispatch_once()

        self.assertEqual(webhook.sent, [])
        self.assertEqual(store.retried[0][1:3], ("other", True))

    async def test_unlinked_session_prevents_callback(self):
        store, webhook = Store(), Webhook()
        dispatcher = NotificationDispatcher(store, OAuth(), webhook, eligible_sessions=lambda principal: set())

        await dispatcher.dispatch_once()

        self.assertEqual(webhook.sent, [])
        self.assertEqual(store.retried[0][1:3], ("other", True))

    async def test_cancelled_lease_prevents_callback_at_write_boundary(self):
        store, webhook = Store(), Webhook()
        store.lease_live = False
        dispatcher = NotificationDispatcher(store, OAuth(), webhook,
                                            eligible_sessions=lambda principal: {"b" * 32})

        await dispatcher.dispatch_once()

        self.assertEqual(webhook.sent, [])

    async def test_non_success_status_is_retryable(self):
        store, webhook = Store(), Webhook(status=503)
        dispatcher = NotificationDispatcher(store, OAuth(), webhook,
                                            eligible_sessions=lambda principal: {"b" * 32}, clock=lambda: 100)

        summary = await dispatcher.dispatch_once()

        self.assertEqual(summary["retrying"], 1)
        self.assertEqual(store.retried[0][1:], ("http", False, "1970-01-01T00:01:45.000Z"))
        self.assertEqual(dispatcher.status()["last_http_outcome"], "retryable")

    async def test_disabled_or_epoch_changed_delivery_is_not_sent(self):
        store, webhook = Store(), Webhook()
        store.enabled = False
        dispatcher = NotificationDispatcher(store, OAuth(), webhook,
                                            eligible_sessions=lambda principal: {"b" * 32})

        summary = await dispatcher.dispatch_once()

        self.assertEqual(summary["attempted"], 0)
        self.assertEqual(webhook.sent, [])

    async def test_stop_cancels_slow_callback_and_leaves_delivery_for_lease_recovery(self):
        store, webhook = Store(), BlockingWebhook()
        dispatcher = NotificationDispatcher(store, OAuth(), webhook,
                                            eligible_sessions=lambda principal: {"b" * 32})

        await dispatcher.start()
        await asyncio.wait_for(webhook.started.wait(), timeout=1)
        await asyncio.wait_for(dispatcher.stop(), timeout=1.5)

        self.assertTrue(webhook.cancelled)
        self.assertEqual(store.completed, [])


if __name__ == "__main__":
    unittest.main()
