import unittest
import asyncio

from notification_rpc import EventError, EventsRPC


class Store:
    def __init__(self, enabled=True):
        self.enabled = enabled
        self.created = []
        self.removed = []

    def status(self):
        return {"enabled": self.enabled, "epoch": 2}

    def create_subscription(self, subscription_id, principal, callback_url, secret, *,
                            session_filter=None, task_filter=None, expires_at, challenge_verified=False,
                            expected_epoch=None):
        self.created.append((subscription_id, principal, callback_url, secret,
                             session_filter, task_filter, challenge_verified, expected_epoch))
        return {"subscription_id": subscription_id, "expires_at": expires_at}

    def unsubscribe(self, subscription_id, principal=None):
        self.removed.append((subscription_id, principal))
        return True


class OAuth:
    def event_grant_live(self, principal):
        return principal == "owner-family"


class Webhook:
    def __init__(self, valid=True):
        self.valid = valid
        self.validated = []
        self.verified = []

    async def validate(self, url, secret):
        self.validated.append((url, secret))

    async def verify(self, url, secret, subscription_id):
        await self.validate(url, secret)
        self.verified.append((url, subscription_id))
        return self.valid


class SlowWebhook(Webhook):
    def __init__(self):
        super().__init__(valid=False)
        self.active = 0
        self.maximum_active = 0

    async def verify(self, url, secret, subscription_id):
        self.active += 1
        self.maximum_active = max(self.maximum_active, self.active)
        await asyncio.sleep(0.01)
        self.active -= 1
        return False


class DiagnosticWebhook(Webhook):
    async def verify(self, url, secret, subscription_id):
        error = RuntimeError("never exposed")
        error.reason = "response_invalid"
        error.diagnostic = {"http_status": 200, "content_type": "json", "response_size_category": "within_limit",
                            "json_shape": "object", "challenge_present": True, "challenge_matches": False,
                            "content_encoding": ["malicious"], "response_size_category_extra": "sensitive",
                            "callback_url": url, "secret": secret, "response_body": "sensitive"}
        raise error


class DisableReenableWebhook(Webhook):
    def __init__(self, store):
        super().__init__()
        self.store = store

    async def verify(self, url, secret, subscription_id):
        self.store.enabled = False
        self.store.epoch += 1
        self.store.enabled = True
        self.store.epoch += 1
        return True


def rpc(enabled=True, valid=True, linked=None):
    store, webhook = Store(enabled), Webhook(valid)
    sessions = {"a" * 32} if linked is None else linked
    api = EventsRPC(store, webhook, OAuth(), eligible_sessions=lambda principal: sessions)
    return api, store, webhook


def subscribe_args(**kwargs):
    values = {
        "name": "mailbox.report_ready",
        "arguments": {"session_id": "a" * 32},
        "delivery": {"mode": "webhook", "url": "https://connectors.api.openai.com/hook",
                     "secret": "whsec_test_secret"},
        "ttlMs": 60000,
    }
    values.update(kwargs)
    return values


class EventsRPCTests(unittest.IsolatedAsyncioTestCase):
    async def test_list_works_with_original_mcp_grant_while_enabled(self):
        api, _, _ = rpc()

        response = await api.list_events("ordinary-tool-grant", {})

        self.assertEqual([item["name"] for item in response["events"]], ["mailbox.report_ready"])

    async def test_subscribe_challenges_before_persisting_and_hides_secret(self):
        api, store, webhook = rpc()

        result = await api.subscribe("owner-family", subscribe_args())

        self.assertEqual(len(webhook.validated), 1)
        self.assertEqual(len(webhook.verified), 1)
        self.assertTrue(store.created[0][-2])
        self.assertNotIn("secret", result)
        self.assertEqual(store.created[0][1], "owner-family")
        self.assertEqual(store.created[0][4], "a" * 32)

    async def test_failed_callback_challenge_does_not_persist(self):
        api, store, _ = rpc(valid=False)

        with self.assertRaises(EventError):
            await api.subscribe("owner-family", subscribe_args())

        self.assertEqual(store.created, [])

    async def test_disabled_feature_and_unlinked_filter_are_rejected(self):
        disabled, store, _ = rpc(enabled=False)
        with self.assertRaises(EventError):
            await disabled.subscribe("owner-family", subscribe_args())
        self.assertEqual(store.created, [])

        unlinked, store, _ = rpc(linked=set())
        with self.assertRaises(EventError):
            await unlinked.subscribe("owner-family", subscribe_args())
        self.assertEqual(store.created, [])

    async def test_invalid_filter_and_unknown_event_rejected_without_callback_validation(self):
        api, store, webhook = rpc()

        for args in (subscribe_args(arguments={"session_id": "../secret"}),
                     subscribe_args(name="mailbox.other"),
                     subscribe_args(arguments={"session_id": "a" * 32, "path": "/tmp"}),
                     subscribe_args(arguments=None)):
            with self.assertRaises(EventError):
                await api.subscribe("owner-family", args)

        self.assertEqual(webhook.validated, [])
        self.assertEqual(store.created, [])

    async def test_empty_filter_selects_all_linked_sessions(self):
        api, store, _ = rpc(linked={"a" * 32, "b" * 32})

        await api.subscribe("owner-family", subscribe_args(arguments={}))

        self.assertIsNone(store.created[0][4])
        self.assertIsNone(store.created[0][5])
        self.assertEqual(store.created[0][7], 2)

    async def test_disable_then_enable_during_challenge_cannot_restore_subscription(self):
        store = Store()
        webhook = DisableReenableWebhook(store)
        api = EventsRPC(store, webhook, OAuth(), eligible_sessions=lambda principal: {"a" * 32})

        with self.assertRaises(EventError):
            await api.subscribe("owner-family", subscribe_args())

        self.assertEqual(store.created, [])

    async def test_callback_challenge_concurrency_and_waiters_are_bounded(self):
        store, webhook = Store(), SlowWebhook()
        api = EventsRPC(store, webhook, OAuth(), eligible_sessions=lambda principal: {"a" * 32})

        async def subscribe_fixture(index):
            args = subscribe_args()
            args["delivery"]["url"] += f"/{index}"
            return await api.subscribe("owner-family", args)

        results = await asyncio.gather(*(subscribe_fixture(index) for index in range(5)), return_exceptions=True)

        self.assertLessEqual(webhook.maximum_active, 2)
        self.assertGreaterEqual(sum(isinstance(item, EventError) and item.code == -32000 for item in results), 1)
        self.assertEqual(store.created, [])

    async def test_challenge_failure_returns_only_allowlisted_sanitized_diagnostics(self):
        store, webhook = Store(), DiagnosticWebhook()
        api = EventsRPC(store, webhook, OAuth(), eligible_sessions=lambda principal: {"a" * 32})

        with self.assertRaises(EventError) as caught:
            await api.subscribe("owner-family", subscribe_args())

        self.assertEqual(caught.exception.data, {
            "reason": "response_invalid", "http_status": 200, "content_type": "json",
            "response_size_category": "within_limit", "json_shape": "object",
            "challenge_present": True, "challenge_matches": False,
        })
        self.assertNotIn("secret", str(caught.exception.data))

    async def test_unsubscribe_fences_pending_subscription_verification(self):
        store = Store()
        started = asyncio.Event()
        finish = asyncio.Event()

        class Receiver(Webhook):
            async def verify(self, url, secret, subscription_id):
                started.set()
                await finish.wait()
                return True

        api = EventsRPC(store, Receiver(), OAuth(), eligible_sessions=lambda _principal: {"a" * 32})
        request = subscribe_args()
        pending = asyncio.create_task(api.subscribe("owner-family", request))
        await started.wait()
        try:
            self.assertEqual(await api.unsubscribe("owner-family", {
                "name": request["name"], "arguments": request["arguments"],
                "delivery": {"mode": "webhook", "url": request["delivery"]["url"]},
            }), {})
        finally:
            finish.set()
        with self.assertRaises(EventError):
            await pending
        self.assertEqual(store.created, [])

    async def test_unsubscribe_is_scoped_to_owner_grant(self):
        api, store, _ = rpc()

        await api.unsubscribe("owner-family", {
            "name": "mailbox.report_ready", "arguments": {"session_id": "a" * 32},
            "delivery": {"mode": "webhook", "url": "https://connectors.api.openai.com/hook"},
        })

        self.assertEqual(store.removed[0][1], "owner-family")
        self.assertTrue(store.removed[0][0].startswith("sub_"))


if __name__ == "__main__":
    unittest.main()
