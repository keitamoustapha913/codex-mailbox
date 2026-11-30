import base64
import hashlib
import hmac
import json
import unittest

from notification_webhook import CallbackError, CallbackSettingsError, Webhook


class WebhookTests(unittest.IsolatedAsyncioTestCase):
    async def test_challenge_is_signed_and_exact_echo_is_accepted(self):
        secret = "whsec_" + base64.b64encode(b"s" * 32).decode()
        requests = []

        async def requester(url, addresses, headers, body, timeout, response_limit):
            requests.append((url, addresses, headers, body, response_limit))
            challenge = json.loads(body)["challenge"]
            return 200, json.dumps({"challenge": challenge}).encode()

        webhook = Webhook({"connectors.api.openai.com"}, resolver=_public_ip,
                          requester=requester)

        self.assertTrue(await webhook.verify("https://connectors.api.openai.com/events", secret, "sub_abc"))
        _, addresses, headers, body, limit = requests[0]
        self.assertEqual(addresses, ("8.8.8.8",))
        self.assertEqual(limit, 4096)
        self.assertEqual(headers["X-MCP-Subscription-Id"], "sub_abc")
        self.assertEqual(json.loads(body)["type"], "verification")
        signed = headers["webhook-id"].encode() + b"." + headers["webhook-timestamp"].encode() + b"." + body
        signature = base64.b64encode(hmac.new(b"s" * 32, signed, hashlib.sha256).digest()).decode()
        self.assertIn("v1," + signature, headers["webhook-signature"])

    async def test_private_address_and_unapproved_host_are_rejected(self):
        secret = "whsec_" + base64.b64encode(b"s" * 32).decode()
        private = Webhook({"connectors.api.openai.com"}, resolver=_private_ip)
        with self.assertRaises(CallbackError):
            await private.validate("https://connectors.api.openai.com/events", secret)

        allowed = Webhook({"connectors.api.openai.com"}, resolver=_public_ip)
        with self.assertRaises(CallbackSettingsError):
            await allowed.validate("https://evil.example/events", secret)

    async def test_wrong_challenge_echo_is_rejected(self):
        secret = "whsec_" + base64.b64encode(b"s" * 32).decode()

        async def requester(url, addresses, headers, body, timeout, response_limit):
            return 200, b'{"challenge":"wrong"}'

        webhook = Webhook({"connectors.api.openai.com"}, resolver=_public_ip,
                          requester=requester)
        with self.assertRaises(CallbackError):
            await webhook.verify("https://connectors.api.openai.com/events", secret, "sub_abc")

    async def test_event_send_rechecks_authorization_before_http_write(self):
        secret = "whsec_" + base64.b64encode(b"s" * 32).decode()
        sent = []

        async def requester(url, addresses, headers, body, timeout, response_limit):
            sent.append(body)
            return 202, b""

        async def denied():
            return False

        webhook = Webhook({"connectors.api.openai.com"}, resolver=_public_ip, requester=requester)
        event = {"eventId": "evt_1", "name": "mailbox.report_ready", "timestamp": "2026-11-30T00:00:00Z",
                 "data": {"task_id": "a" * 32, "session_id": "b" * 32, "status": "completed"},
                 "cursor": None}

        with self.assertRaises(CallbackError):
            await webhook.send("https://connectors.api.openai.com/events", secret, "sub_abc", event,
                               before_send=denied)
        self.assertEqual(sent, [])

    async def test_ambiguous_write_does_not_retry_second_dns_address(self):
        webhook = Webhook({"connectors.api.openai.com"}, resolver=_public_ip,
                          requester=lambda *args: None)
        attempts = []

        async def first_write_fails(parsed, address, headers, body, timeout, response_limit, before_send=None):
            attempts.append(address)
            raise CallbackError("ambiguous_delivery")

        webhook._request_to_address = first_write_fails
        with self.assertRaises(CallbackError):
            await webhook._request("https://connectors.api.openai.com/events", ("8.8.8.8", "1.1.1.1"),
                                   {}, b"body", 1, None)
        self.assertEqual(attempts, ["8.8.8.8"])


async def _public_ip(host, port):
    return ["8.8.8.8"]


async def _private_ip(host, port):
    return ["127.0.0.1"]


if __name__ == "__main__":
    unittest.main()
