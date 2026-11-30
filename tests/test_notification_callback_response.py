"""Synthetic HTTP and independent signing checks. No external callbacks."""

import asyncio
from datetime import datetime, timezone
import json
import ssl
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch
from urllib.parse import urlsplit

from notification_webhook import CallbackError, Webhook
SECRET = "whsec_" + "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M="
SUBSCRIPTION_ID = "sub_fixture"
URL = "https://events.example.test/fixture"


def reader_for(data, *, eof=True):
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    if eof:
        reader.feed_eof()
    return reader


class ResponseFramingTests(unittest.IsolatedAsyncioTestCase):
    async def test_repeated_unrelated_headers_and_opaque_reason_phrase_are_valid(self):
        reader = reader_for(b"HTTP/1.1 200 Caf\xe9\r\nSet-Cookie: fixture-a=1\r\n"
                            b"Set-Cookie: fixture-b=2\r\nX-Opaque: \xe9\r\n"
                            b"Vary: Accept\r\nVary: Accept-Encoding\r\n"
                            b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
        status, headers = await Webhook._read_headers(reader)
        self.assertEqual(status, 200)
        self.assertEqual(await Webhook._read_body(reader, headers, 4096), b"{}")

    async def test_close_delimited_reader_collects_more_than_first_segment(self):
        reader = reader_for(b'{"challenge":', eof=False)
        task = asyncio.create_task(Webhook._read_body(reader, {}, 4096))
        await asyncio.sleep(0)
        reader.feed_data(b'"fixture"}')
        reader.feed_eof()
        self.assertEqual(await task, b'{"challenge":"fixture"}')

    async def test_close_delimited_reader_rejects_late_oversize_data(self):
        reader = reader_for(b"1234", eof=False)
        task = asyncio.create_task(Webhook._read_body(reader, {}, 4))
        await asyncio.sleep(0)
        reader.feed_data(b"5")
        reader.feed_eof()
        with self.assertRaises(CallbackError) as raised:
            await task
        self.assertEqual(raised.exception.reason, "response_invalid")

    async def test_ambiguous_framing_keeps_failing_closed(self):
        for headers in (b"Content-Length: 2\r\nContent-Length: 3\r\n",
                        b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n"):
            with self.subTest(), self.assertRaises(CallbackError):
                await Webhook._read_headers(reader_for(b"HTTP/1.1 200 OK\r\n" + headers + b"\r\n{}"))

    async def test_chunked_response_with_trailers_is_bounded_and_parsed(self):
        reader = reader_for(b"2;fixture=extension\r\n{}\r\n0\r\nX-Fixture: safe\r\n\r\n")
        self.assertEqual(await Webhook._read_body(reader, {"transfer-encoding": "chunked"}, 40), b"{}")

    async def test_https_uses_pinned_address_and_host_with_exact_request_target(self):
        target = urlsplit("https://events.example.test/fixture%2Fsegment?opaque=fixture")
        pinned = "1.1.1.1"
        reader = reader_for(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        writer = Mock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        sock = Mock()
        loop = asyncio.get_running_loop()
        with patch("notification_webhook.socket.socket", return_value=sock), \
                patch.object(loop, "sock_connect", new_callable=AsyncMock) as connect, \
                patch("notification_webhook.asyncio.open_connection", new_callable=AsyncMock,
                      return_value=(reader, writer)) as tls:
            status, body = await Webhook({"events.example.test"})._request_to_address(
                target, pinned, {}, b"{}", 2, 4096,
            )
        self.assertEqual((status, body), (200, b"{}"))
        connect.assert_awaited_once_with(sock, (pinned, 443))
        self.assertEqual(tls.call_args.kwargs["server_hostname"], "events.example.test")
        context = tls.call_args.kwargs["ssl"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        sent = writer.write.call_args.args[0]
        self.assertTrue(sent.startswith(b"POST /fixture%2Fsegment?opaque=fixture HTTP/1.1\r\n"
                                        b"Host: events.example.test\r\n"))
        self.assertTrue(sent.endswith(b"\r\n\r\n{}"))

    async def test_standard_webhooks_reference_verifies_exact_challenge_bytes(self):
        try:
            from standardwebhooks.webhooks import Webhook as ReferenceWebhook
        except ModuleNotFoundError:
            self.skipTest("Run with the optional Standard Webhooks reference test dependency.")
        reference = ReferenceWebhook(SECRET)

        async def resolve(_host, _port):
            return ["1.1.1.1"]

        received = []
        async def controlled_receiver(_url, _addresses, headers, body, _timeout, _response_limit):
            request_id = headers["webhook-id"]
            timestamp = int(headers["webhook-timestamp"])
            self.assertTrue(request_id.startswith("msg_verification_"))
            self.assertTrue(headers["X-MCP-Subscription-Id"] == SUBSCRIPTION_ID)
            self.assertLessEqual(abs(timestamp - int(time.time())), 5)
            expected = reference.sign(request_id, datetime.fromtimestamp(timestamp, timezone.utc), body.decode())
            self.assertTrue(headers["webhook-signature"] == expected, "Reference signature did not match.")
            data = reference.verify(body, headers)
            self.assertEqual(set(data), {"type", "challenge"})
            self.assertEqual(data["type"], "verification")
            received.append(request_id)
            return 200, json.dumps({"challenge": data["challenge"]}).encode()

        sender = Webhook({"events.example.test"}, resolver=resolve, requester=controlled_receiver)
        self.assertTrue(await sender.verify(URL, SECRET, SUBSCRIPTION_ID))
        self.assertTrue(await sender.verify(URL, SECRET, SUBSCRIPTION_ID))
        self.assertEqual(len(set(received)), 2)
