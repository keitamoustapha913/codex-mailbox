"""Bounded, signed HTTPS delivery for mailbox report-ready Events."""

import asyncio
import base64
import binascii
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
from typing import Awaitable, Callable
from urllib.parse import urlsplit

from notification_store import RUNTIME_EVENT
from runtime_notifications import valid_payload



MAX_EVENT_BYTES = 256 * 1024
MAX_RESPONSE_BYTES = 4096
MAX_URL_BYTES = 2048
REQUEST_TIMEOUT = 5.0
DNS_TIMEOUT = 2.0
CONNECT_TIMEOUT = 2.0
TLS_TIMEOUT = 2.0
RESPONSE_TIMEOUT = 2.0
MAX_DNS_RESULTS = 8
IPV6_TRANSITION_PREFIXES = tuple(map(ipaddress.IPv6Network, (
    "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16",
)))
_EVENT_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_ID = re.compile(r"[0-9a-f]{32}\Z")

_HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_LIMIT = 16_384
_SELECTED_HEADERS = frozenset({"content-length", "transfer-encoding", "content-encoding", "content-type"})


@dataclass
class _CallbackObservation:
    stage: str = "dns"
    content_type: str | None = None
    content_encoding: str | None = None
    http_status: int | None = None
    response_size: int | None = None
    size_category: str | None = None
    json_shape: str = "not_checked"
    challenge_present: bool | None = None
    challenge_matches: bool | None = None
    detail: str | None = None


_observation = ContextVar("mailbox_callback_observation", default=None)


def _observe(**fields):
    current = _observation.get()
    if current is not None:
        for name, value in fields.items():
            setattr(current, name, value)


def _invalid_response(detail, **fields):
    _observe(detail=detail, **fields)
    return CallbackError("response_invalid")


def _content_category(value):
    media = value.split(";", 1)[0].strip().lower()
    if not media:
        return "missing"
    if media == "application/json":
        return "json"
    if media.endswith("+json"):
        return "json_suffix"
    if media == "text/html":
        return "html"
    return "text" if media.startswith("text/") else "other"


class CallbackSettingsError(ValueError):
    """Preserve the existing validation failure with a safe diagnostic category."""

    def __init__(self, reason: str, message: str):
        self.reason = reason
        super().__init__(message)


class CallbackError(RuntimeError):
    """A categorized webhook failure whose message contains no callback details."""

    def __init__(self, reason: str, *, diagnostic: dict | None = None):
        self.reason = reason
        self.diagnostic = diagnostic or {}
        super().__init__(f"Webhook callback failed ({reason}).")


class Webhook:
    """Sign and deliver one event to an explicitly approved HTTPS callback host.

    The optional resolver and requester hooks exist only for isolated tests. Normal
    construction always resolves the callback, validates every returned IP, pins
    the TCP connection to one checked IP, and verifies TLS against the URL hostname.
    """

    def __init__(self, allowed_hosts: set[str], *, resolver=None, requester=None):
        if not isinstance(allowed_hosts, set) or not allowed_hosts:
            raise ValueError("An explicit callback host allowlist is required.")
        self.allowed_hosts = frozenset(self._canonical_host(host) for host in allowed_hosts)
        self._resolver = resolver or self._resolve
        self._uses_default_requester = requester is None
        self._requester = requester or self._request

    async def validate(self, url: str, secret: str) -> None:
        """Validate the callback, signing key, and current public DNS answers."""
        parsed = self._parse_url(url)
        self._decode_secret(secret)
        await self._public_addresses(parsed.hostname)

    async def verify(self, url: str, secret: str, subscription_id: str) -> bool:
        """Send the signed single-use challenge required before activation."""
        observation = _CallbackObservation()
        token = _observation.set(observation)
        try:
            return await self._verify(url, secret, subscription_id)
        except CallbackError as error:
            if observation.detail is None:
                observation.detail = error.reason
            error.diagnostic = {
                "http_status": observation.http_status,
                "content_type": observation.content_type,
                "content_encoding": observation.content_encoding,
                "response_size_category": observation.size_category,
                "json_shape": observation.json_shape,
                "challenge_present": observation.challenge_present,
                "challenge_matches": observation.challenge_matches,
            }
            raise
        finally:
            _observation.reset(token)

    async def _verify(self, url: str, secret: str, subscription_id: str) -> bool:
        await self.validate(url, secret)
        self._validate_subscription_id(subscription_id)
        challenge = secrets.token_urlsafe(32)
        webhook_id = "msg_verification_" + secrets.token_hex(16)
        body = self._serialize({"type": "verification", "challenge": challenge}, MAX_RESPONSE_BYTES)
        headers = self._headers(webhook_id, subscription_id, secret, body)
        try:
            status, response = await self._bounded_request(url, headers, body, RESPONSE_TIMEOUT, MAX_RESPONSE_BYTES)
        except CallbackError:
            raise
        except (OSError, ValueError):
            raise CallbackError("callback_unavailable") from None
        _observe(http_status=status, response_size=len(response), size_category="within_limit" if response else "empty")
        if not 200 <= status < 300:
            _observe(detail="non_success_status")
            raise CallbackError("challenge_failed")
        _observe(stage="json")
        try:
            result = json.loads(response)
        except (ValueError, RecursionError):
            _observe(json_shape="malformed", detail="invalid_json")
            raise CallbackError("challenge_failed") from None
        if not isinstance(result, dict):
            _observe(json_shape="not_object", detail="wrong_json_shape")
            raise CallbackError("challenge_failed")
        present = "challenge" in result
        echoed = result.get("challenge")
        _observe(stage="challenge", json_shape="object", challenge_present=present)
        if not isinstance(echoed, str):
            _observe(challenge_matches=False, detail="invalid_challenge_type" if present else "missing_challenge")
            raise CallbackError("challenge_failed")
        matches = echoed.isascii() and hmac.compare_digest(echoed, challenge)
        _observe(challenge_matches=matches)
        if not matches:
            _observe(detail="challenge_mismatch")
            raise CallbackError("challenge_failed")
        _observe(stage="complete", detail="verified")
        return True

    async def send(self, url: str, secret: str, subscription_id: str, event: dict,
                   previous_secret: str | None = None, *, before_send=None) -> int:
        """Deliver one allowlisted event and return the callback's HTTP status."""
        await self.validate(url, secret)
        self._validate_subscription_id(subscription_id)
        if previous_secret is not None:
            self._decode_secret(previous_secret)
        self._validate_event(event)
        body = self._serialize(event, MAX_EVENT_BYTES)
        headers = self._headers(event["eventId"], subscription_id, secret, body, previous_secret)
        try:
            # Delivery semantics depend on the HTTP status only. Do not spend
            # time parsing an arbitrary callback response body; the TLS stream
            # is closed immediately after the bounded header read.
            status, _ = await self._bounded_request(url, headers, body, REQUEST_TIMEOUT, None,
                                                    before_send=before_send)
            return status
        except CallbackError:
            raise
        except (TimeoutError, asyncio.TimeoutError):
            raise CallbackError("timeout") from None
        except (OSError, ssl.SSLError, ValueError):
            raise CallbackError("callback_unavailable") from None

    async def _bounded_request(self, url, headers, body, timeout, response_limit, *, before_send=None):
        try:
            async def operation():
                addresses = await self._public_addresses(self._parse_url(url).hostname)
                if before_send is not None and not self._uses_default_requester:
                    if await before_send() is not True:
                        raise CallbackError("delivery_not_authorized")
                    result = await self._requester(url, addresses, headers, body, timeout, response_limit)
                elif before_send is not None:
                    result = await self._requester(url, addresses, headers, body, timeout, response_limit,
                                                   before_send)
                else:
                    result = await self._requester(url, addresses, headers, body, timeout, response_limit)
                if (not isinstance(result, tuple) or len(result) != 2 or type(result[0]) is not int
                        or not 100 <= result[0] <= 599 or not isinstance(result[1], bytes)):
                    raise _invalid_response("invalid_transport_result")
                if response_limit is not None and len(result[1]) > response_limit:
                    raise _invalid_response("body_over_limit", http_status=result[0], size_category="over_limit")
                return result
            return await asyncio.wait_for(operation(), timeout=timeout)
        except (TimeoutError, asyncio.TimeoutError):
            raise CallbackError("timeout") from None

    async def _public_addresses(self, host: str) -> tuple[str, ...]:
        try:
            values = await asyncio.wait_for(self._resolver(host, 443), timeout=DNS_TIMEOUT)
        except (TimeoutError, asyncio.TimeoutError):
            raise CallbackError("timeout") from None
        except (OSError, ValueError, TypeError):
            raise CallbackError("callback_address_unavailable") from None
        if not values or len(values) > MAX_DNS_RESULTS:
            raise CallbackError("callback_address_unavailable")
        addresses = []
        for value in values:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                raise CallbackError("callback_address_unavailable") from None
            unsafe = (not address.is_global or address.is_private or address.is_loopback or address.is_link_local
                      or address.is_multicast or address.is_reserved or address.is_unspecified)
            transition = isinstance(address, ipaddress.IPv6Address) and (
                address.ipv4_mapped is not None or any(address in prefix for prefix in IPV6_TRANSITION_PREFIXES)
            )
            if unsafe or transition:
                raise CallbackError("callback_address_unsafe")
            normalized = str(address)
            if normalized not in addresses:
                addresses.append(normalized)
        return tuple(addresses)

    async def _resolve(self, host: str, port: int) -> list[str]:
        loop = asyncio.get_running_loop()
        rows = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return list(dict.fromkeys(row[4][0] for row in rows))

    async def _request(self, url, addresses, headers, body, timeout, response_limit, before_send=None):
        parsed = self._parse_url(url)
        last_error = None
        for address in addresses:
            try:
                _observe(stage="connect", detail=None)
                return await self._request_to_address(parsed, address, headers, body, timeout, response_limit,
                                                      before_send)
            except CallbackError:
                # Once request bytes may have left this process, do not replay
                # them to another resolved address.
                raise
            except (OSError, ssl.SSLError, TimeoutError, asyncio.TimeoutError) as error:
                last_error = error
        if isinstance(last_error, ssl.SSLCertVerificationError):
            _observe(detail="tls_certificate_error")
        elif isinstance(last_error, ssl.SSLError):
            _observe(detail="tls_error")
        elif isinstance(last_error, OSError) and not isinstance(last_error, TimeoutError):
            _observe(detail="connection_error")
        if isinstance(last_error, TimeoutError):
            raise last_error
        raise OSError("Callback connection failed.") from None

    async def _request_to_address(self, parsed, address, headers, body, timeout, response_limit, before_send=None):
        family = socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        writer = None
        request_started = False
        try:
            loop = asyncio.get_running_loop()
            destination = (address, 443, 0, 0) if family == socket.AF_INET6 else (address, 443)
            await asyncio.wait_for(loop.sock_connect(sock, destination), timeout=CONNECT_TIMEOUT)
            _observe(stage="tls")
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(sock=sock, ssl=ssl.create_default_context(),
                                        server_hostname=parsed.hostname, ssl_handshake_timeout=TLS_TIMEOUT),
                timeout=TLS_TIMEOUT + 0.1,
            )
            sock = None
            request_target = parsed.path or "/"
            if parsed.query:
                request_target += "?" + parsed.query
            request = [f"POST {request_target} HTTP/1.1", f"Host: {parsed.hostname}",
                       "Content-Type: application/json", "Accept: application/json",
                       "Accept-Encoding: identity", "Connection: close",
                       f"Content-Length: {len(body)}"]
            request.extend(f"{name}: {value}" for name, value in headers.items())
            _observe(stage="write")
            if before_send is not None and await before_send() is not True:
                raise CallbackError("delivery_not_authorized")
            request_started = True
            try:
                writer.write(("\r\n".join(request) + "\r\n\r\n").encode("ascii") + body)
                await asyncio.wait_for(writer.drain(), timeout=RESPONSE_TIMEOUT)
                async with asyncio.timeout(RESPONSE_TIMEOUT):
                    status, response_headers = await self._read_headers(reader)
                    response = (await self._read_body(reader, response_headers, response_limit)
                                if response_limit is not None else b"")
                return status, response
            except (OSError, ssl.SSLError, TimeoutError, asyncio.TimeoutError):
                if request_started:
                    raise CallbackError("ambiguous_delivery") from None
                raise
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.25)
                except (OSError, TimeoutError, asyncio.TimeoutError):
                    pass
            if sock is not None:
                sock.close()

    @staticmethod
    async def _read_headers(reader):
        _observe(stage="headers")
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
        except asyncio.LimitOverrunError:
            raise _invalid_response("headers_over_limit") from None
        except asyncio.IncompleteReadError:
            raise _invalid_response("headers_truncated") from None
        status_line, _, remaining = raw.partition(b"\r\n")
        parts = status_line.split(b" ", 2)
        if (len(parts) != 3 or parts[0] not in {b"HTTP/1.0", b"HTTP/1.1"}
                or re.fullmatch(rb"[1-5][0-9]{2}", parts[1]) is None):
            raise _invalid_response("invalid_status_line")
        status = int(parts[1])
        _observe(http_status=status)
        if len(raw) > _HEADER_LIMIT:
            raise _invalid_response("headers_over_limit")
        headers = {}
        header_lines = remaining[:-4].split(b"\r\n") if remaining != b"\r\n" else ()
        for line in header_lines:
            name, separator, value = line.partition(b":")
            if not separator or _HEADER_NAME.fullmatch(name) is None:
                raise _invalid_response("invalid_header")
            # Ignore unrelated fields, which are allowed to repeat and to
            # carry opaque HTTP field bytes. Keep framing fields strict.
            key = name.decode("ascii").lower()
            if key not in _SELECTED_HEADERS:
                continue
            if key in headers:
                raise _invalid_response("duplicate_selected_header")
            try:
                headers[key] = value.strip(b" \t").decode("ascii")
            except UnicodeDecodeError:
                raise _invalid_response("invalid_header") from None
        encoding = headers.get("content-encoding", "identity").lower()
        _observe(content_type=_content_category(headers.get("content-type", "")),
                 content_encoding=encoding if encoding in {"identity", "gzip", "br", "deflate", "zstd"} else "other")
        if "content-length" in headers and "transfer-encoding" in headers:
            raise _invalid_response("ambiguous_framing")
        if encoding != "identity":
            raise _invalid_response("unsupported_content_encoding")
        return status, headers

    @classmethod
    async def _read_body(cls, reader, headers, limit):
        _observe(stage="body")
        if "transfer-encoding" in headers:
            if headers["transfer-encoding"].lower() != "chunked":
                raise _invalid_response("unsupported_transfer_encoding")
            return await cls._read_chunked(reader, limit)
        if "content-length" in headers:
            value = headers["content-length"]
            if re.fullmatch(r"[0-9]+", value) is None:
                raise _invalid_response("invalid_content_length")
            # Compare before conversion, including deliberately huge decimal lengths.
            digits = value.lstrip("0") or "0"
            if len(digits) > len(str(limit)) or int(digits) > limit:
                raise _invalid_response("body_over_limit", size_category="over_limit")
            try:
                return await reader.readexactly(int(digits))
            except asyncio.IncompleteReadError as error:
                raise _invalid_response("body_truncated", size_category="truncated",
                                        response_size=len(error.partial)) from None
        result = bytearray()
        while chunk := await reader.read(limit + 1 - len(result)):
            result.extend(chunk)
            if len(result) > limit:
                raise _invalid_response("body_over_limit", size_category="over_limit")
        return bytes(result)

    @staticmethod
    async def _read_chunked(reader, limit):
        result = bytearray()
        while True:
            try:
                line = await reader.readuntil(b"\r\n")
                digits = line[:-2].split(b";", 1)[0].rstrip(b" \t")
                if re.fullmatch(rb"[0-9a-fA-F]+", digits) is None or len(line) > _HEADER_LIMIT:
                    raise ValueError
                size = int(digits, 16)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
                raise _invalid_response("invalid_chunk_header", size_category="truncated") from None
            if len(result) + size > limit:
                raise _invalid_response("body_over_limit", size_category="over_limit")
            if size == 0:
                trailers = 0
                try:
                    while (trailer := await reader.readuntil(b"\r\n")) != b"\r\n":
                        trailers += len(trailer)
                        if trailers > _HEADER_LIMIT:
                            raise _invalid_response("invalid_trailers")
                except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                    raise _invalid_response("invalid_trailers", size_category="truncated") from None
                return bytes(result)
            try:
                result.extend(await reader.readexactly(size))
            except asyncio.IncompleteReadError as error:
                raise _invalid_response("body_truncated", size_category="truncated",
                                        response_size=len(result) + len(error.partial)) from None
            try:
                terminator = await reader.readexactly(2)
            except asyncio.IncompleteReadError:
                raise _invalid_response("invalid_chunk_terminator", size_category="truncated",
                                        response_size=len(result)) from None
            if terminator != b"\r\n":
                raise _invalid_response("invalid_chunk_terminator", response_size=len(result))

    def _parse_url(self, value):
        if (not isinstance(value, str) or len(value.encode("utf-8", errors="ignore")) > MAX_URL_BYTES
                or not value.isascii()):
            raise CallbackSettingsError("invalid_url", "Invalid callback URL.")
        if any(ord(char) < 33 or ord(char) == 127 for char in value) or "\\" in value:
            raise CallbackSettingsError("invalid_url", "Invalid callback URL.")
        try:
            parsed = urlsplit(value)
            host = self._canonical_host(parsed.hostname)
            port = parsed.port
        except (AttributeError, UnicodeError, ValueError):
            raise CallbackSettingsError("invalid_url", "Invalid callback URL.") from None
        if (parsed.scheme.lower() != "https" or parsed.username is not None or parsed.password is not None
                or port not in (None, 443) or parsed.fragment or not parsed.path.startswith("/")
                or "@" in parsed.netloc or not host):
            raise CallbackSettingsError("invalid_url", "Invalid callback URL.")
        if host not in self.allowed_hosts:
            raise CallbackSettingsError("callback_host_untrusted", "Callback host is not approved.")
        return parsed._replace(netloc=host)

    @staticmethod
    def _canonical_host(value):
        if not isinstance(value, str) or not value or value.endswith("."):
            raise ValueError("Invalid callback host allowlist.")
        try:
            host = value.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("Invalid callback host allowlist.") from None
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("IP addresses are not valid callback hosts.")
        if len(host) > 253 or not all(1 <= len(label) <= 63 for label in host.split(".")):
            raise ValueError("Invalid callback host allowlist.")
        if "." not in host or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                                  for label in host.split(".")):
            raise ValueError("Invalid callback host allowlist.")
        return host

    @staticmethod
    def _decode_secret(secret):
        if not isinstance(secret, str) or not secret.startswith("whsec_"):
            raise CallbackSettingsError("invalid_secret", "Invalid webhook signing secret.")
        encoded = secret[6:]
        try:
            key = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            raise CallbackSettingsError("invalid_secret", "Invalid webhook signing secret.") from None
        if not 24 <= len(key) <= 64 or base64.b64encode(key).decode("ascii") != encoded:
            raise CallbackSettingsError("invalid_secret", "Invalid webhook signing secret.")
        return key

    @staticmethod
    def _validate_subscription_id(value):
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", value):
            raise ValueError("Invalid subscription ID.")

    @staticmethod
    def _validate_event(event):
        if not isinstance(event, dict) or set(event) != {"eventId", "name", "timestamp", "data", "cursor"}:
            raise ValueError("Invalid event payload.")
        if not isinstance(event["eventId"], str) or not _EVENT_ID.fullmatch(event["eventId"]):
            raise ValueError("Invalid event payload.")
        if event["name"] not in ("mailbox.report_ready", RUNTIME_EVENT):
            raise ValueError("Invalid event payload.")
        if not isinstance(event["timestamp"], str):
            raise ValueError("Invalid event payload.")
        try:
            value = event["timestamp"]
            parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        except (OverflowError, OSError, TypeError, ValueError):
            raise ValueError("Invalid event payload.") from None
        if parsed.utcoffset() is None:
            raise ValueError("Invalid event payload.")
        data = event["data"]
        if event["name"] == RUNTIME_EVENT:
            if (event["cursor"] is not None or not valid_payload(data)
                    or event["eventId"] != "runtime_" + data["incident_id"]):
                raise ValueError("Invalid runtime event payload.")
            return None
        if (not isinstance(data, dict) or set(data) != {"task_id", "session_id", "status"}
                or not isinstance(data["task_id"], str) or not _ID.fullmatch(data["task_id"])
                or not isinstance(data["session_id"], str) or not _ID.fullmatch(data["session_id"])
                or data["status"] != "completed" or event["cursor"] is not None):
            raise ValueError("Invalid event payload.")
        return None

    @staticmethod
    def _serialize(value, limit):
        try:
            body = json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, UnicodeError):
            raise ValueError("Invalid webhook payload.") from None
        if len(body) > limit:
            raise ValueError("Webhook payload exceeds the allowed size.")
        return body

    @classmethod
    def _headers(cls, webhook_id, subscription_id, secret, body, previous_secret=None):
        timestamp = str(int(time.time()))
        signing_input = webhook_id.encode() + b"." + timestamp.encode() + b"." + body
        keys = [cls._decode_secret(secret)]
        if previous_secret is not None:
            keys.append(cls._decode_secret(previous_secret))
        signatures = ["v1," + base64.b64encode(hmac.new(key, signing_input, hashlib.sha256).digest()).decode()
                      for key in keys]
        return {
            "webhook-id": webhook_id,
            "webhook-timestamp": timestamp,
            "webhook-signature": " ".join(signatures),
            "X-MCP-Subscription-Id": subscription_id,
        }
