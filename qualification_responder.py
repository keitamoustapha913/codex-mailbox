"""Finite Responses SSE fixture bound only to the sandbox's IPv4 loopback."""

import asyncio
import json


FINAL_TEXT = "Offline fixture completed."
MAX_BODY = 128 * 1024
MAX_REQUESTS = 12
PARTIAL = "partial"
TOOL_NAME = "mailbox_fixture_output"


class OfflineResponder:
    def __init__(self):
        self.requests = asyncio.Queue(maxsize=MAX_REQUESTS)
        self.count = 0

    async def accept(self, reader, writer):
        try:
            await asyncio.wait_for(self.respond(reader, writer), 15)
        except (ValueError, KeyError, asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, OSError):
            return
        finally:
            writer.close()

    async def respond(self, reader, writer):
        head = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")
        if head[0] != b"POST /v1/responses HTTP/1.1":
            return
        headers = dict(line.lower().split(b":", 1) for line in head[1:] if line)
        if any(name in headers for name in (b"authorization", b"cookie", b"x-api-key", b"transfer-encoding")):
            return
        length = int(headers[b"content-length"])
        if not 0 < length <= MAX_BODY or self.count >= MAX_REQUESTS:
            return
        request = json.loads(await reader.readexactly(length))
        if not isinstance(request, dict) or request.get("model") != "offline-fixture" or request.get("stream") is not True:
            return
        self.count += 1
        sequence = self.count
        release = asyncio.get_running_loop().create_future()
        await self.requests.put(release)
        mode = await release
        held_stream = isinstance(mode, asyncio.Event)
        tool_call = mode is True
        item = {"type": "message", "id": f"msg_fixture_{sequence}", "role": "assistant",
                "status": "completed", "phase": "final_answer",
                "content": [{"type": "output_text", "text": FINAL_TEXT, "annotations": []}]}
        if tool_call:
            item = {"type": "function_call", "id": f"fc_fixture_{sequence}",
                    "call_id": f"call_fixture_{sequence}", "name": TOOL_NAME,
                    "arguments": "{}", "status": "completed"}
        response = {"id": f"resp_fixture_{sequence}", "object": "response",
                    "model": "offline-fixture", "created_at": 1, "status": "completed", "output": [item],
                    "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}
        started_item = {**item, "status": "in_progress"}
        content_events = []
        if not tool_call:
            started_item["content"] = []
            text_fields = {"output_index": 0, "content_index": 0, "item_id": item["id"]}
            content_events = [
                ("response.output_text.delta", {**text_fields, "delta": FINAL_TEXT}),
                ("response.output_text.done", {**text_fields, "text": FINAL_TEXT}),
            ]
        events = [
            ("response.created", {"response": {**response, "status": "in_progress", "output": []}}),
            ("response.output_item.added", {"output_index": 0, "item": started_item}),
            *content_events,
            ("response.output_item.done", {"output_index": 0, "item": item}),
            ("response.completed", {"response": response}),
        ]
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")
        if mode == PARTIAL or held_stream:
            # Close after the first actual delta without item or response completion.
            events = events[:3]
        for index, (kind, fields) in enumerate(events):
            event = json.dumps({"type": kind, "sequence_number": index, **fields})
            writer.write(f"event: {kind}\ndata: {event}\n\n".encode())
        await writer.drain()
        if held_stream:
            await mode.wait()
