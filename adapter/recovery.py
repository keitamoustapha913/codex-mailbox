"""Read queue and turn evidence through the public App Server protocol."""

from dataclasses import dataclass, field
import asyncio
import time

PAGE_LIMIT = 50
MAX_PAGES = 64


class HistoryLimit(ConnectionError):
    """History was readable but exceeded the conservative reconciliation bound."""


async def pages(client, method, *, objects=True, max_pages=None, **params):
    cursor = None
    seen = set()
    for _ in range(MAX_PAGES if max_pages is None else max_pages):
        arguments = dict(params, limit=PAGE_LIMIT)
        if cursor is not None:
            arguments["cursor"] = cursor
        result = await client.call(method, arguments)
        data = result.get("data")
        if not isinstance(data, list):
            raise ConnectionError("Invalid Codex pagination response.")
        if objects and any(not isinstance(entry, dict) for entry in data):
            raise ConnectionError("Invalid Codex record in a history page.")
        yield data
        cursor = result.get("nextCursor")
        if cursor is None:
            return
        if not isinstance(cursor, str) or cursor in seen:
            raise ConnectionError("Invalid Codex pagination cursor.")
        seen.add(cursor)
    raise HistoryLimit("Codex history exceeded the adapter's reconciliation limit.")


async def queue_entries(client, thread_id, client_id):
    return [
        entry
        async for page in pages(client, "thread/queue/list", threadId=thread_id)
        for entry in page
        if entry.get("clientUserMessageId") == client_id
    ]


@dataclass
class ObservedTask:
    """Relevant live evidence on one connection, scoped to one task and thread."""

    task_id: str
    thread_id: str
    user_items: set[tuple[str, str]] = field(default_factory=set)
    turns: dict[str, dict] = field(default_factory=dict)
    finals: dict[tuple[str, str], dict] = field(default_factory=dict)
    waiting: dict[str, str] = field(default_factory=dict)
    missing_since: float | None = None
    final_retry_at: float = 0.0
    partial_since: float | None = None

    def wait_for_history(self, known_dispatch):
        if not known_dispatch:
            return False
        now = time.monotonic()
        if self.missing_since is None:
            self.missing_since = now
        return now - self.missing_since < 5

    def drain(self, events):
        for _ in range(512):
            try:
                event = events.get_nowait()
            except asyncio.QueueEmpty:
                break
            self.record(event)

    def record(self, event):
        params = event.get("params") or {}
        if params.get("threadId") != self.thread_id:
            return
        method = event.get("method")
        item = params.get("item") or {}
        turn_id = params.get("turnId")
        known_turns = {turn for turn, _ in self.user_items}
        if method in ("item/started", "item/completed") and isinstance(turn_id, str):
            item_id = item.get("id")
            if not isinstance(item_id, str):
                return
            if item.get("type") == "userMessage" and item.get("clientId") == self.task_id:
                self.user_items.add((turn_id, item_id))
            if method == "item/completed" and turn_id in known_turns and is_final(item):
                self.finals[turn_id, item_id] = item
        if method in ("turn/started", "turn/completed"):
            turn = params.get("turn") or {}
            if turn.get("id") in known_turns:
                self.turns[turn["id"]] = turn
                if method == "turn/completed":
                    self.waiting.pop(turn["id"], None)
        if method == "$server_request" and turn_id in known_turns:
            request_method = params.get("requestMethod")
            if request_method in {"item/commandExecution/requestApproval", "item/fileChange/requestApproval",
                          "item/permissions/requestApproval"}:
                self.waiting[turn_id] = "awaiting_approval"
            elif request_method in {"item/tool/requestUserInput", "mcpServer/elicitation/request"}:
                self.waiting[turn_id] = "awaiting_user_input"
        if method in ("serverRequest/resolved", "thread/status/changed"):
            self.waiting.clear()


def is_final(item):
    return item.get("type") == "agentMessage" and item.get("phase") == "final_answer"


async def find_user_items(client, thread_id, client_id, observed, turn_id=None, *, max_pages=None):
    found = set(observed.user_items if observed else ())
    params = {"threadId": thread_id, "sortDirection": "desc"}
    if turn_id:
        params["turnId"] = turn_id
    async for page in pages(client, "thread/items/list", max_pages=max_pages, **params):
        for entry in page:
            item = entry.get("item", {})
            if item.get("type") == "userMessage" and item.get("clientId") == client_id:
                if not isinstance(entry.get("turnId"), str) or not isinstance(item.get("id"), str):
                    raise ConnectionError("Correlated Codex user item is missing identifiers.")
                found.add((entry["turnId"], item["id"]))
                if len(found) > 1:
                    return found
    return found


async def read_turn(client, thread_id, turn_id, observed):
    live = observed.turns.get(turn_id) if observed else None
    if live and live.get("status") in ("completed", "failed", "interrupted"):
        return live
    async for page in pages(client, "thread/turns/list", threadId=thread_id, itemsView="notLoaded"):
        for turn in page:
            if turn.get("id") == turn_id:
                return turn
    return live


async def final_items(client, thread_id, turn_id, observed):
    found = {item_id: item for (turn, item_id), item in observed.finals.items() if turn == turn_id} if observed else {}
    async for page in pages(client, "thread/items/list", threadId=thread_id, turnId=turn_id):
        for entry in page:
            item = entry.get("item", {})
            if entry.get("turnId") == turn_id and is_final(item):
                if not isinstance(item.get("id"), str):
                    raise ConnectionError("Saved Codex final item is missing its identifier.")
                previous = found.get(item["id"])
                if previous is not None and previous.get("text") != item.get("text"):
                    return [previous, item]
                found[item["id"]] = item
    return list(found.values())
