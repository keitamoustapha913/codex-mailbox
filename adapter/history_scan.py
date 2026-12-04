"""Resumable client-message discovery over a verified saved-history prefix."""

import asyncio
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import time

from .provenance import (
    HASH_CHUNK_BYTES, EvidenceError, EvidenceReason, check_deadline, _identity, _open_rollout, _prefix_hash, _rollout_path,
)
from .recovery import HistoryLimit, PAGE_LIMIT
from .rpc_client import RpcError

PAGES_PER_SLICE = 8
SLICE_SECONDS = 3
MAX_SCAN_PAGES = 2048
MAX_CURSOR_LENGTH = 4096
MAX_INVALIDATIONS = 4
MAX_STALLED_SLICES = 8


class ChangedHistory(Exception):
    """The stored cursor can no longer be trusted."""


class GrowingDuringRead(Exception):
    """Only uncommitted slice work must be discarded."""


def history_fence(source, previous, deadline):
    """Verify a stable rollout generation or a byte-identical old prefix."""
    try:
        source = _rollout_path(source, None, EvidenceReason.INVALID_PATH)
    except EvidenceError:
        raise HistoryLimit("A bound saved history path is unavailable for resumable scanning.") from None
    with _open_rollout(source) as stream:
        info = os.fstat(stream.fileno())
        signature = list(_identity(info))
        if not stat.S_ISREG(info.st_mode):
            raise HistoryLimit("The rollout identity cannot support resumable scanning.")
        if previous and signature == previous["stat"]:
            digest = previous["sha256"]
        else:
            old_size = 0
            if previous:
                old_size = previous["stat"][6]
                if signature[:2] != previous["stat"][:2] or info.st_size < old_size:
                    raise ChangedHistory
            hasher = sha256()
            remaining = info.st_size
            prefix = old_size
            while remaining:
                _fence_budget(deadline)
                amount = min(HASH_CHUNK_BYTES, remaining, prefix or remaining)
                block = stream.read(amount)
                if len(block) != amount:
                    raise ChangedHistory
                hasher.update(block)
                remaining -= amount
                if prefix:
                    prefix -= amount
                    if not prefix and hasher.hexdigest() != previous["sha256"]:
                        raise ChangedHistory
            digest = hasher.hexdigest()
        with _open_rollout(source) as reopened:
            current = list(_identity(os.fstat(reopened.fileno())))
            if current[:2] != signature[:2] or current[6] < signature[6]:
                raise ChangedHistory
            if current[6] > signature[6]:
                raise GrowingDuringRead
            if current != signature:
                try:
                    confirmed = _prefix_hash(reopened, info.st_size, deadline).hex()
                except EvidenceError as exc:
                    if exc.reason == EvidenceReason.INCOMPLETE:
                        raise TimeoutError from None
                    raise ChangedHistory from None
                if confirmed != digest:
                    raise ChangedHistory
                end = os.fstat(reopened.fileno())
                if end.st_size < info.st_size:
                    raise ChangedHistory
                if end.st_size > info.st_size:
                    raise GrowingDuringRead
                if list(_identity(end)) != current:
                    raise ChangedHistory
            with _open_rollout(source) as bound:
                if list(_identity(os.fstat(bound.fileno()))) != current:
                    raise ChangedHistory
            _fence_budget(deadline)
            signature = current
        return {"stat": signature, "sha256": digest}


def _fence_budget(deadline):
    try:
        check_deadline(deadline)
    except EvidenceError:
        raise TimeoutError from None


def fingerprint(value):
    return sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


async def read_item(client, thread_id, turn_id, item_id):
    """Read exactly one persisted item and reject substituted or duplicate records."""
    response = await client.call("thread/items/read", {
        "threadId": thread_id, "turnId": turn_id, "itemIds": [item_id],
    })
    entries = response.get("data")
    if entries == []:
        return None
    if isinstance(entries, list) and len(entries) == 1 and isinstance(entries[0], dict):
        entry = entries[0]
        item = entry.get("item")
        if entry.get("turnId") == turn_id and isinstance(item, dict) and item.get("id") == item_id:
            return item
    raise ConnectionError("The exact App Server item response conflicts with its request.")


async def item_page(client, thread, cursor):
    params = {"threadId": thread, "sortDirection": "asc", "limit": PAGE_LIMIT}
    if cursor is not None:
        params["cursor"] = cursor
    try:
        page = await client.call("thread/items/list", params)
    except RpcError as exc:
        if cursor is not None and exc.kind == "invalid_request":
            raise ChangedHistory from None
        raise
    entries = page.get("data")
    following = page.get("nextCursor")
    if not isinstance(entries, list) or len(entries) > PAGE_LIMIT or "nextCursor" not in page:
        raise ChangedHistory
    if following is not None and (not isinstance(following, str) or not following
                                  or len(following) > MAX_CURSOR_LENGTH or not entries):
        raise ChangedHistory
    identities = []
    for row in entries:
        item = row.get("item") if isinstance(row, dict) else None
        if not isinstance(item, dict):
            raise ChangedHistory
        turn_id, item_id, kind = row.get("turnId"), item.get("id"), item.get("type")
        client_id = item.get("clientId") if kind == "userMessage" else None
        if not all(isinstance(x, str) and x for x in (turn_id, item_id, kind)) or (
            client_id is not None and not isinstance(client_id, str)
        ):
            raise ChangedHistory
        identities.append((turn_id, item_id, kind, client_id))
    return identities, following


def postpone(journal, task, stored):
    stalled = stored.get("stalled", 0) + 1
    blocked = stalled >= MAX_STALLED_SLICES
    journal.save_history_scan(task, dict(stored, stalled=stalled, blocked=blocked))
    if blocked:
        raise HistoryLimit("Saved history did not stabilize within the automatic correlation budget.")


async def advance(client, journal, dispatch, rollout, live_items):
    """Return None while incomplete. An empty set requires verified exhaustion."""
    task = dispatch["task_id"]
    thread = dispatch["thread_id"]
    scope = [thread, dispatch["client_id"], dispatch["queue_id"], dispatch["created_at"], str(rollout)]
    stored = journal.history_scan(task)
    if stored is None or stored["scope"] != scope:
        stored = {"scope": scope, "invalidations": 0}
    if stored.get("blocked"):
        raise HistoryLimit("The saved history exceeded the automatic correlation budget.")
    if len(live_items) > 1:
        return live_items
    live = next(iter(live_items), None)

    try:
        async with asyncio.timeout(SLICE_SECONDS):
            deadline = time.monotonic() + SLICE_SECONDS
            if live and list(live) != stored.get("hint"):
                item = await read_item(client, thread, *live)
                if item and (item.get("type"), item.get("clientId")) == ("userMessage", task):
                    if stored.get("hint"):
                        return {tuple(stored["hint"]), live}
                    stored = dict(stored, hint=list(live))
                    journal.save_history_scan(task, stored)

            source = Path(rollout) if isinstance(rollout, (str, Path)) else None
            if source is None:
                raise HistoryLimit("No saved history path is available for resumable scanning.")
            start = await asyncio.to_thread(history_fence, source, stored.get("fence"), deadline)
            cursor = stored.get("cursor")
            seen = set(stored.get("seen", ()))
            matches = {tuple(pair) for pair in stored.get("matches", ())}
            first = stored.get("first")
            boundary = stored.get("boundary")
            if boundary is not None:
                head, following = await item_page(client, thread, None)
                # The first fence covers positioning if the server renumbered its cursor space.
                if fingerprint((head, following)) != first:
                    raise ChangedHistory
                if boundary[0] is not None:
                    old, following = await item_page(client, thread, boundary[0])
                    if fingerprint((old, following)) != boundary[1]:
                        raise ChangedHistory

            result = None
            for _ in range(PAGES_PER_SLICE):
                page, following = await item_page(client, thread, cursor)
                signature = fingerprint((page, following))
                page_matches = matches | {
                    (turn_id, item_id) for turn_id, item_id, kind, client_id in page
                    if kind == "userMessage" and client_id == task
                }
                if len(page_matches) > 1:
                    return page_matches
                if following is None:
                    # Re-read the tail on later polls. An append can extend a page that
                    # previously ended the scan, including during queue visibility lag.
                    result = page_matches
                    break
                key = fingerprint(following)
                if key in seen:
                    raise ChangedHistory
                seen.add(key)
                if len(seen) >= MAX_SCAN_PAGES:
                    raise HistoryLimit("The saved history exceeded the automatic correlation budget.")
                first = first or signature
                boundary = [cursor, signature]
                matches = page_matches
                cursor = following
            end = await asyncio.to_thread(history_fence, source, start, deadline)
            if end["stat"][6] != start["stat"][6]:
                # The old checkpoint still fences a prefix. Retry against the new extent.
                raise GrowingDuringRead
    except ChangedHistory:
        reset = {"scope": scope, "invalidations": stored["invalidations"]+1}
        if "hint" in stored:
            reset["hint"] = stored["hint"]
        reset["blocked"] = reset["invalidations"] >= MAX_INVALIDATIONS
        journal.save_history_scan(task, reset)
        if reset["blocked"]:
            raise HistoryLimit("The saved-history cursor repeatedly lost its verified position.") from None
        return None
    except (TimeoutError, GrowingDuringRead, FileNotFoundError):
        postpone(journal, task, stored)
        return None
    except HistoryLimit:
        journal.save_history_scan(task, dict(stored, blocked=True))
        raise

    checkpoint = dict(stored, stalled=0, fence=start, seen=sorted(seen), matches=sorted(matches),
                      first=first, boundary=boundary, cursor=cursor)
    journal.save_history_scan(task, checkpoint)
    return resolved(result, checkpoint, live) if result is not None else None


def resolved(matches, checkpoint, live):
    identities = matches | ({tuple(checkpoint["hint"])} if "hint" in checkpoint else set())
    if live:
        identities.add(live)
    if len(identities) > 1:
        return identities
    if identities and not matches:
        raise HistoryLimit("The completed history did not corroborate the observed user item.")
    return matches
