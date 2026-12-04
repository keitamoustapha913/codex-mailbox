"""Claim and reconcile one mailbox task at a time for each linked Codex thread."""

import asyncio
import re
import time

from mailbox_store import MailboxError
from .history_scan import advance as scan_history, read_item
from .provenance import EvidenceError, EvidenceReason, PartialRecord, local_final
from .recovery import HistoryLimit, ObservedTask, final_items, find_user_items, queue_entries, read_turn
from .rpc_client import RpcError

FINAL_EVIDENCE_REASONS = {*EvidenceReason, "history_scan_limit", "missing_or_ambiguous_final"}
# Existing trust-policy holds may have an exact reviewed manual recovery digest.
# Updating the normal capture policy does not replay those historical holds.
LEGACY_TRUST_HOLDS = {EvidenceReason.TRUST_REJECTED, "missing_or_ambiguous_final"}
TERMINAL = {"completed", "failed", "interrupted"}
BLOCKED_THREAD_STATES = {"notLoaded", "systemError"}
CREDENTIAL_MARKERS = re.compile(
    r"(?i)\bbearer\s+[a-z0-9_.~-]{20,}|\b(?:sk-[a-z0-9_-]{20,}|gh[pousr]_[a-z0-9]{20,}|"
    r"github_pat_[a-z0-9_]{20,}|eyJ[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.[a-z0-9_-]{10,})"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)


async def read_binding(client, link):
    response = await client.call("thread/read", {"threadId": link.thread_id})
    thread = response.get("thread", {})
    if thread.get("id") != link.thread_id or thread.get("cwd") != link.cwd:
        raise ConnectionError("The registered Codex thread or working directory does not match.")
    status = thread.get("status")
    if not isinstance(status, dict) or status.get("type") not in {
        "notLoaded", "idle", "active", "systemError",
    }:
        raise ConnectionError("Codex did not return a supported thread status.")
    return thread


async def probe_runtime_binding(client, link):
    """Observe bounded native metadata without reconciling or publishing work."""
    from .runtime import check_probe

    async def probe(method, **params):
        arguments = {"threadId": link.thread_id, **params}
        return check_probe(method, arguments, await client.call(method, arguments))

    async with asyncio.timeout(4):
        result = await probe("thread/read")
        thread = result["thread"]
        if thread["cwd"] != link.cwd:
            raise ConnectionError("The registered Codex thread or working directory does not match.")
        queue = await probe("thread/queue/list", limit=1)
        turns = await probe("thread/turns/list", limit=1, itemsView="notLoaded")
        return {"native_state": thread["status"]["type"], "queue_sample": queue["data"],
                "latest_turn_sample": turns["data"], "sample_only": True}


class Attachment:
    """Connection-scoped thread subscription and event state."""

    def __init__(self):
        self.subscribed = False
        self.observed = None

    def observe(self, client, link, task_id):
        if self.observed is None or self.observed.task_id != task_id:
            self.observed = ObservedTask(task_id, link.thread_id)
        self.observed.drain(client.events)
        return self.observed


class Dispatcher:
    def __init__(self, mailbox, journal):
        self.mailbox = mailbox
        self.journal = journal

    async def cycle(self, link, client, attachment=None):
        if getattr(client, "runtime_policy", None) is not None:
            client.require_dispatch()
        attachment = attachment if attachment is not None else Attachment()
        task = self.mailbox.adapter_active(link.session_id)
        if task is None:
            previous = self.journal.unfinished(link.session_id)
            if previous is not None:
                saved = self.mailbox.adapter_task(link.session_id, previous["task_id"])
                if saved is None or saved["status"] not in TERMINAL:
                    raise ConnectionError("A dispatch record has no matching recoverable mailbox task.")
                self.journal.update(saved["task_id"], state=saved["status"], recovery_state=None)
            if self.mailbox.registered_session(link.session_id) is None:
                return "unregistered"
            if not self.mailbox.pending(link.session_id):
                return "idle"

        thread = await read_binding(client, link)
        status = thread["status"]
        if status["type"] == "notLoaded":
            attachment.subscribed = False
        if link.allow_resume and not attachment.subscribed and status["type"] != "systemError":
            # This RPC can acquire a writer even if a previously loaded thread has just unloaded.
            # Only owner opt-in allows it. The request carries no permission overrides.
            await client.call("thread/resume", {"threadId": link.thread_id, "excludeTurns": True})
            attachment.subscribed = True
            status = (await read_binding(client, link))["status"]

        if task is None:
            if status["type"] in BLOCKED_THREAD_STATES:
                return "waiting_for_thread"
            # Check the negotiated queue capability before claiming anything for this server.
            await client.call("thread/queue/list", {"threadId": link.thread_id, "limit": 1})
            task = self.mailbox.claim_for_adapter(link.session_id)
            if task is None:
                return "idle"

        dispatch = self.journal.ensure_dispatch(link, task["task_id"])
        if dispatch["state"] == "recovery_required" and dispatch["recovery_state"] in LEGACY_TRUST_HOLDS:
            return "recovery_required"
        if dispatch["state"] == "claimed":
            if task["dispatch_attempted"] or task["status"] != "claimed":
                # A missing or replaced journal cannot make a prior write safe to repeat.
                self.review_required(link, task, "dispatch_intent_missing")
                dispatch = self.journal.get(task["task_id"])
                observed = attachment.observe(client, link, task["task_id"])
                return await self.reconcile(link, client, task, dispatch, observed, status, thread.get("path"))
            if status["type"] in BLOCKED_THREAD_STATES:
                return "waiting_for_thread"
            observed = attachment.observe(client, link, task["task_id"])
            return await self.submit(link, client, task, observed)

        observed = attachment.observe(client, link, task["task_id"])
        return await self.reconcile(link, client, task, dispatch, observed, status, thread.get("path"))

    async def submit(self, link, client, task, observed):
        task_id = task["task_id"]
        # Once committed, a crash, cancellation, timeout, or lost reply is an uncertain write.
        self.journal.update(task_id, state="submitting", recovery_state=None)
        self.mailbox.mark_dispatch_attempted(link.session_id, task_id)
        try:
            result = await client.call("thread/queue/add", {
                "threadId": link.thread_id,
                "input": [{"type": "text", "text": task["prompt"], "text_elements": []}],
                "clientUserMessageId": task_id,
            })
        except RpcError:
            return self.review_required(link, task, "submission_rejected")
        entry = result.get("queuedSubmission") or {}
        queue_id = entry.get("id")
        if not isinstance(queue_id, str) or entry.get("clientUserMessageId") != task_id:
            return self.review_required(link, task, "invalid_queue_acknowledgement")
        self.journal.update(task_id, queue_id=queue_id, state="queued", recovery_state=None)
        self.mailbox.adapter_update(link.session_id, task_id, "queued")
        observed.drain(client.events)
        return "queued"

    async def reconcile(self, link, client, task, dispatch, observed, thread_status, rollout=None):
        task_id = task["task_id"]
        queued = await queue_entries(client, link.thread_id, task_id)
        if queued:
            observed.missing_since = None
        if len(queued) > 1:
            return self.review_required(link, task, "duplicate_queue_entries")
        if queued:
            queue_id = queued[0].get("id")
            if not isinstance(queue_id, str) or not queue_id or dispatch["queue_id"] not in (None, queue_id):
                return self.review_required(link, task, "conflicting_queue_identity")

        recorded_turn = dispatch["turn_id"]
        if len(queued) == 1 and dispatch["state"] == "queued" and not recorded_turn and not observed.user_items:
            # A known queued item has not yet been dequeued. Avoid scanning unrelated history on every tick.
            if queued[0].get("id") == dispatch["queue_id"]:
                if task["status"] != "queued":
                    self.mailbox.adapter_update(link.session_id, task_id, "queued")
                return "queued"

        recorded_item = dispatch["user_item_id"]
        exact_lookup = bool(recorded_turn and recorded_item)
        try:
            if exact_lookup:
                item = await read_item(client, link.thread_id, recorded_turn, recorded_item)
                if item is not None and (item.get("type"), item.get("clientId")) != ("userMessage", task_id):
                    return self.review_required(link, task, "conflicting_turn_identity")
                matches = set(observed.user_items)
                if item is not None:
                    matches.add((recorded_turn, recorded_item))
                elif matches == {(recorded_turn, recorded_item)}:
                    # An event cannot stand in for a previously recorded persisted item.
                    matches.clear()
            elif recorded_turn:
                matches = await find_user_items(client, link.thread_id, task_id, observed, recorded_turn)
            elif not rollout:
                # A non-persisted thread has no source generation to which to bind a cursor.
                matches = await find_user_items(client, link.thread_id, task_id, observed)
            else:
                matches = await scan_history(client, self.journal, dispatch, rollout, observed.user_items)
        except HistoryLimit:
            return self.review_required(link, task, "history_scan_limit")
        if matches is None:
            return task["status"]
        if len(matches) > 1:
            return self.review_required(link, task, "duplicate_user_items")
        if matches:
            observed.missing_since = None
            turn_id, item_id = next(iter(matches))
            if (recorded_turn and recorded_turn != turn_id) or (
                dispatch["user_item_id"] and dispatch["user_item_id"] != item_id
            ):
                return self.review_required(link, task, "conflicting_turn_identity")
            if (recorded_turn, recorded_item) != (turn_id, item_id):
                self.journal.update(task_id, turn_id=turn_id, user_item_id=item_id)
                self.journal.save_history_scan(task_id, None)
            try:
                turn = await read_turn(client, link.thread_id, turn_id, observed)
                if turn is None:
                    return self.review_required(link, task, "turn_not_visible")
                if queued and turn["status"] in TERMINAL:
                    return self.review_required(link, task, "completed_turn_still_queued")
                if exact_lookup and turn["status"] in TERMINAL:
                    # Keep the existing turn-scoped uniqueness check at publication.
                    final_matches = await find_user_items(client, link.thread_id, task_id, observed, turn_id)
                    if final_matches != {(turn_id, item_id)}:
                        return self.review_required(link, task, "duplicate_user_items" if len(final_matches) > 1
                                                    else "conflicting_turn_identity")
            except HistoryLimit:
                return self.review_required(link, task, "history_scan_limit")
            return await self.update_from_turn(link, client, task, turn, observed, thread_status, rollout)

        if queued:
            self.journal.update(task_id, state="queued", queue_id=queue_id, recovery_state=None)
            self.mailbox.adapter_update(link.session_id, task_id, "queued")
            return "queued"

        if (dispatch["recovery_state"] == "retry_requested" and not dispatch["queue_id"]
                and not recorded_turn):
            if thread_status["type"] in BLOCKED_THREAD_STATES:
                return "waiting_for_thread"
            # Recheck the live queue after history exhaustion, since the scan can span many polls.
            if await queue_entries(client, link.thread_id, task_id):
                return task["status"]
            observed.drain(client.events)
            if observed.user_items:
                return task["status"]
            self.journal.save_history_scan(task_id, None)
            return await self.submit(link, client, task, observed)
        if observed.wait_for_history(bool(dispatch["queue_id"] or recorded_turn)):
            return task["status"]
        reason = "accepted_queue_missing_from_history" if dispatch["queue_id"] else "no_matching_queue_or_history"
        return self.review_required(link, task, reason)

    async def update_from_turn(self, link, client, task, turn, observed, thread_status, rollout=None):
        if getattr(client, "runtime_policy", None) is not None:
            client.require_dispatch()
        task_id = task["task_id"]
        status = turn.get("status")
        if status == "inProgress" and (turn.get("startedAt") is not None or turn["id"] in observed.turns):
            flags = thread_status.get("activeFlags") or []
            status = "running"
            if "waitingOnApproval" in flags:
                status = "awaiting_approval"
            elif "waitingOnUserInput" in flags:
                status = "awaiting_user_input"
            elif turn["id"] in observed.waiting:
                status = observed.waiting[turn["id"]]
            self.mailbox.adapter_update(link.session_id, task_id, status)
            self.journal.update(task_id, state=status, recovery_state=None)
            return status
        if status in ("failed", "interrupted"):
            if (status == "interrupted" and thread_status["type"] == "notLoaded"
                    and not turn.get("completedAt") and turn["id"] not in observed.turns):
                return self.review_required(link, task, "unloaded_thread_may_have_another_writer")
            report = f"Codex turn {status}. See the local Codex session for details."
            self.mailbox.adapter_update(link.session_id, task_id, status, report=report)
            self.journal.update(task_id, state=status, recovery_state=None)
            return status
        if status != "completed":
            return self.review_required(link, task, "execution_start_unconfirmed")

        if time.monotonic() < observed.final_retry_at:
            return task["status"]
        try:
            persisted = await read_turn(client, link.thread_id, turn["id"], None)
            if persisted is None:
                return self.final_review_required(link, task, EvidenceReason.COMPLETION_UNAVAILABLE)
            finals = await final_items(client, link.thread_id, turn["id"], observed)
            item = await asyncio.to_thread(local_final, rollout, link.thread_id, persisted, finals)
        except PartialRecord as exc:
            now = time.monotonic()
            if observed.partial_since is None:
                observed.partial_since = now
            if exc.after_completion and now - observed.partial_since < 10:
                # The writer may finish the trailing record on the next poll.
                # Preserve ordinary delivery for this brief incomplete capture.
                observed.final_retry_at = now + 2
                return task["status"]
            observed.final_retry_at = now + 30
            return self.final_review_required(link, task, exc.reason)
        except EvidenceError as exc:
            if exc.reason == EvidenceReason.INCOMPLETE:
                # Avoid repeating an exhausted full scan on each service tick.
                observed.final_retry_at = time.monotonic() + 30
            return self.final_review_required(link, task, exc.reason)
        except HistoryLimit:
            return self.final_review_required(link, task, "history_scan_limit")
        if self.journal.get(task_id)["final_item_id"] not in (None, item["id"]):
            return self.review_required(link, task, "conflicting_final_identity")
        if CREDENTIAL_MARKERS.search(item["text"]):
            return self.review_required(link, task, "final_may_contain_credentials")
        if getattr(client, "runtime_policy", None) is not None:
            client.require_dispatch()
        self.journal.update(task_id, final_item_id=item["id"])
        try:
            self.mailbox.adapter_update(link.session_id, task_id, "completed", report=item["text"],
                                        suppress_notification=task["status"] == "recovery_required")
        except MailboxError:
            return self.review_required(link, task, "final_report_rejected")
        self.journal.update(task_id, state="completed", recovery_state=None)
        return "completed"

    def final_review_required(self, link, task, reason):
        dispatch = self.journal.get(task["task_id"])
        if dispatch["state"] == "recovery_required" and dispatch["recovery_state"] in FINAL_EVIDENCE_REASONS:
            # Existing owner-attested approvals bind this field. Preserve the first final-evidence rejection.
            reason = dispatch["recovery_state"]
        return self.review_required(link, task, reason)

    def review_required(self, link, task, reason):
        task_id = task["task_id"]
        self.mailbox.adapter_update(link.session_id, task_id, "recovery_required")
        self.journal.update(task_id, state="recovery_required", recovery_state=reason)
        return "recovery_required"
