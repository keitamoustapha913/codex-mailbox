"""Owner-reviewed recovery of an exact completed report, without submitting a turn."""

from contextlib import closing, nullcontext
from dataclasses import asdict, dataclass, field
from datetime import datetime
from hashlib import sha256
import asyncio
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time

from mailbox_store import Mailbox, MailboxError, require_id, require_message
from .dispatcher import CREDENTIAL_MARKERS, FINAL_EVIDENCE_REASONS, probe_runtime_binding, read_binding
from .journal import Journal, Link
from .provenance import EvidenceError, attested_final, saved_final
from .recovery import HistoryLimit, final_items, find_user_items, pages, read_turn
from .runtime import VERIFIED
from .rpc_client import RpcClient
from .service import ServiceControl, lock_file


RECOVERY_STATES = {"queued", "recovery_required", "completed"}
CHECKPOINT = "verified_saved_final"


def _owned(path, mode):
    info = path.lstat()
    expected = stat.S_ISDIR if mode == 0o700 else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != mode:
        raise MailboxError("Recovery requires existing private state paths.")


def read_db(path):
    _owned(path.parent, 0o700)
    _owned(path, 0o600)
    db = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)
    db.row_factory = sqlite3.Row
    return closing(db)


@dataclass(frozen=True)
class Evidence:
    task: str
    session: str
    thread: str
    queue: str
    turn: str
    user_item: str
    final_item: str
    completed_at: int
    prompt_sha256: str
    report_sha256: str
    report: str = field(repr=False)
    owner_attested_capture: dict | None = None

    def metadata(self):
        data = {key: value for key, value in asdict(self).items() if key != "report"}
        if self.owner_attested_capture is None:
            del data["owner_attested_capture"]
        fingerprint = sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return dict(data, evidence_sha256=fingerprint)


def load_state(message_db, journal_db, task_id, *, manual=False):
    with read_db(message_db) as m, read_db(journal_db) as j:
        dispatch = j.execute("SELECT * FROM dispatches WHERE task_id=?", (task_id,)).fetchone()
        task = m.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if not task or not dispatch or not task["adapter_owned"] or not task["dispatch_attempted"] or (
            task["session_id"] != dispatch["session_id"] or dispatch["client_id"] != task_id
            or not dispatch["queue_id"] or task["status"] not in RECOVERY_STATES
            or dispatch["state"] not in RECOVERY_STATES
        ):
            raise MailboxError("The exact adapter-owned recovery state did not verify.")
        reason = dispatch["recovery_state"]
        if dispatch["state"] == "recovery_required" and reason not in {
            *FINAL_EVIDENCE_REASONS, "accepted_queue_missing_from_history",
            "no_matching_queue_or_history", "final_report_rejected", CHECKPOINT,
        }:
            raise MailboxError("The journal requires a different recovery investigation.")
        if task["status"] != dispatch["state"] and not (
            dispatch["state"] == "recovery_required" and reason == CHECKPOINT
        ):
            raise MailboxError("Mailbox and journal states do not match an expected write boundary.")
        session_id = task["session_id"]
        binding = j.execute("SELECT * FROM links WHERE session_id=?", (session_id,)).fetchone()
        registered = m.execute("SELECT registered FROM sessions WHERE session_id=?", (session_id,)).fetchone()
        if not binding or binding["thread_id"] != dispatch["thread_id"] or registered is None or registered[0] != 1:
            raise MailboxError("The exact registered thread binding did not verify.")
        if manual and (
            j.execute(
                """SELECT 1 FROM dispatches WHERE task_id <> ? AND (thread_id = ? OR session_id = ?)
                   AND state NOT IN ('completed', 'failed', 'interrupted', 'abandoned')""",
                (task_id, dispatch["thread_id"], session_id),
            ).fetchone()
            or m.execute(
                """SELECT 1 FROM tasks WHERE task_id <> ? AND session_id = ?
                   AND status NOT IN ('pending', 'completed', 'failed', 'interrupted')""",
                (task_id, session_id),
            ).fetchone()
        ):
            raise MailboxError("A conflicting mailbox dispatch exists for this thread or session.")
        settings = m.execute("SELECT enabled FROM notification_settings WHERE singleton=1").fetchone()
        if settings is None or settings[0] != 0:
            raise MailboxError("Saved report recovery requires disabled notifications.")
        for table in ("notification_completion_intents", "notification_events"):
            if m.execute(f"SELECT 1 FROM {table} WHERE task_id=?", (task_id,)).fetchone():
                raise MailboxError("Unexpected notification history for this task.")
        link = Link(**{key: binding[key] for key in Link.__dataclass_fields__})
        return dict(task), dict(dispatch), link


async def read_historical_turn(client, thread_id, turn_id):
    """Check every bounded turn page for conflicting identities on an active thread."""
    target = []
    active = []
    async for page in pages(client, "thread/turns/list", threadId=thread_id,
                            itemsView="notLoaded", max_pages=256):
        for turn in page:
            if turn.get("id") == turn_id:
                target.append(turn)
            if turn.get("status") == "inProgress":
                active.append(turn.get("id"))
    if (len(target) != 1 or target[0].get("status") != "completed"
            or type(target[0].get("completedAt")) is not int):
        raise MailboxError("The historical target turn is not uniquely completed.")
    if len(active) != 1 or not isinstance(active[0], str) or not active[0] or active[0] == turn_id:
        raise MailboxError("A distinct active turn could not be verified.")
    return target[0]


async def collect(task, dispatch, link, turn_id, user_item_id, *, manual=False, runtime_policy=None):
    if dispatch["turn_id"] not in (None, turn_id) or dispatch["user_item_id"] not in (None, user_item_id):
        raise MailboxError("The supplied turn or user item conflicts with the journal.")
    if runtime_policy is None:
        connection = RpcClient(link.socket_path)
    else:
        connection = RpcClient(link.socket_path, runtime_policy=runtime_policy)
    async with connection as client:
        if runtime_policy is not None:
            client.require_dispatch()
            if VERIFIED.get(client.server_version) != client.runtime_fingerprint:
                await probe_runtime_binding(client, link)
        thread = await read_binding(client, link)
        state = thread["status"]["type"]
        attested_active = manual and state == "active"
        if state not in {"idle", "notLoaded"} and not attested_active:
            raise MailboxError("The linked thread must be idle or saved.")
        async for page in pages(client, "thread/queue/list", threadId=link.thread_id):
            if any(row.get("id") == dispatch["queue_id"] or row.get("clientUserMessageId") == task["task_id"]
                   for row in page):
                raise MailboxError("The dispatch still has an observable App Server queue entry.")
        # A supplied orphan identity has no journal turn fence yet. Confirm
        # uniqueness across the thread, with a larger but still finite budget.
        matches = await find_user_items(client, link.thread_id, task["task_id"], None,
                                        None if manual else dispatch["turn_id"], max_pages=256)
        if matches != {(turn_id, user_item_id)}:
            raise MailboxError("The exact turn does not identify a unique correlated mailbox user item.")
        if attested_active:
            turn = await read_historical_turn(client, link.thread_id, turn_id)
        else:
            turn = await read_turn(client, link.thread_id, turn_id, None)
        if not turn:
            raise MailboxError("The exact turn is unavailable in saved history.")
        if not dispatch["turn_id"] and (
            not isinstance(turn.get("startedAt"), int)
            or turn["startedAt"] < int(datetime.fromisoformat(dispatch["created_at"]).timestamp())
        ):
            raise MailboxError("The orphaned queue turn predates its dispatch.")
        candidates = await final_items(client, link.thread_id, turn_id, None)
        source_args = (thread.get("path"), link.thread_id, turn, candidates)
        provenance = None
        if manual:
            item, source = await asyncio.to_thread(attested_final, *source_args)
            provenance = dict(
                source,
                binding_sha256=sha256(json.dumps(asdict(link), sort_keys=True).encode()).hexdigest(),
                precondition={
                    "mailbox_state": task["status"],
                    "dispatch_state": dispatch["state"],
                    "recovery_reason": dispatch["recovery_state"],
                    "journal_turn": dispatch["turn_id"],
                    "journal_user_item": dispatch["user_item_id"],
                    "journal_final_item": dispatch["final_item_id"],
                    "dispatch_created_at": dispatch["created_at"],
                },
            )
        else:
            item = await asyncio.to_thread(saved_final, *source_args)
        if runtime_policy is not None:
            client.require_dispatch()
    report = item["text"]
    require_message(report, "Report")
    if CREDENTIAL_MARKERS.search(report):
        raise MailboxError("The recovered response contains a possible credential.")
    return Evidence(task["task_id"], link.session_id, link.thread_id, dispatch["queue_id"], turn_id,
                    user_item_id, item["id"], turn["completedAt"], sha256(task["prompt"].encode()).hexdigest(),
                    sha256(report.encode()).hexdigest(), report, provenance)


def make_backups(root, message_db, journal_db, destination, metadata):
    """Retain private, checked pre-repair snapshots without stopping readers/writers."""
    destination = destination.expanduser().resolve()
    if destination.is_relative_to(root) or not destination.parent.is_dir():
        raise MailboxError("Choose a new backup directory outside the live checkout.")
    destination.mkdir(mode=0o700)
    _owned(destination, 0o700)
    oauth = root / ".mailbox_oauth/mailbox.db"
    sources = {"messages": message_db, "adapter": journal_db, "oauth": oauth}
    events = oauth.with_name("mailbox-events.db")
    if os.path.lexists(events):
        sources["oauth-events"] = events
    deadline = time.monotonic() + 30

    def progress(_status, _remaining, _count):
        if time.monotonic() >= deadline:
            raise MailboxError("Backup deadline expired before any repair was committed.")

    for kind, source in sources.items():
        path = destination / (kind + ".db")
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
        with read_db(source) as incoming, closing(sqlite3.connect(path)) as saved:
            incoming.backup(saved, pages=128, progress=progress, sleep=0.05)
            if saved.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise MailboxError("A pre-repair backup failed SQLite quick_check.")
        with path.open("rb") as file:
            os.fsync(file.fileno())
        _owned(path, 0o600)
    receipt = destination / "verified-evidence.json"
    fd = os.open(receipt, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as file:
        json.dump(metadata, file)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    fd = os.open(destination, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return len(sources)


def _check_capture(evidence, *, review=False):
    """Keep only the exact report in a private, ephemeral local capture."""
    if sha256(evidence.report.encode()).hexdigest() != evidence.report_sha256:
        raise MailboxError("The captured report digest does not match the evidence.")
    with tempfile.TemporaryDirectory(prefix="mailbox-attested-") as directory:
        path = Path(directory)
        _owned(path, 0o700)
        with tempfile.TemporaryFile(dir=path) as capture:
            mode = stat.S_IMODE(os.fstat(capture.fileno()).st_mode)
            if mode != 0o600:
                raise MailboxError("The temporary evidence file is not private.")
            capture.write(evidence.report.encode())
            capture.seek(0)
            contents = capture.read()
            if sha256(contents).hexdigest() != evidence.report_sha256:
                raise MailboxError("The private capture digest does not match the evidence.")
            if review:
                # A terminal-only operation, never write report text to command stdout.
                # Escape control characters so saved text cannot drive the terminal.
                try:
                    with open("/dev/tty", "w", encoding="utf-8") as terminal:
                        terminal.write(json.dumps(contents.decode(), ensure_ascii=True) + "\n")
                except OSError:
                    raise MailboxError("Private response review needs a local controlling terminal.") from None


async def _collect_with_deadline(task, dispatch, link, turn, user_item, manual, runtime_policy=None):
    try:
        async with asyncio.timeout(30):
            options = {"manual": manual}
            if runtime_policy is not None:
                options["runtime_policy"] = runtime_policy
            return await collect(task, dispatch, link, turn, user_item, **options)
    except (EvidenceError, HistoryLimit, TimeoutError) as exc:
        raise MailboxError(str(exc) or "The saved evidence read exceeded its deadline.") from None


async def restore(args):
    """Dry run by default. Apply only a digest confirmed by the local owner."""
    require_id(args.task_id, "task")
    manual = getattr(args, "owner_attested", False)
    review = getattr(args, "review_response", False)
    runtime_policy = getattr(args, "runtime_policy", None)
    if review and (not manual or args.apply):
        raise MailboxError("Private response review is available only in the owner-attested dry run.")
    message_db = args.mailbox_state_dir.absolute() / "messages.db"
    journal_db = args.state_dir.absolute() / "adapter.db"
    task, dispatch, link = load_state(message_db, journal_db, args.task_id, manual=manual)
    turn = args.turn or dispatch["turn_id"]
    user_item = args.user_item or dispatch["user_item_id"]
    if not turn or not user_item:
        raise MailboxError("Provide both --turn and --user-item for an orphaned queue record.")
    if bool(args.apply) != bool(args.backup_dir):
        raise MailboxError("Apply requires a new --backup-dir and the exact reviewed digest.")
    if args.apply:
        registry = message_db.parent.parent / ".mailbox_runtime/registry.lock"
        _owned(registry.parent, 0o700)
        _owned(registry, 0o600)
        session_lock = ServiceControl(message_db.parent).session_lock(link.session_id)
    else:
        registry = None
        session_lock = nullcontext()
    with lock_file(registry) if registry else nullcontext(), session_lock:
        task, dispatch, current_link = load_state(message_db, journal_db, args.task_id, manual=manual)
        if current_link != link:
            raise MailboxError("The session binding changed during review.")
        evidence = await _collect_with_deadline(task, dispatch, link, turn, user_item, manual, runtime_policy)
        meta = evidence.metadata()
        if dispatch["final_item_id"] not in (None, evidence.final_item) or (
            task["status"] == "completed" and task["report"] != evidence.report
        ) or (task["status"] != "completed" and task["report"] is not None):
            raise MailboxError("A conflicting report or final item exists.")
        if manual:
            _check_capture(evidence, review=review)
        if not args.apply:
            return dict(meta, result="dry_run")
        if args.apply != meta["evidence_sha256"]:
            raise MailboxError("The verified evidence differs from the approved digest.")
        latest, latest_dispatch, latest_link = load_state(message_db, journal_db, args.task_id, manual=manual)
        if (latest, latest_dispatch, latest_link) != (task, dispatch, link):
            raise MailboxError("Mailbox or journal state changed during review.")
        if task["status"] == dispatch["state"] == "completed" and dispatch["final_item_id"] == evidence.final_item:
            return dict(meta, result="already_completed")
        receipt = dict(meta, owner_attestation="accepted_local_history_with_stated_limits") if manual else meta
        backup_count = make_backups(message_db.parent.parent, message_db, journal_db, args.backup_dir, receipt)
        if manual or runtime_policy is not None:
            fresh = await _collect_with_deadline(task, dispatch, link, turn, user_item, manual, runtime_policy)
            if fresh.metadata() != meta or fresh.report != evidence.report:
                raise MailboxError("The owner-attested evidence changed during backup." if manual
                                   else "The saved evidence changed during backup.")
            if manual:
                _check_capture(fresh)
        latest, latest_dispatch, latest_link = load_state(message_db, journal_db, args.task_id, manual=manual)
        if (latest, latest_dispatch, latest_link) != (task, dispatch, link):
            raise MailboxError("Mailbox or journal state changed during backup.")
        persist(message_db, journal_db, evidence)
        saved, finished, _ = load_state(message_db, journal_db, args.task_id, manual=manual)
        if saved["status"] != "completed" or saved["report"] != evidence.report or (
            finished["state"] != "completed" or finished["final_item_id"] != evidence.final_item
        ):
            raise MailboxError("Post-repair verification failed. Preserve current databases and review the same evidence.")
        return dict(meta, result="completed", verified_backups=backup_count)


def persist(message_db, journal_db, evidence):
    journal = Journal(journal_db, migrate=False)
    mailbox = Mailbox(message_db, migrate=False)
    # The session lock excludes dispatch workers. Record durable identity first;
    # if interrupted, the same approved evidence can finish the two-DB write.
    journal.update(evidence.task, turn_id=evidence.turn, user_item_id=evidence.user_item,
                   final_item_id=evidence.final_item, recovery_state=CHECKPOINT, state="recovery_required")
    mailbox.adapter_update(evidence.session, evidence.task, "completed", report=evidence.report, recovered=True)
    journal.update(evidence.task, state="completed", recovery_state=None)
