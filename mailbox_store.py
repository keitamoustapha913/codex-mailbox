"""SQLite-backed storage for local sessions and mailbox messages."""

from contextlib import closing, contextmanager
from datetime import UTC, datetime
from hashlib import sha256
import os
from pathlib import Path
import re
import sqlite3
import stat
from uuid import uuid4

from notification_store import ensure_schema as ensure_notification_schema

STATE_DIRECTORY = Path(__file__).resolve().parent / ".mailbox_messages"
MAX_MESSAGE_BYTES = 256 * 1024
MAX_REQUEST_ID_BYTES = 512
DEFAULT_TASK_LIMIT = 20
MAX_TASK_LIMIT = 100
ID_PATTERN = re.compile(r"[0-9a-f]{32}")


class MailboxError(ValueError):
    """A mailbox operation was rejected for a reason safe to show to the caller."""


class RequestIdConflict(MailboxError):
    """The same session and request ID were supplied with different text."""


def require_request_id(value: str) -> bytes:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_REQUEST_ID_BYTES:
        raise MailboxError("Request ID must contain 1 to 512 UTF-8 bytes.")
    try:
        encoded = value.encode("utf-8")
    except UnicodeError:
        raise MailboxError("Request ID must be valid UTF-8.") from None
    if len(encoded) > MAX_REQUEST_ID_BYTES:
        raise MailboxError("Request ID must contain 1 to 512 UTF-8 bytes.")
    return encoded


def mailbox_database(directory: Path = STATE_DIRECTORY) -> Path:
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError("The message state directory must be owner-only (0700).")
    return directory.resolve() / "messages.db"


def require_id(value: str, label: str) -> None:
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        raise MailboxError(f"Invalid {label} ID.")


def require_message(value: str, label: str) -> bytes:
    if not value.strip():
        raise MailboxError(f"{label} must not be empty.")
    try:
        encoded = value.encode("utf-8")
    except UnicodeError:
        raise MailboxError(f"{label} must be valid UTF-8.") from None
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise MailboxError(f"{label} must be at most {MAX_MESSAGE_BYTES} UTF-8 bytes.")
    return encoded


def timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Mailbox:
    def __init__(self, database: Path, *, migrate: bool = True):
        self.database = database
        fd = os.open(database, (os.O_CREAT if migrate else 0) | os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise PermissionError("The message database must be owner-only (0600).")
        finally:
            os.close(fd)
        if not migrate:
            return
        with self.connect() as db:
            db.execute("PRAGMA journal_mode = WAL")
            # Hold the writer lock for schema inspection and rebuild so other mailbox
            # processes cannot observe a partially migrated task table.
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, registered INTEGER NOT NULL DEFAULT 1
                    CHECK (registered IN (0, 1)))""")
            task_table = db.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'tasks'"
            ).fetchone()
            schema = (task_table["sql"] or "") if task_table else ""
            columns = ({row["name"] for row in db.execute("PRAGMA table_info(tasks)")} if task_table else set())
            required = {"task_id", "session_id", "prompt", "prompt_digest", "request_id", "adapter_owned",
                        "dispatch_attempted", "status", "report", "created_at", "updated_at"}
            if not task_table:
                self._create_tasks_table(db, "tasks")
            elif required.issubset(columns) and "awaiting_approval" in schema and "UNIQUE (session_id, prompt_digest)" not in schema:
                pass
            else:
                db.execute("DROP INDEX IF EXISTS tasks_queue")
                db.execute("ALTER TABLE tasks RENAME TO tasks_before_adapter_migration")
                self._create_tasks_table(db, "tasks")
                old_columns = {row["name"] for row in db.execute("PRAGMA table_info(tasks_before_adapter_migration)")}
                request_expr = "request_id" if "request_id" in old_columns else "NULL"
                owner_expr = "adapter_owned" if "adapter_owned" in old_columns else "0"
                attempted_expr = "dispatch_attempted" if "dispatch_attempted" in old_columns else "0"
                db.execute(f"""INSERT INTO tasks
                    (task_id, session_id, prompt, prompt_digest, request_id, adapter_owned, dispatch_attempted,
                     status, report, created_at, updated_at)
                    SELECT task_id, session_id, prompt, prompt_digest, {request_expr}, {owner_expr},
                           {attempted_expr}, status, report, created_at, updated_at
                    FROM tasks_before_adapter_migration""")
                db.execute("DROP TABLE tasks_before_adapter_migration")
            db.execute("CREATE INDEX IF NOT EXISTS tasks_queue ON tasks(session_id, status, created_at)")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS tasks_legacy_prompt ON tasks(session_id, prompt_digest) WHERE request_id IS NULL")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS tasks_request_id ON tasks(session_id, request_id) WHERE request_id IS NOT NULL")
            # Additive tables preserve compatibility with older mailbox binaries.
            ensure_notification_schema(db)

    @staticmethod
    def _create_tasks_table(db: sqlite3.Connection, name: str) -> None:
        db.execute(f"""CREATE TABLE {name} (
            task_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES sessions(session_id),
            prompt TEXT NOT NULL,
            prompt_digest TEXT NOT NULL,
            request_id TEXT,
            adapter_owned INTEGER NOT NULL DEFAULT 0 CHECK (adapter_owned IN (0, 1)),
            dispatch_attempted INTEGER NOT NULL DEFAULT 0 CHECK (dispatch_attempted IN (0, 1)),
            status TEXT NOT NULL CHECK (status IN (
                'pending', 'claimed', 'queued', 'running', 'awaiting_approval',
                'awaiting_user_input', 'interrupted', 'recovery_required', 'completed', 'failed')),
            report TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            CHECK (status != 'completed' OR report IS NOT NULL),
            CHECK (status IN ('completed', 'failed', 'interrupted') OR report IS NULL)
        )""")

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.database, timeout=1.0)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            yield db

    def register(self, name: str) -> dict[str, str]:
        name = name.strip()
        if not name or len(name) > 120 or not name.isprintable():
            raise MailboxError("Session name must contain 1 to 120 printable characters.")
        session_id = uuid4().hex
        now = timestamp()
        with self.connect() as db:
            db.execute(
                "INSERT INTO sessions (session_id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (session_id, name, now, now),
            )
        return {"session_id": session_id, "name": name, "created_at": now}

    def list_sessions(self) -> list[dict[str, str]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT session_id, name, created_at FROM sessions WHERE registered = 1 ORDER BY created_at, session_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def registered_session(self, session_id: str) -> dict[str, str] | None:
        require_id(session_id, "session")
        with self.connect() as db:
            row = db.execute(
                "SELECT session_id, name, created_at, updated_at FROM sessions WHERE session_id = ? AND registered = 1",
                (session_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def unregister(self, session_id: str) -> dict[str, str | bool]:
        require_id(session_id, "session")
        with self.connect() as db:
            result = db.execute(
                "UPDATE sessions SET registered = 0, updated_at = ? WHERE session_id = ? AND registered = 1",
                (timestamp(), session_id),
            )
            if result.rowcount != 1:
                raise MailboxError("Session is not registered.")
            from notification_store import NotificationStore
            NotificationStore.cancel_session_in_transaction(db, session_id)
        return {"session_id": session_id, "registered": False}

    def unregister_if_idle(self, session_id: str) -> dict[str, str | bool]:
        """Disable submissions only if no nonterminal task exists for the session."""
        require_id(session_id, "session")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            session = db.execute(
                "SELECT registered FROM sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            if session is None:
                raise MailboxError("Session does not exist.")
            active = db.execute(
                """SELECT 1 FROM tasks WHERE session_id = ?
                   AND status NOT IN ('completed', 'failed', 'interrupted') LIMIT 1""",
                (session_id,),
            ).fetchone()
            if active is not None:
                raise MailboxError("Session has unfinished tasks.")
            if session["registered"]:
                db.execute(
                    "UPDATE sessions SET registered = 0, updated_at = ? WHERE session_id = ?",
                    (timestamp(), session_id),
                )
            from notification_store import NotificationStore
            NotificationStore.cancel_session_in_transaction(db, session_id)
        return {"session_id": session_id, "registered": False}

    def send_prompt(self, session_id: str, prompt: str, request_id: str | None = None) -> dict[str, str | bool]:
        require_id(session_id, "session")
        prompt_digest = sha256(require_message(prompt, "Prompt")).hexdigest()
        if request_id is not None:
            require_request_id(request_id)
        task_id = uuid4().hex
        with self.connect() as db:
            # Keep the registration check and duplicate check serialized with unregistration and other sends.
            db.execute("BEGIN IMMEDIATE")
            session = db.execute("SELECT registered FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            if session is None or not session["registered"]:
                raise MailboxError("Session is not registered.")
            if request_id is None:
                previous = db.execute(
                    "SELECT task_id FROM tasks WHERE session_id = ? AND prompt_digest = ? AND request_id IS NULL",
                    (session_id, prompt_digest),
                ).fetchone()
            else:
                previous = db.execute(
                    "SELECT task_id, prompt FROM tasks WHERE session_id = ? AND request_id = ?",
                    (session_id, request_id),
                ).fetchone()
                if previous is not None and previous["prompt"] != prompt:
                    raise RequestIdConflict("Request ID was already used for a different prompt.")
            if previous is not None:
                return {"task_id": previous["task_id"], "duplicate": True}
            now = timestamp()
            db.execute(
                """INSERT INTO tasks
                   (task_id, session_id, prompt, prompt_digest, request_id, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (task_id, session_id, prompt, prompt_digest, request_id, now, now),
            )
        return {"task_id": task_id, "duplicate": False}

    @staticmethod
    def _task_metadata(row: sqlite3.Row) -> dict:
        item = dict(row)
        request_id = item.pop("request_id")
        item["request_id_sha256"] = sha256(request_id.encode("utf-8")).hexdigest() if request_id is not None else None
        item["report_ready"] = bool(item["report_ready"])
        return item

    @staticmethod
    def _require_registered(db: sqlite3.Connection, session_id: str) -> None:
        row = db.execute("SELECT registered FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if row is None or not row["registered"]:
            raise MailboxError("Session is not registered.")

    def list_tasks(self, session_id: str, limit: int = DEFAULT_TASK_LIMIT) -> dict:
        require_id(session_id, "session")
        if type(limit) is not int or not 1 <= limit <= MAX_TASK_LIMIT:
            raise MailboxError("Task limit must be an integer from 1 to 100.")
        with self.connect() as db:
            db.execute("BEGIN")
            self._require_registered(db, session_id)
            rows = db.execute(
                """SELECT task_id, session_id, status, created_at, updated_at, request_id,
                          report IS NOT NULL AS report_ready FROM tasks
                   WHERE session_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?""",
                (session_id, limit + 1),
            ).fetchall()
        return {"tasks": [self._task_metadata(row) for row in rows[:limit]], "truncated": len(rows) > limit}

    def find_task(self, session_id: str, request_id: str) -> dict:
        require_id(session_id, "session")
        require_request_id(request_id)
        with self.connect() as db:
            db.execute("BEGIN")
            self._require_registered(db, session_id)
            row = db.execute(
                """SELECT task_id, session_id, status, created_at, updated_at, request_id,
                          report IS NOT NULL AS report_ready FROM tasks
                   WHERE session_id = ? AND request_id = ?""",
                (session_id, request_id),
            ).fetchone()
        return {"found": row is not None, "task": self._task_metadata(row) if row is not None else None}

    def pending(self, session_id: str) -> list[dict[str, str]]:
        require_id(session_id, "session")
        with self.connect() as db:
            if db.execute("SELECT 1 FROM sessions WHERE session_id = ?", (session_id,)).fetchone() is None:
                raise MailboxError("Session does not exist.")
            rows = db.execute(
                """SELECT task_id, session_id, status, created_at, updated_at FROM tasks
                   WHERE session_id = ? AND status = 'pending' ORDER BY created_at, rowid""",
                (session_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def claim(self, session_id: str, task_id: str | None = None) -> dict[str, str] | None:
        require_id(session_id, "session")
        if task_id is not None:
            require_id(task_id, "task")
        with self.connect() as db:
            row = db.execute(
                """UPDATE tasks SET status = 'claimed', updated_at = max(updated_at, ?)
                   WHERE task_id = (
                       SELECT task_id FROM tasks WHERE session_id = ? AND status = 'pending' AND adapter_owned = 0
                       AND (? IS NULL OR task_id = ?) ORDER BY created_at, rowid LIMIT 1
                   ) AND status = 'pending' AND adapter_owned = 0
                   RETURNING task_id, session_id, prompt, status, created_at, updated_at""",
                (timestamp(), session_id, task_id, task_id),
            ).fetchone()
            if row is not None:
                return dict(row)
            if db.execute("SELECT 1 FROM sessions WHERE session_id = ?", (session_id,)).fetchone() is None:
                raise MailboxError("Session does not exist.")
            if task_id is not None:
                raise MailboxError("Task is unavailable for claiming in this session.")
            return None

    def set_status(self, session_id: str, task_id: str, status: str) -> dict[str, str]:
        require_id(session_id, "session")
        require_id(task_id, "task")
        if status != "running":
            raise MailboxError("Use running after claiming. Submit a report to finish a task.")
        with self.connect() as db:
            row = db.execute(
                """UPDATE tasks SET status = 'running', updated_at = max(updated_at, ?)
                   WHERE session_id = ? AND task_id = ? AND status = 'claimed' AND adapter_owned = 0
                   RETURNING task_id, session_id, status, created_at, updated_at""",
                (timestamp(), session_id, task_id),
            ).fetchone()
            if row is None:
                raise MailboxError("Only a claimed task in this session can start.")
        return dict(row)

    def submit_report(self, session_id: str, task_id: str, report: str, *, failed: bool = False) -> dict[str, str]:
        require_id(session_id, "session")
        require_id(task_id, "task")
        require_message(report, "Report")
        status = "failed" if failed else "completed"
        with self.connect() as db:
            row = db.execute(
                """UPDATE tasks SET status = ?, report = ?, updated_at = max(updated_at, ?)
                   WHERE session_id = ? AND task_id = ? AND status = 'running' AND adapter_owned = 0
                   RETURNING task_id, session_id, status, created_at, updated_at""",
                (status, report, timestamp(), session_id, task_id),
            ).fetchone()
            if row is None:
                row = db.execute(
                    """SELECT task_id, session_id, status, created_at, updated_at FROM tasks
                       WHERE session_id = ? AND task_id = ? AND status = ? AND report = ? AND adapter_owned = 0""",
                    (session_id, task_id, status, report),
                ).fetchone()
            if row is None:
                raise MailboxError("Only a running task in this session can accept a new report.")
        return dict(row)

    def claim_for_adapter(self, session_id: str) -> dict[str, str | int] | None:
        """Return this session's adapter-owned task or durably claim its oldest pending task."""
        require_id(session_id, "session")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            active = db.execute(
                """SELECT task_id, session_id, prompt, status, dispatch_attempted, created_at, updated_at
                   FROM tasks WHERE session_id = ? AND adapter_owned = 1
                   AND status NOT IN ('completed', 'failed', 'interrupted')
                   ORDER BY created_at, rowid LIMIT 1""",
                (session_id,),
            ).fetchone()
            if active is not None:
                return dict(active)
            session = db.execute(
                "SELECT registered FROM sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            if session is None:
                raise MailboxError("Session does not exist.")
            if not session["registered"]:
                return None
            row = db.execute(
                """UPDATE tasks SET status = 'claimed', adapter_owned = 1,
                       updated_at = max(updated_at, ?)
                   WHERE task_id = (
                       SELECT task_id FROM tasks WHERE session_id = ? AND status = 'pending'
                           AND adapter_owned = 0 ORDER BY created_at, rowid LIMIT 1
                   ) AND status = 'pending' AND adapter_owned = 0
                   RETURNING task_id, session_id, prompt, status, dispatch_attempted, created_at, updated_at""",
                (timestamp(), session_id),
            ).fetchone()
        return dict(row) if row is not None else None

    def adapter_active(self, session_id: str) -> dict[str, str | int | None] | None:
        require_id(session_id, "session")
        with self.connect() as db:
            row = db.execute(
                """SELECT task_id, session_id, prompt, status, report, dispatch_attempted, created_at, updated_at
                   FROM tasks WHERE session_id = ? AND adapter_owned = 1
                   AND status NOT IN ('completed', 'failed', 'interrupted')
                   ORDER BY created_at, rowid LIMIT 1""",
                (session_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def adapter_task(self, session_id: str, task_id: str) -> dict[str, str | int | None] | None:
        require_id(session_id, "session")
        require_id(task_id, "task")
        with self.connect() as db:
            row = db.execute(
                """SELECT task_id, session_id, prompt, status, report, dispatch_attempted, created_at, updated_at
                   FROM tasks WHERE session_id = ? AND task_id = ? AND adapter_owned = 1""",
                (session_id, task_id),
            ).fetchone()
        return dict(row) if row is not None else None

    def mark_dispatch_attempted(self, session_id: str, task_id: str) -> dict[str, str | int]:
        """Durably mark that a dispatch may have reached the external server."""
        require_id(session_id, "session")
        require_id(task_id, "task")
        with self.connect() as db:
            row = db.execute(
                """UPDATE tasks SET dispatch_attempted = 1
                   WHERE session_id = ? AND task_id = ? AND adapter_owned = 1
                   AND status NOT IN ('completed', 'failed', 'interrupted')
                   RETURNING task_id, session_id, status, dispatch_attempted, created_at, updated_at""",
                (session_id, task_id),
            ).fetchone()
            if row is None:
                raise MailboxError("Only a nonterminal adapter-owned task in this session can be marked.")
        return dict(row)

    def adapter_update(
        self, session_id: str, task_id: str, status: str, *, report: str | None = None,
        recovered: bool = False, suppress_notification: bool = False,
    ) -> dict[str, str | None]:
        require_id(session_id, "session")
        require_id(task_id, "task")
        terminal = {"completed", "failed", "interrupted"}
        valid = {
            "claimed", "queued", "running", "awaiting_approval", "awaiting_user_input",
            "recovery_required", *terminal,
        }
        if status not in valid:
            raise MailboxError("Adapter status is not valid.")
        if status == "completed":
            if report is None:
                raise MailboxError("A completed task requires a nonempty report.")
            require_message(report, "Report")
        elif status in {"failed", "interrupted"} and report is not None:
            report = self._sanitize_reason(report)
        elif report is not None:
            raise MailboxError("A report is only accepted for a terminal task.")

        transitions = {
            "claimed": {"queued", "running", "awaiting_approval", "awaiting_user_input", "recovery_required", "completed", "failed", "interrupted"},
            "queued": {"running", "awaiting_approval", "awaiting_user_input", "recovery_required", "completed", "failed", "interrupted"},
            "running": {"queued", "awaiting_approval", "awaiting_user_input", "recovery_required", "completed", "failed", "interrupted"},
            "awaiting_approval": {"claimed", "queued", "running", "awaiting_user_input", "recovery_required", "completed", "failed", "interrupted"},
            "awaiting_user_input": {"claimed", "queued", "running", "awaiting_approval", "recovery_required", "completed", "failed", "interrupted"},
            "recovery_required": valid,
        }
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if recovered:
                disabled = db.execute("SELECT enabled FROM notification_settings WHERE singleton=1").fetchone()
                if status != "completed" or disabled is None or disabled["enabled"] != 0:
                    raise MailboxError("Saved report recovery requires disabled notifications.")
            current = db.execute(
                "SELECT task_id, session_id, status, report, created_at, updated_at FROM tasks "
                "WHERE session_id = ? AND task_id = ? AND adapter_owned = 1",
                (session_id, task_id),
            ).fetchone()
            if current is None:
                raise MailboxError("Task is not owned by the adapter in this session.")
            if current["status"] == status and current["report"] == report:
                return dict(current)
            if current["status"] in terminal:
                raise MailboxError("Terminal adapter task cannot be changed.")
            if recovered and (current["status"] not in {"queued", "recovery_required"} or current["report"] is not None):
                raise MailboxError("The task no longer matches an unresolved report recovery.")

            if status not in transitions.get(current["status"], set()):
                raise MailboxError("Adapter task status transition is not allowed.")
            row = db.execute(
                """UPDATE tasks SET status = ?, report = ?, updated_at = max(updated_at, ?)
                   WHERE session_id = ? AND task_id = ? AND adapter_owned = 1
                   RETURNING task_id, session_id, status, report, created_at, updated_at""",
                (status, report, timestamp(), session_id, task_id),
            ).fetchone()
            if status == "completed" and not (recovered or suppress_notification):
                # Capture a durable, audience-bounded intent in the same commit as the
                # report. Event/outbox materialization can then be retried after a crash.
                intent_task_id = None
                db.execute("SAVEPOINT notification_intent")
                try:
                    from notification_store import NotificationStore
                    intent_task_id = NotificationStore.capture_completion_intent(
                        db, task_id=task_id, session_id=session_id, completed_at=row["updated_at"]
                    )
                    db.execute("RELEASE SAVEPOINT notification_intent")
                except Exception:
                    db.execute("ROLLBACK TO SAVEPOINT notification_intent")
                    db.execute("RELEASE SAVEPOINT notification_intent")
                    try:
                        db.execute("UPDATE notification_settings SET dropped = dropped + 1, updated_at = ? WHERE singleton = 1", (timestamp(),))
                    except sqlite3.Error:
                        pass
                if intent_task_id is not None:
                    db.execute("SAVEPOINT notification_materialize")
                    try:
                        NotificationStore.materialize_completion_intent(db, intent_task_id)
                        db.execute("RELEASE SAVEPOINT notification_materialize")
                    except Exception:
                        db.execute("ROLLBACK TO SAVEPOINT notification_materialize")
                        db.execute("RELEASE SAVEPOINT notification_materialize")
                        try:
                            db.execute("UPDATE notification_settings SET dropped = dropped + 1, updated_at = ? WHERE singleton = 1", (timestamp(),))
                        except sqlite3.Error:
                            pass
        return dict(row)

    @staticmethod
    def _sanitize_reason(reason: str) -> str:
        raw = require_message(reason, "Reason").decode("utf-8")
        sanitized = "".join(character for character in raw if character.isprintable() or character in "\n\t")
        if not sanitized.strip():
            raise MailboxError("Reason must contain printable text.")
        return sanitized[:MAX_MESSAGE_BYTES]

    def get_status(self, task_id: str) -> dict[str, str]:
        require_id(task_id, "task")
        with self.connect() as db:
            row = db.execute(
                "SELECT task_id, session_id, status, created_at, updated_at FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        if row is None:
            raise MailboxError("Task does not exist.")
        return dict(row)

    def get_report(self, task_id: str) -> dict[str, str | bool | None]:
        require_id(task_id, "task")
        with self.connect() as db:
            row = db.execute("SELECT task_id, status, report FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if row is None:
            raise MailboxError("Task does not exist.")
        return {**dict(row), "ready": row["report"] is not None}
