"""Private SQLite journal for mailbox-to-Codex session bindings."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any
import uuid


@dataclass(frozen=True)
class Link:
    session_id: str
    thread_id: str
    name: str
    socket_path: str
    cwd: str
    allow_resume: bool


_STATES = frozenset({
    "claimed",
    "submitting",
    "queued",
    "running",
    "awaiting_approval",
    "awaiting_user_input",
    "completed",
    "failed",
    "interrupted",
    "recovery_required",
    "abandoned",
})
_TERMINAL_STATES = frozenset({"completed", "failed", "interrupted", "abandoned"})
_HEALTH_STATUSES = frozenset({
    "connected",
    "waiting_for_thread",
    "connection_unavailable",
    "protocol_error",
    "writer_unavailable",
    "storage_busy",
    "recovery_required",
    "unregistered",
    "stopping",
})
_DISPATCH_FIELDS = (
    "queue_id",
    "user_item_id",
    "turn_id",
    "final_item_id",
    "state",
    "recovery_state",
)


def journal_database(directory: Path) -> Path:
    """Create/validate the private journal directory and return its DB path."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("journal path must be a directory")
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError("journal directory must be owned by the current user with mode 0700")

    path = directory / "adapter.db"
    if path.exists() or path.is_symlink():
        file_info = path.lstat()
        if not stat.S_ISREG(file_info.st_mode) or file_info.st_uid != os.getuid():
            raise PermissionError("journal database must be a regular file owned by the current user")
        path.chmod(0o600)
    else:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(descriptor)
    return path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _link_from_row(row: sqlite3.Row | None) -> Link | None:
    if row is None:
        return None
    return Link(
        session_id=row["session_id"],
        thread_id=row["thread_id"],
        name=row["name"],
        socket_path=row["socket_path"],
        cwd=row["cwd"],
        allow_resume=bool(row["allow_resume"]),
    )


class Journal:
    """Durable binding and dispatch metadata store; never stores message text."""

    def __init__(self, path: Path, *, migrate: bool = True):
        self.path = Path(path)
        if migrate:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory_info = self.path.parent.stat()
        if directory_info.st_uid != os.getuid() or stat.S_IMODE(directory_info.st_mode) != 0o700:
            raise PermissionError("journal directory must be owned by the current user with mode 0700")
        if not migrate:
            info = self.path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise PermissionError("Existing journal must be a private database.")
            return
        if self.path.is_symlink():
            raise PermissionError("journal database must not be a symbolic link")
        if self.path.exists():
            info = self.path.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise PermissionError("journal database must be a regular file owned by the current user")
            self.path.chmod(0o600)
        self._initialize()
        self.path.chmod(0o600)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS links (
                    session_id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    socket_path TEXT NOT NULL,
                    cwd TEXT NOT NULL,
                    allow_resume INTEGER NOT NULL CHECK (allow_resume IN (0, 1))
                );
                CREATE TABLE IF NOT EXISTS dispatches (
                    task_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    client_id TEXT NOT NULL UNIQUE,
                    queue_id TEXT,
                    user_item_id TEXT,
                    turn_id TEXT,
                    final_item_id TEXT,
                    state TEXT NOT NULL CHECK (state IN (
                        'claimed', 'submitting', 'queued', 'running',
                        'awaiting_approval', 'awaiting_user_input', 'completed',
                        'failed', 'interrupted', 'recovery_required', 'abandoned'
                    )),
                    recovery_state TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS history_scans (
                    task_id TEXT PRIMARY KEY REFERENCES dispatches(task_id) ON DELETE CASCADE,
                    checkpoint TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS health (
                    session_id TEXT PRIMARY KEY REFERENCES links(session_id) ON DELETE CASCADE,
                    status TEXT NOT NULL CHECK (status IN (
                        'connected', 'waiting_for_thread', 'connection_unavailable',
                        'protocol_error', 'writer_unavailable', 'storage_busy',
                        'recovery_required', 'unregistered', 'stopping'
                    )),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS thread_metadata (
                    session_id TEXT PRIMARY KEY REFERENCES links(session_id) ON DELETE CASCADE,
                    thread_name TEXT,
                    observed_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS dispatches_state_created
                    ON dispatches(state, created_at, task_id);
                CREATE INDEX IF NOT EXISTS dispatches_session_state
                    ON dispatches(session_id, state);
                CREATE UNIQUE INDEX IF NOT EXISTS dispatches_one_unfinished_per_session
                    ON dispatches(session_id)
                    WHERE state NOT IN ('completed', 'failed', 'interrupted', 'abandoned');
                """
            )

    def close(self) -> None:
        """Compatibility lifecycle method; connections are scoped to each operation."""

    def link(self, binding: Link) -> None:
        if not isinstance(binding, Link):
            raise TypeError("binding must be a Link")
        try:
            uuid_value = uuid.UUID(binding.thread_id)
        except (ValueError, AttributeError, TypeError) as error:
            raise ValueError("thread_id must be a UUID") from error
        if str(uuid_value) != binding.thread_id:
            raise ValueError("thread_id must use canonical UUID formatting")
        if not all((binding.session_id, binding.name, binding.socket_path, binding.cwd)):
            raise ValueError("link fields must not be empty")
        if type(binding.allow_resume) is not bool:
            raise ValueError("allow_resume must be a boolean")

        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                existing = connection.execute(
                    "SELECT * FROM links WHERE session_id = ?", (binding.session_id,)
                ).fetchone()
                if existing is not None:
                    if _link_from_row(existing) == binding:
                        return
                    raise ValueError("session already has a different link; unlink it first")
                connection.execute(
                    "INSERT INTO links(session_id, thread_id, name, socket_path, cwd, allow_resume) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (*asdict(binding).values(),),
                )
        except sqlite3.IntegrityError as error:
            raise ValueError("thread_id is already linked to another session") from error

    def links(self) -> list[Link]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM links ORDER BY session_id").fetchall()
        return [_link_from_row(row) for row in rows]  # type: ignore[misc]

    def get_link(self, session_id: str) -> Link | None:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM links WHERE session_id = ?", (session_id,)).fetchone()
        return _link_from_row(row)

    def unlink(self, session_id: str) -> None:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            active = connection.execute(
                "SELECT task_id FROM dispatches WHERE session_id = ? AND state NOT IN (?, ?, ?, ?) LIMIT 1",
                (session_id, *_TERMINAL_STATES),
            ).fetchone()
            if active is not None:
                raise ValueError("cannot unlink while a dispatch is nonterminal")
            connection.execute("DELETE FROM links WHERE session_id = ?", (session_id,))

    def ensure_dispatch(self, link: Link, task_id: str) -> dict[str, Any]:
        if not task_id:
            raise ValueError("task_id must not be empty")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute("SELECT * FROM dispatches WHERE task_id = ?", (task_id,)).fetchone()
            if existing is not None:
                dispatch = dict(existing)
                if dispatch["session_id"] != link.session_id or dispatch["thread_id"] != link.thread_id:
                    raise ValueError("task_id is already assigned to a different session or thread")
                return dispatch
            stored_link = connection.execute(
                "SELECT * FROM links WHERE session_id = ?", (link.session_id,)
            ).fetchone()
            if _link_from_row(stored_link) != link:
                raise ValueError("dispatch link is not the current stored binding")
            now = _now()
            try:
                connection.execute(
                    "INSERT INTO dispatches(task_id, session_id, thread_id, client_id, state, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 'claimed', ?, ?)",
                    (task_id, link.session_id, link.thread_id, task_id, now, now),
                )
            except sqlite3.IntegrityError as error:
                raise ValueError("session already has an unfinished dispatch") from error
            row = connection.execute("SELECT * FROM dispatches WHERE task_id = ?", (task_id,)).fetchone()
            return dict(row)

    def record_health(self, session_id: str, status: str) -> None:
        if status not in _HEALTH_STATUSES:
            raise ValueError("invalid adapter health status")
        now = _now()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute(
                "SELECT 1 FROM links WHERE session_id = ?", (session_id,)
            ).fetchone() is None:
                raise KeyError(session_id)
            connection.execute(
                "INSERT INTO health(session_id, status, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(session_id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at",
                (session_id, status, now),
            )

    def record_thread_name(self, link: Link, name: str | None) -> None:
        """Keep the display name only if the observed binding is still current."""
        if not isinstance(name, str) or not name.isprintable() or len(name) > 256:
            name = None
        with self._connect() as connection:
            connection.execute("PRAGMA busy_timeout = 150")
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM links WHERE session_id = ?", (link.session_id,)).fetchone()
            if _link_from_row(row) != link:
                return
            connection.execute(
                "INSERT INTO thread_metadata(session_id, thread_name, observed_at) VALUES (?, ?, ?) "
                "ON CONFLICT(session_id) DO UPDATE SET thread_name = excluded.thread_name, "
                "observed_at = excluded.observed_at",
                (link.session_id, name, _now()),
            )

    def health(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT session_id, status, updated_at FROM health ORDER BY session_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def unfinished(self, session_id: str) -> dict[str, Any] | None:
        terminal = tuple(sorted(_TERMINAL_STATES))
        placeholders = ", ".join("?" for _ in terminal)
        with self._connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM dispatches WHERE session_id = ? "
                f"AND state NOT IN ({placeholders}) ORDER BY created_at, task_id LIMIT 2",
                (session_id, *terminal),
            ).fetchall()
        if len(rows) > 1:
            raise RuntimeError("multiple unfinished dispatches exist for this session")
        return dict(rows[0]) if rows else None

    def get(self, task_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM dispatches WHERE task_id = ?", (task_id,)).fetchone()
        return dict(row) if row is not None else None

    def update(self, task_id: str, **fields: Any) -> dict[str, Any]:
        if not fields or set(fields) - set(_DISPATCH_FIELDS):
            raise ValueError("update accepts only dispatch metadata fields")
        if "state" in fields and fields["state"] not in _STATES:
            raise ValueError("invalid dispatch state")
        if any(
            value is not None and not isinstance(value, str)
            for field, value in fields.items()
            if field != "state"
        ):
            raise ValueError("dispatch metadata values must be strings or None")
        assignments = [f"{field} = ?" for field in fields]
        values = list(fields.values())
        assignments.append("updated_at = ?")
        values.extend((_now(), task_id))
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = connection.execute(
                    f"UPDATE dispatches SET {', '.join(assignments)} WHERE task_id = ?", values
                )
            except sqlite3.IntegrityError as error:
                raise ValueError("session already has an unfinished dispatch") from error
            if cursor.rowcount == 0:
                raise KeyError(task_id)
            row = connection.execute("SELECT * FROM dispatches WHERE task_id = ?", (task_id,)).fetchone()
            return dict(row)

    def history_scan(self, task_id):
        with self._connect() as connection:
            row = connection.execute("SELECT checkpoint FROM history_scans WHERE task_id=?", (task_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def save_history_scan(self, task_id, checkpoint):
        with self._connect() as connection:
            if checkpoint is None:
                connection.execute("DELETE FROM history_scans WHERE task_id=?", (task_id,))
            else:
                connection.execute(
                    "INSERT INTO history_scans VALUES (?, ?) ON CONFLICT(task_id) "
                    "DO UPDATE SET checkpoint=excluded.checkpoint",
                    (task_id, json.dumps(checkpoint, separators=(",", ":"))),
                )

    def dispatches(self, states: tuple[str, ...] | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if limit < 0:
            raise ValueError("limit must not be negative")
        if states is not None:
            if any(state not in _STATES for state in states):
                raise ValueError("invalid dispatch state filter")
            if not states:
                return []
            placeholders = ", ".join("?" for _ in states)
            query = f"SELECT * FROM dispatches WHERE state IN ({placeholders}) ORDER BY created_at, task_id LIMIT ?"
            parameters: tuple[Any, ...] = (*states, limit)
        else:
            query = "SELECT * FROM dispatches ORDER BY created_at, task_id LIMIT ?"
            parameters = (limit,)
        with self._connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [dict(row) for row in rows]
