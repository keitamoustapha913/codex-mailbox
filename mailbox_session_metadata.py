"""Local metadata for explicit mailbox bindings, independent of dispatch."""

from contextlib import closing
from datetime import UTC, datetime
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import time

from adapter.dispatcher import CREDENTIAL_MARKERS
from mailbox_store import timestamp

ADAPTER_STATE_DIRECTORY = Path(__file__).resolve().parent / ".mailbox_adapter"
UNKNOWN = "unknown"
CHECKOUT_BUDGET = 1.0
HEALTH_MAX_AGE = 45
CHECKOUT_FIELDS = (
    "repository_name", "repository_root", "repository_common_dir", "worktree_kind",
    "worktree_name", "worktree_path", "current_checkout_branch", "current_checkout_head",
    "checkout_observed_at",
)
GIT_ENV = {
    "LC_ALL": "C",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
}


def read_bindings(path: Path) -> dict[str, dict] | None:
    """Read private journal metadata without initializing or migrating the journal."""
    try:
        directory = path.parent.lstat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid()
                or stat.S_IMODE(directory.st_mode) != 0o700):
            return None
        entry = path.lstat()
        if (not stat.S_ISREG(entry.st_mode) or entry.st_uid != os.getuid()
                or stat.S_IMODE(entry.st_mode) != 0o600):
            return None
        with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=0.2)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            rows = {row["session_id"]: dict(row) for row in db.execute(
                "SELECT session_id, name, thread_id, cwd, socket_path, allow_resume FROM links ORDER BY name, session_id"
            )}
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if "health" in tables:
                for row in db.execute("SELECT session_id, status, updated_at FROM health"):
                    if row["session_id"] in rows:
                        rows[row["session_id"]].update(health=row["status"], health_at=row["updated_at"])
            if "thread_metadata" in tables:
                for row in db.execute("SELECT session_id, thread_name, observed_at FROM thread_metadata"):
                    if row["session_id"] in rows:
                        rows[row["session_id"]].update(thread_name=row["thread_name"], thread_at=row["observed_at"])
            return rows
    except FileNotFoundError:
        return {}
    except (OSError, sqlite3.Error, ValueError):
        return None


def visible_value(value, limit=4096) -> str:
    if (isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()
            and "://" not in value and not re.search(r"\b[^\s/@:]+@[^\s/:]+:", value)
            and not CREDENTIAL_MARKERS.search(value)):
        return value
    return UNKNOWN


def git_query(executable, cwd, deadline, *arguments):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    try:
        return subprocess.run(
            [executable, "--no-pager", "-C", str(cwd), *arguments], env=GIT_ENV,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=min(remaining, 0.25), check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def git_paths(result, count):
    if result is None or result.returncode or len(result.stdout) > 16_384:
        return None
    lines = os.fsdecode(result.stdout).splitlines()
    if len(lines) != count or any(not line.startswith("/") or visible_value(line) == UNKNOWN for line in lines):
        return None
    return tuple(Path(line) for line in lines)


def checkout_metadata(cwd_value, git, deadline):
    details = dict.fromkeys(CHECKOUT_FIELDS, UNKNOWN)
    if git is None or time.monotonic() >= deadline or visible_value(cwd_value) == UNKNOWN:
        return details
    cwd = Path(cwd_value)
    try:
        # A replaced binding that now traverses a symlink is unavailable.
        if not cwd.is_absolute() or cwd.resolve(strict=True) != cwd or not cwd.is_dir():
            return details
    except (OSError, ValueError):
        return details
    location = git_query(git, cwd, deadline, "rev-parse", "--path-format=absolute",
                         "--show-toplevel", "--absolute-git-dir", "--git-common-dir")
    if location and location.returncode and location.stderr.startswith(b"fatal: not a git repository"):
        details.update(worktree_kind="non_git", checkout_observed_at=timestamp())
        return details
    paths = git_paths(location, 3)
    if paths is None:
        return details
    worktree, git_dir, common_dir = paths
    kind = "main" if git_dir == common_dir else "linked"
    repository_root = worktree if kind == "main" else None
    if kind == "linked" and common_dir.name == ".git":
        main_paths = git_paths(git_query(git, common_dir.parent, deadline, "rev-parse",
                                         "--show-toplevel", "--absolute-git-dir"), 2)
        if main_paths == (common_dir.parent, common_dir):
            repository_root = common_dir.parent
    ref = git_query(git, cwd, deadline, "symbolic-ref", "--quiet", "HEAD")
    head = branch = UNKNOWN
    if ref is not None and ref.returncode == 1:
        head = "detached"
    elif ref is not None and ref.returncode == 0 and ref.stdout.startswith(b"refs/heads/"):
        head = "branch"
        branch = visible_value(os.fsdecode(ref.stdout.removeprefix(b"refs/heads/").removesuffix(b"\n")), 256)
    details.update(
        repository_name=visible_value(repository_root.name) if repository_root else UNKNOWN,
        repository_root=str(repository_root) if repository_root else UNKNOWN,
        repository_common_dir=str(common_dir), worktree_kind=kind,
        worktree_name=visible_value(worktree.name), worktree_path=str(worktree),
        current_checkout_branch=branch, current_checkout_head=head, checkout_observed_at=timestamp(),
    )
    return details


def observed_time(value) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.utcoffset() is not None else None
    except (TypeError, ValueError):
        return None


def enrich_sessions(sessions, bindings) -> list[dict[str, str]]:
    deadline = time.monotonic() + CHECKOUT_BUDGET
    git = shutil.which("git") if bindings else None
    checkouts = {}
    results = []
    for session in sessions:
        link = bindings.get(session["session_id"]) if bindings else None
        item = {**session, **dict.fromkeys(CHECKOUT_FIELDS, UNKNOWN), "working_directory": UNKNOWN,
                "link_state": UNKNOWN if bindings is None else "unlinked", "connection_state": UNKNOWN,
                "connection_observed_at": UNKNOWN, "codex_thread_name": UNKNOWN, "thread_name_observed_at": UNKNOWN}
        if link is not None:
            cwd = visible_value(link["cwd"])
            if not cwd.startswith("/"):
                cwd = UNKNOWN
            if cwd not in checkouts:
                checkouts[cwd] = checkout_metadata(cwd, git, deadline)
            health_at = observed_time(link.get("health_at"))
            health = UNKNOWN
            if health_at is not None:
                age = (datetime.now(UTC) - health_at).total_seconds()
                health = visible_value(link.get("health"), 40) if 0 <= age <= HEALTH_MAX_AGE else "stale"
            item.update(checkouts[cwd], working_directory=cwd, link_state="linked", connection_state=health,
                        connection_observed_at=link["health_at"] if health_at else UNKNOWN,
                        codex_thread_name=visible_value(link.get("thread_name"), 256),
                        thread_name_observed_at=link["thread_at"] if observed_time(link.get("thread_at")) else UNKNOWN)
        results.append(item)
    return results
