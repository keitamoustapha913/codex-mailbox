"""Owner-local entry point for the existing Codex Mailbox services."""

import argparse
import asyncio
from contextlib import closing
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import stat
import sys
from tempfile import NamedTemporaryFile
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / ".mailbox_runtime"
LAUNCHER_MARKER = "# managed by the Codex Mailbox installer"
SERVICES = ("ngrok", "mailbox", "codex", "adapter")
LABELS = {"ngrok": "ngrok HTTPS", "mailbox": "Mailbox", "codex": "Codex App Server", "adapter": "Adapter"}
STARTUP_SECONDS = {"ngrok": 15, "mailbox": 12, "codex": 15, "adapter": 10}


class CommandError(ValueError):
    """A CLI diagnostic constructed without external output or inputs."""


def write_atomic(path, value, mode):
    with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(value.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def install_launcher(root=ROOT, target=None):
    target = Path.home() / ".local" / "bin" / "codex-mailbox" if target is None else target
    uv = shutil.which("uv")
    if uv is None:
        raise CommandError("Install uv for your user, then rerun the bootstrap command.")
    target.parent.mkdir(parents=True, exist_ok=True)
    arguments = [uv, "run", "--locked", "--project", str(root), "--directory", str(root),
                 "python", str(root / "mailbox_manager.py")]
    source = f'#!/bin/sh\n{LAUNCHER_MARKER}\nexec {shlex.join(arguments)} "$@"\n'
    if target.is_symlink():
        raise CommandError("The launcher path is a symlink. Move it aside before installing.")
    if target.exists():
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise CommandError("The launcher path is occupied by a file outside your ownership.")
        existing = target.read_text()
        if existing == source and stat.S_IMODE(info.st_mode) == 0o755:
            return target
        if not existing.startswith("#!/bin/sh\n" + LAUNCHER_MARKER + "\n"):
            raise CommandError("An unrelated launcher occupies the install path. Move it aside first.")
    write_atomic(target, source, 0o755)
    return target


def normalized_origin(value):
    try:
        parts = urlsplit(value)
    except (TypeError, ValueError):
        raise CommandError("Supply an HTTPS origin without credentials, a path, or a query.") from None
    if (parts.scheme != "https" or not re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", parts.netloc)
            or parts.path not in ("", "/") or parts.query or parts.fragment or "?" in value or "#" in value):
        raise CommandError("Supply an HTTPS origin without credentials, a path, or a query.")
    return f"https://{parts.netloc.lower()}"


def load_origin(directory):
    path = directory / "ngrok-origin"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, encoding="utf-8") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise CommandError("The pinned ngrok origin file must be private.")
        return normalized_origin(file.read(300).strip())


class Stack:
    def __init__(self, root, directory, registry, checks, output=print):
        self.root = root
        self.directory = directory
        self.registry = registry
        self.checks = checks
        self.output = output

    def ownership(self, name, state):
        if name == "codex" and state in {"ready", "qualification_pending"}:
            return "shared"
        if self.registry.owned(name):
            return "owned"
        if state == "ready":
            return "reused"
        if state == "conflict":
            return "unmanaged"
        return "inactive"

    def pin_origin(self, requested):
        stored = load_origin(self.directory)
        current = self.checks.current_origin()
        if current:
            current = normalized_origin(current)
        candidate = normalized_origin(requested) if requested else None
        origin = stored or candidate or current
        if origin is None:
            raise CommandError("Start your existing ngrok tunnel first, or supply its assigned HTTPS origin with --ngrok-origin.")
        if any(value is not None and value != origin for value in (candidate, current)):
            raise CommandError("The requested, pinned, or active ngrok origin differs. Keep the existing domain and retry.")
        self.checks.expected_origin = origin
        if stored is None:
            write_atomic(self.directory / "ngrok-origin", origin + "\n", 0o600)
        return origin

    def prepare(self, requested=None):
        self.checks.preflight()
        self.pin_origin(requested)
        for name in SERVICES:
            if self.checks.probe(name) == "conflict" and not self.registry.owned(name):
                raise CommandError(f"{LABELS[name]}: incompatible or unverifiable existing process. Check status before retrying.")

    def wait_for(self, name):
        deadline = time.monotonic() + STARTUP_SECONDS[name]
        while True:
            state = self.checks.probe(name)
            if state == "ready" or (name == "codex" and state == "qualification_pending"):
                return
            if name != "codex" and not self.registry.owned(name):
                raise CommandError(f"{LABELS[name]} exited before becoming ready. Check codex-mailbox logs.")
            if time.monotonic() >= deadline:
                raise CommandError(f"{LABELS[name]} did not become ready. Check codex-mailbox status.")
            time.sleep(0.25)

    def start(self, requested=None, *, prepared=False):
        if not prepared:
            self.prepare(requested)
        spawned = []
        try:
            for name in SERVICES:
                state = self.checks.probe(name)
                if state == "ready" or (name == "codex" and state == "qualification_pending"):
                    self.output(f"{LABELS[name]}: {state} ({self.ownership(name, state)})")
                    continue
                if self.registry.owned(name):
                    self.wait_for(name)
                elif state == "conflict":
                    raise CommandError(f"{LABELS[name]} has an incompatible or unverifiable listener.")
                elif name == "codex":
                    self.output(f"{LABELS[name]}: starting shared daemon")
                    self.checks.start_daemon()
                    self.wait_for(name)
                else:
                    self.output(f"{LABELS[name]}: starting")
                    command = self.checks.start_command(name)
                    spawned.append(name)
                    self.registry.spawn(name, command, self.root)
                    self.wait_for(name)
                self.output(f"{LABELS[name]}: ready ({self.ownership(name, 'ready')})")
        except BaseException:
            for name in reversed(spawned):
                try:
                    stopped = not self.registry.owned(name) or self.registry.stop(name)
                except (OSError, ValueError, RuntimeError):
                    stopped = False
                outcome = "stopped after unsuccessful start" if stopped else "still tracked; check status"
                self.output(f"{LABELS[name]}: {outcome}")
            raise
        self.output("Ready. Complete ChatGPT OAuth in your browser when connecting a new plugin.")

    def stop(self, components=None):
        errors = []
        selected = set(SERVICES if components is None else components)
        for name in reversed(SERVICES):
            if name not in selected:
                self.output(f"{LABELS[name]}: left untouched (not selected)")
                continue
            if name != "codex" and self.registry.owned(name):
                if self.registry.stop(name):
                    self.output(f"{LABELS[name]}: stopped (owned)")
                else:
                    errors.append(name)
                    self.output(f"{LABELS[name]}: could not confirm exit; ownership retained")
                continue
            state = self.checks.probe(name)
            tag = self.ownership(name, state)
            if tag in ("shared", "reused", "unmanaged"):
                self.output(f"{LABELS[name]}: left running ({tag})")
            else:
                self.output(f"{LABELS[name]}: no owned service")
        if errors:
            raise CommandError("Some owned services did not stop. Check status before retrying.")

    def restart(self, requested=None):
        self.prepare(requested)
        self.output("Restarting owned services. Accepted Codex turns continue and will be reconciled.")
        self.stop()
        self.start(prepared=True)


def local_tables():
    from mailbox_session_metadata import read_bindings

    counts = {}
    adapter_db = ROOT / ".mailbox_adapter" / "adapter.db"
    mailbox_db = ROOT / ".mailbox_messages" / "messages.db"
    links = read_bindings(adapter_db)
    if mailbox_db.is_file():
        with closing(sqlite3.connect(mailbox_db.as_uri() + "?mode=ro", uri=True, timeout=0.4)) as db:
            for status, count in db.execute("SELECT status, COUNT(*) FROM tasks GROUP BY status"):
                counts[status] = count
    return links, counts


async def refresh_load_status(links):
    from adapter.recovery import pages
    from adapter.rpc_client import RpcClient, RpcError

    async def loaded_ids(socket_path):
        try:
            async with asyncio.timeout(3), RpcClient(socket_path) as client:
                return {identifier async for page in pages(client, "thread/loaded/list", objects=False)
                        for identifier in page if isinstance(identifier, str)}
        except (OSError, RpcError):
            return None

    sockets = {link["socket_path"] for link in links}
    states = dict(zip(sockets, await asyncio.gather(*(loaded_ids(path) for path in sockets))))
    for link in links:
        ids = states[link["socket_path"]]
        link["load"] = ("loaded" if link["thread_id"] in ids else "saved") if ids is not None else "load unknown"


def display_text(value, length=120):
    return "".join(character for character in str(value) if character.isprintable())[:length]


def display_links(links, adapter_ready=None):
    if not links:
        print("No linked sessions.")
    for link in links:
        health = link.get("connection_state", link.get("health", "not yet checked"))
        if adapter_ready is False:
            health = "adapter inactive"
        resume = "saved resume allowed" if link["allow_resume"] else "live-only"
        load = f"  {link['load']}" if "load" in link else ""
        print(f"{display_text(link['name'])} [{display_text(link['session_id'])}]  {display_text(health)}  {resume}{load}")
        print(f"  {display_text(link['cwd'], 220)}  (thread {display_text(link['thread_id'])})")
        if "worktree_kind" in link:
            branch = link["current_checkout_branch"] if link["current_checkout_head"] == "branch" else link["current_checkout_head"]
            print(f"  Codex name {display_text(link['codex_thread_name'])} | "
                  f"repository {display_text(link['repository_name'])} | "
                  f"{display_text(link['worktree_kind'])} worktree {display_text(link['worktree_path'], 220)} | "
                  f"current checkout {display_text(branch)}")


def parser():
    cli = argparse.ArgumentParser(prog="codex-mailbox", description=__doc__)
    commands = cli.add_subparsers(dest="command")
    for name, help_text in {
        "setup": "Install the launcher, check prerequisites, and bring the stack up",
        "start": "Start or reuse the local stack",
        "restart": "Restart owned services while Codex turns keep running",
    }.items():
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--ngrok-origin", help="The existing assigned HTTPS origin if the tunnel is offline and unpinned")
    commands.add_parser("install", help="Install only the launcher, without starting anything")
    stop = commands.add_parser("stop", help="Stop only services started by this CLI")
    stop.add_argument("--component", choices=("ngrok", "mailbox", "adapter"), action="append",
                      help="Stop only this identity-checked owned component; may be repeated")
    commands.add_parser("list", help="Show linked sessions and the adapter's last known health")
    commands.add_parser("status", help="Check service readiness and task counts without changing the stack")
    commands.add_parser("help", help="Show this help")
    logs = commands.add_parser("logs", help="Show sanitized lifecycle events for owned services")
    logs.add_argument("--lines", type=int, default=30, help="Number of recent events (1 to 1,000)")
    link = commands.add_parser("link", help="Choose and link one Codex thread")
    link.add_argument("--thread", dest="thread_id", help="Thread UUID or exact name")
    link.add_argument("--include-saved", action="store_true", help="Also show saved threads in the picker")
    link.add_argument("--allow-resume", action="store_true", help="Authorize opening this saved thread")
    link.add_argument("--name", help="Friendly mailbox session name")
    link.add_argument("--session", dest="session_id", help="Reuse an unlinked mailbox session by ID or exact name")
    link.add_argument("--cwd", type=Path, help="Filter to one working directory")
    link.add_argument("--socket", type=Path, help="Override the shared private Codex socket")
    link.add_argument("--yes", action="store_true", help="Confirm a scripted choice")
    unlink = commands.add_parser("unlink", help="Remove a link and stop new submissions, preserving history")
    unlink.add_argument("--session", dest="session_id", help="Linked mailbox session ID or exact name")
    unlink.add_argument("--yes", action="store_true", help="Confirm a scripted unlink")
    notifications = commands.add_parser("notifications", help="Manage optional report-ready notifications")
    notification_commands = notifications.add_subparsers(dest="notification_command", required=True)
    notification_commands.add_parser("enable", help="Explicitly opt in to report-ready event delivery")
    notification_commands.add_parser("disable", help="Disable event delivery, subscriptions, and queued deliveries")
    notification_status = notification_commands.add_parser(
        "status", help="Show notification setting and bounded delivery counts",
    )
    notification_status.add_argument("--session", help="Count verified active subscriptions covering this linked session ID")
    return cli


def notification_command(args, root=ROOT):
    """Change or inspect notification state using the local-only SQLite store."""
    from notification_store import NotificationStore

    database = root / ".mailbox_messages" / "messages.db"
    store = NotificationStore(database, migrate=args.notification_command != "status")
    if args.notification_command == "enable":
        try:
            state = store.set_enabled(True)
        except ValueError as error:
            if str(error) == "Mailbox database is not initialized.":
                raise CommandError("Start the mailbox once before changing notification settings.") from None
            raise
        print("Report-ready notifications enabled. Existing work was not replayed; Work subscriptions require separate authorization.")
    elif args.notification_command == "disable":
        try:
            state = store.set_enabled(False)
        except ValueError as error:
            if str(error) == "Mailbox database is not initialized.":
                raise CommandError("Start the mailbox once before changing notification settings.") from None
            raise
        print("Report-ready notifications disabled. Subscriptions and queued work were deactivated; subscribe again in Work after re-enabling. An in-flight callback may finish.")
    else:
        state = store.status()
    enabled = bool(state.get("enabled", False))
    counts = state.get("counts", state)
    print(f"Notifications: {'enabled' if enabled else 'disabled'}")
    print("Deliveries: " + ", ".join(
        f"{name} {int(counts.get(name, 0))}"
        for name in ("pending", "retrying", "leased", "delivered", "failed", "expired", "disabled")
    ))
    print(f"Completion intents waiting: {int(state.get('intents_pending', 0))}")
    print(f"Notification bookkeeping errors or capacity drops: {int(state.get('dropped', 0))}")
    if args.notification_command == "status" and args.session:
        if not re.fullmatch(r"[0-9a-f]{32}", args.session):
            raise CommandError("Supply a valid linked session ID.")
        from mailbox_session_metadata import read_bindings

        bindings = read_bindings(root / ".mailbox_adapter" / "adapter.db")
        if bindings is None:
            raise CommandError("The local link registry is unavailable; no session coverage was reported.")
        if args.session not in bindings:
            raise CommandError("That session is not explicitly linked.")
        origin = load_origin(root / ".mailbox_runtime")
        if origin is None:
            print("Eligible subscription coverage: unavailable (the pinned resource is unavailable).")
        else:
            from mailbox_oauth import EVENTS_DATABASE, EVENTS_PATH, event_grant_live_readonly

            oauth_directory = root / ".mailbox_oauth"
            events_database = oauth_directory / EVENTS_DATABASE
            # Keep status usable with legacy deployments and after software rollback.
            oauth_database, resource_path = ((events_database, EVENTS_PATH) if events_database.exists()
                                            else (oauth_directory / "mailbox.db", "/mcp"))
            exact = 0
            authorized_principals = set()
            if enabled:
                for subscription in store.list_subscriptions(include_principal=True):
                    if not subscription.get("active"):
                        continue
                    principal = subscription.get("principal")
                    if event_grant_live_readonly(
                        oauth_database, origin + resource_path, principal, enabled=True,
                    ):
                        authorized_principals.add(principal)
                        if subscription.get("session_filter") == args.session and subscription.get("task_filter") is None:
                            exact += 1
            count = (store.active_subscription_count(
                args.session, authorized_principals=authorized_principals,
            ) if enabled else 0)
            print(f"Eligible active subscriptions covering selected linked session: {int(count)}")
            print(f"Eligible subscriptions restricted to this session without a task filter: {exact}")
    else:
        print(f"Stored active, unexpired subscriptions: {int(state.get('subscriptions_active', 0))}")
    print("ChatGPT authorization for event subscriptions is separate.")


def session_command(args):
    from adapter.journal import Journal, journal_database
    from adapter.service import ServiceControl
    from codex_adapter import default_socket
    from mailbox_session_commands import SessionCommandError, link, unlink
    from mailbox_store import Mailbox, mailbox_database

    message_db = mailbox_database()
    mailbox = Mailbox(message_db)
    journal = Journal(journal_database(ROOT / ".mailbox_adapter"))
    control = ServiceControl(message_db.parent)
    try:
        if args.command == "link":
            args.socket = args.socket or default_socket()
            binding = asyncio.run(link(args, mailbox, journal, control))
            print(f"Linked {display_text(binding['name'])} [{binding['session_id']}].")
        else:
            binding = unlink(args, mailbox, journal, control)
            print(f"Unlinked {binding['unlinked']}. Task and report history preserved.")
    except SessionCommandError as error:
        raise CommandError(str(error)) from None


def run(args):
    if args.command in ("install", "setup"):
        target = install_launcher()
        print("User launcher installed." if shutil.which("codex-mailbox") else f"Launcher installed at {target}. Add ~/.local/bin to PATH.")
        if args.command == "install":
            return
    if args.command in ("link", "unlink"):
        session_command(args)
        return
    if args.command == "notifications":
        notification_command(args)
        return

    from mailbox_processes import ProcessRegistry
    from mailbox_stack_checks import StackCheckError, StackChecks

    changing = args.command in ("setup", "start", "restart")
    registry = ProcessRegistry(RUNTIME, create=changing or (args.command == "stop" and RUNTIME.exists()))
    if args.command == "logs":
        if not 1 <= args.lines <= 1000:
            raise CommandError("--lines must be between 1 and 1,000.")
        entries = registry.logs(args.lines)
        print("\n".join(entries) if entries else "No owned service lifecycle events.")
        return
    checks = StackChecks(ROOT)
    checks.expected_origin = load_origin(RUNTIME) or checks.current_origin()
    stack = Stack(ROOT, RUNTIME, registry, checks)
    if args.command in ("list", "status"):
        adapter_state = checks.probe("adapter")
        bindings, counts = local_tables()
        links = list(bindings.values()) if bindings else []
        if args.command == "status":
            readiness = {}
            for name in SERVICES:
                state = adapter_state if name == "adapter" else checks.probe(name)
                readiness[name] = state
                if name == "codex" and state in {"ready", "qualification_pending"}:
                    from adapter.journal import Link
                    from adapter.runtime import RuntimePolicy
                    from codex_adapter import runtime_status

                    sockets = [Link(**{key: row[key] for key in Link.__dataclass_fields__})
                               for row in links if row["socket_path"] == str(checks.socket_path)]
                    native = asyncio.run(runtime_status(checks.socket_path, RuntimePolicy(ROOT / ".mailbox_adapter"), sockets))
                    version = native.get("version", "unknown")
                    print(f"{LABELS[name]}: {native['state']} (shared, version {version})")
                    if native["state"] == "read_only":
                        for session, observation in native.get("observations", {}).items():
                            print(f"  {session}: read-only native {observation['native_state']}; dispatch held")
                else:
                    print(f"{LABELS[name]}: {state} ({stack.ownership(name, state)})")
            print("OAuth protected endpoint: " + ("challenge and discovery verified" if readiness["mailbox"] == "ready" else "not ready"))
        if args.command == "status":
            running = sum(counts.get(s, 0) for s in ("running", "awaiting_approval", "awaiting_user_input"))
            print(f"Tasks: {counts.get('pending', 0)} pending, {counts.get('queued', 0)} queued, "
                  f"{running} running or awaiting input, {counts.get('recovery_required', 0)} need recovery.")
        else:
            from mailbox_session_metadata import enrich_sessions

            sessions = [{"session_id": link["session_id"]} for link in links]
            for link, metadata in zip(links, enrich_sessions(sessions, bindings)):
                link.update(metadata)
            asyncio.run(refresh_load_status(links))
        if bindings is None:
            print("Linked session metadata is unavailable.")
        else:
            display_links(links, adapter_state == "ready")
        return
    if args.command == "stop" and not RUNTIME.exists():
        stack.stop(args.component)
        return
    try:
        with registry.locked():
            if args.command in ("setup", "start"):
                stack.start(args.ngrok_origin)
                if args.command == "setup":
                    print(f"New ChatGPT connection: select OAuth and CIMD for {checks.expected_origin}/mcp.")
                    print("Approve a new browser reference from the project with uv run --locked server.py approve.")
            elif args.command == "restart":
                stack.restart(args.ngrok_origin)
            else:
                stack.stop(args.component)
    except StackCheckError as error:
        raise CommandError(str(error)) from None


def main():
    cli = parser()
    args = cli.parse_args()
    if args.command in (None, "help"):
        cli.print_help()
        return
    try:
        run(args)
    except (EOFError, KeyboardInterrupt):
        print("Cancelled.", file=sys.stderr)
        raise SystemExit(130) from None
    except CommandError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        print("The operation could not be verified. Check codex-mailbox status or the setup instructions.", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
