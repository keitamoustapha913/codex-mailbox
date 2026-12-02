"""Manage explicitly linked mailbox-to-Codex sessions on the local host."""

import argparse
import asyncio
from dataclasses import asdict
import json
import os
from pathlib import Path
import sqlite3
from uuid import UUID

from adapter.dispatcher import Dispatcher, read_binding
from adapter.journal import Journal, Link, journal_database
from adapter.recovery import pages
from adapter.restore_report import restore
from adapter.rpc_client import RpcClient, RpcError, UnsupportedAppServerVersion, verify_cli_version
from adapter.service import AdapterService, LockBusy, ServiceControl
from mailbox_store import Mailbox, MailboxError, mailbox_database, require_id
from notification_store import NotificationStore

ROOT = Path(__file__).resolve().parent
STATE_DIRECTORY = ROOT / ".mailbox_adapter"
MAILBOX_DIRECTORY = ROOT / ".mailbox_messages"


def default_socket():
    home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex"))
    return home / "app-server-control" / "app-server-control.sock"


def add_socket(parser):
    parser.add_argument("--socket", type=Path, default=default_socket())


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=STATE_DIRECTORY, help="Private adapter state directory")
    parser.add_argument("--mailbox-state-dir", type=Path, default=MAILBOX_DIRECTORY, help="Private mailbox directory")
    commands = parser.add_subparsers(dest="command", required=True)

    discover = commands.add_parser("discover", help="Discover saved threads without registering them")
    add_socket(discover)
    discover.add_argument("--cwd", type=Path)
    link = commands.add_parser("link", help="Bind a registered mailbox session to an exact Codex thread")
    link.add_argument("session_id")
    link.add_argument("thread_id", type=UUID)
    link.add_argument("--cwd", required=True, type=Path)
    link.add_argument("--allow-resume", action="store_true", help="Allow the adapter to open this saved thread")
    add_socket(link)
    commands.add_parser("list", help="List explicit links")
    commands.add_parser("status", help="Show the service, links, and dispatch metadata")
    unlink = commands.add_parser("unlink", help="Remove an idle link")
    unlink.add_argument("session_id")
    commands.add_parser("start", help="Run the adapter locally in the foreground")
    commands.add_parser("stop", help="Stop the adapter without interrupting Codex turns")
    review = commands.add_parser("review", help="Inspect or resolve a dispatch that needs owner review")
    review.add_argument("task_id")
    decisions = review.add_mutually_exclusive_group()
    decisions.add_argument("--retry-uncertain", action="store_true",
                           help="Authorize one retry after reconciliation, acknowledging possible duplicate execution")
    decisions.add_argument("--abandon", action="store_true", help="End tracking without cancelling any Codex turn")
    recovery = commands.add_parser("restore-report", help="Verify and optionally restore an exact saved assistant response")
    recovery.add_argument("task_id")
    recovery.add_argument("--turn", help="Verified Codex turn ID for a queue orphan")
    recovery.add_argument("--user-item", help="Verified Codex user item ID")
    recovery.add_argument("--apply", metavar="EVIDENCE_SHA256", help="Apply exactly the reviewed dry-run evidence")
    recovery.add_argument("--owner-attested", action="store_true",
                          help="Review local history without claiming independent historical authenticity")
    recovery.add_argument("--review-response", action="store_true",
                          help="Show the exact JSON-escaped report on the local controlling terminal in dry run")
    recovery.add_argument("--backup-dir", type=Path, help="New private directory outside the live checkout")
    return parser.parse_args()


async def discover(args):
    await verify_cli_version()
    async with RpcClient(args.socket.absolute()) as client:
        params = {"currentAccountOnly": True}
        if args.cwd:
            params["cwd"] = str(args.cwd.resolve(strict=True))
        loaded = {
            thread
            async for page in pages(client, "thread/loaded/list", objects=False)
            for thread in page
        }
        return [
            {"thread_id": row.get("id"), "name": row.get("name"), "cwd": row.get("cwd"),
             "loaded": row.get("id") in loaded}
            async for page in pages(client, "thread/list", **params)
            for row in page
        ]


async def make_link(args, mailbox, journal, control):
    require_id(args.session_id, "session")
    session = mailbox.registered_session(args.session_id)
    if session is None:
        raise MailboxError("Register the mailbox session before linking it.")
    await verify_cli_version()
    binding = Link(args.session_id, str(args.thread_id), session["name"],
                   str(args.socket.absolute()), str(args.cwd.resolve(strict=True)), args.allow_resume)
    async with RpcClient(binding.socket_path) as client:
        thread = await read_binding(client, binding)
        await client.call("thread/queue/list", {"threadId": binding.thread_id, "limit": 1})
    with control.session_lock(binding.session_id):
        if mailbox.registered_session(binding.session_id) is None:
            raise MailboxError("The mailbox session is no longer registered.")
        journal.link(binding)
        try:
            journal.record_thread_name(binding, thread.get("name"))
        except sqlite3.Error:
            pass
    return asdict(binding)


def review_dispatch(args, mailbox, journal, control):
    require_id(args.task_id, "task")
    record = journal.get(args.task_id)
    if record is None:
        raise MailboxError("No adapter dispatch matches this task.")
    if not args.retry_uncertain and not args.abandon:
        return record
    session_id = record["session_id"]
    with control.session_lock(session_id):
        record = journal.get(args.task_id)
        if record["state"] != "recovery_required":
            raise MailboxError("This dispatch is not awaiting owner review.")
        if args.retry_uncertain:
            if record["turn_id"] or record["queue_id"]:
                raise MailboxError("A verified queue or turn ID exists. The adapter will not submit it again.")
            return journal.update(args.task_id, recovery_state="retry_requested")
        note = "Owner ended tracking of an unresolved Codex dispatch. Execution may have occurred."
        mailbox.adapter_update(session_id, args.task_id, "failed", report=note)
        return journal.update(args.task_id, state="abandoned", recovery_state=None)


async def run(args):
    if args.command == "restore-report":
        return await restore(args)
    if args.command == "discover":
        return await discover(args)
    database = mailbox_database(args.mailbox_state_dir)
    control = ServiceControl(database.parent)
    if args.command == "stop":
        return {"stopped": await control.request_stop()}
    journal = Journal(journal_database(args.state_dir))
    if args.command == "list":
        return [asdict(link) for link in journal.links()]
    if args.command == "status":
        return {"running": control.running(), "links": [asdict(link) for link in journal.links()],
                "link_health": journal.health(), "dispatches": journal.dispatches()}
    mailbox = Mailbox(database)
    if args.command == "link":
        return await make_link(args, mailbox, journal, control)
    if args.command == "unlink":
        require_id(args.session_id, "session")
        with control.session_lock(args.session_id):
            if mailbox.adapter_active(args.session_id) is not None:
                raise MailboxError("The link still has an unfinished task. Complete it or resolve its review first.")
            previous = journal.unfinished(args.session_id)
            if previous is not None:
                saved = mailbox.adapter_task(args.session_id, previous["task_id"])
                if saved and saved["status"] in ("completed", "failed", "interrupted"):
                    journal.update(saved["task_id"], state=saved["status"], recovery_state=None)
            journal.unlink(args.session_id)
            try:
                NotificationStore(database, migrate=False).cancel_session(args.session_id)
            except (OSError, sqlite3.Error, ValueError):
                raise MailboxError(
                    "The link is removed. Retry unlink before re-linking to clear queued notifications."
                ) from None
        return {"unlinked": args.session_id}
    if args.command == "review":
        return review_dispatch(args, mailbox, journal, control)
    await verify_cli_version()
    await AdapterService(Dispatcher(mailbox, journal), control).run()
    return {"stopped": True}


def main():
    try:
        result = asyncio.run(run(parse_args()))
    except LockBusy:
        raise SystemExit("The adapter or this session is busy. Retry the local command.") from None
    except (MailboxError, RpcError, UnsupportedAppServerVersion) as error:
        raise SystemExit(str(error)) from None
    except (OSError, sqlite3.Error, ValueError):
        raise SystemExit("Adapter operation failed. Check private paths, local permissions, and matching Codex versions.") from None
    print(json.dumps(result))


if __name__ == "__main__":
    main()
