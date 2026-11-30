"""Manage local Codex Mailbox sessions and their queued tasks."""

import argparse
import json
from pathlib import Path
import sqlite3
import sys

from mailbox_store import MAX_MESSAGE_BYTES, STATE_DIRECTORY, Mailbox, MailboxError, mailbox_database


def read_report() -> str:
    report = sys.stdin.buffer.read(MAX_MESSAGE_BYTES + 1)
    if len(report) > MAX_MESSAGE_BYTES:
        raise MailboxError(f"Report must be at most {MAX_MESSAGE_BYTES} UTF-8 bytes.")
    try:
        return report.decode("utf-8")
    except UnicodeError:
        raise MailboxError("Report must be valid UTF-8.") from None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=STATE_DIRECTORY)
    commands = parser.add_subparsers(dest="command", required=True)

    register = commands.add_parser("register", help="Register a new session")
    register.add_argument("name")
    pending = commands.add_parser("pending", help="List pending task metadata for a session")
    pending.add_argument("session_id")
    claim = commands.add_parser("claim", help="Claim and receive one pending prompt")
    claim.add_argument("session_id")
    claim.add_argument("--task-id", help="Claim this specific task instead of the oldest pending task")
    status = commands.add_parser("set-status", help="Mark a claimed task as running")
    status.add_argument("session_id")
    status.add_argument("task_id")
    status.add_argument("status")
    report = commands.add_parser("submit-report", help="Finish a running task using a UTF-8 report from standard input")
    report.add_argument("session_id")
    report.add_argument("task_id")
    report.add_argument("--failed", action="store_true", help="Mark the task failed while retaining the report")
    unregister = commands.add_parser("unregister", help="Stop accepting new tasks for a session")
    unregister.add_argument("session_id")

    args = parser.parse_args()
    try:
        mailbox = Mailbox(mailbox_database(args.state_dir))
        match args.command:
            case "register":
                result = mailbox.register(args.name)
            case "pending":
                result = mailbox.pending(args.session_id)
            case "claim":
                result = mailbox.claim(args.session_id, args.task_id)
            case "set-status":
                result = mailbox.set_status(args.session_id, args.task_id, args.status)
            case "submit-report":
                result = mailbox.submit_report(args.session_id, args.task_id, read_report(), failed=args.failed)
            case "unregister":
                result = mailbox.unregister(args.session_id)
    except MailboxError as error:
        raise SystemExit(str(error)) from None
    except (OSError, sqlite3.Error):
        raise SystemExit("The private message database is unavailable.") from None
    print(json.dumps(result))


if __name__ == "__main__":
    main()
