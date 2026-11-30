import sqlite3
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from starlette.concurrency import run_in_threadpool

from mailbox_store import Mailbox, MailboxError
from mailbox_session_metadata import enrich_sessions, read_bindings


def ping() -> str:
    """Check whether the local mailbox is online."""
    return "Local Codex Mailbox is online."


def echo(message: str) -> str:
    """Receive a test message and return it."""
    return f"Message received locally: {message}"


async def mailbox_call(operation, *arguments):
    try:
        return await run_in_threadpool(operation, *arguments)
    except MailboxError as error:
        raise ToolError(str(error)) from None
    except sqlite3.Error:
        raise ToolError("The private message database is temporarily unavailable.") from None


def register_tools(server: FastMCP, mailbox: Mailbox, scope: str, adapter_db: Path | None = None) -> None:
    security = {"securitySchemes": [{"type": "oauth2", "scopes": [scope]}]}
    read_only = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
    enqueue = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)
    server.tool(meta=security, annotations=read_only)(ping)
    server.tool(meta=security, annotations=read_only)(echo)

    def registered_sessions():
        sessions = mailbox.list_sessions()
        bindings = read_bindings(adapter_db) if sessions and adapter_db is not None else {}
        return enrich_sessions(sessions, bindings)

    @server.tool(meta=security, annotations=read_only)
    async def list_sessions() -> list[dict[str, str]]:
        """List registered mailbox sessions and metadata from explicit local Codex links.

        Git fields describe the current checkout. Thread name and connection timestamps
        describe the adapter's last observations. Unknown values are reported as 'unknown'.
        """
        return await mailbox_call(registered_sessions)

    @server.tool(meta=security, annotations=enqueue)
    async def send_prompt(
        session_id: str, prompt: str, request_id: str | None = None
    ) -> dict[str, str | bool]:
        """Store a prompt for a registered local session and return its task ID immediately.

        Without request_id, identical text for the same session returns the existing task ID.
        With request_id, retries of that ID and text return its task; a new ID may queue identical text.
        This tool only queues the prompt.
        """
        return await mailbox_call(mailbox.send_prompt, session_id, prompt, request_id)

    @server.tool(meta=security, annotations=read_only)
    async def get_status(task_id: str) -> dict[str, str]:
        """Read the task status and its UTC timestamps once when asked. Do not poll."""
        return await mailbox_call(mailbox.get_status, task_id)

    @server.tool(meta=security, annotations=read_only)
    async def get_report(task_id: str) -> dict[str, str | bool | None]:
        """Read the task report once when asked. Returns ready=false if no report has been submitted."""
        return await mailbox_call(mailbox.get_report, task_id)
