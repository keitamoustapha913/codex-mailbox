"""The mailbox's stable six-tool MCP catalog, implemented on the MCP 2 low-level API."""

import json
import sqlite3
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from starlette.concurrency import run_in_threadpool

from mailbox_store import Mailbox, MailboxError
from mailbox_session_metadata import enrich_sessions, read_bindings


TOOL_SECURITY = {"securitySchemes": [{"type": "oauth2", "scopes": ["mailbox:tools"]}]}
READ_ONLY = types.ToolAnnotations(readOnlyHint=True, openWorldHint=False)
ENQUEUE = types.ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                 idempotentHint=True, openWorldHint=False)


def _tool(name: str, description: str, schema: dict[str, Any], *, enqueue: bool = False,
          output_schema: dict[str, Any] | None = None) -> types.Tool:
    return types.Tool(name=name, description=description, inputSchema=schema,
                      outputSchema=output_schema, annotations=ENQUEUE if enqueue else READ_ONLY,
                      _meta=TOOL_SECURITY)


TOOLS = [
    _tool("ping", "Check whether the local mailbox is online.",
          {"properties": {}, "title": "pingArguments", "type": "object"},
          output_schema={"properties": {"result": {"title": "Result", "type": "string"}},
                         "required": ["result"], "title": "pingOutput", "type": "object"}),
    _tool("echo", "Receive a test message and return it.",
          {"properties": {"message": {"title": "Message", "type": "string"}},
           "required": ["message"], "title": "echoArguments", "type": "object"},
          output_schema={"properties": {"result": {"title": "Result", "type": "string"}},
                         "required": ["result"], "title": "echoOutput", "type": "object"}),
    _tool("list_sessions", "List registered mailbox sessions and metadata from explicit local Codex links.\n\n        Git fields describe the current checkout. Thread name and connection timestamps\n        describe the adapter's last observations. Unknown values are reported as 'unknown'.\n        ",
          {"properties": {}, "title": "list_sessionsArguments", "type": "object"},
          output_schema={"properties": {"result": {"items": {"additionalProperties": {"type": "string"},
                                                                    "type": "object"},
                                              "title": "Result", "type": "array"}},
                         "required": ["result"], "title": "list_sessionsOutput", "type": "object"}),
    _tool("send_prompt", "Store a prompt for a registered local session and return its task ID immediately.\n\n        Without request_id, identical text for the same session returns the existing task ID.\n        With request_id, retries of that ID and text return its task; a new ID may queue identical text.\n        This tool only queues the prompt.\n        ",
          {"properties": {
              "session_id": {"title": "Session Id", "type": "string"},
              "prompt": {"title": "Prompt", "type": "string"},
              "request_id": {"anyOf": [{"type": "string"}, {"type": "null"}],
                             "default": None, "title": "Request Id"},
           }, "required": ["session_id", "prompt"], "title": "send_promptArguments", "type": "object"},
          enqueue=True,
          output_schema={"additionalProperties": {"anyOf": [{"type": "string"}, {"type": "boolean"}]},
                         "title": "send_promptDictOutput", "type": "object"}),
    _tool("get_status", "Read the task status and its UTC timestamps once when asked. Do not poll.",
          {"properties": {"task_id": {"title": "Task Id", "type": "string"}},
           "required": ["task_id"], "title": "get_statusArguments", "type": "object"},
          output_schema={"additionalProperties": {"type": "string"},
                         "title": "get_statusDictOutput", "type": "object"}),
    _tool("get_report", "Read the task report once when asked. Returns ready=false if no report has been submitted.",
          {"properties": {"task_id": {"title": "Task Id", "type": "string"}},
           "required": ["task_id"], "title": "get_reportArguments", "type": "object"},
          output_schema={"additionalProperties": {"anyOf": [{"type": "string"}, {"type": "boolean"},
                                                                {"type": "null"}]},
                         "title": "get_reportDictOutput", "type": "object"}),
]


class ToolFailure(Exception):
    pass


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
        raise ToolFailure(str(error)) from None
    except sqlite3.Error:
        raise ToolFailure("The private message database is temporarily unavailable.") from None


def register_tools(server: Server, mailbox: Mailbox, scope: str, adapter_db: Path | None = None) -> None:
    # Keep `scope` in the signature for compatibility with callers; the stable catalog's
    # security metadata uses the single mailbox tools scope.
    tools = [tool.model_copy(update={"meta": {"securitySchemes": [{"type": "oauth2", "scopes": [scope]}]}})
             for tool in TOOLS]

    def registered_sessions():
        sessions = mailbox.list_sessions()
        bindings = read_bindings(adapter_db) if sessions and adapter_db is not None else {}
        return enrich_sessions(sessions, bindings)

    async def list_tools(_context, _params):
        return types.ListToolsResult(tools=tools)

    async def call_tool(_context, params: types.CallToolRequestParams):
        args = params.arguments or {}
        try:
            if params.name == "ping":
                result: Any = ping()
                wrap = True
            elif params.name == "echo":
                result = echo(args["message"])
                wrap = True
            elif params.name == "list_sessions":
                result = await mailbox_call(registered_sessions)
                wrap = True
            elif params.name == "send_prompt":
                result = await mailbox_call(mailbox.send_prompt, args["session_id"], args["prompt"],
                                            args.get("request_id"))
                wrap = False
            elif params.name == "get_status":
                result = await mailbox_call(mailbox.get_status, args["task_id"])
                wrap = False
            elif params.name == "get_report":
                result = await mailbox_call(mailbox.get_report, args["task_id"])
                wrap = False
            else:
                return types.CallToolResult(content=[types.TextContent(text="Unknown mailbox tool.")], isError=True)
        except ToolFailure as error:
            return types.CallToolResult(content=[types.TextContent(text=str(error))], isError=True)
        except (KeyError, TypeError):
            return types.CallToolResult(content=[types.TextContent(text="Invalid tool arguments.")], isError=True)

        structured = {"result": result} if wrap else result
        if params.name in {"ping", "echo"}:
            content = [types.TextContent(text=result)]
        elif params.name == "list_sessions":
            content = [types.TextContent(text=json.dumps(item, ensure_ascii=False)) for item in result]
        else:
            content = [types.TextContent(text=json.dumps(structured, ensure_ascii=False))]
        return types.CallToolResult(
            content=content,
            structuredContent=structured,
        )

    server.add_request_handler("tools/list", types.PaginatedRequestParams, list_tools)
    server.add_request_handler("tools/call", types.CallToolRequestParams, call_tool)
