"""Unauthenticated loopback ping/echo server retained for legacy local tests."""

import logging
import os
import secrets
from pathlib import Path

import uvicorn
from mcp import types
from mcp.server.lowlevel import Server

from mailbox_tools import echo, ping

BASE_DIR = Path(__file__).resolve().parent
SECRET_FILE = BASE_DIR / ".mailbox_secret"

if not SECRET_FILE.exists():
    fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as file:
        file.write(secrets.token_hex(32))

secret = SECRET_FILE.read_text().strip()
mcp = Server("Codex Mailbox", version="0.1.0")


async def list_tools(_context, _params):
    security_free = [
        types.Tool(name="ping", description="Check whether the local mailbox is online.",
                   inputSchema={"properties": {}, "title": "pingArguments", "type": "object"},
                   annotations=types.ToolAnnotations(readOnlyHint=True, openWorldHint=False)),
        types.Tool(name="echo", description="Receive a test message and return it.",
                   inputSchema={"properties": {"message": {"title": "Message", "type": "string"}},
                                "required": ["message"], "title": "echoArguments", "type": "object"},
                   annotations=types.ToolAnnotations(readOnlyHint=True, openWorldHint=False)),
    ]
    return types.ListToolsResult(tools=security_free)


async def call_tool(_context, params: types.CallToolRequestParams):
    if params.name == "ping" and not (params.arguments or {}):
        result = ping()
    elif params.name == "echo" and set(params.arguments or {}) == {"message"}:
        result = echo(params.arguments["message"])
    else:
        return types.CallToolResult(content=[types.TextContent(text="Invalid mailbox tool request.")], isError=True)
    return types.CallToolResult(content=[types.TextContent(text=result)],
                                structuredContent={"result": result})


mcp.add_request_handler("tools/list", types.PaginatedRequestParams, list_tools)
mcp.add_request_handler("tools/call", types.CallToolRequestParams, call_tool)


class MailboxLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return super().format(record).replace(secret, "[REDACTED]")


if __name__ == "__main__":
    handler = logging.StreamHandler()
    handler.setFormatter(MailboxLogFormatter("%(levelname)s: %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    print("Codex Mailbox starting...", flush=True)
    uvicorn.run(
        mcp.streamable_http_app(streamable_http_path=f"/s/{secret}/mcp", host="127.0.0.1",
                                stateless_http=True, json_response=True),
        host="127.0.0.1", port=30333, access_log=False, log_config=None, log_level="info",
    )
