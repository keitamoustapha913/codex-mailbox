import logging
import os
import secrets
from pathlib import Path

import uvicorn
from mcp.server.fastmcp import FastMCP

from mailbox_tools import echo, ping

BASE_DIR = Path(__file__).resolve().parent
SECRET_FILE = BASE_DIR / ".mailbox_secret"

if not SECRET_FILE.exists():
    fd = os.open(
        SECRET_FILE,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    with os.fdopen(fd, "w") as file:
        file.write(secrets.token_hex(32))

secret = SECRET_FILE.read_text().strip()


class MailboxLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return super().format(record).replace(secret, "[REDACTED]")


mcp = FastMCP(
    "Codex Mailbox",
    host="127.0.0.1",
    port=30333,
    streamable_http_path=f"/s/{secret}/mcp",
    stateless_http=True,
    json_response=True,
)


mcp.tool()(ping)
mcp.tool()(echo)


if __name__ == "__main__":
    handler = logging.StreamHandler()
    handler.setFormatter(MailboxLogFormatter("%(levelname)s: %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    print("Codex Mailbox starting...", flush=True)
    uvicorn.run(
        mcp.streamable_http_app(),
        host=mcp.settings.host,
        port=mcp.settings.port,
        access_log=False,
        log_config=None,
        log_level="info",
    )
