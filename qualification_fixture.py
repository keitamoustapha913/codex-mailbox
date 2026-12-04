"""Fixed test program executed only inside the qualification sandbox."""

import asyncio
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import time
from uuid import uuid4

sys.path.insert(0, "/probe/dependencies")
from websockets.asyncio.client import unix_connect  # noqa: E402


def verify_isolation(host_namespaces):
    for name in ("mnt", "pid", "net", "user", "ipc"):
        if os.readlink(f"/proc/self/ns/{name}") == host_namespaces[name]:
            raise RuntimeError("shared namespace")
    for path in ("/home", "/root", "/run/user", "/etc", "/var", "/sys", "/host"):
        if Path(path).exists():
            raise RuntimeError("unexpected host mount")
    status = Path("/proc/self/status").read_text().splitlines()
    if "CapEff:\t0000000000000000" not in status or "NoNewPrivs:\t1" not in status:
        raise RuntimeError("unsafe process limits")
    devices = [line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]]
    if devices != ["lo"] or len(Path("/proc/net/route").read_text().splitlines()) != 1:
        raise RuntimeError("unexpected network")
    ipv6 = Path("/proc/net/ipv6_route")
    if ipv6.exists() and any(line.split()[-1] != "lo" for line in ipv6.read_text().splitlines() if line.strip()):
        raise RuntimeError("unexpected IPv6 network")
    allowed = {"HOME", "CODEX_HOME", "PATH", "TMPDIR", "LC_CTYPE", "PWD"}
    if set(os.environ) - allowed or os.environ.get("HOME") != "/work/home" or os.environ.get("PWD") != "/work":
        raise RuntimeError("unexpected environment")


class Client:
    def __init__(self, socket):
        self.socket = socket
        self.sequence = 0

    async def call(self, method, params):
        self.sequence += 1
        await self.socket.send(json.dumps(dict(id=self.sequence, method=method, params=params)))
        async def receive():
            while True:
                result = json.loads(await self.socket.recv())
                if result.get("id") == self.sequence:
                    return result

        return await asyncio.wait_for(receive(), 4)

    async def initialize(self, expected):
        response = await self.call("initialize", {
            "clientInfo": {"name": "mailbox-isolated-fixture", "version": "1"},
            "capabilities": {"experimentalApi": True},
        })
        user_agent = response["result"]["userAgent"]
        if not re.search(r"(?<![\d.])" + re.escape(expected) + r"(?![\d.])", user_agent):
            raise RuntimeError("unexpected version")
        await self.socket.send(json.dumps({"method": "initialized", "params": {}}))

    async def result(self, method, params):
        return (await self.call(method, params))["result"]


def schema_digest():
    subprocess.run(["/probe/codex", "app-server", "generate-json-schema", "--experimental", "--out", "/work/schema"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
    directory = Path("/work/schema")
    names = ("InitializeResponse", "ThreadQueueAddParams", "ThreadQueueAddResponse",
             "ThreadQueueListResponse", "ThreadTurnsListResponse", "ThreadItemsListResponse")
    result = {}
    for name in names:
        path = directory / ("v1" if name == "InitializeResponse" else "v2") / (name + ".json")
        if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
            raise RuntimeError("schema unavailable")
        result[name] = sha256(path.read_bytes()).hexdigest()
    return result


async def correlate(client, thread, client_id, known_queue):
    queue = await client.result("thread/queue/list", {"threadId": thread, "limit": 16})
    items = await client.call("thread/items/list", {"threadId": thread, "limit": 32})
    turns = await client.call("thread/turns/list", {"threadId": thread, "limit": 16})
    matches = [row for row in queue["data"] if row.get("clientUserMessageId") == client_id]
    users = [row for row in items.get("result", {}).get("data", [])
             if row.get("item", {}).get("clientId") == client_id]
    if (len(matches) > 1 or len(users) > 1
            or (matches and known_queue is not None and matches[0]["id"] != known_queue)):
        raise RuntimeError("ambiguous original assignment")
    states = {"inProgress", "completed", "interrupted", "failed"}
    return ("queue" if matches else "user_item" if users else "not_observed",
            "result" in items,
            sorted({row["status"] for row in turns.get("result", {}).get("data", [])
                    if row.get("status") in states}))


async def exercises(expected):
    sock = "/work/fixture.sock"
    daemon = subprocess.Popen(["/probe/codex", "app-server", "--listen", "unix://" + sock],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        until = time.monotonic() + 8
        while not Path(sock).is_socket():
            if daemon.poll() is not None or time.monotonic() >= until:
                raise RuntimeError("fixture startup failed")
            await asyncio.sleep(.05)
        client_id = uuid4().hex
        params = {"threadId": str(uuid4()), "clientUserMessageId": client_id,
                  "input": [{"type": "text", "text": "Offline synthetic fixture", "text_elements": []}]}
        async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as ws:
            client = Client(ws)
            await client.initialize(expected)
            rejected = await client.call("thread/queue/add", params)
            if type(rejected.get("error", {}).get("code")) is not int:
                raise RuntimeError("unknown-thread submission not rejected")
            # This provider cannot reach any production service. Loopback is
            # isolated, with no responder or real credentials in this job.
            started = await client.result("thread/start", {
                "cwd": "/work", "model": "offline-fixture", "modelProvider": "fixture",
                "approvalPolicy": "never", "sandbox": "read-only",
                "historyMode": "paginated",
            })
            thread = started["thread"]["id"]
            read = await client.result("thread/read", {"threadId": thread})
            if read["thread"]["id"] != thread:
                raise RuntimeError("wrong fixture thread")
            params["threadId"] = thread
            ack = (await client.result("thread/queue/add", params))["queuedSubmission"]
            if not isinstance(ack.get("id"), str) or ack.get("clientUserMessageId") != client_id:
                raise RuntimeError("incorrect queue acknowledgement")
        # Observe this acknowledged input through a fresh connection, then
        # deliberately discard the response for a separate, one-write input.
        async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as ws:
            client = Client(ws)
            await client.initialize(expected)
            correlated, history, states = await correlate(client, thread, client_id, ack["id"])
            lost_id = uuid4().hex
            await ws.send(json.dumps(dict(id=98, method="thread/queue/add",
                                         params={**params, "clientUserMessageId": lost_id})))
        async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as ws:
            client = Client(ws)
            await client.initialize(expected)
            lost, _, _ = await correlate(client, thread, lost_id, None)
        return {"handshake": True, "unknown_thread_rejected": True, "bound_thread_read": True,
                "actual_queue_ack": True, "reconnect_correlation": correlated, "history_read": history,
                "observed_turn_states": states, "discarded_ack_correlation": lost}
    finally:
        if daemon.poll() is None:
            daemon.terminate()
            try:
                daemon.wait(timeout=2)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=2)


def main():
    verify_isolation(json.loads(sys.argv[2]))
    digest = sha256()
    remaining = 512 * 1024 * 1024
    with open("/probe/codex", "rb") as binary:
        while chunk := binary.read(1024 * 1024):
            remaining -= len(chunk)
            if remaining < 0:
                raise RuntimeError("executable copy exceeded budget")
            digest.update(chunk)
    if digest.hexdigest() != sys.argv[3]:
        raise RuntimeError("sandbox executable differs from approved bytes")
    # Bubblewrap has already copied the sealed image. Limit each file the
    # fixture or candidate can now write; the unit also caps total memory.
    _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, hard))
    home = Path("/work/home")
    home.mkdir(mode=0o700)
    (home / "config.toml").write_text(
        '[model_providers.fixture]\nname="Offline fixture"\nbase_url="http://127.0.0.1:1/v1"\n'
        'wire_api="responses"\nrequest_max_retries=0\nstream_max_retries=0\n'
    )
    schema = schema_digest()
    tests = asyncio.run(asyncio.wait_for(exercises(sys.argv[1]), timeout=25))
    print(json.dumps({"schema": schema, "native": tests, "sandbox_verified": True}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never pass candidate errors, history, paths, output or prompt data through.
        sys.exit(1)
