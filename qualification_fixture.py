"""Fixed test program executed only inside the qualification sandbox."""

import asyncio
from contextlib import asynccontextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import resource
import signal
import socket
import struct
import subprocess
import sys
import time
from uuid import uuid4

if __name__ == "__main__":
    sys.path[:0] = ["/probe", "/probe/dependencies"]
from qualification_responder import FINAL_TEXT, PARTIAL, TOOL_NAME, OfflineResponder  # noqa: E402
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


    async def answer_fixture_tool(self, thread):
        async def receive():
            while True:
                message = json.loads(await self.socket.recv())
                if "id" not in message or "method" not in message:
                    continue
                params = message.get("params", {})
                if (message["method"] != "item/tool/call" or params.get("threadId") != thread
                        or params.get("tool") != TOOL_NAME or params.get("arguments") != {}):
                    raise RuntimeError("unexpected native tool request")
                await self.socket.send(json.dumps({
                    "id": message["id"], "result": {"success": True, "contentItems": [
                        {"type": "inputText", "text": FINAL_TEXT},
                    ]},
                }))
                return params["turnId"]

        return await asyncio.wait_for(receive(), 4)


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


async def pages(client, method, thread):
    """Cover the complete fixture thread with small, bounded cursor pages."""
    cursor = None
    seen = set()
    rows = []
    for _ in range(24):
        params = {"threadId": thread, "limit": 1}
        if cursor is not None:
            params["cursor"] = cursor
        page = await client.result(method, params)
        data = page["data"]
        if not isinstance(data, list) or len(data) > 1:
            raise RuntimeError("invalid native history page")
        rows.extend(data)
        cursor = page.get("nextCursor")
        if cursor is None:
            return rows
        if not data or not isinstance(cursor, str) or not cursor or len(cursor) > 4096 or cursor in seen:
            raise RuntimeError("invalid native history cursor")
        seen.add(cursor)
    raise RuntimeError("fixture history budget exhausted")


def completed_assignments(items, turns, client_ids, anchor):
    """Return exact client IDs with a unique, completed turn and typed final."""
    statuses = {}
    item_ids = set()
    for turn in turns:
        if not turn["id"] or turn["id"] in statuses:
            raise RuntimeError("duplicate or empty native turn identity")
        statuses[turn["id"]] = turn["status"]
    assignments = {}
    for row in items:
        item = row["item"]
        if not item["id"] or item["id"] in item_ids or row["turnId"] not in statuses:
            raise RuntimeError("duplicate, empty, or unbound native item identity")
        item_ids.add(item["id"])

    for client_id in client_ids:
        users = [row for row in items if row["item"].get("clientId") == client_id]
        if len(users) != 1 or users[0]["item"]["type"] != "userMessage":
            continue
        turn_id = users[0]["turnId"]
        if turn_id == anchor or statuses[turn_id] != "completed":
            continue
        finals = [row["item"] for row in items if row["turnId"] == turn_id
                  and row["item"]["type"] == "agentMessage"
                  and row["item"].get("phase") == "final_answer"]
        if len(finals) == 1 and finals[0].get("text") == FINAL_TEXT:
            assignments[client_id] = turn_id
    if len(set(assignments.values())) != len(assignments):
        raise RuntimeError("multiple inputs assigned to the same fixture turn")
    return assignments


@asynccontextmanager
async def fixture_daemon(sock):
    daemon = subprocess.Popen(["/probe/codex", "app-server", "--listen", "unix://" + sock],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        until = time.monotonic() + 8
        while not Path(sock).is_socket():
            if daemon.poll() is not None or time.monotonic() >= until:
                raise RuntimeError("fixture startup failed")
            await asyncio.sleep(.05)
        yield daemon
    finally:
        if daemon.poll() is None:
            daemon.terminate()
            try:
                daemon.wait(timeout=2)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=2)
        path = Path(sock)
        if path.is_socket():
            path.unlink()


async def exercises(expected, responder):
    sock = "/work/fixture.sock"
    async with fixture_daemon(sock):
        client_id = uuid4().hex
        params = {"threadId": str(uuid4()), "clientUserMessageId": client_id,
                  "input": [{"type": "text", "text": "Offline synthetic fixture", "text_elements": []}]}
        async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as ws:
            client = Client(ws)
            await client.initialize(expected)
            rejected = await client.call("thread/queue/add", params)
            if type(rejected.get("error", {}).get("code")) is not int:
                raise RuntimeError("unknown-thread submission not rejected")
            started = await client.result("thread/start", {
                "cwd": "/work", "model": "offline-fixture", "modelProvider": "fixture",
                "approvalPolicy": "never", "sandbox": "read-only",
                "historyMode": "paginated",
                "dynamicTools": [{"type": "function", "name": TOOL_NAME,
                                  "description": "Return fixed synthetic fixture text.",
                                  "inputSchema": {"type": "object", "properties": {},
                                                  "additionalProperties": False}}],
            })
            thread = started["thread"]["id"]
            read = await client.result("thread/read", {"threadId": thread})
            if read["thread"]["id"] != thread:
                raise RuntimeError("wrong fixture thread")
            anchor = await client.result("turn/start", {"threadId": thread, "input": params["input"]})
            barrier = await asyncio.wait_for(responder.requests.get(), 4)
            params["threadId"] = thread
            ack = (await client.result("thread/queue/add", params))["queuedSubmission"]
            if not isinstance(ack.get("id"), str) or ack.get("clientUserMessageId") != client_id:
                raise RuntimeError("incorrect queue acknowledgement")
        # Observe this acknowledged input through a fresh connection, then
        # deliberately discard the response for a separate, one-write input.
        async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as ws:
            client = Client(ws)
            await client.initialize(expected)
            correlated, history, _ = await correlate(client, thread, client_id, ack["id"])
            lost_id = uuid4().hex
            await ws.send(json.dumps(dict(id=98, method="thread/queue/add",
                                         params={**params, "clientUserMessageId": lost_id})))
            async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as observer:
                witness = Client(observer)
                await witness.initialize(expected)
                for _ in range(25):
                    lost, _, _ = await correlate(witness, thread, lost_id, None)
                    if lost == "queue":
                        break
                    await asyncio.sleep(.04)
        barrier.set_result(False)
        async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as ws:
            client = Client(ws)
            await client.initialize(expected)
            resumed = await client.result("thread/resume", {"threadId": thread, "excludeTurns": True})
            if resumed["thread"]["id"] != thread:
                raise RuntimeError("wrong resumed fixture thread")
            delivery = await asyncio.wait_for(responder.requests.get(), 4)
            delivery.set_result(True)
            tool_turn = await client.answer_fixture_tool(thread)
            for _ in range(2):
                delivery = await asyncio.wait_for(responder.requests.get(), 4)
                delivery.set_result(False)
            for _ in range(45):
                assigned, history, states = await correlate(client, thread, client_id, ack["id"])
                recovered, _, _ = await correlate(client, thread, lost_id, None)
                if assigned == recovered == "user_item" and states == ["completed"]:
                    break
                await asyncio.sleep(.04)
            turns = await pages(client, "thread/turns/list", thread)
            items = await pages(client, "thread/items/list", thread)
            exact = completed_assignments(items, turns, (client_id, lost_id), anchor["turn"]["id"])
            tool_is_separate = tool_turn in exact.values() and any(
                row["turnId"] == tool_turn and row["item"]["type"] == "dynamicToolCall"
                and row["item"].get("tool") == TOOL_NAME and row["item"].get("success") is True
                and {"type": "inputText", "text": FINAL_TEXT} in (row["item"].get("contentItems") or [])
                for row in items
            )
            interrupt = await client.result("turn/start", {"threadId": thread, "input": params["input"]})
            interrupt_id = interrupt["turn"]["id"]
            held = await asyncio.wait_for(responder.requests.get(), 4)
            try:
                await client.result("turn/interrupt", {"threadId": thread, "turnId": interrupt_id})
                for _ in range(45):
                    page = await client.result("thread/turns/list", {"threadId": thread, "limit": 16})
                    interrupted = any(row["id"] == interrupt_id and row["status"] == "interrupted"
                                      for row in page["data"])
                    if interrupted:
                        break
                    await asyncio.sleep(.04)
            finally:
                if not held.done():
                    held.set_result(False)
            # Measure rather than assume native request-ID idempotency.
            # The barrier holds an unrelated turn while the late duplicate
            # is tested, then daemon teardown discards any queued fixture input.
            await client.result("turn/start", {"threadId": thread, "input": params["input"]})
            await asyncio.wait_for(responder.requests.get(), 4)
            duplicate = await client.call("thread/queue/add", params)
            duplicate_ack = duplicate.get("result", {}).get("queuedSubmission", {})
            duplicate_id = duplicate_ack.get("id")
            duplicate_queued = (duplicate_ack.get("clientUserMessageId") == client_id
                                and isinstance(duplicate_id, str) and duplicate_id != ack["id"])
            if duplicate_queued:
                queue = await client.result("thread/queue/list", {"threadId": thread, "limit": 16})
                duplicate_queued = any(entry.get("clientUserMessageId") == client_id
                                       and entry.get("id") == duplicate_id
                                       for entry in queue["data"])
        observed = ["completed"] if exact else []
        if interrupted:
            observed.append("interrupted")
        return {
            "handshake": True, "unknown_thread_rejected": True, "bound_thread_read": True,
            "actual_queue_ack": True,
            "reconnect_correlation": "user_item" if client_id in exact else correlated,
            "discarded_ack_correlation": "user_item" if lost == "queue" and lost_id in exact else lost,
            "history_read": history, "observed_turn_states": observed,
        }, {
            "acknowledged_input_pending_on_reconnect": correlated == "queue",
            "unread_ack_observed_by_independent_client": lost == "queue",
            "acknowledged_input_exact_terminal_final": client_id in exact,
            "unread_ack_exact_terminal_final": lost_id in exact,
            "both_original_inputs_once_in_distinct_turns": len(exact) == 2,
            "paginated_turn_and_item_history": len(turns) > 1 and len(items) > 1,
            "unrelated_anchor_excluded": anchor["turn"]["id"] not in exact.values(),
            "interrupt_observed_before_releasing_provider": interrupted,
            "typed_final_distinct_from_identical_tool_output": tool_is_separate,
            "late_duplicate_newly_queued": duplicate_queued,
            "late_duplicate_rpc_rejected": type(duplicate.get("error", {}).get("code")) is int,
            "saved_thread_resume_bound": True,
        }


def peer_pid(websocket):
    connection = websocket.transport.get_extra_info("socket")
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]


async def pause_daemon(daemon):
    daemon.send_signal(signal.SIGSTOP)
    for _ in range(100):
        pid, status = os.waitpid(daemon.pid, os.WUNTRACED | os.WNOHANG)
        if pid:
            if os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP:
                return
            daemon.returncode = os.waitstatus_to_exitcode(status)
            break
        await asyncio.sleep(.01)
    raise RuntimeError("no kernel evidence of stopped fixture daemon")


async def turn_status(client, thread, turn):
    for _ in range(50):
        page = await client.result("thread/turns/list", {"threadId": thread, "limit": 16})
        for row in page["data"]:
            if row["id"] == turn and row["status"] in {"completed", "interrupted", "failed"}:
                return row["status"]
        await asyncio.sleep(.025)
    raise RuntimeError("no terminal fixture status")


async def expect_delta(websocket, thread, turn):
    async def receive():
        while True:
            message = json.loads(await websocket.recv())
            if message.get("method") != "item/agentMessage/delta":
                continue
            params = message.get("params", {})
            if (params.get("threadId"), params.get("turnId"), params.get("delta")) == (thread, turn, FINAL_TEXT):
                return

    await asyncio.wait_for(receive(), 4)


async def cursor_sample(client, method, thread):
    params = {"threadId": thread, "limit": 1}
    page = await client.result(method, params)
    cursor = page.get("nextCursor")
    if not isinstance(cursor, str) or not cursor or len(cursor) > 4096:
        raise RuntimeError("no bounded fixture continuation cursor")
    next_page = await client.result(method, {**params, "cursor": cursor})
    if len(next_page["data"]) != 1:
        raise RuntimeError("invalid fixture continuation response")
    return cursor, next_page["data"][0]


def history_identity(method, row):
    if method == "thread/items/list":
        return row["turnId"], row["item"]["id"]
    return row["id"],


async def cursor_after_restart(client, method, thread, sample):
    cursor, original = sample
    resumed = await client.call(method, {"threadId": thread, "limit": 1, "cursor": cursor})
    if type(resumed.get("error", {}).get("code")) is int:
        return "rejected"
    rows = resumed["result"]["data"]
    if len(rows) == 1 and history_identity(method, rows[0]) == history_identity(method, original):
        return "same_identity"
    return "different_or_missing"


async def experiment_with_failure(expected, responder):
    """Bracket daemon death with RPC observations, without claiming fsync timing."""
    sock = "/work/restart.sock"
    params = {"input": [{"type": "text", "text": "Offline failure fixture", "text_elements": []}]}
    assigned, pending, stopped, unsent = (uuid4().hex for _ in range(4))

    async with fixture_daemon(sock) as daemon:
        async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as ws:
            client = Client(ws)
            await client.initialize(expected)
            old_peer = peer_pid(ws)
            if old_peer != daemon.pid:
                raise RuntimeError("unexpected fixture peer")
            started = await client.result("thread/start", {
                "cwd": "/work", "model": "offline-fixture", "modelProvider": "fixture",
                "approvalPolicy": "never", "sandbox": "read-only", "historyMode": "paginated",
            })
            thread = started["thread"]["id"]
            params["threadId"] = thread
            # This connection is closed before a queue command is ever sent.
            # Its independently chosen ID is the known non-submission control.
            async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as idle:
                await Client(idle).initialize(expected)

            done = (await client.result("turn/start", params))["turn"]["id"]
            (await asyncio.wait_for(responder.requests.get(), 4)).set_result(False)
            if await turn_status(client, thread, done) != "completed":
                raise RuntimeError("fixture baseline did not complete")
            partial = (await client.result("turn/start", params))["turn"]["id"]
            (await asyncio.wait_for(responder.requests.get(), 4)).set_result(PARTIAL)
            eof_status = await turn_status(client, thread, partial)
            saved_before = await pages(client, "thread/items/list", thread)
            complete_final = [row["item"]["id"] for row in saved_before if row["turnId"] == done
                              and row["item"].get("phase") == "final_answer"
                              and row["item"].get("text") == FINAL_TEXT]
            partial_final = any(row["turnId"] == partial and row["item"].get("phase") == "final_answer"
                                for row in saved_before)

            # Hold the queued input after App Server has assigned a real turn and
            # reached the provider, before a response can complete its history.
            await client.result("thread/queue/add", {**params, "clientUserMessageId": assigned})
            held = await asyncio.wait_for(responder.requests.get(), 4)
            before = await pages(client, "thread/items/list", thread)
            bound, = [(row["turnId"], row["item"]["id"]) for row in before
                      if row["item"]["type"] == "userMessage" and row["item"].get("clientId") == assigned]
            finish_stream = asyncio.Event()
            held.set_result(finish_stream)
            await expect_delta(ws, thread, bound[0])
            methods = ("thread/items/list", "thread/turns/list")
            cursors = [await cursor_sample(client, method, thread) for method in methods]
            async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as submitter:
                await Client(submitter).initialize(expected)
                await submitter.send(json.dumps(dict(id=80, method="thread/queue/add",
                                        params={**params, "clientUserMessageId": pending})))
                for _ in range(25):
                    queue = await client.result("thread/queue/list", {"threadId": thread, "limit": 16})
                    entries = [entry["id"] for entry in queue["data"]
                               if entry.get("clientUserMessageId") == pending]
                    if entries:
                        break
                    await asyncio.sleep(.025)
                pending_queue, = entries

                # Confirm that the kernel stopped the daemon before transmitting
                # a separate request. A socket write here is not an RPC ACK.
                await pause_daemon(daemon)
                await submitter.send(json.dumps(dict(id=81, method="thread/queue/add",
                                        params={**params, "clientUserMessageId": stopped})))
                daemon.kill()
                if daemon.wait(timeout=2) != -signal.SIGKILL:
                    raise RuntimeError("fixture process did not die from SIGKILL")
                await asyncio.wait_for(submitter.wait_closed(), 2)
                finish_stream.set()

    async with fixture_daemon(sock) as daemon:
        async with unix_connect(sock, proxy=None, max_size=1024 * 1024, close_timeout=.25) as ws:
            client = Client(ws)
            await client.initialize(expected)
            new_peer = peer_pid(ws)
            if new_peer != daemon.pid or old_peer == new_peer:
                raise RuntimeError("fixture peer was not replaced")
            resumed = await client.result("thread/resume", {"threadId": thread, "excludeTurns": True})
            if resumed["thread"]["id"] != thread:
                raise RuntimeError("wrong fixture thread after daemon death")
            items = await pages(client, "thread/items/list", thread)
            turns = await pages(client, "thread/turns/list", thread)
            cursor_outcomes = [await cursor_after_restart(client, method, thread, sample)
                               for method, sample in zip(methods, cursors)]
            queue = await client.result("thread/queue/list", {"threadId": thread, "limit": 16})
            statuses = {row["id"]: row["status"] for row in turns}
            by_id = {}
            for row in items:
                item = row["item"]
                if item["type"] == "userMessage" and item.get("clientId"):
                    by_id.setdefault(item["clientId"], []).append((row["turnId"], item["id"]))
            waiting = {}
            for row in queue["data"]:
                waiting.setdefault(row["clientUserMessageId"], []).append(row["id"])
            original = by_id.get(assigned, [])
            witnessed = waiting.get(pending, [])
            pending_items = by_id.get(pending, [])
            if (len(original) > 1 or len(witnessed) > 1 or len(pending_items) > 1
                    or (witnessed and witnessed != [pending_queue]) or (witnessed and pending_items)):
                raise RuntimeError("conflicting recovered fixture identities")
            finals_after = [row["item"]["id"] for row in items if row["turnId"] == done
                            and row["item"].get("phase") == "final_answer"
                            and row["item"].get("text") == FINAL_TEXT]
            crashed_final = any(row["turnId"] == bound[0] and row["item"]["type"] == "agentMessage"
                                and row["item"].get("phase") == "final_answer" for row in items)
            terminal_bound = statuses.get(bound[0], "not_observed")
            if terminal_bound not in {"not_observed", "completed", "interrupted", "failed", "inProgress"}:
                raise RuntimeError("unknown fixture turn state")
            return {
                "partial_stream_terminal": eof_status,
                "partial_stream_final_visible": partial_final,
                "post_kill_completed_final_exact": len(complete_final) == 1 and complete_final == finals_after
                and statuses.get(done) == "completed",
                "post_kill_assigned_user_exact": original == [bound],
                "post_kill_assigned_final_visible": crashed_final,
                "native_delta_received_before_kill": True,
                "post_kill_assigned_turn_state": terminal_bound,
                "post_kill_unread_ack": "queue" if witnessed else "user_item" if pending_items else "not_observed",
                "post_kill_stopped_write_absent": stopped not in by_id and stopped not in waiting,
                "never_sent_control_absent": unsent not in by_id and unsent not in waiting,
                "peer_replaced_after_sigkill": True,
                "pre_kill_item_cursor": cursor_outcomes[0],
                "pre_kill_turn_cursor": cursor_outcomes[1],
            }


async def run_model_fixture(version, home):
    responder = OfflineResponder()
    async with await asyncio.start_server(responder.accept, "127.0.0.1", 0, limit=8192) as server:
        port = server.sockets[0].getsockname()[1]
        (home / "config.toml").write_text(
            '[model_providers.fixture]\nname="Offline fixture"\n'
            f'base_url="http://127.0.0.1:{port}/v1"\n'
            'wire_api="responses"\nsupports_websockets=false\nrequest_max_retries=0\nstream_max_retries=0\n'
        )
        native, checks = await exercises(version, responder)
        failure = await experiment_with_failure(version, responder)
        if failure["partial_stream_terminal"] == "failed":
            native["observed_turn_states"].append("failed")
        checks.update(failure)
        return native, checks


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
    schema = schema_digest()
    tests, checks = asyncio.run(asyncio.wait_for(run_model_fixture(sys.argv[1], home), timeout=25))
    print(json.dumps({"schema": schema, "native": tests, "checks": checks, "sandbox_verified": True}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never pass candidate errors, history, paths, output or prompt data through.
        sys.exit(1)
