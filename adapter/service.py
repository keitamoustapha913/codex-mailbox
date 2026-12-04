"""Local adapter service lifecycle and process coordination."""

import asyncio
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import signal
import sqlite3
import stat

from .dispatcher import Attachment, probe_runtime_binding, read_binding
from .rpc_client import RpcClient, RpcError
from .runtime import IncompatibleProtocol, VERIFIED

POLL_SECONDS = 1.0
RECONNECT_SECONDS = 3.0
THREAD_NAME_REFRESH_SECONDS = 30.0


class LockBusy(Exception):
    pass


@contextmanager
def lock_file(path: Path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError("The adapter lock file must be private.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockBusy from None
        yield
    finally:
        os.close(fd)


class ServiceControl:
    def __init__(self, directory: Path):
        self.lock = directory / "adapter.lock"
        self.stop_file = directory / "adapter.stop"
        self.directory = directory

    def session_lock(self, session_id):
        return lock_file(self.directory / f"adapter-{session_id}.lock")

    def running(self):
        try:
            with lock_file(self.lock):
                return False
        except LockBusy:
            return True

    async def request_stop(self):
        if not self.running():
            return False
        fd = os.open(self.stop_file, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        os.close(fd)
        for _ in range(100):
            if not self.running():
                return True
            await asyncio.sleep(0.1)
        raise TimeoutError("Adapter stop was requested, but it is still shutting down.")


class AdapterService:
    def __init__(self, dispatcher, control, client_factory=RpcClient, runtime_alerts=None):
        self.dispatcher = dispatcher
        self.journal = dispatcher.journal
        self.control = control
        self.client_factory = client_factory
        self.runtime_alerts = runtime_alerts

    def health(self, session_id, status):
        try:
            self.journal.record_health(session_id, status)
        except (sqlite3.Error, ValueError, KeyError):
            # Link deletion and temporary SQLite contention should never stop a worker.
            pass

    def thread_name(self, link, thread):
        try:
            self.journal.record_thread_name(link, thread.get("name"))
        except sqlite3.Error:
            pass

    async def worker(self, link):
        loop = asyncio.get_running_loop()
        while True:
            try:
                async with self.client_factory(link.socket_path) as client:
                    if getattr(client, "runtime_policy", None) is not None:
                        if not client.dispatch_ready:
                            await self.observe_unqualified(link, client)
                            continue
                        if VERIFIED.get(client.server_version) != client.runtime_fingerprint:
                            await probe_runtime_binding(client, link)
                    attachment = Attachment()
                    self.thread_name(link, await read_binding(client, link))
                    next_name_refresh = loop.time() + THREAD_NAME_REFRESH_SECONDS
                    if getattr(client, "runtime_policy", None) is not None:
                        self.runtime_observation(link, client, qualified=True)
                    self.health(link.session_id, "connected")
                    while True:
                        try:
                            with self.control.session_lock(link.session_id):
                                if self.journal.get_link(link.session_id) != link:
                                    return
                                state = await self.dispatcher.cycle(link, client, attachment)
                        except LockBusy:
                            state = None
                        except sqlite3.Error:
                            state = "storage_busy"
                        if state is not None:
                            self.health(link.session_id, state if state in {
                                "waiting_for_thread", "recovery_required", "storage_busy", "unregistered",
                            } else "connected")
                        if not client.connected:
                            raise ConnectionError("The App Server disconnected.")
                        if loop.time() >= next_name_refresh:
                            next_name_refresh = loop.time() + THREAD_NAME_REFRESH_SECONDS
                            try:
                                async with asyncio.timeout(1):
                                    self.thread_name(link, await read_binding(client, link))
                            except (OSError, RpcError, TimeoutError):
                                pass
                        await asyncio.sleep(POLL_SECONDS)
            except RpcError as error:
                status = "writer_unavailable" if error.kind == "writer_conflict" else "protocol_error"
                self.health(link.session_id, status)
            except IncompatibleProtocol:
                self.health(link.session_id, "protocol_error")
            except (OSError, TimeoutError):
                self.health(link.session_id, "connection_unavailable")
            except sqlite3.Error:
                self.health(link.session_id, "storage_busy")
            except Exception:
                # Never print protocol payloads or tracebacks from a worker. Other links can still progress.
                self.health(link.session_id, "protocol_error")
            await asyncio.sleep(RECONNECT_SECONDS)

    def runtime_observation(self, link, client, *, qualified):
        if self.runtime_alerts is None:
            return
        client.check_runtime()
        if client.runtime_policy.approved(client.server_version, client.runtime_fingerprint) != qualified:
            return
        try:
            self.runtime_alerts.observe(str(link.socket_path), client.server_version, client.runtime_fingerprint,
                                        qualified=qualified)
        except (OSError, sqlite3.Error, ValueError):
            # Alert storage must not interrupt normal dispatch or lift a compatibility hold.
            pass

    async def observe_unqualified(self, link, client):
        # Keep the read-only socket. Check qualification without repeatedly
        # walking histories or hashing the same executable.
        sample = await probe_runtime_binding(client, link)
        if sample["native_state"] == "systemError":
            raise ConnectionError("The bound App Server thread is unavailable.")
        self.runtime_observation(link, client, qualified=False)
        while client.connected:
            self.health(link.session_id, "connection_unavailable")
            await asyncio.sleep(RECONNECT_SECONDS)
            client.check_runtime()
            if client.runtime_policy.approved(client.server_version, client.runtime_fingerprint):
                return

    async def run(self):
        workers = {}
        loop = asyncio.get_running_loop()
        stopped = asyncio.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stopped.set)
        with lock_file(self.control.lock):
            self.control.stop_file.unlink(missing_ok=True)
            try:
                while not stopped.is_set() and not self.control.stop_file.exists():
                    links = {link.session_id: link for link in self.journal.links()}
                    for session_id, (link, task) in tuple(workers.items()):
                        if links.get(session_id) != link or task.done():
                            task.cancel()
                            await asyncio.gather(task, return_exceptions=True)
                            del workers[session_id]
                    for session_id, link in links.items():
                        if session_id not in workers:
                            workers[session_id] = (link, asyncio.create_task(self.worker(link)))
                    try:
                        await asyncio.wait_for(stopped.wait(), timeout=0.5)
                    except TimeoutError:
                        pass
            finally:
                for session_id, (_, task) in workers.items():
                    self.health(session_id, "stopping")
                    task.cancel()
                await asyncio.gather(*(task for _, task in workers.values()), return_exceptions=True)
                self.control.stop_file.unlink(missing_ok=True)
                for sig in (signal.SIGINT, signal.SIGTERM):
                    loop.remove_signal_handler(sig)
