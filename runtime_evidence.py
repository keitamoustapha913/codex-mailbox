"""Private, bounded runtime diagnostics. This module cannot authorize dispatch."""

import argparse
import asyncio
from collections import namedtuple
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

from adapter.rpc_client import RpcClient, RpcError
from adapter.runtime import RuntimePolicy, file_identity
from deployment_systemd import cgroup, desktop, unit_status
from qualification_sandbox import run_fixture, sealed_binary


HEX = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[0-9a-f]{32}")
VERSION = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
IDENTITY = ("version", "sha256", "incarnation_sha256")
MAX_JOB = 90
EVIDENCE_TTL = 900
COOLDOWN = 30
CONTRACT = "mailbox-native-evidence-v1"
REFERENCE_0174 = {
    "InitializeResponse": "62ad689c2cb6379913c1d72749cfd8de5089d35760214123518eb92eef11acc9",
    "ThreadItemsListResponse": "5a07c3dc4c7d4a857e1f08c45cb234d3e67255ce53ddb10e99cd486c25764ddb",
    "ThreadQueueAddParams": "240db55be5b3f82f85ee5392c1515f34aa3987e81ab817381f7271cbb8c9434d",
    "ThreadQueueAddResponse": "692d4b31515d03823a451d966b3340b81815c4fbf0b34e4f0b3a2c7da95fd7f7",
    "ThreadQueueListResponse": "d99b8f148e5551e9a0c9cce9df73ca6c51486b1e184940ea0adb0c2bc66b2081",
    "ThreadTurnsListResponse": "15a6675d61c0ed522b77110f5b698b87d538c1220ae6e17f5ff2d04ff7e985f0",
}

DEFAULT_ROOT = Path(__file__).resolve().parent
Runtime = namedtuple("Runtime", IDENTITY)


class EvidenceError(Exception):
    """Fixed, caller-safe evidence failure."""


def digest(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def identity(arguments):
    if (set(arguments) != set(IDENTITY) or not all(isinstance(arguments[key], str) for key in IDENTITY)
            or not VERSION.fullmatch(arguments["version"])
            or not HEX.fullmatch(arguments["sha256"]) or not HEX.fullmatch(arguments["incarnation_sha256"])):
        raise EvidenceError("Expected the exact observed runtime identity.")
    return Runtime(*(arguments[key] for key in IDENTITY))


def private(path, directory=False):
    mode = path.lstat()
    if (mode.st_uid != os.getuid() or stat.S_IMODE(mode.st_mode) != (0o700 if directory else 0o600)
            or not (stat.S_ISDIR(mode.st_mode) if directory else stat.S_ISREG(mode.st_mode) and mode.st_nlink == 1)):
        raise EvidenceError("The evidence state is unavailable.")


class EvidenceStore:
    """One local policy and one bounded current job, with atomic transitions."""

    def __init__(self, path, *, clock=time.time):
        self.path = Path(path)
        self.clock = clock

    @contextmanager
    def transaction(self, *, create=False):
        private(self.path.parent, directory=True)
        if create:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        private(self.path)
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=1)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            with db:
                if create:
                    db.execute("""CREATE TABLE IF NOT EXISTS policy (
                        slot INTEGER PRIMARY KEY CHECK(slot=1), revision TEXT NOT NULL, family TEXT NOT NULL,
                        version TEXT NOT NULL, fingerprint TEXT NOT NULL, expires REAL NOT NULL
                    )""")
                    db.execute("""CREATE TABLE IF NOT EXISTS job (
                        slot INTEGER PRIMARY KEY CHECK(slot=1), id TEXT NOT NULL, policy TEXT NOT NULL,
                        family TEXT NOT NULL, version TEXT NOT NULL, fingerprint TEXT NOT NULL,
                        incarnation TEXT NOT NULL, created REAL NOT NULL, state TEXT NOT NULL,
                        evidence TEXT, digest TEXT, finished REAL
                    )""")
                yield db

    def enable(self, family, version, fingerprint, ttl):
        if not (ID.fullmatch(family) and VERSION.fullmatch(version) and HEX.fullmatch(fingerprint)
                and type(ttl) is int and 1 <= ttl <= 86400):
            raise EvidenceError("Invalid local evidence policy.")
        with self.transaction(create=True) as db:
            db.execute("INSERT OR REPLACE INTO policy VALUES(1,?,?,?,?,?)",
                       (secrets.token_hex(16), family, version, fingerprint, self.clock() + ttl))
        fd = os.open(self.path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def revoke(self):
        try:
            with self.transaction() as db:
                db.execute("DELETE FROM policy")
        except FileNotFoundError:
            pass

    def local_status(self):
        try:
            with self.transaction() as db:
                row = db.execute("SELECT version,fingerprint,expires FROM policy WHERE slot=1").fetchone()
                if row is not None and row["expires"] > self.clock():
                    return {"evidence_policy": "enabled", "delegated_approval": "unavailable", **dict(row)}
        except FileNotFoundError:
            pass
        return {"evidence_policy": "disabled", "delegated_approval": "unavailable"}

    def _active(self, db, family, runtime=None):
        row = db.execute("SELECT * FROM policy WHERE slot=1").fetchone()
        if (row is None or row["family"] != family or row["expires"] <= self.clock()
                or (runtime is not None and (row["version"], row["fingerprint"]) != tuple(runtime[:2]))):
            raise EvidenceError("This Tools grant and executable lack a current local evidence policy.")
        return row

    def authorize(self, family, runtime):
        try:
            with self.transaction() as db:
                self._active(db, family, runtime)
        except FileNotFoundError:
            raise EvidenceError("The local evidence policy is disabled.") from None

    def request(self, family, runtime):
        with self.transaction() as db:
            policy = self._active(db, family, runtime)
            prior = db.execute("SELECT * FROM job WHERE slot=1").fetchone()
            now = self.clock()
            if prior is not None:
                same = prior["policy"] == policy["revision"] and (prior["version"], prior["fingerprint"],
                                                                  prior["incarnation"]) == tuple(runtime)
                active = prior["state"] in {"requested", "running"} and now < prior["created"] + MAX_JOB
                if same and (active or (prior["finished"] is not None and now < prior["finished"] + EVIDENCE_TTL)):
                    return prior["id"], False
                if active or now < prior["created"] + COOLDOWN:
                    raise EvidenceError("A qualification job is active or cooling down.")
            job = secrets.token_hex(16)
            db.execute("""INSERT OR REPLACE INTO job(slot,id,policy,family,version,fingerprint,incarnation,created,state)
                VALUES(1,?,?,?,?,?,?,?,'requested')""", (job, policy["revision"], family, *runtime, now))
            return job, True

    def job(self, db, job):
        return db.execute("SELECT * FROM job WHERE id=?", (job,)).fetchone()

    def claim(self, job):
        with self.transaction() as db:
            row = self.job(db, job)
            if row is None or row["state"] != "requested" or self.clock() >= row["created"] + MAX_JOB:
                raise EvidenceError("The qualification job is unavailable.")
            policy = self._active(db, row["family"])
            if row["policy"] != policy["revision"]:
                raise EvidenceError("The qualification policy changed.")
            db.execute("UPDATE job SET state='running' WHERE id=?", (job,))
            return dict(row)

    def finish(self, job, evidence, *, never_started=False):
        with self.transaction() as db:
            row = self.job(db, job)
            if row is None or row["state"] != ("requested" if never_started else "running"):
                return
            policy = self._active(db, row["family"])
            now = self.clock()
            if row["policy"] != policy["revision"] or now >= row["created"] + MAX_JOB:
                return
            sealed = {**evidence, "job_id": job, "observed_unix": now,
                      "expires_unix": min(now + EVIDENCE_TTL, policy["expires"]),
                      "policy_revision_sha256": hashlib.sha256(row["policy"].encode()).hexdigest()}
            db.execute("UPDATE job SET state='inconclusive',evidence=?,digest=?,finished=? WHERE id=?",
                       (json.dumps(sealed, sort_keys=True), digest(sealed), now, job))

    def result(self, family, job):
        if not isinstance(job, str) or not ID.fullmatch(job):
            raise EvidenceError("Expected an opaque qualification job ID.")
        try:
            with self.transaction() as db:
                policy = self._active(db, family)
                row = self.job(db, job)
                if (row is None or row["family"] != family or row["policy"] != policy["revision"]
                        or self.clock() >= (row["finished"] or row["created"] + MAX_JOB) + EVIDENCE_TTL):
                    raise EvidenceError("The qualification job is unavailable.")
                state = row["state"]
                if state in {"requested", "running"} and self.clock() >= row["created"] + MAX_JOB:
                    state = "interrupted"
                result = {"job_id": job, "state": state, "write_eligible": False}
                if row["evidence"] is not None:
                    if len(row["evidence"]) > 8192:
                        raise EvidenceError("The evidence record is invalid.")
                    evidence = json.loads(row["evidence"])
                    if (not isinstance(evidence, dict) or evidence.get("job_id") != job
                            or evidence.get("observed_unix") != row["finished"]
                            or evidence.get("policy_revision_sha256") != hashlib.sha256(row["policy"].encode()).hexdigest()
                            or evidence.get("expires_unix") != min(row["finished"] + EVIDENCE_TTL, policy["expires"])
                            or digest(evidence) != row["digest"]):
                        raise EvidenceError("The evidence record is invalid.")
                    result.update(evidence=evidence, evidence_sha256=row["digest"])
                return result
        except FileNotFoundError:
            raise EvidenceError("The qualification job is unavailable.") from None


def evidence_store(root):
    return EvidenceStore(root / ".mailbox_adapter" / "runtime-evidence.db")


def manager(*command):
    return subprocess.check_output(command, timeout=4, stdin=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, text=True).strip()


async def observe(adapter_database):
    from codex_adapter import default_socket, inspect_runtime

    result = await inspect_runtime(SimpleNamespace(socket=default_socket(), state_dir=adapter_database.parent))
    return {key: value for key, value in result.items() if key in {*IDENTITY, "state"}}


def launch(root, job):
    desktop(manager)
    subprocess.run(["systemd-run", "--user", "--quiet", "--collect", "--no-block",
                    "--unit=mailbox-runtime-evidence-" + job, "--slice=app.slice",
                    "--property=RuntimeMaxSec=55", "--property=TimeoutStopSec=3",
                    "--property=MemoryMax=768M", "--property=TasksMax=48",
                    "--property=LimitFSIZE=536870912", "--property=LimitNOFILE=128",
                    "--property=KillMode=control-group", "--property=StandardOutput=null",
                    "--property=StandardError=null", "--working-directory=" + str(root),
                    "/usr/bin/env", "-i", "HOME=" + str(Path.home()), "PATH=/usr/bin:/bin",
                    "XDG_RUNTIME_DIR=/run/user/" + str(os.getuid()),
                    sys.executable, "-B", str(root / "runtime_evidence.py"), "worker", job],
                   timeout=6, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True)


def verify_worker(job):
    host = desktop(manager)
    unit = "mailbox-runtime-evidence-" + job + ".service"
    current = unit_status(manager, unit)
    group = host["group"] + "/app.slice/" + unit
    if (current.get("Transient") != "yes" or current.get("MainPID") != str(os.getpid())
            or current.get("ControlGroup") != group or cgroup(os.getpid()) != group
            or current.get("KillMode") != "control-group"):
        raise EvidenceError("Independent worker could not be verified.")


async def probe_pinned(runtime):
    from codex_adapter import default_socket

    socket = default_socket()
    # User policy authorizes these exact bytes for isolated diagnostics, not
    # native dispatch. The running image must also be the installed candidate.
    package = Path.home() / ".codex/packages/app-server-daemon/releases"
    primary = package / f"{runtime.version}-x86_64-unknown-linux-musl/bin/codex"
    alternate = package.parent.parent / "standalone/releases" / primary.relative_to(package)
    async with RpcClient(socket, request_timeout=2, runtime_policy=RuntimePolicy(
        DEFAULT_ROOT / ".mailbox_adapter"
    )) as client:
        actual = Runtime(client.server_version, client.runtime_fingerprint, client.incarnation_digest())
        if actual != runtime:
            raise EvidenceError("The live runtime changed.")
        executable = next((p for p in (primary, alternate) if p.is_file() and p.resolve() == p
                           and file_identity(p.stat()) == client._peer_identity[1]), None)
        if executable is None:
            raise EvidenceError("The running image is outside the trusted installed package paths.")
        source = Path("/proc") / str(client._peer_pid) / "exe"
        with sealed_binary(source, runtime.sha256, expected_identity=client._peer_identity[1]) as fd:
            client.check_runtime()
            result = await asyncio.to_thread(run_fixture, fd, runtime.version, runtime.sha256)
            client.check_runtime()
            if not client.connected:
                raise EvidenceError("The live runtime disconnected.")
            return result


def evidence_summary(row, result=None):
    hashes = {} if result is None else result["schema"]
    differences = sorted(name for name, reference in REFERENCE_0174.items() if hashes.get(name) != reference)
    return {
        "contract": CONTRACT,
        "harness_sha256": digest({
            name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
            for name in ("qualification_fixture.py", "qualification_responder.py", "qualification_sandbox.py")
        }),
        "identity": dict(zip(IDENTITY, (row["version"], row["fingerprint"], row["incarnation"]))),
        "sandbox_verified": bool(result and result["sandbox_verified"]),
        "actual_native": {} if result is None else result["native"],
        "schema_sha256": hashes,
        "schema_differences_from_0_174_0": differences if result else [],
        "synthetic_dispatcher": "separate_regression_suite_not_this_job",
        "write_eligible": False,
        "limitation": "positive_terminal_and_lost_ack_contract_unproven" if result
                      else "sandbox_or_candidate_check_inconclusive",
    }


async def start_request(root, adapter_database, family, arguments):
    runtime = identity(arguments)
    if adapter_database.parent != root / ".mailbox_adapter":
        raise EvidenceError("This adapter layout is not eligible for native evidence execution.")
    store = evidence_store(root)
    await asyncio.to_thread(store.authorize, family, runtime)
    live = await observe(adapter_database)
    if live.get("state") not in {"qualified", "read_only", "unqualified"} or any(
        live.get(key) != value for key, value in zip(IDENTITY, runtime)
    ):
        raise EvidenceError("The qualification target is stale or unobservable.")
    job, fresh = await asyncio.to_thread(store.request, family, runtime)
    if fresh:
        try:
            await asyncio.to_thread(launch, root, job)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            row = dict(zip(("version", "fingerprint", "incarnation"), runtime))
            await asyncio.to_thread(store.finish, job, evidence_summary(row), never_started=True)
    return await asyncio.to_thread(store.result, family, job)


def live_family(root, family):
    from deployment_host import FILES, read_db
    from mailbox_manager import load_origin
    from mailbox_oauth import CHATGPT_CLIENT, SCOPE

    origin = load_origin(root / ".mailbox_runtime")
    if origin is None or not ID.fullmatch(family):
        return False
    with read_db(root / FILES["tools"]) as db:
        return any(set(scopes.split()) == {SCOPE} for (scopes,) in db.execute(
            """SELECT scopes FROM credentials WHERE family=? AND kind='refresh' AND expires>?
               AND resource=? AND client_id=?""", (family, int(time.time()), origin + "/mcp", CHATGPT_CLIENT)))


def worker(job):
    verify_worker(job)
    store = evidence_store(DEFAULT_ROOT)
    row = store.claim(job)
    runtime = Runtime(row["version"], row["fingerprint"], row["incarnation"])
    result = None
    if live_family(DEFAULT_ROOT, row["family"]):
        try:
            result = asyncio.run(probe_pinned(runtime))
        except (EvidenceError, OSError, ValueError, RuntimeError, RpcError, subprocess.SubprocessError):
            pass
    if live_family(DEFAULT_ROOT, row["family"]):
        store.finish(job, evidence_summary(row, result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("status", "revoke"):
        sub.add_parser(action)
    enable = sub.add_parser("enable-evidence", help="Authorize one existing Tools family to run isolated evidence only.")
    enable.add_argument("--family", required=True)
    enable.add_argument("--version", required=True)
    enable.add_argument("--fingerprint", required=True)
    enable.add_argument("--seconds", type=int, default=3600)
    internal = sub.add_parser("worker", help=argparse.SUPPRESS)
    internal.add_argument("job")
    args = parser.parse_args()
    os.umask(0o077)
    store = evidence_store(DEFAULT_ROOT)
    try:
        if args.action == "worker":
            if not ID.fullmatch(args.job):
                raise EvidenceError("The qualification job is unavailable.")
            worker(args.job)
            return
        if args.action == "enable-evidence":
            if not live_family(DEFAULT_ROOT, args.family):
                raise EvidenceError("Select an existing unexpired Tools-only grant family.")
            print("This family can start a sandboxed diagnostic of the exact selected installed bytes.")
            print("A holder of that family can request this diagnostic without a verifiable human click.")
            print("Select only owner-reviewed package bytes. No native dispatch or remote approval is enabled.")
            if not sys.stdin.isatty() or input("Type ALLOW EVIDENCE to continue: ") != "ALLOW EVIDENCE":
                raise EvidenceError("The evidence policy was not enabled.")
            store.enable(args.family, args.version, args.fingerprint, args.seconds)
        elif args.action == "revoke":
            store.revoke()
        print(json.dumps(store.local_status(), sort_keys=True))
    except (EvidenceError, OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError):
        raise SystemExit("Runtime evidence operation unavailable or refused.") from None


if __name__ == "__main__":
    main()
