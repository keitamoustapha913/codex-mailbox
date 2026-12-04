"""One-shot mailbox maintenance supervisor. Registration is explicit."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from zoneinfo import ZoneInfo

from deployment_acceptance import Acceptance, AcceptanceError
from deployment_guard import Guard, TERMINAL
from deployment_observations import LINKS, canonical_digest, validate_manifest
from deployment_host import HostMaintenance, MaintenanceError, private, require
from deployment_systemd import cgroup, current_worker, desktop, guard_options, heartbeat, unit_status


def private_plan(directory):
    private(directory, directory=True)
    file = directory / "plan.json"
    private(file)
    plan = json.loads(file.read_text())
    for name in ("target", "base"):
        require(re.fullmatch(r"[a-f0-9]{40}", plan[name]), "invalid_revision")
    for name in ("task", "session", "cutover"):
        require(re.fullmatch(r"[a-f0-9]{32}", plan[name]), "invalid_identity")
    manifest = plan.get("registry_manifest")
    digest = plan.get("registry_manifest_sha256")
    if manifest is not None or digest is not None:
        require(plan.get("allow_echo") is True
                and canonical_digest(validate_manifest(manifest, plan["target"])) == digest,
                "release_registry_mismatch")
    root = Path(plan["root"])
    uv = Path(plan["uv"])
    require(uv.is_absolute() and uv.is_file() and os.access(uv, os.X_OK), "offline_uv_unavailable")
    require(root.is_absolute() and root.resolve() == root
            and not Path(__file__).resolve().is_relative_to(root)
            and not directory.is_relative_to(root), "nonindependent_supervisor")
    return root, plan


def objects(directory):
    root, plan = private_plan(directory)
    host = HostMaintenance(root, directory, plan)
    state = Acceptance(root / ".mailbox_oauth" / Acceptance.filename)
    guard = Guard(state, host, plan["target"], wait_until=plan["expires"],
                  cutover_seconds=240, recovery_seconds=240,
                  echo_required=plan.get("allow_echo") is True, cutover=plan["cutover"], registry_manifest=plan.get("registry_manifest"))
    return host, state, guard


def deadlines(status):
    deadline = status.get("deadline")
    if deadline is not None:
        for zone, key in ((timezone.utc, "deadline_utc"), (ZoneInfo("Europe/Paris"), "deadline_paris")):
            status[key] = datetime.fromtimestamp(deadline, zone).isoformat()
    return status


def notify(message):
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
            client.sendto(message.encode("ascii"), address.replace("@", "\x00", 1) if address.startswith("@") else address)


def run_guard(host, guard):
    worker = current_worker(host, unit_name(host.plan), startup=True)
    require(os.environ.get("WATCHDOG_USEC"), "independent_watchdog_required")
    notify("READY=1")
    host.pulse = lambda: notify("WATCHDOG=1")
    while True:
        notify("WATCHDOG=1")
        try:
            if guard.status()["phase"] == "prepared" and time.time() < host.plan["expires"]:
                require(desktop(host.run) == host.plan["desktop"], "desktop_or_manager_replaced")
                host.write("guard-heartbeat.json", {**worker, "monotonic": time.monotonic()})
            phase = guard.step()
            status = deadlines(guard.status())
        except BlockingIOError:
            phase, status = "busy", {"phase": "busy"}
        except MaintenanceError as error:
            status = deadlines(guard.status())
            phase = status["phase"]
            status["check"] = str(error)
        host.write("status.json", {**status, "outcome": phase})
        if phase in TERMINAL or phase == "operator_recovery_required":
            return
        time.sleep(1)


def unit_name(plan):
    return "codex-mailbox-phase6o-guard-" + plan["cutover"] + ".service"


def guard_command(host):
    return ("systemd-run", *guard_options(unit_name(host.plan)), sys.executable, "-B",
            str(Path(__file__).resolve()), "run", str(host.directory))


def prepare(args):
    directory = args.directory.absolute()
    private(directory, directory=True)
    require(not any(directory.iterdir()), "fresh_private_directory_required")
    require(1 <= args.wait_seconds <= 3600, "wait_out_of_bounds")
    uv = shutil.which("uv")
    require(bool(uv), "offline_uv_unavailable")
    plan = {"uv": str(Path(uv).resolve()), "root": str(args.root.resolve()), "base": args.base, "target": args.target, "branch": "main",
            "task": args.task, "session": args.session, "cutover": secrets.token_hex(16),
            "expires": time.time() + args.wait_seconds, "allow_echo": args.allow_echo_acceptance}
    require(args.registry_manifest is not None and args.registry_sha256 is not None
            and args.allow_echo_acceptance, "explicit_registry_authorization_required")
    private(args.registry_manifest)
    require(args.registry_manifest.stat().st_size <= 8192, "oversized_registry_manifest")
    manifest = validate_manifest(json.loads(args.registry_manifest.read_bytes()), args.target)
    require(canonical_digest(manifest) == args.registry_sha256, "release_registry_digest_mismatch")
    plan.update(registry_manifest=manifest, registry_manifest_sha256=args.registry_sha256)
    host = HostMaintenance(Path(plan["root"]), directory, plan)
    plan["desktop"] = desktop(host.run)
    plan["caller_group"] = cgroup(os.getpid())
    host.write("plan.json", plan)
    private_plan(directory)
    host.revisions()
    verify_supervisor_checkout(args.target)
    host.integrity()
    plan["families"] = host.families()
    require(len(plan["families"]) in (1, 2), "unexpected_tools_families")
    shared, link_count = host.shared()
    require(link_count >= 4 and all(host.registry.owned(n) and host.checks.probe(n) == "ready"
                                   for n in ("adapter", "mailbox")), "baseline_service_health")
    ledger = host.ledger()[0]
    host.routes()
    host.write("plan.json", plan)
    host.write("host.json", {"shared": shared, "ledger": ledger})
    host.write("proposed-unit.json", {"unit": unit_name(plan), "kind": "transient", "argv": guard_command(host)})
    return {"phase": "prepared_locally", "cutover": plan["cutover"], "target": plan["target"],
            "wait_deadline_utc": datetime.fromtimestamp(plan["expires"], timezone.utc).isoformat(),
            "registered": False,
            **({"registry_manifest_sha256": plan["registry_manifest_sha256"]}
               if "registry_manifest_sha256" in plan else {})}


def verify_supervisor_checkout(target):
    code = Path(__file__).resolve().parent
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=code, text=True, timeout=5).strip()
    changes = subprocess.check_output(["git", "--no-optional-locks", "status", "--porcelain"],
                                      cwd=code, timeout=5)
    require(head == target and not changes, "supervisor_checkout_drift")


def register(host, state):
    require(time.time() < host.plan["expires"], "registration_expired")
    verify_supervisor_checkout(host.plan["target"])
    require(desktop(host.run) == host.plan["desktop"], "desktop_or_manager_replaced")
    host.revisions()
    host.protected()
    require(host.families() == host.plan["families"], "registration_grant_drift")
    unit = unit_name(host.plan)
    require(unit_status(host.run, unit).get("LoadState") == "not-found", "unit_exists")
    state.create(host.plan["target"], host.plan["cutover"], host.plan["families"],
                 allow_echo=host.plan.get("allow_echo") is True,
                 manifest=host.plan.get("registry_manifest"))
    host.run(*guard_command(host), timeout=55)
    limit = time.monotonic() + 10
    while True:
        try:
            heartbeat(host, unit)
            break
        except (MaintenanceError, FileNotFoundError):
            if time.monotonic() >= limit:
                raise
            time.sleep(0.25)



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("dry-run", help="Perform only read-only production checks and write an independent local plan.")
    p.add_argument("directory", type=Path)
    p.add_argument("--root", type=Path, required=True)
    for name in ("base", "target", "task", "session"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--wait-seconds", type=int, default=600)
    p.add_argument("--allow-echo-acceptance", action="store_true",
                   help="Allow fixed authenticated task probes through echo and defer direct catalog verification, only after owner approval.")
    p.add_argument("--registry-manifest", type=Path)
    p.add_argument("--registry-sha256")
    for name in ("register", "ready", "status", "cancel", "run", "launch", "cleanup", "archive-terminal"):
        p = sub.add_parser(name)
        p.add_argument("directory", type=Path)
        if name == "ready":
            p.add_argument("--cutover", required=True)
            p.add_argument("--readiness-task", required=True)
        if name == "archive-terminal":
            p.add_argument("--archive-directory", required=True, type=Path)
            p.add_argument("--cutover", required=True)
        if name == "launch":
            p.add_argument("mode", choices=("baseline", "target"))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "dry-run":
            result = prepare(args)
        else:
            host, state, guard = objects(args.directory.absolute())
            if args.action == "register":
                register(host, state)
            elif args.action == "ready":
                with state.locked():
                    status = guard.status()
                    require(status["phase"] == "prepared" and time.time() < host.plan["expires"]
                            and args.cutover == host.plan["cutover"], "readiness_outside_prepared_window")
                    heartbeat(host, unit_name(host.plan))
                    require(re.fullmatch(r"[a-f0-9]{32}", args.readiness_task)
                            and args.readiness_task != host.plan["task"] and not host.path("remote-ready.json").exists(),
                            "readiness_task_invalid_or_already_recorded")
                    with host.db("messages") as db, host.db("journal") as journal:
                        row = db.execute("""SELECT session_id,adapter_owned FROM tasks
                                            WHERE task_id=? AND status='running'""",
                                         (args.readiness_task,)).fetchone()
                        turn = journal.execute("""SELECT turn_id,user_item_id FROM dispatches
                            WHERE task_id=? AND client_id=? AND session_id=? AND thread_id=? AND state='running'""",
                            (args.readiness_task, args.readiness_task, host.plan["session"],
                             LINKS.get(host.plan["session"]))).fetchone()
                        require(row == (host.plan["session"], 1) and turn and all(turn),
                                "readiness_task_not_correlated")
                    host.write("remote-ready.json", {"cutover": args.cutover, "target": host.plan["target"],
                                                     "task": args.readiness_task, "turn_and_user": list(turn)})
            elif args.action == "cancel":
                guard.cancel()
            elif args.action == "archive-terminal":
                from deployment_archive import archive_terminal

                prior = host.saved("status.json")
                require(args.cutover == host.plan["cutover"] == prior.get("cutover")
                        and prior.get("revision") == host.plan["target"] and prior.get("phase") in TERMINAL,
                        "terminal_evidence_mismatch")

                def worker_exited():
                    status = unit_status(host.run, unit_name(host.plan))
                    return (status.get("LoadState") == "not-found"
                            or (status.get("Transient") == "yes" and status.get("MainPID") == "0"
                                and status.get("ActiveState") in {"active", "inactive", "failed"}))

                archived = archive_terminal(state, args.archive_directory.absolute(), args.cutover,
                                            manager_lock=host.exclusive, worker_exited=worker_exited)
                print(json.dumps({"phase": prior["phase"], "cutover": args.cutover, "archive": str(archived)}))
                return
            elif args.action == "cleanup":
                require(guard.status()["phase"] in TERMINAL, "deployment_still_recovering")
                name = unit_name(host.plan)
                require(desktop(host.run) == host.plan["desktop"], "desktop_or_manager_replaced")
                status = unit_status(host.run, name)
                if status.get("LoadState") != "not-found":
                    require(status.get("Transient") == "yes", "unexpected_guard_unit")
                    if status.get("ActiveState") in {"active", "activating"} and int(status.get("MainPID") or "0"):
                        current_worker(host, name, startup=False)
                    host.run("systemctl", "--user", "stop", name)
            elif args.action == "run":
                verify_supervisor_checkout(host.plan["target"])
                run_guard(host, guard)
            elif args.action == "launch":
                current_worker(host, host.unit(args.mode) + ".service", startup=True, launcher=True)
                phase = guard.status()["phase"]
                require(phase == ("cutover" if args.mode == "target" else "rolling_back"),
                        "launch_outside_expected_phase")
                host.launch(args.mode)
            result = deadlines(guard.status())
        print(json.dumps(result, sort_keys=True))
    except MaintenanceError as error:
        if args.action == "run":
            # Invalid session/unit or immutable checkout drift cannot be
            # repaired by restarting a supervisor in the wrong environment.
            print(str(error), file=sys.stderr)
            raise SystemExit(78) from None
        raise SystemExit(str(error)) from None
    except (OSError, sqlite3.Error, subprocess.SubprocessError, AcceptanceError, KeyError, ValueError) as error:
        raise SystemExit(type(error).__name__) from None


if __name__ == "__main__":
    main()
