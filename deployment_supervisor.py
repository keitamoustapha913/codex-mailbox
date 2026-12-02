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
from deployment_host import HostMaintenance, MaintenanceError, private, require


def private_plan(directory):
    private(directory, directory=True)
    file = directory / "plan.json"
    private(file)
    plan = json.loads(file.read_text())
    for name in ("target", "base"):
        require(re.fullmatch(r"[a-f0-9]{40}", plan[name]), "invalid_revision")
    for name in ("task", "session", "cutover"):
        require(re.fullmatch(r"[a-f0-9]{32}", plan[name]), "invalid_identity")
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
                  cutover_seconds=240, recovery_seconds=240)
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
    notify("READY=1")
    host.pulse = lambda: notify("WATCHDOG=1")
    while True:
        notify("WATCHDOG=1")
        try:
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


def unit_text(directory):
    # Plain absolute paths avoid unit argument escaping and shell evaluation.
    args = (sys.executable, "-B", str(Path(__file__).resolve()), "run", str(directory))
    require(all(re.fullmatch(r"[/A-Za-z0-9._-]+", value) for value in args), "unit_path_unsupported")
    return (
        "[Unit]\nDescription=One-shot Codex Mailbox maintenance and recovery\nStartLimitIntervalSec=0\n"
        "\n"
        "[Service]\nType=notify\nNotifyAccess=main\nWatchdogSec=110\nRestart=on-failure\nRestartSec=2\n"
        "TimeoutStartSec=15\nTimeoutStopSec=15\nKillMode=control-group\nUMask=0077\n"
        "ExecStart=" + " ".join(args) + "\n\n[Install]\nWantedBy=default.target\n"
    )


def prepare(args):
    directory = args.directory.absolute()
    private(directory, directory=True)
    require(not any(directory.iterdir()), "fresh_private_directory_required")
    require(1 <= args.wait_seconds <= 3600, "wait_out_of_bounds")
    uv = shutil.which("uv")
    require(bool(uv), "offline_uv_unavailable")
    plan = {"uv": str(Path(uv).resolve()), "root": str(args.root.resolve()), "base": args.base, "target": args.target, "branch": "main",
            "task": args.task, "session": args.session, "cutover": secrets.token_hex(16),
            "expires": time.time() + args.wait_seconds}
    host = HostMaintenance(Path(plan["root"]), directory, plan)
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
    host.write("proposed-unit.json", {"unit": unit_name(plan), "contents": unit_text(directory)})
    return {"phase": "prepared_locally", "cutover": plan["cutover"], "target": plan["target"],
            "wait_deadline_utc": datetime.fromtimestamp(plan["expires"], timezone.utc).isoformat(),
            "registered": False}


def verify_supervisor_checkout(target):
    code = Path(__file__).resolve().parent
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=code, text=True, timeout=5).strip()
    changes = subprocess.check_output(["git", "--no-optional-locks", "status", "--porcelain"],
                                      cwd=code, timeout=5)
    require(head == target and not changes, "supervisor_checkout_drift")


def register(host, state):
    require(time.time() < host.plan["expires"], "registration_expired")
    verify_supervisor_checkout(host.plan["target"])
    # A user manager that exits on logout cannot own this unattended guarantee.
    linger = host.run("loginctl", "show-user", str(os.getuid()), "-p", "Linger", "--value")
    require(linger == "yes", "user_manager_not_persistent")
    host.revisions()
    host.protected()
    require(host.families() == host.plan["families"], "registration_grant_drift")
    unit = unit_name(host.plan)
    units = Path.home() / ".config/systemd/user"
    units.mkdir(parents=True, exist_ok=True)
    path = units / unit
    require(not path.exists() and not path.is_symlink(), "unit_exists")
    state.create(host.plan["target"], host.plan["cutover"], host.plan["families"])
    # The guard is durable before remote readiness is accepted.
    from mailbox_manager import write_atomic

    write_atomic(path, unit_text(host.directory), 0o600)
    # Pin a unit to default.target so the same durable state is resumed on
    # manager restart. No production service is touched by registration.
    host.run("systemctl", "--user", "daemon-reload")
    host.run("systemctl", "--user", "enable", "--now", unit)
    require(host.run("systemctl", "--user", "is-enabled", unit) == "enabled"
            and host.run("systemctl", "--user", "is-active", unit) == "active", "unit_not_active")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("dry-run", help="Perform only read-only production checks and write an independent local plan.")
    p.add_argument("directory", type=Path)
    p.add_argument("--root", type=Path, required=True)
    for name in ("base", "target", "task", "session"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--wait-seconds", type=int, default=600)
    for name in ("register", "ready", "status", "cancel", "run", "launch"):
        p = sub.add_parser(name)
        p.add_argument("directory", type=Path)
        if name == "ready":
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
                status = guard.status()
                require(status["phase"] == "prepared" and time.time() < host.plan["expires"]
                        and args.cutover == host.plan["cutover"] and
                        host.run("systemctl", "--user", "is-enabled", unit_name(host.plan)) == "enabled" and
                        host.run("systemctl", "--user", "is-active", unit_name(host.plan)) == "active",
                        "readiness_outside_prepared_window")
                host.write("remote-ready.json", {"cutover": args.cutover, "target": host.plan["target"]})
            elif args.action == "cancel":
                guard.cancel()
            elif args.action == "run":
                require(os.environ.get("INVOCATION_ID") and os.environ.get("WATCHDOG_USEC"),
                        "independent_supervisor_required")
                verify_supervisor_checkout(host.plan["target"])
                run_guard(host, guard)
            elif args.action == "launch":
                require(bool(os.environ.get("INVOCATION_ID")), "independent_launcher_required")
                phase = guard.status()["phase"]
                require(phase == ("cutover" if args.mode == "target" else "rolling_back"),
                        "launch_outside_expected_phase")
                host.launch(args.mode)
            result = deadlines(guard.status())
        print(json.dumps(result, sort_keys=True))
    except MaintenanceError as error:
        raise SystemExit(str(error)) from None
    except (OSError, sqlite3.Error, subprocess.SubprocessError, AcceptanceError, KeyError, ValueError) as error:
        raise SystemExit(type(error).__name__) from None


if __name__ == "__main__":
    main()
