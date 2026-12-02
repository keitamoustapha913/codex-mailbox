"""Identity fences for bounded maintenance in this active desktop session."""

import os
from pathlib import Path
import re
import time

from deployment_acceptance import Acceptance
from deployment_host import pid_identity, require


GUARD_PROPERTIES = (
    "Type=notify", "NotifyAccess=main", "WatchdogSec=110", "Restart=on-failure", "RestartSec=2",
    "TimeoutStartSec=45", "TimeoutStopSec=15", "KillMode=control-group", "UMask=0077",
    # A failed startup or worker crash must be recoverable during rollback.
    # The coordinator owns deadlines and cannot stop a rollback mid-attempt.
    "StartLimitIntervalSec=0", "RestartPreventExitStatus=78", "RemainAfterExit=yes",
)


def properties(run, command, names):
    return dict(line.split("=", 1) for line in run(*command, *(f"--property={name}" for name in names)).splitlines())


def cgroup(pid):
    lines = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    groups = [line[3:] for line in lines if line.startswith("0::")]
    require(len(groups) == 1, "unverified_cgroup")
    return groups[0]


def desktop(run, *, require_active=True):
    uid = os.getuid()
    user = properties(run, ("loginctl", "show-user", str(uid)), ("Display", "State", "Service"))
    unit = f"user@{uid}.service"
    sid = user["Display"]
    require((not require_active or user["State"] == "active") and user["Service"] == unit
            and re.fullmatch(r"[a-zA-Z0-9_-]+", sid), "active_desktop_required")
    session = properties(run, ("loginctl", "show-session", sid),
                         ("Id", "User", "Active", "State", "Class", "Remote", "Type", "Leader"))
    require(session["Id"] == sid and session["User"] == str(uid)
            and (not require_active or (session["Active"] == "yes" and session["State"] == "active"))
            and session["Class"] == "user" and session["Remote"] == "no"
            and session["Type"] in {"x11", "wayland"}, "active_desktop_required")
    status = properties(run, ("systemctl", "show", unit),
                        ("MainPID", "ActiveState", "InvocationID", "ControlGroup"))
    pid = int(status["MainPID"])
    require(status["ActiveState"] == "active" and pid > 1 and Path(f"/proc/{pid}").stat().st_uid == uid
            and re.fullmatch(r"[a-f0-9]{32}", status["InvocationID"])
            and cgroup(pid) in {status["ControlGroup"], status["ControlGroup"] + "/init.scope"}, "unverified_user_manager_identity")
    bus_state = run("systemctl", "--user", "show", "--property=SystemState", "--value")
    # A launcher failure can degrade the user manager during rollback.
    require(bus_state == "running" or (not require_active and bus_state == "degraded"),
            "user_manager_unavailable")
    leader = int(session["Leader"])
    require(leader > 1, "unverified_desktop_leader")
    return {"boot": Acceptance.boot(), "session": sid, "leader": pid_identity(leader),
            "manager": pid_identity(pid), "invocation": status["InvocationID"], "group": status["ControlGroup"]}


def unit_status(run, unit):
    return properties(run, ("systemctl", "--user", "show", unit),
                      ("LoadState", "ActiveState", "Transient", "MainPID", "InvocationID", "ControlGroup",
                       "Restart", "WatchdogUSec", "KillMode"))


def current_worker(host, unit, *, startup=False, launcher=False):
    expected = host.plan["desktop"]
    require(desktop(host.run, require_active=not startup) == expected, "desktop_or_manager_replaced")
    status = unit_status(host.run, unit)
    group = expected["group"] + "/app.slice/" + unit
    allowed = {"activating", "active"} if startup else {"active"}
    pid = int(status.get("MainPID") or "0")
    require(status.get("ActiveState") in allowed and status.get("Transient") == "yes"
            and status.get("ControlGroup") == group and pid > 1
            and cgroup(pid) == group and Path(f"/proc/{pid}").stat().st_uid == os.getuid(),
            "transient_worker_identity")
    if not launcher:
        require(status.get("Restart") == "on-failure" and status.get("KillMode") == "control-group"
                and status.get("WatchdogUSec") not in (None, "", "0", "infinity"),
                "independent_watchdog_required")
    if startup:
        require(pid == os.getpid() and status["InvocationID"] == os.environ.get("INVOCATION_ID"),
                "transient_worker_identity")
    groups = [host.plan["caller_group"]]
    for name in (() if launcher else ("mailbox", "adapter")):
        if host.registry.owned(name):
            groups.append(cgroup(host.registry.metadata(name)["pid"]))
    require(not any(item == group or item.startswith(group + "/") for item in groups), "worker_cgroup_shared")
    return {"cutover": host.plan["cutover"], "boot": expected["boot"], "worker": pid_identity(pid),
            "invocation": status["InvocationID"], "group": group}


def guard_options(unit):
    return ("--user", "--quiet", "--unit=" + unit, "--slice=app.slice",
            *("--property=" + item for item in GUARD_PROPERTIES))


def heartbeat(host, unit):
    observed = current_worker(host, unit)
    saved = host.saved("guard-heartbeat.json")
    ticks = saved.pop("monotonic")
    require(saved == observed and 0 <= time.monotonic() - ticks < 20, "guard_heartbeat_not_fresh")
