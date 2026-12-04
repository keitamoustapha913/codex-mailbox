"""Bounded observations for the authenticated deployment exchange."""

from datetime import datetime
import hashlib
import json
import math
import re
import time

from mailbox_processes import ProcessRegistry


LINKS = {
    "b570197c7b724a8ea4d928154d756235": "01a22c0e-bb77-7f00-9917-89d539508770",
    "7bc030bea41d4824a453be021379a4f2": "01a22eb1-0e76-72b2-9a4d-1c44bc1b3ed1",
    "366e76e6f4d64d4196507c162607a000": "01a22bc2-4b0e-7af2-85fe-0bbff7284e22",
    "0cf367f6b4e9425b900e81364fc61853": "01a22bc7-b8ec-7d31-8c10-fd7d43022545",
}
HEALTH_MAX_AGE = 45
OBSERVATION_MAX_AGE = 90
ORIGINAL = ["ping", "echo", "list_sessions", "send_prompt", "get_status", "get_report"]
ADDED = ["list_tasks", "find_task", "deployment_acceptance"]
DESCRIPTORS = "7e9f2eb42164c71266603731ba2770ada4be938af4d53a9ae55bb2023434e780"
MARKER = "phase6p-liveness:"


def runtime(directory):
    registry = ProcessRegistry(directory, create=False)
    result = {}
    for service in ("mailbox", "adapter"):
        meta = registry.metadata(service)
        if not meta or meta["status"] != "running":
            return None
        result[service] = [meta["pid"], meta["boot_id"], meta["starttime"], meta["created_at"]]
    return result if valid_runtime(result) else None


def valid_runtime(value):
    return (isinstance(value, dict) and set(value) == {"mailbox", "adapter"}
            and all(isinstance(item, list) and len(item) == 4 and type(item[0]) is int and item[0] > 0
                    and isinstance(item[1], str) and re.fullmatch(r"[a-f0-9-]{36}", item[1])
                    and type(item[2]) is int and item[2] > 0
                    and type(item[3]) in (int, float) and math.isfinite(item[3]) and item[3] > 0
                    for item in value.values())
            and value["mailbox"][1] == value["adapter"][1])


def fresh_health(observed, runtime_identity, now):
    return (type(observed) in (int, float)
            and runtime_identity["adapter"][3] <= observed <= now
            and now - observed <= HEALTH_MAX_AGE)


def session_observations(sessions, identity, now=None):
    now = time.time() if now is None else now
    result = {}
    for session in sessions:
        sid = session["session_id"]
        if sid not in LINKS:
            continue
        if sid in result or (session["link_state"], session["connection_state"]) != ("linked", "connected"):
            return None
        try:
            observed = datetime.fromisoformat(session["connection_observed_at"])
            timestamp = observed.timestamp() if observed.utcoffset() is not None else None
        except (ValueError, TypeError, OverflowError):
            return None
        if not fresh_health(timestamp, identity, now):
            return None
        result[sid] = timestamp
    return result if set(result) == set(LINKS) else None


def registry_evidence(tools, events):
    wire = [tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in tools.tools]
    names = [tool["name"] for tool in wire]
    canonical = json.dumps(wire[:len(ORIGINAL)], sort_keys=True, separators=(",", ":")).encode()
    return {"original_sha256": hashlib.sha256(canonical).hexdigest(),
            "standalone": names[len(ORIGINAL):] if names[:len(ORIGINAL)] == ORIGINAL else [],
            "events_tool_count": len(events.tools)}


def expected_registry():
    return {"original_sha256": DESCRIPTORS, "standalone": ADDED, "events_tool_count": 0}


BASE_TOOLS_DIGEST = "32bc551937d608a275a0ececbcf9c621341ecd471b56536510c158192254c556"
BASE_EVENT_DIGEST = "037f749b83ac5768b1082608e3159f5d37eb69d6abb70c91a6fe5454077cf6b9"
REGISTRY_CONTRACT = "release-registry-v1"


def canonical_digest(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def release_registry(tools, events, definitions):
    wire = [tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in tools.tools]
    return {
        "names": [tool["name"] for tool in wire],
        "base_tools_sha256": canonical_digest(wire[:len(ORIGINAL + ADDED)]),
        "tools_sha256": canonical_digest(wire),
        "events_tool_count": len(events.tools),
        "event_names": [definition["name"] for definition in definitions],
        "base_event_sha256": canonical_digest(definitions[0]) if definitions else None,
        "events_sha256": canonical_digest(definitions),
    }


def validate_manifest(manifest, revision):
    if (not isinstance(manifest, dict) or set(manifest) != {"contract", "revision", "registry"}
            or manifest["contract"] != REGISTRY_CONTRACT or manifest["revision"] != revision):
        raise ValueError("Invalid release registry manifest.")
    registry = manifest["registry"]
    if not isinstance(registry, dict) or set(registry) != {
        "names", "base_tools_sha256", "tools_sha256", "events_tool_count", "event_names", "base_event_sha256", "events_sha256",
    }:
        raise ValueError("Invalid release registry fields.")
    for key in ("names", "event_names"):
        names = registry[key]
        if (not isinstance(names, list) or not 1 <= len(names) <= 32
                or not all(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", name) for name in names)
                or len(set(names)) != len(names)):
            raise ValueError("Invalid release catalog names.")
    if (registry["names"][:len(ORIGINAL + ADDED)] != ORIGINAL + ADDED
            or registry["base_tools_sha256"] != BASE_TOOLS_DIGEST
            or registry["event_names"][0] != "mailbox.report_ready"
            or registry["base_event_sha256"] != BASE_EVENT_DIGEST
            or type(registry["events_tool_count"]) is not int or registry["events_tool_count"] != 0
            or not all(isinstance(registry[key], str) and re.fullmatch(r"[a-f0-9]{64}", registry[key])
                       for key in ("tools_sha256", "events_sha256"))):
        raise ValueError("Release manifest must preserve the baseline Tools and Events boundary.")
    return manifest
