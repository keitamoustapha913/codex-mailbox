"""Exact opt-in protocol over the unchanged authenticated echo descriptor."""

import json
import re

from deployment_acceptance import AcceptanceError


PREFIX = "[[codex-mailbox/deployment:v1]] "
PROBE_SESSION = "b570197c7b724a8ea4d928154d756235"
MAX_RESERVED_LENGTH = 512


def reserved_echo(value):
    return isinstance(value, str) and value.startswith(PREFIX)


def unique_pairs(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError()
    return result


def parse(message):
    if len(message) > MAX_RESERVED_LENGTH or not message.isascii() or not message.isprintable():
        raise AcceptanceError()
    try:
        request = json.loads(message[len(PREFIX):], object_pairs_hook=unique_pairs)
    except (ValueError, RecursionError):
        raise AcceptanceError() from None
    if not isinstance(request, dict):
        raise AcceptanceError()
    fields = {"op", "revision", "cutover"}
    op = request.get("op")
    if op == "ack":
        fields.add("challenge")
    elif op != "probe":
        raise AcceptanceError()
    if set(request) != fields or any(not isinstance(value, str) for value in request.values()):
        raise AcceptanceError()
    if (not re.fullmatch(r"[a-f0-9]{40}", request["revision"])
            or not re.fullmatch(r"[a-f0-9]{32}", request["cutover"])
            or (op == "ack" and not re.fullmatch(r"[a-f0-9]{64}", request["challenge"]))):
        raise AcceptanceError()
    return request


def exchange(message, acceptance, revision, family, mailbox):
    request = parse(message)
    if request["revision"] != revision or acceptance is None:
        raise AcceptanceError()
    cutover = request["cutover"]

    def bound_exchange(challenge=None):
        return acceptance.exchange(revision, family, challenge, cutover, echo=True)

    if request["op"] == "ack":
        result = bound_exchange(request["challenge"])
    else:
        bound_exchange()  # Authenticate the family, window and cutover before reading metadata.
        recent = mailbox.list_tasks(PROBE_SESSION, 1)
        lookup = mailbox.find_task(PROBE_SESSION, "phase6p-probe-" + cutover)
        rows = recent["tasks"]
        if (len(rows) > 1 or any(row["session_id"] != PROBE_SESSION for row in rows)
                or lookup != {"found": False, "task": None}):
            raise AcceptanceError()
        result = {**bound_exchange(), "checks": {
            "session_id": PROBE_SESSION, "list_count": len(rows), "find_found": False,
        }}
    return json.dumps({"protocol": "codex-mailbox/deployment:v1", **result}, separators=(",", ":"), sort_keys=True)
