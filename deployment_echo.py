"""Exact opt-in protocol over the unchanged authenticated echo descriptor."""

import json
import re

from deployment_acceptance import AcceptanceError, PROBE_SESSION, probe_request_id


PREFIX = "[[codex-mailbox/deployment:v1]] "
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

    def probe():
        recent = mailbox.list_tasks(PROBE_SESSION, 1)
        lookup = mailbox.find_task(PROBE_SESSION, probe_request_id(cutover))
        rows = recent["tasks"]
        if (len(rows) != 1 or rows[0]["session_id"] != PROBE_SESSION
                or lookup != {"found": False, "task": None}):
            raise AcceptanceError()

    if request["op"] == "ack":
        result = acceptance.exchange(revision, family, request["challenge"], cutover, echo=True)
    else:
        response = acceptance.exchange(revision, family, cutover=cutover, echo=True, probe=probe)
        result = {**response, "checks": {"session_id": PROBE_SESSION, "list_count": 1, "find_found": False}}
    return json.dumps({"protocol": "codex-mailbox/deployment:v1", **result}, separators=(",", ":"), sort_keys=True)
