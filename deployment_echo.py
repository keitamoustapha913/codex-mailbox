"""Exact opt-in protocol over the unchanged authenticated echo descriptor."""

import hashlib
import json
import re

from deployment_acceptance import AcceptanceError, PROBE_SESSION, probe_request_id
from mailbox_store import MailboxError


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


def exchange(message, acceptance, revision, family, mailbox, runtime, registry, release_registry=None):
    request = parse(message)
    if request["revision"] != revision or acceptance is None:
        raise AcceptanceError()
    cutover = request["cutover"]

    selected_registry = registry if release_registry is None else release_registry

    def probe():
        absent = hashlib.sha256(("absent-session:" + cutover).encode()).hexdigest()[:32]
        for operation, argument in ((mailbox.list_tasks, 1), (mailbox.find_task, probe_request_id(cutover))):
            try:
                operation(absent, argument)
            except MailboxError as error:
                if str(error) != "Session is not registered.":
                    raise AcceptanceError() from None
            else:
                raise AcceptanceError()
        recent = mailbox.list_tasks(PROBE_SESSION, 1)
        lookup = mailbox.find_task(PROBE_SESSION, probe_request_id(cutover))
        rows = recent["tasks"]
        if (len(rows) != 1 or rows[0]["session_id"] != PROBE_SESSION
                or lookup != {"found": False, "task": None}):
            raise AcceptanceError()
        return {"registry": selected_registry, "absent_session": {"list_tasks": True, "find_task": True},
                "list_count": len(rows), "find_found": lookup["found"]}

    if request["op"] == "ack":
        result = acceptance.exchange(revision, family, request["challenge"], cutover, echo=True, runtime=runtime,
                                     live_registry=release_registry)
    else:
        response = acceptance.exchange(revision, family, cutover=cutover, echo=True, probe=probe, runtime=runtime,
                                       live_registry=release_registry)
        result = {**response, "checks": {"session_id": PROBE_SESSION, "list_count": 1, "find_found": False,
                                          "registry": selected_registry,
                                          "absent_session": {"list_tasks": True, "find_task": True}}}
    return json.dumps({"protocol": "codex-mailbox/deployment:v1", **result}, separators=(",", ":"), sort_keys=True)
