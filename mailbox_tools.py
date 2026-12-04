"""The mailbox's MCP tool catalog, implemented on the MCP 2 low-level API."""

import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from starlette.concurrency import run_in_threadpool

from deployment_acceptance import AcceptanceError
from deployment_echo import exchange as deployment_echo, parse as parse_deployment_echo, reserved_echo
from deployment_observations import MARKER, registry_evidence, release_registry
from mailbox_store import (
    DEFAULT_TASK_LIMIT, MAX_REQUEST_ID_BYTES, MAX_TASK_LIMIT, Mailbox, MailboxError, RequestIdConflict,
)
from submission_log import SubmissionTrace
from mailbox_session_metadata import enrich_sessions, read_bindings


TOOL_SECURITY = {"securitySchemes": [{"type": "oauth2", "scopes": ["mailbox:tools"]}]}
READ_ONLY = types.ToolAnnotations(readOnlyHint=True, openWorldHint=False)
ENQUEUE = types.ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                 idempotentHint=True, openWorldHint=False)


def _tool(name: str, description: str, schema: dict[str, Any], *, enqueue: bool = False,
          output_schema: dict[str, Any] | None = None) -> types.Tool:
    return types.Tool(name=name, description=description, inputSchema=schema,
                      outputSchema=output_schema, annotations=ENQUEUE if enqueue else READ_ONLY,
                      _meta=TOOL_SECURITY)


SESSION_FIELD = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
TASK_METADATA = {
    "type": "object",
    "properties": {
        "task_id": SESSION_FIELD, "session_id": SESSION_FIELD, "status": {"type": "string"},
        "created_at": {"type": "string"}, "updated_at": {"type": "string"},
        "report_ready": {"type": "boolean"},
        "request_id_sha256": {"anyOf": [{"type": "string"}, {"type": "null"}]},
    },
    "required": ["task_id", "session_id", "status", "created_at", "updated_at", "report_ready", "request_id_sha256"],
    "additionalProperties": False,
}


TOOLS = [
    _tool("ping", "Check whether the local mailbox is online.",
          {"properties": {}, "title": "pingArguments", "type": "object"},
          output_schema={"properties": {"result": {"title": "Result", "type": "string"}},
                         "required": ["result"], "title": "pingOutput", "type": "object"}),
    _tool("echo", "Receive a test message and return it.",
          {"properties": {"message": {"title": "Message", "type": "string"}},
           "required": ["message"], "title": "echoArguments", "type": "object"},
          output_schema={"properties": {"result": {"title": "Result", "type": "string"}},
                         "required": ["result"], "title": "echoOutput", "type": "object"}),
    _tool("list_sessions", "List registered mailbox sessions and metadata from explicit local Codex links.\n\n        Git fields describe the current checkout. Thread name and connection timestamps\n        describe the adapter's last observations. Unknown values are reported as 'unknown'.\n        ",
          {"properties": {}, "title": "list_sessionsArguments", "type": "object"},
          output_schema={"properties": {"result": {"items": {"additionalProperties": {"type": "string"},
                                                                    "type": "object"},
                                              "title": "Result", "type": "array"}},
                         "required": ["result"], "title": "list_sessionsOutput", "type": "object"}),
    _tool("send_prompt", "Store a prompt for a registered local session and return its task ID immediately.\n\n        Without request_id, identical text for the same session returns the existing task ID.\n        With request_id, retries of that ID and text return its task; a new ID may queue identical text.\n        This tool only queues the prompt.\n        ",
          {"properties": {
              "session_id": {"title": "Session Id", "type": "string"},
              "prompt": {"title": "Prompt", "type": "string"},
              "request_id": {"anyOf": [{"type": "string"}, {"type": "null"}],
                             "default": None, "title": "Request Id"},
           }, "required": ["session_id", "prompt"], "title": "send_promptArguments", "type": "object"},
          enqueue=True,
          output_schema={"additionalProperties": {"anyOf": [{"type": "string"}, {"type": "boolean"}]},
                         "title": "send_promptDictOutput", "type": "object"}),
    _tool("get_status", "Read the task status and its UTC timestamps once when asked. Do not poll.",
          {"properties": {"task_id": {"title": "Task Id", "type": "string"}},
           "required": ["task_id"], "title": "get_statusArguments", "type": "object"},
          output_schema={"additionalProperties": {"type": "string"},
                         "title": "get_statusDictOutput", "type": "object"}),
    _tool("get_report", "Read the task report once when asked. Returns ready=false if no report has been submitted.",
          {"properties": {"task_id": {"title": "Task Id", "type": "string"}},
           "required": ["task_id"], "title": "get_reportArguments", "type": "object"},
          output_schema={"additionalProperties": {"anyOf": [{"type": "string"}, {"type": "boolean"},
                                                                {"type": "null"}]},
                         "title": "get_reportDictOutput", "type": "object"}),
    _tool("list_tasks", "List a bounded newest-first window for one registered session. "
          "If truncated, increase the limit up to 100 or use find_task with the exact request ID. Do not poll.",
          {"type": "object", "properties": {"session_id": SESSION_FIELD,
                    "limit": {"type": "integer", "minimum": 1, "maximum": MAX_TASK_LIMIT, "default": DEFAULT_TASK_LIMIT}},
           "required": ["session_id"], "additionalProperties": False},
          output_schema={"type": "object", "properties": {"tasks": {"type": "array", "items": TASK_METADATA},
                                                          "truncated": {"type": "boolean"}},
                         "required": ["tasks", "truncated"], "additionalProperties": False}),
    _tool("find_task", "Find a submitted task by its exact request ID within one registered session. "
          "A miss is a point-in-time observation. Legacy submissions have no request ID. Do not poll.",
          {"type": "object", "properties": {"session_id": SESSION_FIELD,
                    "request_id": {"type": "string", "minLength": 1, "maxLength": MAX_REQUEST_ID_BYTES}},
           "required": ["session_id", "request_id"], "additionalProperties": False},
          output_schema={"type": "object", "properties": {"found": {"type": "boolean"},
                                                         "task": {"anyOf": [TASK_METADATA, {"type": "null"}]}},
                         "required": ["found", "task"], "additionalProperties": False}),
]


DEPLOYMENT_TOOL = "deployment_acceptance"
DEPLOYMENT_DESCRIPTOR = _tool(
    DEPLOYMENT_TOOL,
    "Read an active cutover challenge with no arguments. Only after explicit owner approval "
    "and remote verification, acknowledge that exact cutover with its returned cutover and challenge. "
    "Do not display or log the challenge. This tool never submits a Codex task.",
    {"type": "object", "additionalProperties": False, "properties": {
        "cutover": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
        "challenge": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    }, "oneOf": [{"maxProperties": 0}, {"required": ["cutover", "challenge"]}]},
    enqueue=True,
)



def _object(properties, required=()):
    return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}


_RUNTIME_VERSION = {"type": "string", "pattern": r"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$"}
_RUNTIME_DIGEST = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_RUNTIME_IDENTITY = {"version": _RUNTIME_VERSION, "sha256": _RUNTIME_DIGEST, "incarnation_sha256": _RUNTIME_DIGEST}
_RUNTIME_STATUS = {"enum": ["qualified", "read_only", "unqualified", "protocol_incompatible",
                            "identity_unavailable", "connection_unavailable"]}
_JOB_FIELDS = {"job_id": SESSION_FIELD, "state": {"enum": ["requested", "running", "inconclusive", "interrupted"]},
               "write_eligible": {"const": False}, "evidence_sha256": _RUNTIME_DIGEST,
               "evidence": _object({
                   "contract": {"const": "mailbox-native-evidence-v1"}, "harness_sha256": _RUNTIME_DIGEST,
                   "job_id": SESSION_FIELD, "observed_unix": {"type": "number"},
                   "expires_unix": {"type": "number"}, "policy_revision_sha256": _RUNTIME_DIGEST,
                   "identity": _object(_RUNTIME_IDENTITY, _RUNTIME_IDENTITY), "sandbox_verified": {"type": "boolean"},
                   "actual_native": _object({
                       "handshake": {"type": "boolean"}, "unknown_thread_rejected": {"type": "boolean"},
                       "bound_thread_read": {"type": "boolean"}, "actual_queue_ack": {"type": "boolean"},
                       "reconnect_correlation": {"enum": ["queue", "user_item", "not_observed"]},
                       "history_read": {"type": "boolean"},
                       "discarded_ack_correlation": {"enum": ["queue", "user_item", "not_observed"]},
                       "observed_turn_states": {"type": "array", "maxItems": 4,
                                                "items": {"enum": ["inProgress", "completed", "interrupted", "failed"]}},
                   }), "schema_sha256": {"type": "object", "maxProperties": 6,
                                        "additionalProperties": _RUNTIME_DIGEST},
                   "schema_differences_from_0_174_0": {"type": "array", "maxItems": 6, "items": {"type": "string"}},
                   "synthetic_dispatcher": {"const": "separate_regression_suite_not_this_job"},
                   "write_eligible": {"const": False},
                   "limitation": {"enum": ["positive_terminal_and_lost_ack_contract_unproven",
                                           "sandbox_or_candidate_check_inconclusive"]},
               })}
_JOB_OUTPUT = _object(_JOB_FIELDS, ("job_id", "state", "write_eligible"))
RUNTIME_EVIDENCE_TOOLS = (
    _tool("runtime_status", "Read the current mailbox App Server compatibility observation.",
          _object({}), output_schema=_object({**_RUNTIME_IDENTITY, "state": _RUNTIME_STATUS}, ("state",))),
    _tool("request_runtime_qualification", "Start a bounded native evidence diagnostic only for an exact locally authorized runtime. This cannot approve dispatch.",
          _object(_RUNTIME_IDENTITY, _RUNTIME_IDENTITY), enqueue=True, output_schema=_JOB_OUTPUT),
    _tool("runtime_qualification_result", "Read the bounded evidence for your current exact qualification job. Do not poll.",
          _object({"job_id": SESSION_FIELD}, ("job_id",)), output_schema=_JOB_OUTPUT),
)
RUNTIME_EVIDENCE_NAMES = frozenset(tool.name for tool in RUNTIME_EVIDENCE_TOOLS)

class ToolFailure(Exception):
    pass


def ping() -> str:
    """Check whether the local mailbox is online."""
    return "Local Codex Mailbox is online."


def echo(message: str) -> str:
    """Receive a test message and return it."""
    return f"Message received locally: {message}"


async def mailbox_call(operation, *arguments):
    try:
        return await run_in_threadpool(operation, *arguments)
    except MailboxError as error:
        raise ToolFailure(str(error)) from None
    except sqlite3.Error:
        raise ToolFailure("The private message database is temporarily unavailable.") from None


async def submit_tool(mailbox: Mailbox, args: dict) -> types.CallToolResult:
    session = args.get("session_id")
    request_id = args.get("request_id")
    trace = SubmissionTrace(mailbox.database.parent, session, request_id)
    trace.record("observed")
    try:
        prompt = args.get("prompt")
        if not isinstance(prompt, str):
            raise MailboxError("Invalid tool arguments.")
        result = await run_in_threadpool(mailbox.send_prompt, session, prompt, request_id)
    except RequestIdConflict as error:
        trace.record("idempotency_conflict")
        raise ToolFailure(str(error)) from None
    except MailboxError as error:
        trace.record("validation_rejected")
        raise ToolFailure(str(error)) from None
    except sqlite3.Error:
        trace.record("store_error")
        raise ToolFailure("The private message database is temporarily unavailable.") from None

    task_id = result["task_id"]
    trace.record("duplicate" if result["duplicate"] else "committed", task_id)
    try:
        response = types.CallToolResult(
            content=[types.TextContent(text=json.dumps(result, ensure_ascii=False))],
            structuredContent=result,
        )
    except Exception:
        trace.record("response_preparation_failed", task_id)
        raise
    trace.record("response_prepared", task_id)
    return response


def register_tools(server: Server, mailbox: Mailbox, scope: str, adapter_db: Path | None = None,
                   *, acceptance=None, revision=None, family=None, runtime=None, events_catalog=None, event_definitions=None, evidence_root=None) -> None:
    # Keep `scope` in the signature for compatibility with callers; the stable catalog's
    # security metadata uses the single mailbox tools scope.
    tools = [tool.model_copy(update={"meta": {"securitySchemes": [{"type": "oauth2", "scopes": [scope]}]}})
             for tool in (TOOLS if acceptance is None else [*TOOLS, DEPLOYMENT_DESCRIPTOR])]
    if evidence_root is not None:
        tools.extend(RUNTIME_EVIDENCE_TOOLS)
        evidence_lock = asyncio.Lock()
        status_cache = (0, {"state": "connection_unavailable"})

    def registered_sessions():
        sessions = mailbox.list_sessions()
        bindings = read_bindings(adapter_db) if sessions and adapter_db is not None else {}
        return enrich_sessions(sessions, bindings)

    async def list_tools(_context, _params):
        return types.ListToolsResult(tools=tools)

    async def call_tool(_context, params: types.CallToolRequestParams):
        nonlocal status_cache
        args = params.arguments or {}
        eligible = family() if family is not None else None
        started = acceptance.clock() if acceptance is not None and eligible else None
        try:
            if params.name == "ping":
                result: Any = ping()
                wrap = True
            elif params.name == "echo":
                message = args["message"]
                if acceptance is not None and reserved_echo(message):
                    if set(args) != {"message"}:
                        raise ToolFailure("Deployment acceptance unavailable or invalid.")
                    try:
                        request = parse_deployment_echo(message)
                        attested = catalog = None
                        pinned = await run_in_threadpool(
                            acceptance.uses_release_registry, revision, request["cutover"])
                        if request["op"] == "probe" or pinned:
                            tool_handler = server.get_request_handler("tools/list")
                            if events_catalog is None or tool_handler is None:
                                raise AcceptanceError()
                            listed = await tool_handler.handler(_context, types.PaginatedRequestParams())
                            event_tools = await events_catalog()
                            attested = registry_evidence(listed, event_tools)
                            if pinned:
                                if event_definitions is None:
                                    raise AcceptanceError()
                                catalog = release_registry(listed, event_tools, await event_definitions())
                        result = await run_in_threadpool(
                            deployment_echo, message, acceptance, revision, eligible,
                            mailbox, runtime, attested, catalog)
                    except (AcceptanceError, MailboxError, OSError, sqlite3.Error):
                        raise ToolFailure("Deployment acceptance unavailable or invalid.") from None
                else:
                    result = echo(message)
                wrap = True
            elif params.name == "list_sessions":
                result = await mailbox_call(registered_sessions)
                wrap = True
            elif params.name == DEPLOYMENT_TOOL and acceptance is not None:
                if set(args) not in (set(), {"cutover", "challenge"}) or any(not isinstance(value, str) for value in args.values()):
                    raise ToolFailure("Deployment acceptance unavailable or invalid.")
                try:
                    result = await run_in_threadpool(
                        acceptance.exchange, revision, family(), args.get("challenge"), args.get("cutover"))
                except (AcceptanceError, OSError, sqlite3.Error):
                    raise ToolFailure("Deployment acceptance unavailable or invalid.") from None
                wrap = False
            elif evidence_root is not None and params.name in RUNTIME_EVIDENCE_NAMES:
                from runtime_evidence import EvidenceError, evidence_store, observe, start_request

                if not eligible or adapter_db is None:
                    raise ToolFailure("A current Tools grant is required.")
                try:
                    if params.name == "runtime_qualification_result":
                        if set(args) != {"job_id"}:
                            raise EvidenceError("Expected an opaque qualification job ID.")
                        result = await run_in_threadpool(evidence_store(evidence_root).result, eligible, args["job_id"])
                    else:
                        if evidence_lock.locked():
                            raise EvidenceError("Runtime observation is busy.")
                        async with evidence_lock:
                            if params.name == "runtime_status":
                                if args:
                                    raise EvidenceError("Runtime status takes no arguments.")
                                now = asyncio.get_running_loop().time()
                                if now >= status_cache[0]:
                                    observed = await observe(adapter_db)
                                    status_cache = (asyncio.get_running_loop().time() + 5, observed)
                                result = status_cache[1]
                            else:
                                if acceptance is not None and await run_in_threadpool(acceptance.admissions_closed):
                                    raise EvidenceError("Deployment verification is active.")
                                result = await start_request(evidence_root, adapter_db, eligible, args)
                    wrap = False
                except EvidenceError as error:
                    raise ToolFailure(str(error)) from None
                except (OSError, sqlite3.Error, ValueError, RuntimeError):
                    raise ToolFailure("Runtime evidence is unavailable.") from None
            elif params.name == "send_prompt":
                if acceptance is not None:
                    try:
                        closed = await run_in_threadpool(acceptance.admissions_closed)
                    except (AcceptanceError, OSError, sqlite3.Error):
                        closed = True
                    if closed:
                        raise ToolFailure("Mailbox submissions are paused during deployment verification.")
                return await submit_tool(mailbox, args)
            elif params.name == "list_tasks":
                result = await mailbox_call(mailbox.list_tasks, args["session_id"], args.get("limit", DEFAULT_TASK_LIMIT))
                wrap = False
            elif params.name == "find_task":
                result = await mailbox_call(mailbox.find_task, args["session_id"], args["request_id"])
                wrap = False
            elif params.name == "get_status":
                result = await mailbox_call(mailbox.get_status, args["task_id"])
                wrap = False
            elif params.name == "get_report":
                result = await mailbox_call(mailbox.get_report, args["task_id"])
                wrap = False
            else:
                return types.CallToolResult(content=[types.TextContent(text="Unknown mailbox tool.")], isError=True)
        except ToolFailure as error:
            return types.CallToolResult(content=[types.TextContent(text=str(error))], isError=True)
        except (KeyError, TypeError):
            return types.CallToolResult(content=[types.TextContent(text="Invalid tool arguments.")], isError=True)

        structured = {"result": result} if wrap else result
        if params.name in {"ping", "echo"}:
            content = [types.TextContent(text=result)]
        elif params.name == "list_sessions":
            content = [types.TextContent(text=json.dumps(item, ensure_ascii=False)) for item in result]
        else:
            content = [types.TextContent(text=json.dumps(structured, ensure_ascii=False))]
        response = types.CallToolResult(content=content, structuredContent=structured)
        marker = args.get("message") if params.name == "echo" else None
        if (eligible and acceptance is not None and runtime is not None
                and (params.name in {"ping", "list_sessions"}
                     or (isinstance(marker, str) and len(marker) == len(MARKER) + 32 and marker.startswith(MARKER)))):
            try:
                await run_in_threadpool(acceptance.observe, revision, eligible, params.name, result, runtime,
                                        started=started, marker=marker)
            except (AcceptanceError, OSError, sqlite3.Error, ValueError):
                # Ordinary tool semantics are invariant. Missing evidence blocks the probe.
                pass
        return response

    server.add_request_handler("tools/list", types.PaginatedRequestParams, list_tools)
    server.add_request_handler("tools/call", types.CallToolRequestParams, call_tool)
