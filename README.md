# Codex Mailbox

The mailbox serves MCP at `/mcp` via OAuth with PKCE S256. It listens on
`127.0.0.1:30333` behind the existing ngrok HTTPS tunnel. Keep ngrok traffic
inspection disabled.

## Quickstart

Install the launcher for your account. The bootstrap command installs only the
launcher, so it is safe to run while the stack is already in use.

```bash
cd ~/master-workspace-5/codex-mailbox
uv run --locked python mailbox_manager.py install
```

The launcher lives at `~/.local/bin/codex-mailbox`. Add `~/.local/bin` to your
PATH if your shell does not search it. Keep the project at its installed path
or rerun the bootstrap command after moving it.

```bash
codex-mailbox setup
codex-mailbox status
codex-mailbox link
codex-mailbox list
```

`setup` validates your installation and starts or reuses the local stack.
It records the existing ngrok domain when the HTTPS tunnel is active. On the
first run with the tunnel offline, start your existing tunnel first or pass
its assigned address with `codex-mailbox setup --ngrok-origin https://YOUR_ASSIGNED_HOST`.
The pinned domain is used for future starts. Follow the setup diagnostic if
Codex needs a ChatGPT sign-in or ngrok needs account configuration.

Open a dedicated Codex session on the shared daemon for your first test.
The `link` picker defaults to loaded threads and asks for a mailbox name.
Use `codex-mailbox link --include-saved` to include saved threads. The link
remains live-only unless you explicitly authorize saved-thread resume. For
scripts, pass `--thread UUID_OR_EXACT_NAME --yes`. Add `--allow-resume` only
when you want the adapter to open that saved thread.

```bash
codex-mailbox unlink
codex-mailbox start
codex-mailbox stop
codex-mailbox restart
codex-mailbox logs --lines 20
```

`unlink` asks for confirmation, stops submissions to that mailbox session,
and preserves its tasks, reports, and Codex thread. It refuses a link with
pending or unfinished mailbox tasks. For scripts, use `unlink --session ID_OR_EXACT_NAME --yes`.
The standalone adapter CLI retains its original unlink behavior for manual
mailbox workflows.

`stop` and `restart` manage only processes launched by this CLI and verified
by their saved identities. The shared Codex daemon, its TUI and turns, and any
independently started mailbox, adapter, or ngrok process stay under their
original management. Lifecycle logs contain sanitized process events. They
are not a copy of subprocess output. Use `status` to distinguish owned from
reused processes.

If a start fails, use `status` and `logs` to find the failing component.
Leave an independently managed process with its owner or stop it using its
original controls after current work has been collected. Use the local
`uv run --locked codex_adapter.py review TASK_ID` command for uncertain dispatch.

## Optional Work notifications

Report-ready notifications are off by default. Connect them through the
dedicated private `/events/mcp` plugin with a separate Events-only OAuth grant.
The existing `/mcp` connection serves mailbox pull tools. Use
`codex-mailbox notifications status` for local notification counts.
See the [dedicated Events runbook](docs/phase-6g-dedicated-events.md) for
deployment, owner consent, the one-event Work trial and rollback.

## Connect ChatGPT OAuth

1. Run `codex-mailbox setup` or confirm `codex-mailbox status` reports the
   mailbox and ngrok are ready. For a manually managed installation, keep the
   server and its existing tunnel forwarding to `127.0.0.1:30333`.
2. Copy the public MCP URL shown by `setup`, or use this command from the
   project directory to print only the public endpoint.

   ```bash
   uv run --locked python -c 'from oauth_server import get_tunnel_origin; print(get_tunnel_origin() + "/mcp")'
   ```

3. In ChatGPT on the web, open Plugins, select the plus button, and choose
   **Add custom MCP server**. Enter the public MCP URL, select **OAuth**,
   and choose **Client ID Metadata Document (CIMD)**. The stable ChatGPT
   client metadata document and callback are discovered automatically.
4. Install or connect the plugin. If ngrok shows its browser warning,
   confirm the hostname and select **Visit Site**. When ChatGPT opens the
   mailbox approval page, run `uv run --locked server.py approve` on the mailbox host as the
   local owner. Enter the request reference shown in that browser, then
   select **Continue** on the approval page. The reference expires after
   five minutes. Approve only a request you started from ChatGPT.
5. Try `ping` and then `echo` with a non-sensitive test message.

If the browser is interrupted before returning to ChatGPT, retry **Continue**
in the same browser. The callback can be retried while its code is still valid
and unredeemed. For a missing or expired request, start a fresh authorization
from ChatGPT.

The mailbox applies the existing `mailbox:tools` OAuth scope to all eight tools.

### Session metadata

`list_sessions()` still returns `session_id`, `name`, and `created_at` for each
registered mailbox session. For an explicit owner-approved Codex link, it adds
the absolute `working_directory`, last observed `codex_thread_name`, and
adapter `connection_state`. An unlinked registration remains visible with
`link_state: unlinked` and `unknown` for its checkout and connection fields.
The authenticated response shares these local names and paths with ChatGPT.

Git fields include `repository_name`, `repository_root`, `repository_common_dir`,
`worktree_name`, `worktree_path`, and `worktree_kind` (`main`, `linked`,
`non_git`, or `unknown`). `current_checkout_branch` and `current_checkout_head`
describe the checkout at `checkout_observed_at`. A detached checkout has
`current_checkout_head: detached` and no known branch. These are current
checkout details with no inference about the thread's historical branch.
Missing Git, an unavailable checkout, or a probe timeout leaves the affected
fields `unknown`. The separate `thread_name_observed_at` and
`connection_observed_at` fields timestamp the adapter's last observations.
A connection observation older than 45 seconds is `stale`.

`codex-mailbox list` also shows the Codex name, worktree, and current checkout
for each link. The MCP listing accepts no paths and reads no prompts, reports,
or remote URLs. A manually configured `server.py --adapter-state-dir DIR` can
read the same private directory used by the adapter's `--state-dir DIR`.

After upgrading, restart the mailbox server to load the enriched response and
restart the adapter to populate names for existing links. Wait for in-flight
reports to be collected first. For the original manually managed stack, stop
the mailbox with Ctrl+C in its own terminal, then run
`uv run --locked server.py serve` from the project with the same existing
settings. Run `uv run --locked codex_adapter.py stop`, then
`uv run --locked codex_adapter.py start` in its local terminal. Keep ngrok and
the shared Codex App Server running. The adapter creates the metadata table
on startup and retains links, tasks, reports, and OAuth grants. Run
`codex-mailbox status`, then call `list_sessions()` again in ChatGPT. The tool
name and string-valued response schema are unchanged. Refresh the ChatGPT
tools only if the client still shows the old tool description or results.
It stores credential digests in a private SQLite database under `.mailbox_oauth/`. Access
tokens last up to 15 minutes. Refresh tokens rotate within a 30-day grant.
The local owner can revoke pull grants and pending pull approvals with
`uv run --locked server.py revoke-all`. Add `--events` to revoke only
the separate Events grants and approvals. Affected connections must
authorize again.

The legacy proof-of-concept entry point is `legacy_server.py`. It is
retained for rollback and must use port 30333 only when OAuth is stopped.

## Exchange messages

Run the following commands on the mailbox host as the local owner. Commands
return JSON. Keep the returned session ID and use the task ID from ChatGPT or
from the pending list.

```bash
uv run --locked mailbox_cli.py register "My local session"
uv run --locked mailbox_cli.py pending SESSION_ID
uv run --locked mailbox_cli.py claim SESSION_ID
uv run --locked mailbox_cli.py claim SESSION_ID --task-id TASK_ID
uv run --locked mailbox_cli.py set-status SESSION_ID TASK_ID running
uv run --locked mailbox_cli.py submit-report SESSION_ID TASK_ID < report.txt
uv run --locked mailbox_cli.py unregister SESSION_ID
```

Use either claim command. Without `--task-id`, it claims the oldest pending
task and returns `null` if the queue is empty. Claiming returns the prompt and
moves the task to `claimed`. Mark it `running` before publishing a report.
`submit-report` moves it to `completed`. Add `--failed` to publish a failure
report and move it to `failed`. An identical report retry returns the existing
status. Unregistering hides the session from ChatGPT and stops new prompts.
Existing tasks and reports remain available, and the local owner can still
finish queued work using the original session ID.

In ChatGPT, ask the mailbox to list registered sessions, then ask it to send
your prompt to the chosen session. Keep the returned task ID. Ask for its
status or report when you want to check it. Each check returns immediately,
including when a report is still pending. If ChatGPT shows only `ping` and
`echo`, refresh the plugin's tool list or reconnect the existing OAuth
connection to the same `/mcp` endpoint.

The mailbox transports text only. A local session owner handles the prompt and
submits the report manually unless they explicitly link the session to the
local Codex adapter. Prompts and reports may each contain up to 256 KiB of UTF-8
text.

`send_prompt(session_id, prompt, request_id)` accepts an optional caller-generated
request ID. Reuse that ID when retrying one request. Use a fresh ID when you want
identical prompt text to run again in the same session. Reusing an ID with
different text is rejected. Calls without a request ID keep their original
text-based deduplication, including after a restart.


### Find a submission after a missing acknowledgement

Choose a unique, opaque `request_id` for each intended assignment **before**
calling `send_prompt`. Keep that ID and the exact prompt for any authorized
retry.

1. If the task ID is missing, call `find_task(session_id, request_id)` once
   with the original ID. A match can be used directly with `get_status`.
   Leave the existing task queued if its current status calls for waiting.
2. A miss returns `{"found": false, "task": null}`. This is a point-in-time
   result, and a concurrent submit can still commit. An empty or invalid
   request ID is a validation error. Legacy sends without a request ID
   cannot be found by key.
3. For a legacy send, inspect `list_tasks(session_id, limit)` using the
   original session and expected time. The default is 20 and the allowed
   range is 1–100. The newest creation time appears first, with insertion
   order breaking ties. If `truncated` is true, increase the limit up to
   100 or use exact lookup with the original key when available. There is
   no older-page cursor.
4. Retry only when separately authorized and necessary. Reuse the same
   session, exact request ID and identical prompt. Preserve the lack of a
   request ID for an exact retry of a known legacy send. A fresh key is for
   a different intended assignment. Do not retry merely to obtain status,
   or poll automatically.

Both tools are read-only and use the existing `mailbox:tools` authorization.
The requested session must still be registered. Entries contain task and
session IDs, status, UTC timestamps, report availability, and a SHA-256 of
the exact UTF-8 request ID when one exists. Legacy entries have a null
digest. The tools omit raw request IDs, prompts and reports. Generate
opaque request IDs and keep secrets out of them. The Events resource has
no callable tools.

### Local submission diagnostics

The authenticated `send_prompt` handler writes best-effort JSON Lines
to `.mailbox_messages/submissions.jsonl`, next to its message database.
Rotation replaces `submissions.jsonl.1` when the current file reaches
256 KiB. Both files require mode 0600 within the owner-only 0700 directory.
At most two managed files of 256 KiB each are retained. The server may
drop records when the log directory is busy or unavailable. Log failures
do not affect submission or idempotency.

Each record contains a UTC timestamp, server-generated correlation ID,
and a fixed phase. A syntactically valid session ID, a SHA-256 of a valid
bounded request ID and a server-produced task ID appear where available.
Phases are `observed`, `validation_rejected`, `idempotency_conflict`,
`store_error`, `committed`, `duplicate`, `response_prepared`, and
`response_preparation_failed`. The latter two describe local response
construction. They give no evidence that ChatGPT received the response.
Authentication, transport or schema failures before the handler, and
upstream delivery errors after it returns, have no attributed entry.
The log contains no prompt or response bodies, raw request IDs,
exception details or authorization data.

Message data is stored in `.mailbox_messages/messages.db`, separately from
OAuth credentials. The message directory has mode `0700` and the database has
mode `0600`. Both state directories are excluded from Git. Prompts are written
to CLI output only when claimed. Reports are read from standard input and
returned through the authenticated MCP tool.

## Link Codex to the mailbox

The separate local adapter supports Codex CLI and App Server **0.172.0**. Run
the commands on the mailbox host as the local owner. The socket defaults to
the local Codex daemon's control socket. For a TUI using an explicit socket,
provide the same advertised socket to the adapter. Discovery lists threads
without creating links.

```bash
uv run --locked codex_adapter.py discover --socket /absolute/private/app-server.sock
uv run --locked mailbox_cli.py register "My linked Codex session"
uv run --locked codex_adapter.py link SESSION_ID THREAD_UUID \
  --socket /absolute/private/app-server.sock --cwd /absolute/project/path
uv run --locked codex_adapter.py list
uv run --locked codex_adapter.py start
```

The default link works while the thread is already loaded on its App Server.
Add `--allow-resume` when linking to authorize the adapter to open that saved
thread and subscribe to its notifications. A live-only link reads persisted
turn status to stay out of the TUI's approval request route. The adapter keeps
the linked thread's sandbox and approval policy. Resolve approvals and answer
questions through the configured local Codex interface.

Keep `start` running in a local terminal. In another terminal, inspect or stop
it with the commands below. Stopping the adapter leaves any Codex work already
accepted by the App Server under Codex's control. Restart using the original
state directories to reconcile that work.

```bash
uv run --locked codex_adapter.py status
uv run --locked codex_adapter.py stop
uv run --locked codex_adapter.py unlink SESSION_ID
```

Unlinking stops automatic dispatch and keeps persisted mailbox results. An
unfinished adapter task must reach a terminal state or be resolved through
local review before the link can be removed. The session registration remains
available for manual mailbox use. Run `mailbox_cli.py unregister SESSION_ID`
to remove it from ChatGPT's session list as well.

### Recover a dispatch

The adapter journals dispatch intent in `.mailbox_adapter/adapter.db`, a
private database separate from messages and OAuth credentials. Queue acceptance
produces `queued`. The adapter marks a task `running` only after finding its
correlated Codex turn. The task can then report `awaiting_approval`,
`awaiting_user_input`, `completed`, `failed`, or `interrupted`. A connection
problem appears in local adapter health. An unresolved submission or missing
final response appears as `recovery_required`.
For a completed turn with a verified saved assistant response, see the
[local report recovery runbook](docs/phase-6h-mailbox-recovery.md).

```bash
uv run --locked codex_adapter.py review TASK_ID
uv run --locked codex_adapter.py review TASK_ID --abandon
uv run --locked codex_adapter.py review TASK_ID --retry-uncertain
```

Start with the read-only review command and inspect the local Codex session.
`--abandon` ends mailbox tracking and leaves Codex execution alone. Use
`--retry-uncertain` only after owner review accepts the possibility of a
duplicate. The adapter rereads queue and history before consuming that
authorization. It refuses a retry when it has already recorded a confirmed
queue or turn ID. Independent Codex and mailbox transactions cannot provide
an exactly-once guarantee.

For a stale link, check the socket and working directory with `discover` and
`status`. Keep the advertised private alias in the link. A replacement App
Server on that alias can have a different private socket target. Reopen a
live-only TUI thread when the adapter is waiting for it. When a prompt is
queued behind an interrupted turn, use the local Codex interface to decide
when it should continue. Reconnect the same TUI for pending human decisions.

On successful completion the report contains the exact `final_answer` text
from the correlated turn. Unclear final responses and recognizable credential
patterns are held for review. Review the local thread before sharing its
output because arbitrary secret text cannot be recognized reliably. Adapter
status displays dispatch metadata only.

## Verify

```bash
uv run --locked python -m unittest discover -s tests
```

The browser regression uses an installed Chromium or Google Chrome and OpenSSL
to run against a local HTTPS test server.

See the [OpenAI plugin authentication guide](https://developers.openai.com/plugins/build/auth)
and the [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
