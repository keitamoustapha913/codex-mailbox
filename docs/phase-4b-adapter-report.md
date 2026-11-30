# Phase 4B — Local Codex adapter implementation report

## Runtime and persistence

The adapter is a separate owner-run process. Its local CLI is codex_adapter.py.
The registry maps a mailbox session ID to an exact Codex thread UUID, a local
name, a private Unix socket, an expected working directory, and an explicit
saved-thread resume setting. Discovery creates no mappings. The existing
OAuth endpoint exposes the same six MCP tools.

The adapter uses WebSocket framing directly over the Unix socket. It gates
on Codex CLI and App Server 0.172.0 and negotiates the experimental API. The
server version check allows the TUI's own product name in the user agent of
a shared server. The socket target must be owner-only. On Linux, peer UID
verification runs before JSON-RPC initialization. A link keeps the advertised
alias and validates its current target on every reconnect.

A live-only link confirms execution from a correlated saved turn and thread
state without subscribing to the TUI's approval requests. An owner who enables
saved-thread resume also permits the adapter to subscribe to notifications.
The adapter submits no sandbox or approval overrides. Its client observes
recognized server requests without responding. The configured local Codex
interface remains responsible for approvals and user input.

The mailbox migration preserves task IDs, messages, reports, and legacy
deduplication. An optional request ID lets ChatGPT retry a request safely
within one mailbox session or intentionally send identical text again with
a new ID. A reused ID with different text is rejected.

The service handles one unfinished task per linked session while independent
sessions progress concurrently. The mailbox atomically claims the oldest
pending task. Before sending, the adapter commits intent to a separate
SQLite journal and marks the attempt in the mailbox. The journal stores
queue, user item, turn, and final item IDs as they become known, along with
dispatch and recovery state and timestamps. It stores no prompt or report
text. A lost reply or replaced journal cannot trigger an automatic resend
of uncertain work.

The adapter correlates the mailbox task ID with the Codex client message ID.
It reconciles queue and paginated history after disconnection. Queue
acceptance is reported as queued. Actual turn evidence establishes running
and human-wait states. A short handoff window gives an acknowledged queue
entry time to appear in history. Successful completion requires one
consistent final-answer item in the successful correlated turn. The
mailbox stores that item's exact text. Failed and interrupted turns retain
separate statuses and a sanitized outcome. Connection errors are reported
as local adapter health.

The owner can end tracking or authorize one uncertain retry through the
local CLI. A retry still reconciles queue and history first. The CLI rejects
a retry when an accepted queue or turn ID is already known.

## Verification

| Test | Result |
| --- | --- |
| Automated suite | **51 tests passed**, including the 11 original mailbox and OAuth tests. New coverage includes RPC and socket validation, private alias and version compatibility, approval passivity, migration, request ID deduplication, atomic claims, reconciliation, and exact report selection. |
| Idle interactive link | The actual adapter CLI linked a disposable open TUI. Harmless prompts completed in that thread without terminal input. |
| Busy turn | A mailbox prompt reached queued while a separate harmless Codex turn was already active. The mailbox prompt then ran in a distinct turn and produced one correlated user item. |
| Context and exact report | Successive prompts preserved context. The retained report exactly matched the correlated Codex final-answer item. |
| Independent sessions | Two linked disposable threads on one private socket completed independent requests. A second task for the same link stayed pending while its predecessor ran. |
| Adapter restart | Stopping the adapter while a disposable task was running and restarting it recovered the report. Codex history contained one user item for that task ID. |
| App Server restart | The adapter stayed alive while its disposable App Server stopped mid-turn. It reconnected to the replacement process, retained the same queue and turn IDs, and recorded interrupted. History contained one matching user item. |
| Ambiguous dispatch | A simulated lost-observation boundary in the scratch journal was reconciled against a real disposable App Server. The task required review, the next task stayed pending, and the uncertain request was absent from both queue and history. The local abandon command ended tracking. Automated tests also covered an accepted write with a lost acknowledgement and recovery with a replacement journal. |
| Failed turn | A disposable invalid-model test produced a real failed execution and a sanitized mailbox outcome. |
| Human approval | A live disposable TUI entered waiting-on-approval status and the mailbox task reached awaiting approval. The TUI stayed open and the test file remained absent. The adapter sent no approval response. The automated suite also covered awaiting user input. |
| Unlink and persistence | Unlink prevented new automatic dispatch. Reports survived a database reopen. Authenticated MCP returned the exact report from a live disposable turn. An unauthenticated request received HTTP 401. |
| Existing deployment | After restarting the mailbox on port 30333, the existing authenticated connection retrieved the earlier completed communication-test task. An unauthenticated loopback request received HTTP 401. The ngrok process remained on its existing listener. The default adapter journal was absent. |

Live verification used disposable profiles, private Unix sockets, scratch
mailbox and adapter state, and existing subscription authentication. The
temporary login snapshots were removed when the disposable runtimes exited.

## Limitations

- The experimental API is pinned to 0.172.0. Revalidate the generated
  protocol and runtime tests before upgrading either side.
- Exactly-once execution cannot be guaranteed across Codex and the mailbox.
  Codex may execute the same client message ID twice. An explicit uncertain
  retry accepts that risk.
- A live-only link waits for its thread to load on the configured server.
  Another process can retain the writer even while its TUI is idle.
  Queued work paused after an interruption may need the owner to resume it
  through Codex.
- Reconciliation uses bounded pages. If available evidence cannot establish
  a single result, use the local review path.
- The report filter holds recognizable credential patterns for review.
  Arbitrary secrets cannot be identified reliably in free text. Link only
  sessions whose outputs are appropriate to send back to ChatGPT.
- Unlinking requires any unfinished dispatch to complete or be resolved.

See the [README](../README.md) for linking, startup, shutdown, recovery, and
troubleshooting commands. Production dispatch requires the owner to link a
session and start the adapter.
