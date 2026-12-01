# Phase 6G dedicated Events connector

## Architecture and OAuth boundaries

Both resources use the existing ngrok origin and local listener on
`127.0.0.1:30333`. The pull resource retains its six MCP tools and
existing OAuth database. The Events resource has a distinct server
identity, **Codex Mailbox Notifications** version **1.0.0**, an empty
tool catalog and three Events methods. It has no mailbox prompt, report
or session-list API.

Let `ORIGIN` be `https://thumping-grove-curry.ngrok-free.dev`.

| | Existing pull plugin | New private Events plugin |
|---|---|---|
| MCP URL and token audience | `ORIGIN/mcp` | `ORIGIN/events/mcp` |
| Protected-resource metadata | `ORIGIN/.well-known/oauth-protected-resource/mcp` | `ORIGIN/.well-known/oauth-protected-resource/events/mcp` |
| Issuer | `ORIGIN/` | `ORIGIN/events` |
| Authorization server metadata | `ORIGIN/.well-known/oauth-authorization-server` | `ORIGIN/.well-known/oauth-authorization-server/events` |
| Authorization, token and revocation | `/authorize`, `/token`, `/revoke` | `/events/authorize`, `/events/token`, `/events/revoke` |
| Challenge and new OAuth grants | `mailbox:tools` | `mailbox:events` |
| Private credentials | `.mailbox_oauth/mailbox.db` | `.mailbox_oauth/mailbox-events.db` |

Both accept the known ChatGPT CIMD client and stable redirect URI. PKCE S256,
browser state, issuer identification, the exact resource and owner consent
are enforced. Each resource has one scope default for requests that omit
scope. Explicit invalid or combined requests are rejected. The Events default
still requires visible approval and a typed `YES` at the local terminal.
Existing pull access and refresh semantics remain in place. Codes, access
tokens, refresh tokens and revocations are checked against the selected
resource and database. An Events database startup error leaves pull
available and makes the Events route return HTTP 503.

The separate resource and issuer paths follow
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728#section-3.1),
[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414#section-3.1) and
[MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
MCP uses the exact resource as the audience under
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707).
OpenAI documents authenticated Events and CIMD with issuer and audience
validation. Its examples put Events and any tools served by one plugin
on the same MCP endpoint. Phase 6B demonstrated an Events-only plugin.
Neither the documentation nor that test establishes how Work keys two
connections with different paths on the same origin. Treat distinct plugin
identity and fresh Events-only consent as the live trial gates.
[OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events)
· [OpenAI plugin authentication](https://developers.openai.com/plugins/build/auth)

## Migration and notification safety

The former Events capability on `/mcp` is retired in this release. A
legacy Events subscription is retained as history and deactivated on
startup, with its queued deliveries cancelled. No legacy grant is
silently widened, transferred or deleted. Existing users with a tool
grant keep using the six pull tools. An old union grant can still use
the tools under its existing scope. Only the dedicated resource accepts
new Events subscriptions. An owner who previously subscribed at `/mcp`
must grant Events permission and subscribe again on the dedicated plugin.

The dedicated OAuth family is stored in the shared subscription ledger
under a distinct internal namespace. Dispatch and unsubscribe only use
that namespace and resource; flipping the feature flag never transfers
a grant. The dispatcher still checks callback verification, OAuth expiry
and revocation, the local feature flag, and linked session eligibility.
Report contents and prompts stay in the pull mailbox. A successful new
report and its notification intent commit together, with no backfill.
The listener uses the same bounded retries, TLS/DNS pinning and Standard
Webhooks signing. This release adds no dependency, public tool, or raw
request diagnostic log. If Work cannot distinguish the two resources, a
separate-origin disposable trial or an isolated, private, capped RPC/scope
trace is the next diagnostic. Both need separate approval.

An exact filter is `session_id` and/or `task_id`. If both are supplied,
they must refer to the same linked session. An all-session subscription
requires an explicit `all_sessions: true` without other filters. The
first live trial uses the disposable session only.

## Deployment after separate owner authorization

Retrieve this task report before stopping anything. Require a clean
production checkout at `0e6ab55`, a fast-forward to the reviewed
`phase-6g/dedicated-events` commit, disabled notifications, zero
active subscriptions and no unfinished work. A one-shot independent
deployment like Phase 6D/6F requires its own authorization and exact
task-completion fence. No helper is armed by this release.

Run one command at a time from the live checkout. Pause on failure.
Retain ngrok and the shared App Server/TUI. An independently managed
mailbox or adapter must be stopped through its original controls.

```bash
cd ~/master-workspace-5/codex-mailbox
git status --short --branch
git rev-parse --short HEAD
git rev-parse --short phase-6g/dedicated-events
git merge-base --is-ancestor HEAD phase-6g/dedicated-events
codex-mailbox notifications status
codex-mailbox status
codex-mailbox stop --component adapter --component mailbox
ss -H -ltn '( sport = :30333 )'
```

Require both processes stopped and an empty listener check. Take the
three private integrity-checked backups using the exact block in the
[Phase 6C runbook](phase-6c-notifications.md#prepare-an-owner-approved-deployment).
If the dedicated database already exists in a later upgrade, include it
in the same backup loop as `(".mailbox_oauth/mailbox-events.db", "oauth-events.db")`.
On this first deployment it is created on startup under the existing
`0700` OAuth directory with mode `0600`. Keep the backups outside Git.

```bash
git merge --ff-only phase-6g/dedicated-events
uv sync --locked
codex-mailbox start
codex-mailbox status
codex-mailbox notifications status
```

Verify live pull `ping`, `list_sessions`, `get_status` and `get_report`
with the existing plugin. Verify disabled notifications and the
tools-only versus Events-only challenges without credentials:

```bash
ORIGIN=https://thumping-grove-curry.ngrok-free.dev
curl -fsS "$ORIGIN/.well-known/oauth-protected-resource/events/mcp"
curl -fsS "$ORIGIN/.well-known/oauth-authorization-server/events"
for endpoint in /mcp /events/mcp; do
  curl -sS -D - -o /dev/null -H 'Accept: application/json, text/event-stream' \
    -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
    "$ORIGIN$endpoint" | awk 'tolower($0) ~ /^(http\/|www-authenticate:)/'
done
```

Expect HTTP 401 with `mailbox:tools` for `/mcp` and `mailbox:events`
for `/events/mcp`. Confirm exact resource and issuer above. Old service
and adapter are temporarily unavailable during the code switch. A
dedicated route readiness failure is a reason to pause activation while
preserving the pull connection.

## One owner-operated private Work trial

1. Confirm included Work usage and no paid overage. Record the starting
   Usage reading. Verify the disposable session is linked and resume-ready
   with empty queues. Explicitly enable with
   `codex-mailbox notifications enable` and verify zero active
   subscriptions with `codex-mailbox notifications status`.
2. On ChatGPT web, open **Plugins**, select **+**, then **Add custom MCP
   server**. Use **Codex Mailbox Notifications** and the URL
   `https://thumping-grove-curry.ngrok-free.dev/events/mcp`. Choose
   **OAuth** and **CIMD** where the UI offers it, review the connection,
   and create/install it as a private plugin. Keep the existing pull
   plugin installed and connected. If the UI rejects the path or asks
   to alter the existing plugin, stop the trial.
   [Connect and test a plugin](https://developers.openai.com/plugins/deploy/connect-chatgpt)
3. Check that the link uses the expected production host and the browser
   page says **Authorize Codex Mailbox Notifications** with only
   **report-ready notifications**. Run the following in a local terminal,
   enter the reference at the hidden prompt, review the permission,
   type `YES`, and choose **Continue** in the same browser.

   ```bash
   cd ~/master-workspace-5/codex-mailbox
   uv run --locked server.py approve --events
   ```

   If the consent page is missing, shows tools, or uses a different host,
   stop. The new plugin's details should show no callable tools and the
   production `mailbox.report_ready` Events descriptor. Refresh that
   plugin if needed. If discovery still fails, disable and investigate.
4. In a dedicated Work web chat, use only the new plugin and ask:

   > Subscribe to mailbox.report_ready only for mailbox session
   > 7bc030bea41d4824a453be021379a4f2. When it arrives, display only
   > “Report ready.” Do not call tools, retrieve a report, send another
   > prompt, run Codex, poll, or take follow-up action.

   ```bash
   codex-mailbox notifications status
   codex-mailbox notifications status --session 7bc030bea41d4824a453be021379a4f2
   ```

   Require one stored active subscription globally, one eligible
   subscription covering the session, and **one eligible subscription
   restricted to this session without a task filter**. A persisted
   subscription requires the exact signed callback challenge to pass.
   A textual acknowledgement is insufficient.
5. In the **separate pull chat**, submit exactly one harmless prompt to
   the disposable session. For example, “Reply exactly
   PHASE-6G-REPORT-READY. Do not execute commands or change files.”
   Require one completed report, a delivered count increase of one, one
   visible Work run, and acceptable Usage. Leave **Run now** alone.
   Check Scheduled run history if acknowledgement text repeats. A
   callback HTTP 2xx proves acceptance, while Work display and device
   alerts require separate observations. Retries reuse one event ID;
   Work response processing can repeat.
6. Ask the notification chat to stop monitoring and run:
   ```bash
   codex-mailbox notifications disable
   codex-mailbox notifications status
   ```
   To revoke all grants for the **Events resource only**, use
   `uv run --locked server.py revoke-all --events` after confirming no
   other Events connection must remain. Remove only the new private
   plugin if it is no longer needed. Preserve the existing pull plugin.
   Once idle, optionally unlink the disposable mailbox session using
   `codex-mailbox unlink --session 7bc030bea41d4824a453be021379a4f2 --yes`.

## Software rollback

Leave current databases in place, including the dedicated Events database.
Pause Work and disable notifications before rollback so no dedicated or
legacy delivery can resume. Stop the mailbox and adapter as above and
confirm an empty listener check. Verify the branch still identifies the
reviewed deployed commit before reverting.

```bash
cd ~/master-workspace-5/codex-mailbox
codex-mailbox notifications disable
codex-mailbox stop --component adapter --component mailbox
ss -H -ltn '( sport = :30333 )'
git revert --no-edit "$(git rev-parse phase-6g/dedicated-events)"
uv sync --locked
codex-mailbox start
codex-mailbox status
codex-mailbox notifications status
```

Verify the existing pull plugin again. The old server does not read the
dedicated OAuth database or accept the dedicated resource. Prior legacy
subscriptions stay deactivated. Restore snapshots only for database
recovery with all writers stopped and later reports and grants accounted
for. Leave ngrok, the App Server and the Phase 6B prototype running.
