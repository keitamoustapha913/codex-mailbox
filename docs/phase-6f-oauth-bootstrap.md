# Phase 6F OAuth bootstrap trial

The release changes the first HTTP Bearer challenge for `initialize` and
`server/discover` while report-ready notifications are enabled. A client with
no usable access token is offered `mailbox:tools mailbox:events` for discovery
of both capabilities. With notifications disabled, the offer is
`mailbox:tools`. Existing valid tool and Events grants can still use discovery.
Tools and subscription operations keep their individual scope checks. A
tool-only token calling `events/subscribe` receives HTTP 403 with
`error="insufficient_scope"` and `scope="mailbox:events"`.

The authorization server still defaults an omitted OAuth `scope` to tools
only. It honors explicit tool-only, Events-only, and combined requests within
the enabled allowlist. Combined consent is a fresh owner-approved grant.
Both permissions appear on the owner approval page and in the local terminal.
Refresh cannot add permissions. The enabled flag controls the offer and
does not authorize an account. [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
· [OAuth scope and refresh](https://www.rfc-editor.org/rfc/rfc6749)
· [Bearer challenges](https://www.rfc-editor.org/rfc/rfc6750)
· [Protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728)

The live 5c365a4 production server offered tools alone during enabled
bootstrap, even though its metadata advertised both scopes. The successful
Phase 6B prototype used an Events-only challenge, metadata, default, token
response and refresh. Both support CIMD, resource-bound code exchange, PKCE
S256, legacy initialization and modern MCP 2026-07-28 discovery. A client that
copies the initial challenge can reconnect to production with tools alone.
Work's actual scope selection at first connect, reconnect and Events step-up
still requires an owner-run trial. [OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events)
· [OpenAI plugin authentication](https://developers.openai.com/plugins/build/auth)

## Stage and verify

```bash
cd ~/master-workspace-5/codex-mailbox-phase6f
uv lock --check
UV_PROJECT_ENVIRONMENT=.venv uv run --locked --with 'standardwebhooks==1.1.0' \
  python -B -m unittest discover -s tests
```

## Owner-approved deployment

Wait until this report is retrieved and outstanding mailbox work is finished.
Leave notifications disabled. Confirm the production checkout is clean on
`5c365a4` and `phase-6f/oauth-bootstrap` resolves to the reviewed staged commit.
Run one command at a time and pause on failure. Stop only the mailbox server
and adapter. Use the original service controls for any independently managed
components. Verify both are stopped. The listener check should be empty.

```bash
cd ~/master-workspace-5/codex-mailbox
git status --short --branch
git rev-parse --short HEAD
git rev-parse --short phase-6f/oauth-bootstrap
git merge-base --is-ancestor HEAD phase-6f/oauth-bootstrap
codex-mailbox notifications status
codex-mailbox status
codex-mailbox stop --component adapter --component mailbox
ss -H -ltn '( sport = :30333 )'
```

Keep ngrok and the shared App Server/TUI running. Take the three private,
integrity-checked SQLite backups using the exact backup block in the
[Phase 6C runbook](phase-6c-notifications.md#prepare-an-owner-approved-deployment).
Then deploy and verify the current pull connection.

```bash
git merge --ff-only phase-6f/oauth-bootstrap
uv sync --locked
codex-mailbox start
codex-mailbox status
codex-mailbox notifications status
```

Verify disabled status and the existing OAuth connection with `ping`,
`list_sessions`, `get_status`, and `get_report` for a known task. Pause if
anything fails. The change needs a mailbox server restart. Stopping the
adapter as well keeps both SQLite writers quiescent for the backup and
checkout switch.

## One owner-run reconnect trial

1. Confirm included Work usage and no paid overage before enabling, then
   run `codex-mailbox notifications enable` and
   `codex-mailbox notifications status`. Require zero subscriptions and
   zero pending deliveries. Confirm disposable session
   `7bc030bea41d4824a453be021379a4f2` remains linked and resume-enabled.
2. Select the existing private production plugin at
   `https://thumping-grove-curry.ngrok-free.dev/mcp` and rescan discovery.
   Confirm the production `mailbox.report_ready` description and its
   `session_id` filter. Use the account reconnect or fresh authorization
   flow only if the UI offers it while keeping the working pull account
   available. Leave the existing tool grant in place.
3. At the production **Authorize Codex Mailbox** page, the desired request
   shows both **mailbox tools** and **report-ready notifications**. Run
   `uv run --locked server.py approve` on the host. Enter the reference
   at the hidden prompt, confirm the same two permissions, type `YES`,
   and choose **Continue** in the same browser. If the screen shows tools
   alone, choose **Deny** and pause. If no authorization page appears,
   pause and record the Work error without copying raw authorization URLs.
   A combined token is confirmed only by a read-only grant audit.
4. After confirming the grant, use a dedicated Work chat and request
   `mailbox.report_ready` for `session_id`
   `7bc030bea41d4824a453be021379a4f2`, with “Report ready.” as the only
   response and no tools or follow-up. Check
   `codex-mailbox notifications status --session 7bc030bea41d4824a453be021379a4f2`
   and verify the persisted filter is exact, with a live Events grant and
   verified callback. Pause before any test prompt until those checks pass.
   Disable if discovery, consent, or subscription fails.

If Work ignores the combined challenge or keeps its previous connection,
use an isolated diagnostic build next. Capture only allowlisted RPC method
and negotiated version, HTTP status, allowlisted scope names requested,
granted and challenged, the known event name, and filter keys. Use an opt-in
owner-only local file with a byte cap and short retention. Keep credentials,
references, URLs, query strings, IDs, filter values and bodies out of the
log. A separate Events-only private connector with its own exact resource
and grant can be evaluated in isolation if Work cannot obtain a combined
grant. It would leave the pull connection in place and would require fresh
owner consent. Neither diagnostic instrumentation nor a separate connector
is part of this release.

## Software rollback

After collecting outstanding reports, disable notifications and stop the
mailbox and adapter as above. Confirm the release branch still resolves to
the deployed commit and use a clean checkout before reverting.

```bash
cd ~/master-workspace-5/codex-mailbox
codex-mailbox notifications disable
codex-mailbox stop --component adapter --component mailbox
ss -H -ltn '( sport = :30333 )'
git revert --no-edit "$(git rev-parse phase-6f/oauth-bootstrap)"
uv sync --locked
codex-mailbox start
codex-mailbox status
codex-mailbox notifications status
```

Retain the current SQLite databases so later reports and grants survive.
The release has no schema or dependency changes. Restore a backup only
for database recovery with all writers stopped and later state accounted
for. Leave ngrok, the App Server, and the prototype running.
