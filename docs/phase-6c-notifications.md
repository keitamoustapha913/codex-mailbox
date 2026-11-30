# Phase 6C report-ready notifications

Notifications are opt-in. The release starts with notifications disabled. The
existing six pull tools and OAuth grants remain usable when notifications are
disabled. The dispatcher has no Codex control interface and does not poll
ChatGPT or fetch reports on behalf of Work.

The server uses the official MCP Python SDK 2.2.0 and keeps one authenticated
`/mcp` endpoint on port 30333. The SDK handles legacy initialization and
MCP 2026-07-28 request validation. When enabled, the server advertises
OpenAI's top-level Events capability and the namespaced capability on modern
discovery. The existing `mailbox:tools` grant cannot create a subscription.
The owner must explicitly approve `mailbox:events`. An event-only grant has
no tool scope. If ChatGPT asks for the union of scopes in a step-up flow,
the owner must approve that request. Existing grants retain their scopes.
ChatGPT Work’s response to the Events scope challenge still needs a live
check in the intended account. A subscription stays authorized only while
its scoped OAuth grant family is live. Revocation or loss of the Events scope
stops future sends even when a subscription row has yet to expire. [OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events) · [OpenAI OAuth guidance](https://developers.openai.com/plugins/build/auth) · [MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)

Only a future, successfully correlated Codex report can create
`mailbox.report_ready`. The notification carries the opaque mailbox task
ID, mailbox session ID, completed status and occurrence time. Work can use
the task ID in a short acknowledgement. Retrieve the actual report separately
through the existing pull workflow if desired. The payload omits report or
prompt content, names, repositories, paths and approval information.

The adapter records notification intent in the same SQLite transaction as the
successful report. The notification worker reconciles any captured intent that
could not be processed immediately. The selected subscription set is fixed
at completion. Existing reports, reports completed while disabled, failed
Codex turns and manually submitted reports are outside that set.

The worker checks the local flag, OAuth grant, active subscription and current
link again just before writing a callback. Destinations are limited to the
verified ChatGPT connector hostname. The connection uses a pinned public
address and verifies TLS for that hostname. Delivery uses Standard Webhooks
and the corrected Phase 6B parser for callback verification. [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md)

Work subscriptions last six hours by default and can request five minutes
through 24 hours. An authorized refresh extends the same subscription.
Without a filter, the subscription covers every currently registered and
explicitly linked session, including new links the owner adds later. Exact
`session_id` and `task_id` filters are supported and must agree when both
are supplied. Task filters must refer to an existing nonterminal task in a
linked session. Unlink cancels queued deliveries for that link.

The worker makes one attempt at a time and waits at least five seconds
between cycles. Delivery can attempt at most six times, with backoff delays
of 5, 30, 120, 600, and 1,200 seconds. There are separate caps of 1,000 queued
deliveries and 1,000 captured completion intents. The status command shows
pending work, terminal outcomes and bookkeeping errors or capacity drops.
Queue entries are limited to seven days and may expire earlier with the
subscription. A Work subscription or outbox failure leaves the report
available through the pull tools.

## Verify the staged release

Run this only in the isolated worktree. The Standard Webhooks package is a
pinned test-only oracle in uv's overlay. The application does not depend on it.

```bash
cd ~/master-workspace-5/codex-mailbox-phase6c
uv lock --check
UV_PROJECT_ENVIRONMENT=.venv uv run --locked --with 'standardwebhooks==1.1.0' \
  python -B -m unittest discover -s tests
```

## Prepare an owner-approved deployment

This branch is staged separately. Do these steps only after collecting the
delivery report, accepting the staged test results, and explicitly authorizing
deployment. Verify the intended Work account has the current event feature,
included usage available, and no paid overage before authorizing a live trial.
No API key or secondary service is needed. Acknowledgements may invoke a Work
run and consume included allowance. [ChatGPT plan usage](https://help.openai.com/en/articles/11369540-using-codex-with-your-chatgpt-plan)

Deploy during a quiet period. Wait for in-flight reports and stop only the
mailbox server and adapter before backing up and switching code. Independently
managed processes remain under their existing controls. The ngrok tunnel
and shared App Server/TUI can keep running. The public mailbox endpoint and
adapter dispatch are temporarily unavailable during the upgrade.

Run these commands from the live checkout. With the old launcher, the
one-time Python command applies its existing verified ownership checks to
only the mailbox and adapter. It leaves even launcher-owned ngrok alone.

```bash
cd ~/master-workspace-5/codex-mailbox
git status --short --branch
codex-mailbox status
.venv/bin/python -B - <<'PY'
from mailbox_manager import RUNTIME
from mailbox_processes import ProcessRegistry

if RUNTIME.is_dir():
    registry = ProcessRegistry(RUNTIME)
    with registry.locked():
        for name in ("adapter", "mailbox"):
            if registry.owned(name):
                if not registry.stop(name):
                    raise SystemExit(f"{name} did not stop. Pause deployment.")
                print(f"{name} stopped.")
            else:
                print(f"{name} has no verified launcher-owned process.")
PY
```

If status labels the adapter reused, stop it through its existing control
using `uv run --locked codex_adapter.py stop` from the live checkout. For a
reused mailbox server, stop it from its original terminal or service manager.
If you cannot identify a reused server's control, stop the deployment.

```bash
ss -H -ltn '( sport = :30333 )'
```

The check should produce no listener before switching code or taking the
backup. From the live checkout, record the base revision and take consistent SQLite
backups while those processes are stopped. Keep the backup private and outside
Git. The commands below assume the default live state directories.

```bash
cd ~/master-workspace-5/codex-mailbox
umask 077
MAILBOX_BACKUP=$(mktemp -d "$HOME/mailbox-phase6c-backup.XXXXXXXX")
git rev-parse HEAD > "$MAILBOX_BACKUP/revision"
python3 - "$MAILBOX_BACKUP" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

backup = Path(sys.argv[1])
for source, name in (
    (".mailbox_oauth/mailbox.db", "oauth.db"),
    (".mailbox_messages/messages.db", "messages.db"),
    (".mailbox_adapter/adapter.db", "adapter.db"),
):
    src = Path(source).resolve()
    with closing(sqlite3.connect(src.as_uri() + "?mode=ro", uri=True)) as live:
        with closing(sqlite3.connect(backup / name)) as target:
            live.backup(target)
            if target.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise SystemExit("Mailbox backup did not pass SQLite quick_check.")
print("Three private backups verified.")
PY
```

Upgrade and check readiness with notifications disabled:

```bash
git merge --ff-only phase-6c/notifications
uv sync --locked
codex-mailbox start
codex-mailbox status
codex-mailbox notifications status
```

Use the existing ngrok origin, endpoint and tunnel. The upgrade retains
the existing OAuth database and grants. Verify `ping`, `list_sessions`,
`get_status`, and `get_report` from the existing connection before enabling
notifications. There is no reason to revoke the existing tool grant for the
upgrade. Refresh the connected plugin's discovery after enabling Events.

## Owner-controlled initial Work test

1. Confirm included usage and no paid overage in the target workspace before
   enabling. Record the starting Usage reading. Enable locally with
   `codex-mailbox notifications enable` and inspect
   `codex-mailbox notifications status`.
2. Use a newly linked disposable Codex session with an empty task queue and
   no confidential project data.
   Use a dedicated ChatGPT **Work** web chat for notifications. Open the
   intended private plugin and refresh discovery. Confirm
   `mailbox.report_ready` appears under Events.
3. In the dedicated notification chat, ask for a subscription restricted
   to that disposable mailbox session. For an exact task test, subscribe
   before completion and supply an existing nonterminal task ID. Use this
   instruction, substituting the intended opaque ID.

   > Subscribe to the mailbox.report_ready event only for mailbox session
   > SESSION_ID. When it arrives, display only “Report ready.” Do not call tools,
   > retrieve the report, send another prompt, run Codex, poll, or take any
   > follow-up action.

   Complete separate OAuth consent if Work prompts. When the mailbox
   approval page opens, run this from the live checkout and enter the browser
   reference at the hidden prompt. Review the requested permission, type
   `YES` to approve notifications, and choose **Continue** in that browser.

   ```bash
   uv run --locked server.py approve
   codex-mailbox notifications status --session SESSION_ID
   ```

   Require one active subscription covering the disposable session before
   sending a prompt. A textual acknowledgement is insufficient evidence.
   If Work never prompts for the needed scope or the count is zero, disable
   notifications and pause the trial. Use the normal pull chat to submit one
   harmless prompt. Leave the Scheduled task’s **Run now** control alone so
   the observation measures event delivery.
4. Verify one completed Codex report, one persisted event, one acknowledged
   delivery, and the visible Work outcome. Check the Scheduled run history
   to distinguish separate runs from duplicate text in one response block.
   Record browser/mobile notifications only if actually seen. Compare usage
   before and after the test. Stop after the one event, and disable if the
   result or usage is unexpected.
5. For all eligible sessions after a successful trial, ask Work to subscribe
   to `mailbox.report_ready` for all linked sessions and keep the same
   acknowledgement-only restriction. Use all-session monitoring only if the
   owner approves that disclosure and run volume.

One delivered webhook means the destination accepted the request. A retry
uses the same event ID, but end-to-end Work processing is not exactly-once.
A timeout or crash after sending and before recording receipt can lead to
another attempt. The Phase 6B screenshot showed two identical lines in one
apparent response block. It did not establish two separate Work runs or
measure browser/mobile alerts or included usage.

## Disable and roll back

1. Ask the dedicated Work chat to stop monitoring if it still has access.
   Run `codex-mailbox notifications disable` and inspect status. Disable is
   local and deactivates the saved subscriptions and queued deliveries.
   Enabling again requires a fresh Work subscription. A request already on
   the wire may still reach Work.
2. If you need to roll back code, let outstanding pull work settle and stop
   the mailbox server and adapter through the same controls used for deploy.
   Revert the Phase 6C release commit, synchronize the previous lockfile, and
   restart as shown below. Leave the ngrok tunnel and shared App Server running.

   ```bash
   cd ~/master-workspace-5/codex-mailbox
   codex-mailbox stop --component adapter --component mailbox
   git revert --no-edit "$(git rev-parse phase-6c/notifications)"
   uv sync --locked
   codex-mailbox start
   codex-mailbox status
   ```

The added database structures can remain on code rollback. Keep the current
report, OAuth and adapter databases so records created after the backup survive.
Restore a pre-upgrade backup only if database recovery is needed, with all
writers stopped and after accounting for later reports and credentials.
