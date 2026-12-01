# Phase 6H mailbox recovery

This is a staged release. Live repair and deployment require separate owner
approval. The recovery command can run from this worktree against either
`0e6ab55` or `9a749b1`. It changes no DB schema and does not need the
new adapter deployed first. Keep notifications disabled throughout.

## Evidence and bounds

The adapter uses the pinned Codex 0.172.0 private App Server for the exact
linked thread, queue and client-message ID, and the recorded turn and user
item. An orphaned queue with no recorded turn also requires the owner to
supply an independently identified turn and user item. The owner command
requires exactly one matching user item across a bounded thread scan in
that case. The turn must postdate the recorded dispatch and be completed
in saved history. A matching live queue ID or client message blocks repair.

For a completed turn, use the App Server's local rollout path only when
it resolves into the owner's Codex history. Require the exact session
metadata, turn start/completion boundary, completion time, and one typed,
completed, assistant-role final message. Correlate that saved message
by ID with the protocol item and compare its exact text with both protocol
history and the saved completion message. Tool outputs are not assistant
messages even when the App Server labels them `final_answer`. No response
is chosen using ordering, an ID prefix, or text equality alone.

Limits are 128 MiB per rollout, 8 MiB per line, 256 pages for owner-reviewed
orphan correlation and 30 seconds for evidence collection. Refuse missing
history, ambiguity, conflicts, unsupported format, or possible credentials.
The ordinary adapter retains its smaller history scan. A pagination limit
or an accepted but now missing queue entry yields a recovery-required
reason and never authorizes resubmission. An explicit RPC rejection
is still handled as rejected and does not by itself authorize a retry.

## Verify the two saved reports

First retrieve the Phase 6H preparation report. Wait for the existing Phase 6G
helper to reach a terminal outcome on its own. Do not stop or extend
it, and pause if any cutover is underway. Verify production status and
confirm notifications are disabled. The dry runs print only IDs, a timestamp
and SHA-256 digests. Check that the selected tasks and identities match the
owner's local investigation.

```bash
cat "$HOME/.local/state/codex-mailbox-phase6g-retry-1/"{status.json,events.log}
cd "$HOME/master-workspace-5/codex-mailbox"
git status --short --branch
git rev-parse --short HEAD
codex-mailbox status
codex-mailbox notifications status

live="$HOME/master-workspace-5/codex-mailbox"
phase6h="$HOME/master-workspace-5/codex-mailbox-phase6h"
cd "$phase6h"
git status --short --branch
recovery() {
  uv run --locked --offline python -B "$phase6h/codex_adapter.py" \
    --state-dir "$live/.mailbox_adapter" --mailbox-state-dir "$live/.mailbox_messages" \
    restore-report "$@"
}
seh=c3828258d1884085bf1519671f5f0925
erp=9090c7662fe84b0a9bb8302c69d7121d
erp_turn=01a22fff-d432-7e72-a22e-7333618f654d
erp_user=01a22fff-d554-7bd2-a081-907a7105c7ad
recovery "$seh"
recovery "$erp" --turn "$erp_turn" --user-item "$erp_user"
```

Expected result is `dry_run` with an `evidence_sha256` for each verified
task. A busy link or a changed, incomplete or unobservable history is a
stop condition. Do not substitute report text from a chat or choose a
different item to manufacture a successful result.

## Apply only after separate owner approval

In the same terminal, paste each reviewed digest at the corresponding
prompt. Verify the existing helper is terminal and production still runs
one of the reviewed revisions with notifications disabled. Run one repair
at a time. Stop if anything fails. A successful SEH repair permits its
pending work to dispatch naturally, so it may make SEH temporarily busy.
No resume or queue-add RPC is issued by the recovery command.

```bash
umask 077
read -r -p 'Reviewed SEH evidence_sha256: ' seh_digest
recovery "$seh" --apply "$seh_digest" \
  --backup-dir "$HOME/mailbox-phase6h-seh-$(date -u +%Y%m%dT%H%M%SZ)"

read -r -p 'Reviewed ERP evidence_sha256: ' erp_digest
recovery "$erp" --turn "$erp_turn" --user-item "$erp_user" --apply "$erp_digest" \
  --backup-dir "$HOME/mailbox-phase6h-erp-$(date -u +%Y%m%dT%H%M%SZ)"

cd "$live"
codex-mailbox status
codex-mailbox notifications status
```

A successful apply returns `completed` and the verified backup count.
The command takes the production registry lock and the exact session
dispatch lock. Under those locks it writes SQLite online backups of the
three existing DBs and the dedicated OAuth DB if present. Each backup is
consistent on its own, mode `0600` under a new `0700` directory, and passes
`quick_check`. Other sessions may continue writing, so these backups are
not a global point-in-time cutover snapshot. The receipt contains only
the verified IDs, timestamp and hashes.

The command rereads the bound mailbox and journal state before and after
backups. It commits the verified turn, user and final IDs to the journal,
then the report to the mailbox, then the terminal dispatch state. The
report transaction rechecks the disabled flag and does not create an
outbox intent. Normal reconciliation of a task already in recovery also
requires disabled notifications and suppresses notification creation.
There is no historical replay on later enablement.

If interrupted after the checkpoint, preserve the current databases and
receipt. Run the same dry run and apply the same digest with a **new**
backup directory once the binding is idle. After the report is durable,
the existing adapter can finish the terminal journal transition without
rewriting the report. An exact completed repair can return
`already_completed`. A conflicting report fails closed. Never restore
these snapshots over current state as rollback. Escalate an unresolved
conflict for targeted repair and preserve later records.

## Deploy the permanent fix after separate approval

Recover the blockers first. Confirm the Phase 6H task's exact report and
correlated final item are durably committed and every mailbox task and
linked App Server queue is idle. No unfinished approval, recovery or
unobservable work may remain. Keep new submissions paused during the
maintenance window. The existing Phase 6G helper is pinned to
`9a749b1` and cannot deploy Phase 6H.

If production is still at `0e6ab55`, perform the separately authorized
exact Phase 6G cutover using the [Phase 6G runbook](phase-6g-dedicated-events.md),
with its own fresh cutover backups and disabled-state verification. If
running through the mailbox again, use a separately authorized independent
one-shot handoff with the exact current task/turn fence or have the owner
operate the terminal after collecting the report. Any failed gate aborts
before shutdown. Once production is at `9a749b1`, the owner can apply the
Phase 6H fast-forward following the same selective cutover pattern:

```bash
cd "$HOME/master-workspace-5/codex-mailbox"
git status --short --branch
git rev-parse --short HEAD
release=$(git rev-parse refs/heads/phase-6h/mailbox-recovery)
git merge-base --is-ancestor HEAD "$release"
codex-mailbox status
codex-mailbox notifications status
```

Check the exact reviewed release hash and clean baseline. Stop only the
verified mailbox and adapter with
`codex-mailbox stop --component adapter --component mailbox`. Confirm
`ss -H -ltn '( sport = :30333 )'` is empty, the quiet gates still hold,
and make the fresh private integrity-checked SQLite cutover backups in the
Phase 6G runbook. Include the dedicated OAuth DB if present. Never stop
ngrok or the shared App Server. Then run one command at a time:

```bash
git merge --ff-only "$release"
uv sync --locked
codex-mailbox start
codex-mailbox status
codex-mailbox notifications status
```

Verify both resource routes and disabled-state challenge/metadata per the
Phase 6G runbook. Verify grants and links are retained, the recovered
reports still match their hashes, and the original ChatGPT pull plugin
can read existing data. If software rollback is needed, recheck idle
state, selectively stop the same two verified processes, revert only the
reviewed Phase 6H release with `git revert --no-edit "$release"`, run
`uv sync --locked` and start and verify again. Preserve all current DBs,
including the dedicated OAuth DB and any later reports or grants. If the
release, workspace ownership or idle checks differ, stop for owner review.
