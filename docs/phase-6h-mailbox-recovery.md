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

## Automatic task correlation

The queue acknowledgment identifies a submission. It does not provide the
Codex turn or persisted user-item ID. The supported App Server versions
offer an exact `thread/items/read` lookup with both of those IDs, but no
history lookup by client-message ID alone.

The adapter point-reads established user-item IDs and retains a
turn-scoped uniqueness check before publishing a result. A matching live
notification and point read can record an early candidate. The candidate
does not authorize publishing a report. Discovery without a known turn
checks the ascending item history for all matches before promoting the
exact turn and user-item IDs.

The adapter stores private, per-task cursor checkpoints in the existing
adapter database. It records cursor and identity metadata, without
message or report text. Each slice checks at most eight new pages within
three seconds, plus bounded frontier checks within that interval. Later
polls and adapter restarts revalidate the re-read head and cursor boundary.
The saved rollout identity and hash guard the bytes already observed.
Byte-identical appends between slices can retain progress. A change
during a slice can defer its progress, and a rewrite, rotation, or
invalid cursor discards the checkpoint's scan position. Histories that
exceed the 2,048-page or rollout size bounds, or repeatedly invalidate
the cursor or fail to make progress, still require review. No incomplete scan authorizes
resubmission or provides evidence that the task is missing.

This applies to thread-wide automatic discovery. Separate lookups of
turn metadata and final-response candidates keep their existing bounds.
The App Server cursor does not supply an atomic history snapshot. Very
old turns, unavailable or changing projections, or sustained writes can
still defer recovery. Ordinary report publication uses the linked local
history policy below. Owner-attested recovery retains its separate
evidence and approval checks.

## Ordinary local report acceptance

The adapter treats the histories of already linked local Codex sessions
as trusted by the local owner. This is `local_trusted` evidence with
`not_independently_authenticated` history authorship. Protocol projections
may read the same rollout. Someone with local write access could have
changed that history before capture.

The adapter opens the actual App Server rollout within the configured
Codex history roots without following symlinks. It verifies the bound
thread, exact client, user item and completed turn, then matches one typed
assistant final to the projected ID and exact text. A projected tool
output cannot supply that typed assistant record. A recorded completion
summary, when supplied, must agree. Rechecking the bounded prefix detects
replacement, truncation and inconsistent bytes. Unrelated appends,
an open writer, ownership and writable mode bits are not rejection
conditions for ordinary capture. An unfinished trailing record outside
the already completed target can wait for its writer. An incomplete
target record cannot establish a report.

No per-task approval is needed for ordinary capture. Existing legacy
strict-trust holds remain available for explicit historical recovery
with their original reason and evidence digest. A later automatic retry
of newly incomplete evidence can publish a verified report without
replaying a notification. Reports still pass existing size, encoding
and likely-credential checks before exposure through the mailbox API.
The external socket, OAuth, database and notification boundaries continue
to apply.

## Automatic capture diagnostics

The adapter records a fixed reason code in its private dispatch journal when
final response evidence fails. The local adapter `review TASK_ID` command
without a decision flag reads the journal entry.

| Reason | Meaning |
| --- | --- |
| `saved_rollout_trust_rejected` | A historical strict-audit check rejected the source. |
| `saved_rollout_invalid_path` | The automatic source was outside the bound history roots, used symlinks, or was not a regular file. |
| `saved_rollout_unstable` | Verification detected a rewrite, replacement, truncation, or inconsistent capture. |
| `saved_history_invalid` | Required source data was unavailable, malformed, incomplete, or above the source size bound. |
| `saved_completion_unavailable` | The exact turn did not have a persisted completed record. |
| `saved_final_correlation_mismatch` | The saved history and protocol disagreed on thread, turn completion, or assistant item identity or text. |
| `saved_final_missing_or_ambiguous` | The completed history did not identify one eligible assistant message matching the saved completion text. |
| `history_scan_limit` | Protocol history exceeded its bounded pagination limit. |

Older `missing_or_ambiguous_final` rows used one reason for all of these
failures. A repeated final-evidence rejection preserves the first reason
already recorded for that task. Owner-attested evidence digests bind this
field. All reason codes still require the same correlation and explicit
authorization checks for manual recovery.

## Owner-attested recovery with clients connected

Use the local `restore-report --owner-attested` option for an exact historical
completion when the owner accepts the stated trust limits. The selected
thread's exact queue entry must be absent. An active thread is eligible only
if bounded, complete turn pagination confirms one uniquely completed
historical target and a distinct in-progress turn. Conflicting mailbox
dispatches in the same thread or session block recovery. Pending,
unclaimed prompts remain pending. Recovery uses read-only App Server
calls and does not resume, interrupt or submit a turn.

An open writable descriptor and a group-write bit do not require closing
the client or changing the rollout mode for this option. Other sessions
may continue normal work. World-writable sources, wrong ownership, hard
links, path substitutions, incomplete records, ambiguity and conflicting
results remain stop conditions. An append can trigger a bounded retry
when the captured prefix still matches. If the file never settles during
the checked reads, even legitimate active work can defer recovery. The
strict manual recovery retains its existing checks.

The option separates four questions.

- **Capture consistency.** The command opens only the exact App Server
  rollout under local Codex history, walking without symlinks. It hashes the
  bounded read twice, compares file identity and metadata, and retries up
  to twice when the same inode grows and the captured prefix still matches.
  Persistent changes and changes during the confirming read fail closed.
- **Task correlation.** A complete bounded App Server history scan must
  locate one exact client message. The saved assistant role, item ID, exact
  text and completion record must agree with the correlated protocol
  result. Group write does not weaken these checks.
- **Authorization.** Review the new digest and the stated trust metadata.
  Only the local CLI accepts it for an explicit `--owner-attested --apply`,
  with a fresh private verified backup directory for each task. The option
  is absent from MCP tools and ordinary adapter recovery.
- **Historical authenticity.** The App Server projection can share the
  rollout as its underlying source. A matching SHA-256, closed descriptor
  or private copy cannot establish who originally wrote it. Do not approve
  evidence you do not trust as the owner of the source.

The evidence digest binds the task, session, thread, queue, turn, user and
final item, exact response digest, relevant saved turn records, source
identity and mode, and expected journal state. Only the exact response is
held in a private temporary file during verification. The local process
verifies its hash and removes it. No unrelated rollout history is copied
into the evidence directory. Optionally add `--review-response` to a
metadata-only command to review the exact response as an escaped JSON string
on your controlling terminal. Keep that output local.

Run from the owner-attested worktree with the production state paths:

```bash
live="$HOME/master-workspace-5/codex-mailbox"
cd "$HOME/master-workspace-5/codex-mailbox-phase6h-attested"
recovery() {
  uv run --locked --offline python -B codex_adapter.py \
    --state-dir "$live/.mailbox_adapter" --mailbox-state-dir "$live/.mailbox_messages" \
    restore-report --owner-attested "$@"
}
recovery c3828258d1884085bf1519671f5f0925
recovery 9090c7662fe84b0a9bb8302c69d7121d \
  --turn 01a22fff-d432-7e72-a22e-7333618f654d \
  --user-item 01a22fff-d554-7bd2-a081-907a7105c7ad
```

Check that no cutover is in progress. At apply, use the same function, the
approved digest and a fresh private backup path. Suggested owner approval:

> I approve owner-attested recovery for the listed task and exact evidence
> digest. I accept that the local history is not independently authenticated
> and authorize storing only the verified original response.

Apply uses the existing registry lock to exclude deployment and the target
session lock to exclude its adapter worker. It prepares the verified backup
and stores a private approval receipt, then captures fresh evidence again
before persisting. The backup receipt records the accepted trust limits and
digest, not an assertion that the apply succeeded. It retains existing
checkpoint, report, and terminal commit boundaries and suppresses
notifications. A crash or target state change invalidates the reviewed
precondition digest. Reverify and review the new digest before continuing.
If the report already committed, an exact repeat with a current review can
only confirm the existing result. No task is resubmitted.

## Strict recovery with the original verifier

Codex 0.172.0 history methods return projected thread items. In the actual
SEH case, both paginated and point reads identify two saved tool outputs
as `agentMessage` with `final_answer`. The turn response also omits the
saved final message. `thread/timeline/list` uses that same item type and
contains a turn boundary but no independently authenticated completion
text. A private copy and repeat read could detect accidental changes
during capture, but cannot establish who wrote group-writable history
or make protocol projections independent of their source. This command
does not accept an evidence copy or a caller-supplied rollout path.

The verifier rejects group or other write permission, multiple hard
links, symlinks in path components and unfinished JSONL records. It
compares the open inode, current path, size, mode, owner, link count,
mtime and ctime before accepting a complete scan. This detects changes
during verification and does not attest historical integrity.

An otherwise idle thread can retain a writable rollout file descriptor.
`thread/unsubscribe` removes only the calling connection's subscription.
The last subscriber leaving can trigger unload after the inactivity
delay. It does not fence another client or force immediate unloading.
Under separate owner authorization, close or detach clients of only
the two selected threads through their normal controls, confirm
`thread/read` reports `notLoaded`, queues are empty, and check open
descriptors before making any permitted maintenance change. If any
client remains attached or another writer can reopen the files, stop.
Do not use archive, delete, forced detach, or a shared App Server restart
as part of this recovery check. Because both links are live-only, an
unloaded thread holds later dispatch until the owner opens it again
through the normal controls.

```bash
rollouts="$HOME/.codex/sessions/2026/11/30"
seh_rollout="$rollouts/rollout-2026-11-30T10-21-23-01a22bc2-4b0e-7af2-85fe-0bbff7284e22.jsonl"
erp_rollout="$rollouts/rollout-2026-11-30T10-27-19-01a22bc7-b8ec-7d31-8c10-fd7d43022545.jsonl"
stat -c '%a %u %d:%i %h %s %n' -- "$seh_rollout" "$erp_rollout"
lsof -a -u "$(id -un)" -- "$seh_rollout" "$erp_rollout"
sha256sum -- "$seh_rollout" "$erp_rollout"
```

A writable descriptor in `lsof` has a `w` or `u` access marker.
An empty listing alone is insufficient if process visibility is incomplete
or new work can start. Permission tightening has its own owner approval
and must target only the confirmed original files. Preserve metadata,
verify the same inode and content digest afterward, and rerun both dry
runs below. Changing mode does not retroactively establish provenance.
If the owner cannot establish trust in the original history, do not
publish a recovered report from it.

[Codex App Server lifecycle](https://developers.openai.com/codex/app-server)
· [Pinned Codex unsubscribe tests](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/app-server/tests/suite/v2/thread_unsubscribe.rs)

## Verify the two saved reports

First retrieve the Phase 6H preparation report. Recovery is independent
of a pending deployment. Check the original Phase 6G helper log and the
separate owner-disarm record if present, and confirm no competing cutover
is underway or armed. A waiting attempt can be disarmed before cutover
under separate owner approval while holding the production registry lock.
Verify production status and confirm notifications are disabled. The dry runs print only IDs, a timestamp
and SHA-256 digests. Check that the selected tasks and identities match the
owner's local investigation.

```bash
cat "$HOME/.local/state/codex-mailbox-phase6g-retry-1/"{status.json,events.log}
cat "$HOME/.local/state/codex-mailbox-phase6g-retry-1/owner-disarm.json"
systemctl --user list-units 'codex-mailbox*deploy*' --state=active,activating,deactivating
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
backup directory once the chosen recovery mode verifies the target again. After the report is durable,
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

## Bounded verification of large histories

Automatic publishing and both report recovery modes verify a complete
JSONL snapshot rooted in the bound native thread. The saved source no
longer has a fixed total file-size limit. Each attempt streams records up
to 8 MiB each and verifies the captured prefix again in 1 MiB hash reads.
The file identity and path are checked at the read and confirmation
boundaries. The retained reducer state is one candidate final and its
completion, with duplicate finals failing closed. All complete records
in the captured snapshot must be readable. Malformed or oversized
records never establish uniqueness.

The local rollout verifier uses an eight-second cooperative wall-clock
budget for parsing, confirmation and any retries in that invocation.
A blocking filesystem operation can exceed the deadline before control
returns to the verifier. Native RPC and manual recovery retain their
existing page and overall command deadlines. The client-message scan's
existing three-second slice budget also applies to its rollout hash
reads. Its persisted cursor and generation format are unchanged.
Previously inspected bytes must match before a changed generation can
reuse a checkpoint. Historical final verification itself stores no
checkpoint or report content. A retry or restart captures a fresh
snapshot from byte zero. An exceptionally large or slow source can
remain incomplete.

A byte-identical complete prefix may be used for automatic capture
when unrelated appends occurred before the confirming read. A change
during the confirming read fails closed. A trailing partial row is
incomplete until the writer finishes it, including after the target
completion. The automatic worker briefly defers such a trailing partial
before reporting a hold. Budget exhaustion or a target partial is
recorded as incomplete and automatic attempts back off for 30 seconds in
that worker. Existing recorded recovery reasons remain bound to prior
evidence. Invalid history and ambiguous finals still fail separately.

Publication still requires typed assistant, exact ID and text agreement,
the current terminal turn, and the original dispatch correlation and
credential checks. A historical report remains subject to notification
suppression. File verification operates within the local user/OS trust
boundary. It does not independently authenticate historical authorship
or guarantee a race-free filesystem snapshot against a malicious local
writer. No native client lock, source modification or resume is needed
for inspection.
