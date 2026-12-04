# Release registry verification and runtime qualification notifications

## Review the exact release catalog before preparing a cutover

New plans prepared by this release require a private, independently reviewed
`release-registry-v1` manifest and its explicitly authorized canonical SHA-256.
The manifest is external to the Git tree because it identifies the exact
target commit. When reviewing the release, compare the actual isolated SDK
catalog to the proposed manifest and review every descriptor and event schema.
Record the approved digest separately. Do not copy the catalog from the live
target or derive the expected digest at deployment time.

The JSON object has exactly `contract`, `revision` and `registry`. The latter
contains ordered `names` and `event_names`, SHA-256 values `tools_sha256` and
`events_sha256` over the ordered complete descriptor arrays, `base_tools_sha256`
over the first nine complete Tools descriptors, `base_event_sha256` over the
first event descriptor, and `events_tool_count: 0`. Catalog hashing uses
`json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)`
encoded as UTF-8. Tools use MCP SDK wire field names and omit null fields.
Catalog order is significant. The preserved Tools and report event digests are
compiled into the verifier independently of the manifest.

Run the supervisor from the clean **target** worktree. This bootstrap uses
the existing full Phase 6P deployment path, with selective mailbox and adapter
lifecycle only and the shared App Server, ngrok and native clients kept running.
It needs separate authorization for the exact target and manifest digest.

```bash
.venv/bin/python -B deployment_supervisor.py dry-run <private-run-directory> \
  --root <live-mailbox-checkout> --base <exact-live-commit> --target <exact-target-commit> \
  --task <arrangement-task-id> --session <arrangement-session-id> \
  --allow-echo-acceptance --registry-manifest <private-reviewed-json> \
  --registry-sha256 <separately-authorized-canonical-sha256>
```

Follow the existing register, readiness, quiet/outbox and admission process in
[the Phase 6P runbook](phase-6p-deployment-acceptance.md). The target supervisor
copies the manifest into the private plan and the one-cutover acceptance
record before stopping anything. Existing plan and receipt interpretation
without the manifest remains intact. No intermediate release is needed for
the target guard to run while the old HTTP process still serves the baseline.

The target HTTP process samples the actual registered Tools and Events
handlers on the existing dispatcher cycle. Private snapshots are bound to
the current HTTP/adapter identities, checked-out release and cutover. The
guard independently compares a fresh snapshot with the reviewed plan before
opening the acceptance window and before and after the final local checks.
The probe and ACK independently sample the current handlers and validate
the manifest in addition to the existing same-family, one-use evidence.
Use the same recognized phase6p echo command and the same 900-second window.
The pinned probe additionally returns `registry_contract: release-registry-v1`,
`manifest_sha256` and an expanded `checks.registry`. Compare those to the
separately approved manifest. All existing ping, linked-session freshness,
ordinary echo and actual positive/absent-session task probes still apply.
Standalone ChatGPT discovery can occur after stable acceptance. Only the
durable terminal `accepted` outcome establishes success.

If the live snapshot, registry receipt or local verification fails, the
guard uses the existing forward rollback to the exact old tree. It retains
current databases and newer work. The original software ignores the extra
runtime notification database. Always use the target supervisor for this
cutover and its recovery. The legacy HTTP service continues to verify its
original contract until cutover.

## Runtime qualification alerts

Subscribe separately on the dedicated Events connector to
`mailbox.runtime_qualification_required` with exactly
`{"runtime_alerts": true}`. The SDK uses the regular `events/subscribe`
webhook challenge and expiring lease. After a separately authorized stable
deployment, discover the new trigger on that connector and configure a
separate notification-only Work automation with that filter. Leave the
existing report-ready subscriber, filter and instructions in place. The
wire behavior is covered in local SDK fixtures. ChatGPT's recognition of the
new trigger and delivery to Work remain to be verified in an authorized live
run.

Use display instructions such as: “Show that mailbox execution was held for
runtime qualification at the observation time, with the observed version and an
optional shortened fingerprint. Perform no tools, task submission, report
retrieval, approval or follow-up.” Alert data comprises `incident_id`,
`version`, `fingerprint`, `observed_at`, `state` set to
`qualification_required`, `reason` set to `unqualified_fingerprint` and
`execution_held: true`, all describing the observation time. An unchanged
version label with a different executable fingerprint can generate a new
incident. The alert does not claim that a package was updated.

The adapter emits only after a trusted unqualified peer passes its bounded
binding probe. Identity failures, malformed or unsupported replies and an
unavailable thread do not produce this event. Disconnects leave the incident
alone. A new fingerprint or the first observation after a qualified
observation opens a new incident. The transaction deduplicates all connections
to the same registered socket path across reconnect and process restart. It
creates any initial delivery rows together with the event. Alert storage
failure does not change the dispatch qualification decision.

The runtime ledger is `.mailbox_messages/runtime-events.db`, mode 0600 under
the existing private state directory. It has its own subscriptions, events,
outbox and incident marker. The existing report tables and subscriber
selection are unchanged. The current dispatcher processes both ledgers in
bounded batches and reuses callback verification, signing, lease and retry
handling. There is no separate polling service. The new stream follows the
existing notification enable epoch and live Events grant, and additionally
requires its own eligible lease. There is no backfill if no eligible lease
existed at observation. A queued alert expires at the earlier of its
subscription expiry and 15 minutes after observation. A retry preserves the
event ID. The runtime ledger uses seven-day retention for old terminal
deliveries and expired/inactive subscriptions, with bounded pruning. Incident
markers retain the latest unresolved identity for up to 64 distinct socket
paths to avoid replay during long-lived outages. The runtime outbox is capped
at 200 active deliveries. Exhaustion can suppress an alert, so operators can
still check the local runtime status. An alert records a past observation;
check the current state before acting on it.

The guard backs up the sidecar when present, checks its integrity and
preserves it on rollback. An exact older server ignores the file, including
its pending deliveries and subscribers. On a subsequent forward release,
only already queued, still-eligible and unexpired work can continue. Older
report-ready subscribers cannot receive this new stream, and runtime-only
subscribers are never selected by the older report writer. An outage of
the host, HTTP service, tunnel or dispatcher can prevent notification.
Automatic lease renewal and exactly-once UI display remain unverified.

The cumulative [runtime evidence release](phase-6r1c-native-evidence.md)
adds evidence-only Tools operations. Delegated approval remains unavailable.
The local Phase 6R `approve-runtime` procedure remains available.
