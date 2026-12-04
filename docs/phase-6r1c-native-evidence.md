# Runtime evidence diagnostics

This release adds a bounded evidence workflow. **It cannot approve native
dispatch remotely.** The sandbox uses a deterministic Responses protocol
fixture to exercise real App Server queue acceptance, completed report
correlation, interruption, and one controlled lost-acknowledgement case.
Other recovery and write semantics still require evidence. The existing
independent `approve-runtime` path remains available for exact runtimes
with sufficient owner-reviewed evidence.

## Tools and local control

The existing Tools audience and scope cover the following narrowly typed
operations. The request job tool is state-changing. Results and status are
read-only. Existing nine descriptors are unchanged, and the Events resource
still exposes zero tools.

| Name | Exact input | Result |
| --- | --- | --- |
| `runtime_status` | `{}` | Compatibility state and, when available, observed version, executable SHA-256 and incarnation SHA-256. No process paths, native items, or raw replies. Observations are bounded and briefly cached. |
| `request_runtime_qualification` | `{"version":"<observed-version>","sha256":"<64 lowercase hex>","incarnation_sha256":"<64 lowercase hex>"}` | Opaque job ID, state, and `write_eligible: false`. An exact repeat can return an existing job. A fresh request requires local opt-in for the authenticated family and exact installed bytes. |
| `runtime_qualification_result` | `{"job_id":"<32 lowercase hex>"}` | Same job state and a bounded evidence summary and digest when present. Family and policy must still match. No raw test output or arbitrary result paths. |

Unknown inputs, wrong resources and families, stale identity and missing or
expired policy fail closed. There is no remote prepare or confirm approval
tool. The requester cannot supply paths, flags, executable names, code,
environment variables, test budgets or commands. Use results on request,
rather than adding a polling, alert-triggered, or automatic approval flow.

From the production checkout, **only after separately authorized deployment
and with the owner's local session**, these commands control evidence collection:

```bash
.venv/bin/python -B runtime_evidence.py status
.venv/bin/python -B runtime_evidence.py enable-evidence \
  --family <existing-Tools-family-id> --version <version> \
  --fingerprint <owner-reviewed-installed-binary-sha256> --seconds <1-to-86400>
.venv/bin/python -B runtime_evidence.py revoke
```

Enablement requires the exact existing unexpired Tools-only grant family
and the owner to type the explicit authorization at a local terminal. A
holder of that family, including an agent influenced by untrusted text, can
request the diagnostic for those exact bytes. ChatGPT's UI confirmation
does not independently prove a human approved a server-side action.
This switch grants no qualification or dispatch authority. Default status
is off. Revocation hides the old job immediately; an already running sandbox
remains bounded and its result is discarded under the revoked policy.

## Job and sandbox lifetime

The private `.mailbox_adapter/runtime-evidence.db` uses one policy slot and
one job slot. Requests and claims serialize under SQLite. A job that has no
result after 90 seconds is recorded to readers as interrupted; it never
relaunches itself. Results expire after 15 minutes or at policy expiry.
The one-slot record remains available for local preservation until replaced.
A 30-second global cooldown limits replacement. Outputs contain a canonical
digest, exact runtime identity, harness digest, actual native findings,
schema hashes and differences from the known 0.174.0 fixture, and explicit
eligibility limitations. The adapter does not consume any of these results
as approval. The rollout guard backs up the sidecar when present, gates on
active jobs and leaves the current DB in place on rollback. Older code does
not open it and needs no database down-migration.

The host worker uses a short-lived transient systemd user unit and the
existing active desktop/user-manager identity checks. Before native
execution, the worker verifies the selected installed path names the
observed peer's executable inode, then copies and seals only the matching
bytes. The sandbox rehashes that image and rejects shared mount, PID, user,
IPC or network namespaces, unexpected host mounts, credentials environment,
effective capabilities and external routes/interfaces. Only fixed harness
and interpreter dependencies are bound in, with private temporary HOME,
history and socket. App Server output is discarded. Systemd bounds wall
time, memory, processes and file descriptors, and the inner runner tightens
file size after staging the read-only executable. Before Bubblewrap starts, an unprivileged user/network namespace brings
up its own loopback interface. The fixture verifies isolation and rehashes
the sealed executable before running App Server, then starts the responder
on a sandbox-selected IPv4 loopback port. Its temporary custom
`model_provider` uses `wire_api="responses"` and disables WebSockets and
network retries. The responder accepts only bounded fixture requests,
rejects authentication headers and emits deterministic Responses SSE.
There are no real model API calls, account credentials or callbacks.
If isolation verification fails, the candidate cannot proceed.

The test holds a synthetic turn at an actual provider-request barrier so
two other inputs remain in the native queue. One gets an exact ACK.
For the other, an independently connected observer sees the original
submission in the queue while the submitting client is deliberately
not reading its ACK. The original submitter disconnects. After release,
a new connection resumes the exact synthetic thread and follows bounded
cursor chains for native turns and items. Each input must occur once as
the original user item in a distinct completed turn with a unique
`agentMessage` final and exact fixture text. A synthetic dynamic tool
returns identical text to check it remains a separate typed item.
The fixture also holds a provider request while interrupting an exact
turn and checks the native terminal status before releasing it.

The late duplicate test deliberately reuses a completed input's client
message ID while another synthetic turn is held. When App Server returns
a new queue identity, the fixture verifies that entry without releasing
the turn or executing the duplicate. The installed 0.172.0, 0.173.0 and
0.174.0 builds all enqueue a fresh entry in this case. Mailbox recovery
must reconcile the original journal and must never retry an uncertain
submission based on the client ID alone.

The existing three diagnostic tool descriptors and schemas are unchanged.
`user_item` and `completed` can now reflect a fixture input correlated to
its exact native final. The legacy limitation value
`positive_terminal_and_lost_ack_contract_unproven` still describes the
full write/recovery contract. It does not erase the positive covered
cases. Detailed fixture findings are separate from the remote summary.
The responder source is included in the sealed harness digest.

**Eligibility stays fail-closed.** These cases do not establish outcomes
when App Server itself dies while committing queue or history state, when
the client disconnects before the server observes the write, during
mid-stream provider failure, or across runtime replacement. Replay
protection on the mailbox side is covered by separate regression tests,
along with its synthetic ambiguous-assignment cases. Do not infer native
behavior from those tests. A future delegated policy would need positive
evidence for the exact trusted binary and live incarnation, an approved
schema/contract comparison, complete native failure-and-recovery coverage
for the supported writes, sealed and current harness evidence, and no
unexplained drift or inconclusive result. This release reports
`write_eligible: false` for all jobs. It has no Option B endpoints or
delegation policy to activate. An intended ChatGPT confirmation would not
prove independently authenticated personal consent.

The installed package metadata is useful for inventory, but the inspected
layout does not carry an independently verified release digest. A local
name, location, ownership or version string cannot authorize future bytes.
Local evidence opt-in continues to select the exact owner-reviewed image
and existing grant family. An unknown binary that arrives while the
owner is away can be observed remotely, but a new evidence job still
needs local authorization of those bytes.

## Bootstrap

Deploy only after separate authorization of the exact target and its
proposed canonical release manifest digest. Use the full Phase 6P
[registry-pinned procedure](phase-6r1-registry-and-alerts.md) so the HTTP
layer loads the three new Tools descriptors. Review and pin the catalog
independently before interruption. The recognized echo acceptance sequence
is unchanged with the release-specific manifest, and standalone connector
catalog discovery is deferred until stable acceptance. Keep the existing
report-ready subscription. Runtime qualification alerts need their own
separately approved eligible Events lease and working HTTP/dispatcher and
ngrok. An alert should only display the observation and should not call
these or other tools. Future automatic lease renewal remains unverified.
