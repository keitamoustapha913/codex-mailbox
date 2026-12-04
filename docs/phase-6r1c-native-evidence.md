# Runtime evidence diagnostics

This release adds a bounded evidence workflow. **It cannot approve native
dispatch remotely.** The current harness can exercise actual native
acceptance of a queue input, but positive terminal-response correlation and
lost-acknowledgement recovery remain inconclusive without a suitable offline
model fixture. The existing independent `approve-runtime` path remains
available for exact runtimes with sufficient owner-reviewed evidence.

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
file size after staging the read-only executable. The fixture's model
provider points at an unreachable sandbox loopback endpoint. No real model
API, externally operated stub or account credentials are used.
If any required isolation step fails, the fixture cannot proceed.

The actual native queue write checks use synthetic text and threads only.
They measure the unknown-thread rejection and exact positive queue ACK,
then attempt reconnect correlation for that input and another input whose
ACK the client did not read. A missing original assignment is reported as
`not_observed`, never retried or treated as evidence of rejection. The
current fixture has no positive terminal or interruption proof. Schema and
synthetic dispatcher tests cannot fill that gap. Option B would require
further actual native contract evidence and its own separately authorized
local delegation policy. This staged implementation offers no way to
activate delegated approval.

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
