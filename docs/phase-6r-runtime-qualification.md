# App Server runtime qualification

Mailbox dispatch trusts the owner-verified local Unix endpoint and kernel
peer, then separately checks App Server compatibility. Each managed
adapter connection pins the socket alias and target, peer UID, PID/start
ticks, and executable file identity. It fingerprints the running image
through the peer's process descriptor. Path labels and an advertised
version are insufficient. Fingerprint reads are bounded by 512 MiB and a
cooperative four-second deadline, with a four-incarnation in-memory
cache. Before and after an RPC, and before report publication, the
adapter rechecks the attached identity. An identity change drops the
result. An uncertain queue write remains subject to ordinary durable
reconciliation.

The three exact Linux binaries tested for 0.172.0, 0.173.0 and 0.174.0
are built in. Other builds, including an alternate executable with the
same version label, require local qualification. This does not change
the standalone CLI pin. A failed bound thread/queue/turn probe holds an
unqualified link. It does not declare any task complete or lost.

| Local observation | Result |
|---|---|
| Unverified socket, peer or process ownership | No trusted connection. Existing status still distinguishes shared reuse from a genuine conflict. |
| Verified runtime, no matching qualification | Read-only compatibility probes. No writer attachment, claiming, queue writes, recovery output or report publication. |
| Read probe returns incompatible metadata or refuses an expected method | Protocol incompatibility reported. Dispatch stays held. |
| Matching binary and version with approved contract | Normal dispatch and original journal reconciliation. A manually qualified build also passes fresh link metadata checks before dispatch. |
| Socket/process changes, or a qualification no longer matches | Reconnect and verify again. Preserve existing work and reconcile uncertain writes before continuing. |

`codex-mailbox status` reports the shared runtime state separately from
the adapter process status. `codex_adapter.py runtime-status` returns the
parsed version, exact fingerprint, per-incarnation digest, and bounded
samples when available. Run it explicitly for diagnostics, using the
existing local Python environment. Read-only mode requests just a bound
thread read, one queue row, and one turn without items. Those samples
are not an exhaustive task reconciliation. Reported native statuses
describe the sampled native records. Existing mailbox task states are
last persisted states until the exact journal assignment is reconciled.
The adapter emits legacy health values for older readers and never
advertises read-only mode as connected/dispatch-ready.

Mail ingress remains durable through the same authenticated tools.
Tasks may remain pending and existing assigned work may appear stale.
Reports already stored, status, discovery and registered link visibility
remain available. No new notification type, monitor or subscription
behavior is introduced. Use local status and the last connection
observation for owner diagnostics.

## Qualifying another installed binary

1. Confirm the binary's source as an owner-managed local package. Use
   `runtime-status` to identify the actual peer. Independently hash the
   installed candidate and require the exact runtime fingerprint. No
   tool automatically installs or executes a candidate to qualify it.
2. Run the exact binary under an isolated temporary HOME and CODEX_HOME,
   a private Unix socket, a loopback-only kernel network namespace, and
   no production data or credentials. Capture candidate and known-good
   experimental `app-server generate-ts --experimental --out <dir>`
   and `app-server generate-json-schema --experimental --out <dir>`
   definitions. Compare the adapter's initialization, bound read, queue
   list/add, saved-resume, turns/items list/read, cursor, status, event and
   typed assistant surfaces. Record reviewed additive changes and any
   incompatible changes. Compare replies with the installed binary's
   behavior, not its release label.
3. Exercise real isolated read-only and synthetic saved-thread paths.
   Use bounded synthetic adapter fixtures for queue acknowledgement,
   lost ACK and process restart, pending/queued/running preservation,
   cursor invalidation, unrelated work, ambiguous assignment, terminal
   response and large-history recovery, duplicate prevention, OAuth and
   Events separation, and exact tool descriptors. Run the locked
   offline regression suite. Record binary SHA-256, version, isolation,
   commands, status and limitations in the reviewed schema and behavior
   files. Synthetic write fixtures do not establish native end-to-end
   write behavior for a real future binary. If a changed behavior cannot
   be assessed safely, leave it in read-only mode.
4. Only with separate owner approval for that exact pair, and reviewed
   schema and behavior files, record the local qualification:

   ```bash
   .venv/bin/python -B codex_adapter.py approve-runtime \
     --version <runtime-version> --fingerprint <sha256> \
     --schema-evidence <reviewed-schema-file> \
     --behavior-evidence <reviewed-behavior-file>
   ```

   The command requires a matching live fingerprint and bounded binding
   probes, hashes the reviewed evidence files, and rechecks the same
   runtime incarnation before atomic storage in the private adapter
   directory. It records an explicit owner's qualification, not an
   automated proof that the supplied logs are correct. It is not an
   MCP tool. One custom approval is retained alongside the three
   built-in fingerprints. The adapter detects approval and reconnects
   on its normal interval. A byte-different build or different relevant
   version requires separate qualification. The fingerprint and
   contract may be reused across a clean restart of the exact same
   approved executable, after fresh identity validation.

## Future deployment and rollback

Production deployment requires separate authorization for the exact
release. Existing adapter-only maintenance is suitable from a verified
independent local session after active mailbox work and uncertain
assignments have settled. The CLI status changes also take effect
without restarting HTTP. A remotely mailbox-dispatched task cannot
safely replace the adapter that owes its final report. There is no
proven independent adapter-only handoff. The Phase 6P guard retains its
existing HTTP-and-adapter contract and must not be used as if it were
adapter-only. An independent handoff is a separate optional follow-up.

Use fresh private verified backups and an exact forward software
rollback to the previous tree if needed. Keep current database rows.
The qualification file is additive and the older adapter ignores it.
Rollback therefore also restores the older version-only behavior and
does not extend its supported list. None of these checks can prevent a
native App Server update from interrupting its own turn.
