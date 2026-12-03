# Phase 6P acceptance through the existing echo tool

The echo-required policy is `echo-contract-v1`. Select it only with explicit owner approval and `--allow-echo-acceptance` on a fresh supervisor plan. Dedicated-policy cutovers retain the standalone `deployment_acceptance` exchange. An echo-required cutover cannot use that path, mix paths, accept an older receipt, or fall back to fewer checks.

## Supervised cutover

Use the approved isolated checkout and an owner-private run directory. Verify the clean baseline revision, forward ancestry, unchanged locked dependencies, baseline tree, four native links, both Tools families, active all-sessions Events subscription, and the active desktop/user manager. Compare the prior cutover's terminal status; prevent concurrent deployment.

When separately authorized, archive a previous terminal acceptance database with the staged `deployment_supervisor.py archive-terminal <old-guard-dir> --cutover <old-id> --archive-directory <private-same-filesystem-dir>`. The helper checks the durable terminal status, verified inactive/exited transient unit, exclusive acceptance and manager locks, matching database identity, integrity, privacy and absence of SQLite sidecars. It renames the database without overwriting an existing archive and syncs both directories. It can recheck an archive after interruption. Retain the old guard directory, plan, status, logs, archive, and lock. Do not register another guard until the old terminal evidence is verified and the active path is empty.

Use the documented `dry-run` and `register` commands in the isolated checkout. Registration leaves admission open and cutover waiting. Provide the arrangement report to the owner before separate remote readiness. Record readiness through `deployment_supervisor.py ready <guard-dir> --cutover <cutover> --readiness-task <exact-current-readiness-task-id>`. The guard verifies both completed correlated task reports, existing arrangement delivery, and quiet dispatch and outbox before stopping HTTP and the adapter. Readiness alone cannot interrupt work. A late submission found after shutdown causes software recovery without proceeding. Cancel with `cancel <guard-dir>` while prepared. Expiry before cutover is a safe no-op.

The local guard checks target software, current HTTP/adapter identities, worker health, all original native links, public and local OAuth metadata and unauthenticated rejection, four databases and protected records. The target's dispatcher must have recently completed a local outbox pass in the same HTTP process. No test callback is used. On rollback the exact older baseline has no dispatcher pulse. The guard checks its service startup and protected Events ledger, routes, subscription and grant. The baseline's successful ASGI startup runs its existing dispatcher startup logic. This is startup evidence; it does not demonstrate a new callback or ongoing dispatcher activity on baseline.

Recovery receipts in the known top-level mailbox backup directories are fingerprinted privately. Record any additional approved receipt roots before a future cutover if the operator has moved evidence; the driver does not scan arbitrary paths. Token rotation must preserve family, client, audience, scopes and absolute expiry. Only expired credential families and notification rows eligible under the recorded retention rules may disappear. Protected changes outside those rules fail closed. Rollback uses a forward commit with the exact base tree and never restores an old database.

## One authenticated remote window

There is no remote pre-window phase. Begin these calls only after the guard reaches `remote`. Its deadline is 900 seconds after local verification and pinning the process identities. Run all calls with the same existing Tools grant family. The server validates adapter health timestamps within 45 seconds of the session observation and postdating that adapter's verified launch. The three ordinary tool observations must each be within 90 seconds of acknowledgement. If needed, repeat all three ordinary calls and request a fresh probe within the original deadline. Neither a probe nor an acknowledgement extends it.

1. Call `ping({})`. Require `Local Codex Mailbox is online.`.
2. Call `list_sessions({})`. Require each ID below with `link_state=linked`, `connection_state=connected`, and fresh `connection_observed_at`. The guard separately performs native thread reads and checks checkout and adapter socket identities.

   | Mailbox session | Native thread |
   |---|---|
   | `b570197c7b724a8ea4d928154d756235` | `01a22c0e-bb77-7f00-9917-89d539508770` |
   | `7bc030bea41d4824a453be021379a4f2` | `01a22eb1-0e76-72b2-9a4d-1c44bc1b3ed1` |
   | `366e76e6f4d64d4196507c162607a000` | `01a22bc2-4b0e-7af2-85fe-0bbff7284e22` |
   | `0cf367f6b4e9425b900e81364fc61853` | `01a22bc7-b8ec-7d31-8c10-fd7d43022545` |

3. Call ordinary `echo` with `{"message":"phase6p-liveness:<32 hex cutover>"}`. Require exactly `Message received locally: phase6p-liveness:<32 hex cutover>`. The baseline can echo ordinary strings too. This response alone establishes no acceptance.
4. Call `echo` with the exact reserved probe. The ASCII prefix includes a trailing space. Text outside the reserved namespace retains ordinary echo semantics.

   ```json
   {"message":"[[codex-mailbox/deployment:v1]] {\"op\":\"probe\",\"revision\":\"<40 hex release>\",\"cutover\":\"<32 hex cutover>\"}"}
   ```

5. Parse `structuredContent.result` as JSON. Require `protocol=codex-mailbox/deployment:v1`, `policy=echo-contract-v1`, exact `revision` and `cutover`, `deadline_unix - opened_unix = 900`, an unexpired deadline, and a 64-hex `runtime_sha256`. Require `observations.ping.value=true`, `observations.echo.value=true`, and `observations.list_sessions.value` containing exactly the four IDs with fresh Unix health timestamps. Each observation has an `at` timestamp within the active window and the 90-second age budget. Require all these checks:

   | Field under `checks` | Required value |
   |---|---|
   | `session_id` | `b570197c7b724a8ea4d928154d756235` |
   | `list_count` | `1` |
   | `find_found` | `false` |
   | `absent_session` | `{"list_tasks":true,"find_task":true}` |
   | `registry.original_sha256` | `7e9f2eb42164c71266603731ba2770ada4be938af4d53a9ae55bb2023434e780` |
   | `registry.standalone` | `["list_tasks","find_task","deployment_acceptance"]` |
   | `registry.events_tool_count` | `0` |

   The bridge calls the actual running Tools and Events registry handlers. The positive task checks call the same `list_tasks` and `find_task` implementations as the standalone tools, on the fixed Mailbox Test session, with limit 1 and a cutover-derived absent request ID. The negative operation calls both real handlers using a fixed cutover-derived unregistered ID. There is no per-session OAuth ACL. The guard records no task content, report data or OAuth tokens.

6. Only after all checks pass and the verifier explicitly accepts, call the authenticated `echo` with the returned 64-hex challenge. Keep the challenge out of user-visible chat, reports and logs.

   ```json
   {"message":"[[codex-mailbox/deployment:v1]] {\"op\":\"ack\",\"revision\":\"<same release>\",\"cutover\":\"<same cutover>\",\"challenge\":\"<returned challenge>\"}"}
   ```

   Require `acknowledged:true` with the same protocol, policy, revision, cutover, deadline and runtime digest. The ACK writes a deployment receipt even though the inherited echo descriptor is unchanged. No tool in the sequence submits a Codex task. A newer successful probe can supersede an earlier challenge. The transaction binds all observations and verified runtime to the challenge and receipt. It proves server processing and response construction for the ordinary calls and an authenticated return trip for the challenge. It cannot prove a person read a UI.

**Only the independent guard's durable `accepted` outcome establishes success.** It revalidates the receipt and local health before finalizing. Ordinary echo of a reserved-looking request, stale/missing evidence or a blocked connector call does not qualify. Use the existing automatic rollback if the runtime changes or if no valid receipt arrives within the original window. A timely receipt may be verified after guard restart. Never redeploy automatically. Recovery depends on the existing desktop user manager and required host infrastructure remaining available.

After stable acceptance, refresh metadata only on the existing pull connector if needed and verify the actual standalone `list_tasks` and `find_task` tools using read-only scoped arguments. Preserve the existing grant and Events connector. The running-registry attestation cannot establish ChatGPT catalog visibility or guarantee forwarding through the live connector.
