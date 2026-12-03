# Phase 6P acceptance through the existing echo tool

Use the normal `deployment_acceptance`, `list_tasks` and `find_task` tools when the connector exposes them. The original deployed descriptors, ordinary echo strings and OAuth grant policy are unchanged.

Echo acceptance is disabled unless the owner explicitly approves verifying the two read operations through the existing connector now and verifying standalone catalog visibility after stable deployment. Set `--allow-echo-acceptance` on that cutover's local supervisor dry run only after that approval. Standard acceptance stays available. A connector catalog containing only the six previous descriptors may still carry the explicit protocol below. This does not prove that the platform exposes the new descriptor names.

The reserved namespace is the exact beginning `[[codex-mailbox/deployment:v1]] ` including its trailing space. It accepts a printable ASCII JSON object with the exact fields below. All other strings preserve ordinary echo behavior. Malformed commands within the namespace fail with a fixed message. A reserved acknowledgement is a receipt write despite the inherited echo descriptor's read-only annotation. Treat it as a state change requiring explicit confirmation. It has no task submission capability.

1. With the existing Tools connection, call authenticated `ping` and `list_sessions`. Verify the four original session IDs, their linked state, and connected observations from the current deployment. The guard independently verifies the actual native threads and worker sockets before opening the window.
2. Call `echo` once with this exact argument shape, substituting the expected release and cutover values.

   ```json
   {"message":"[[codex-mailbox/deployment:v1]] {\"op\":\"probe\",\"revision\":\"<40 hex release>\",\"cutover\":\"<32 hex cutover>\"}"}
   ```

3. Parse `structuredContent.result` as JSON. It contains `protocol`, `revision`, `cutover`, `deadline_unix`, `checks` and `challenge`. Verify the expected release and cutover. The server exercised `list_tasks` for Mailbox Test Session with limit 1 and `find_task` for the same session and the cutover-specific absent key. Expect `checks.session_id` to equal `b570197c7b724a8ea4d928154d756235`, a bounded `checks.list_count`, and `checks.find_found=false`. The bridge never returns the task or report contents. The same grant family must confirm the challenge. Keep the challenge in the authenticated tool exchange.
4. Only after the checks pass and the remote verifier explicitly accepts, call the tool again with the returned challenge.

   ```json
   {"message":"[[codex-mailbox/deployment:v1]] {\"op\":\"ack\",\"revision\":\"<same release>\",\"cutover\":\"<same cutover>\",\"challenge\":\"<returned challenge>\"}"}
   ```

5. The result string contains JSON with `acknowledged:true` and no challenge. Actual completion additionally requires the guard's durable receipt and fresh local checks. If calls are blocked, fail, or never deliver a valid receipt, the existing 900-second timeout and rollback apply. Do not retry deployment automatically.

After stable acceptance, refresh metadata on the existing pull connector only if needed. Verify the actual standalone `list_tasks` and `find_task` names in a fresh conversation using that same connection and call only read-only scoped arguments. Preserve existing pull authorization and the Notifications V2 connector. Workspace refresh and reserved echo forwarding require live evidence. [OpenAI metadata refresh instructions](https://developers.openai.com/plugins/deploy/connect-chatgpt#refresh-metadata)
