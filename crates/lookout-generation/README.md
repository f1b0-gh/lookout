# Lookout generation adapter

This maintained extraction of SQLCoord's Rust `llm2sql` host uses the pinned LO
isolated worker from `promise`. `SOURCE.json` records SHA-256 of the imported
reference files. It does not read, build, import or execute the ignored reference
repository at runtime. The component package contains the maintained contract,
prompt, binding and generated WIT; the builder checks binding/WIT consistency.

`GenerationService::from_config(GenerationConfig)` accepts only operator-owned
configuration. For HTTP providers, the caller resolves a private secret reference
and supplies its value as `api_key`; this type deliberately has neither Debug nor Serialize.
Absent server configuration means unavailable generation. There is no production
simulator or browser-configurable provider. Configured `endpoint` must exactly
match the explicitly authorized HTTPS `disclosure_endpoint`. This setting is a
destination constraint, not user consent: the API must independently authorize
current schema/context disclosure to this destination. The configured model must
exactly match the provider response identity; aliases resolving to a different
model identifier are refused.
The HTTP adapter currently accepts `reasoning_effort` only when absent or `none`;
it does not interpret the broader Codex effort settings below.

An alternative `codex_session` configuration uses the supported local Codex
app-server and its existing ChatGPT login. Lookout never reads authentication
files or extracts tokens. The supported account API must report ChatGPT
authentication. Set the exact `model` and `reasoning_effort` in deployment
configuration; the example selects `gpt-6.2-astra` with `low` effort and can be
changed to another available model later. The disclosure destination is explicitly
`https://chatgpt.com`, identifying the approved platform rather than pinning an
HTTP URL inside Codex. The supported configuration API must confirm no inherited
custom provider, MCP server or nondefault ChatGPT base-URL override before disclosure.
HTTP `endpoint`, `api_key`, and `max_tokens` must be omitted
or empty/zero in this mode. See
[`generation.codex-session.example.ncl`](../../config/generation.codex-session.example.ncl).

To change models, edit the private Nickel descriptor, export its JSON and restart
Lookout with that `generation_file`. No application rebuild is needed. Switching
provider modes also requires that mode's endpoint or local session configuration.
Qualify the replacement with the same analyst examples, field restrictions and
UTC windows; a cheaper model must still satisfy the proposal contract and the
ordinary SQL guard.

The executable and existing Codex home must be absolute, owned paths without
symlink ancestors. The executable cannot be group- or world-writable; the
explicitly trusted operator-owned Codex home cannot be world-writable. Existing
group permissions on that home are preserved. If file-based login exists, only
its ownership and private permissions are inspected; authentication contents
remain Codex's responsibility. Supply a separate empty work directory with mode
`0700`. Each generation starts
one ephemeral thread with the maintained system prompt and the prepared input.
It supplies no conversation history, selected capabilities, workspace roots,
dynamic tools or environments. Apps, plugins, MCP servers, shell, browsing,
computer use, subagents and host skill discovery are disabled. A changed model,
provider, authentication mode, workspace, approval/sandbox setting, tool item or server request fails
the operation. Only a final message from the correlated completed turn is parsed.

`Authority::check` returns a cancellation-safe asynchronous future and must not
block its executor thread. The host calls it after bounded input validation,
periodically during the provider wait (250 ms, missed ticks skipped), and after
provider completion. `disclosure_check` runs immediately before provider
communication; `final_check` runs after the worker returns and before the proposal
is released. Both default to `check` for existing implementations. Every hook
shares the original host deadline and two-operation admission limit.

Lookout's configured GNAP SET consumer uses local request/session/deadline and
invalidation checks for periodic supervision. It retains full source, catalogue
and membership observations for disclosure and final publication; GET catalogue
also retains its full final observation. No configured receiver means the original
full checks remain. See [SET integration and coverage limits](../../config/security-events.md).

A generated candidate has no execution permission: the ordinary
policy/compiler/executor must admit its SQL separately. Only one periodic check
is in flight. Provider I/O continues while it waits, but completed work cannot
pass a pending check or final refusal. Bounded synchronous input/output validation
does not add another observation of the same boundary. Lifetime and cancellation
checks still surround those operations.

## Build and validation

From the repository root, create an owned run under `/tmp/lookout` and run:

```sh
python3 crates/lookout-generation-component/build.py /tmp/lookout/<run> \
  --native-target /tmp/lookout/<native-run>/target
```

To reuse binaries from a combined application release build, supply both
`--worker /tmp/lookout/<native-run>/target/release/lookout-generation-worker` and
`--binding-checker /tmp/lookout/<native-run>/target/release/examples/generation-binding`.
Both must be owned regular files with no symlink ancestors. This skips only the
native build; WIT validation and the pinned WASI build still run.

The builder uses the root Cargo lock and `nightly-2026-10-29` WASI 0.3 target,
checks the maintained WIT, builds an optimized real worker and component, and prints the
absolute `worker`, `artifact_directory` and `artifact_pin` configuration. Artifact
files are created exclusively; use a fresh run for rebuilds. Native and component
build outputs remain under the owned run paths. Prerequisites are the pinned Rust
toolchains, the `wasm32-wasip3` target and cached dependencies (`--offline`).

Set `LOOKOUT_GENERATION_TEST_WORKER` to the printed worker path and
`LOOKOUT_GENERATION_TEST_ARTIFACT_DIRECTORY` to the printed artifact directory,
then run `cargo test --locked -p lookout-generation -p lookout-generation-component`
with `CARGO_TARGET_DIR` and `TMPDIR` under an owned `/tmp/lookout/<run>`.
The worker must use the release profile: debug Wasmtime compilation can exceed
the configured worker inspection deadline (four seconds by default). The worker tests fail if artifacts are missing; they never silently skip isolation.

## Bounds and limits

Each service admits at most two operations, including asynchronous authority
checks and completed worker replies awaiting final revalidation. The blocking task retains its
permit through worker termination even if the HTTP caller drops its future. One
absolute host deadline applies; provider timeout must be shorter and both are
bounded by 120 seconds. Cancellation is checked locally and drops the HTTP future;
it does not prove a remote provider stopped work or billing. Authority checks share the original host deadline. The synchronous LO reply
emission hook checks lifetime only; current authority is awaited after provider
response and again after worker completion before any proposal is returned.

The typed input is limited to 8 KiB, final worker response to 4 KiB, and HTTP
response to 16 KiB (including streamed responses). A single provider import must
match exactly the host-prepared input. The HTTP adapter disables redirects,
retries and proxy discovery. Both modes reject provider tools. Terminal logs contain metadata only, not question,
SQL, endpoint, credentials or result rows. Local simulator and loopback tests
exercise contracts and transport; they do not qualify an external model.

The Codex transport admits two child process groups per configured provider.
Each group retains its permit through kill and child reaping, including caller
cancellation and inherited stdout pipes. Failed group termination or child
reaping retires capacity and reports cleanup failure. Cleanup cancelled by
runtime shutdown also retires its capacity rather than reusing it. Protocol reads allow at
most 64 KiB per newline frame, 1 MiB total and 4,096 frames; the same original
provider/host deadline covers partial reads and writes. Stderr is discarded and
protocol contents are never logged. Killing local processes does not establish
that remote model work or billing stopped.

Set `LOOKOUT_RUN` to an owned `/tmp/lookout/<run>` for subprocess regression
tests. An opt-in actual-model test accepts an owned deployment configuration via
`LOOKOUT_CODEX_SESSION_TEST_CONFIG` and runs with
`cargo test --locked -p lookout-generation real_codex_session_generates_a_proposal -- --ignored`.
It exercises the isolated LO worker, maintained WASI component and configured
Codex login/model, never injected credentials. Its test authority does not prove
native deployment authorization; that requires the application campaign.

## Authenticated API integration

`GET /api/teams/{team}/catalogue` uses `catalogue.read` and current team
membership. It publishes the permitted native logical schema plus the provider's
availability label. `POST /api/teams/{team}/sql-proposals` requires the separate
`sql.generate` right and browser CSRF protection. Its only input fields are
`question`, `from`, `to` and optional selected `previous_sql`. The server supplies
the current UTC reference time, source relation and authorized columns/types.
The previous SQL must resolve against that permitted catalogue before disclosure.

The API initially performs full native catalogue qualification. Without a configured
SET receiver, each authority callback during generation checks the original enrolled owner and current team
membership while privately rereading the exact admitted inventory and PostgreSQL
column privileges under that same owner. Both observations must succeed. It compares them with the original
private catalogue metadata; public schema equality alone is insufficient. These
rechecks do not rebuild unrelated source qualification. With a configured SET receiver,
periodic checks use the original local lease and invalidation watch; full observations
remain mandatory before provider disclosure and at the final service check. That check
runs after worker completion; the API then stages the proposal synchronously.
Every reply stays under the original native publication and delivery owner, whose
participant observation rechecks the original route and terminal digest, including
FDW/server/user-mapping/matcher-support state. Initial full catalogue qualification
is still mandatory.
The request reuses one owned membership connection wrapped in the original
enrolled socket. Every observation executes a fresh statement checking active
actor and membership rows; it never reuses an access decision or transaction
snapshot. Refusal or cancellation drops the checked-out connection and aborts its
driver. The connection is retained only after both current observations succeed.
The API admission envelope is 40 seconds; configure local provider/host budgets
below 30 seconds to leave room for source preparation and final revalidation.
These outer budgets do not extend the native lease's original deadline.

Temporary entries retain at most 256 candidate proposals for 15 minutes, bound to
the actor, team and exact UTC window. They contain no question, previous SQL or
provider credentials. A server-verified reference records the original candidate
and actual submitted SQL when edited. Expired, missing or foreign references
produce manual attribution with an unavailable-reference indication. They do
not trigger generation, replay or query execution. Restart clears the cache. While serving, a 30-second maintenance tick releases
expired entries even when no further requests arrive.

Worker admission is configured separately in the private `generation_file`:
`worker_admission_timeout_ms` defaults to `4000` and accepts integers from `1`
through `30000`. For a busy demo host, set `worker_admission_timeout_ms = 15000`
in the Nickel input, export it, and restart the server. Null, zero, fractional
and out-of-range values are refused. This budget applies to initial component
inspection, before the server handles generation requests; it does not change
`host_timeout_ms`, `provider_timeout_ms`, GNAP lease expiry or guest CPU/memory.
Both server and generation worker must be rebuilt with the maintained
[`lo-executor` patch](../../vendor/lo-executor/LOOKOUT.md) for nondefault budgets.
An older worker refuses the new field rather than silently ignoring it.

The real-worker tests accept `LOOKOUT_GENERATION_TEST_ADMISSION_TIMEOUT_MS`
with the same bounds. Omitting it exercises the four-second default. This test
setting does not configure a deployed server.

[Architecture](ARCHITECTURE.md)
