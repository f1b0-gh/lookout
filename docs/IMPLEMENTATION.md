# Implementation notes

This document retains architecture details and historical qualification results.
Use the repository [README](../README.md) and [demo guide](DEMO.md) for current setup.
Historical test counts below are not a claim that every integration is enabled by a fresh demo.

Lookout is the shared investigation and governed read application. Pipelinr owns
ingestion, detection and publication into Antalya. Lookout reads through PostgreSQL
extensions and retains the team's investigation work in PostgreSQL. Application
services are Rust; the UI uses Astrok and SolidJS 2. Response work comes later.

The first product workflow is **sign in → alert → query → save evidence and note →
another analyst continues**. The preceding local native browser campaign verified
both analysts' contributions, published alert context and retained evidence after
a process restart with fresh sign-in. The new [local application host](../crates/lookout-server/README.md)
provides explicit initialization, migration and same-origin HTTPS serving for real
OIDC/GNAP-backed investigation work. Native sources and the text-to-SQL provider
are selected through optional private deployment references in Nickel;
[source configuration](../crates/lookout-server/SOURCES.md) specifies the supported
profile and retained approvals. [GNAP security events](../config/security-events.md)
describes SET invalidation, generation supervision and producer coverage limits.
The [Keycloak realm](../crates/lookout-server/KEYCLOAK.md) authenticates debug users
with separate generated passwords. Its optional FIDO2 profile requires physical
key enrollment and an explicit identity-provider cutover.
Deployment qualification remains in progress.

The current local host has been checked against a dedicated Keycloak realm and
PostgreSQL database: actual OIDC sign-in, GNAP-protected case creation, a shared
Alice/Bob question and saved search, CSRF and unassigned-user refusals, and
retained work after application restart. Loading shared SQL preserves the UTC
window and does not execute it. The old browser session was valid immediately
before shutdown and refused afterward, before its original expiry. The original
application authority and existing investigations were preserved through the
additive migration. Native SQL and the external model were unconfigured in this
browser campaign; it does not qualify the configurable native-source path or an
external provider deployment.

## Analyst workspace and decoy sensor

The Astrok/SolidJS 2 workspace follows the sqlcoord alert explorer: a searchable
alert list on the left and context, SQL and results together. Opening an alert is
read-only. The event window starts at ±5 minutes around the supplied alert
observation timestamp, clearly identified as that basis; missing timestamps stay
empty. No detection interval is invented.

The first explicit query saves an investigation using the alert title before
executing, because query retention requires an attributed case. “Save investigation”
also starts shared work without SQL. A lost creation acknowledgement never causes
an automatic query on retry, and a confirmed creation is reopened rather than
replaced if its metadata read fails. Existing investigations remain accessible
from the alert list and shared links.

Questions, evidence and activity live in a collapsible investigation notebook;
personal query history is separate and opens automatically when recovery is needed.
Selecting rows reveals evidence saving; confirmation hides the completed form.
Scalar values prepare an editable pivot and focus SQL without execution, including
after saving evidence. Current-authority checks and global data clearing remain
in place, including for the inbox search. Technical metadata is expandable.

Private and team saved searches load SQL into the same editor while preserving
the selected event window. Saves use an expected revision and an idempotent
operation key. The optional natural-language action previews SQL or requests
clarification; Apply changes the draft, and Run remains separate. Temporary
model references are verified by the backend when execution is recorded.
Expired references can run as manual SQL with an explicit provenance indication.

Returned rows have local pagination, inline details, bounded UTF-8 byte decoding
and an optional time distribution. Pagination preserves original evidence row
indices. The distribution counts only returned rows, including SQL limits;
selecting a time bin prepares a new event window without execution. There is no
rules/exception workflow, operator configuration screen or storage-tier selector.

The independent [local-account decoy sensor](../crates/lookout-decoy/README.md)
adapts the sibling `decoy.md` proposal. Its Rust executable offers only synthetic
accounts and expiring synthetic sessions on a dedicated loopback listener. It is
not linked into Lookout's API, OIDC/GNAP flow or browser bundle. Bounded redacted
JSONL events go to stdout for an existing collector / Pipelinr input; ingestion
configuration and public exposure are deployment work. Lookout remains the read
and investigation path. Synthetic login success is not a production compromise;
authorized tests can generate the same events. No automatic blocking is added.

Current workspace validation: 55 controller, exploration and deployment-harness
tests, five Chromium workflows, TypeScript checking and the Astrok build. Ten
configuration/staging tests passed with actual Nickel 1.18.0; 94 focused Rust
tests cover access, API, executor, native helpers and the launcher. These are
component and local-browser checks, not external source/model qualification.
The optimized isolated generation worker additionally passed 27 adapter tests,
two secret-isolation tests and five component contracts, with the original
deadlines; four builder tests passed. Its provider replies were simulated.
The separate sensor
previously passed eight unit tests, five real HTTP tests, formatting and production
Clippy with warnings denied. The earlier
full Rust/native campaigns below are historical evidence for the investigation
backend, not a new deployment or native-source qualification of this UI build.

## Current implementation

`crates/lookout-store` contains versioned PostgreSQL migrations and the transactional
Rust store. It retains cases, confirmed query executions, selected evidence,
attributed notes and case activity. Saves are atomic and idempotent; independent
contributions append without replacing another analyst's work. Query results are
trusted adapter inputs, never browser-supplied receipts. Current team membership
is checked on every storage operation.

Published alert context is nullable, bounded to 2048 UTF-8 bytes and exposed through
the protected inbox and case views. The UI renders it as text; missing context
remains explicitly unknown and does not change the recorded conclusion. Migration
2 preserves existing investigations and refuses edited or unsupported migration
history. Browser case-creation commands cannot supply publisher context.

Migration 3 adds the [scoped rule registry](../crates/lookout-store/README.md) for
attributed Sigma exceptions and desired and acknowledged deployment generations.

Migration 4 adds investigation questions and recoverable query attempts. Questions
have an active team assignee, four assessments (`to_verify`, `supported`,
`contradicted`, `unknown`), same-case evidence references and immutable attributed
revisions. Updates use optimistic revisions and idempotency keys. Case views expose
at most 100 questions, 200 active assignees and the 20 latest own query attempts.
Question text is team case metadata; evidence contents require a separate current
policy check when opened.

The browser generates `operation_id` before `POST /api/cases/{id}/queries`.
A durable claim prevents another execution with that identifier, including after
cancellation or a lost reply. Native retention atomically attaches the result to
that claim under the original identity, request digest and enrolled authority.
`GET /api/cases/{id}/queries/{operation_id}` requires the distinct `query.read`
GNAP right, current membership, original ownership and current retained-data
coverage; it works without a configured native source. Provisioners must include
this right when enabling recovery. Legacy requests without an operation identifier
remain accepted but do not enter recoverable history.

A started attempt without a retained result remains **unconfirmed**, including
when the process stops before execution. It is never automatically retried. The
server reports historical delivery as **unknown**, since successful writes do not
prove browser receipt. The UI distinguishes a result received in the current page.
No background job extends the original request's authority or deadline.

Contextual pivots prepare SQL from displayed rows or an analyst-entered entity
from published alert text. They retain the open case and identify the draft's
origin, explicitly replace source filters, and disclose widened event windows.
Only simple named single-source queries and scalar values are supported. Drafts
require explicit execution through the normal governed path; their origin label
is navigation context, not an additional evidence/provenance assertion.

The local investigation-loop campaign additionally verifies two real native
executions, rejection of exact duplicate submissions, Bob's attributed question
and evidence reference, and recovery after an actual process restart with fresh
OIDC. The second process has no native query source: Bob recovers his stored result,
Alice's private execution is refused to him, and the telemetry execution count
stays at two. These are disposable local fixtures, not deployed startup coverage.
A first run reached the original retention deadline and correctly left an
unconfirmed attempt without a result; the successful campaign used unchanged
authority limits. The integration harness was compiled with optimization level 1
against release application libraries; this is functional verification, not a
performance benchmark.

`crates/lookout-auth` wraps the maintained LO/GNAP OIDC verifier, pinned
to its published source revision. Signed-network tests verify one-use browser
binding, PKCE/nonce, session expiry, origin/CSRF and local logout. Sessions are
bounded and process-local; restarting requires signing in again. The provider's
own session is not terminated by local logout. Its HTTP request handler covers
login, callback, session inspection and logout with protected cookies and mutation
origin/CSRF checks. The application listener connects these handlers to the
protected investigation API.
Browser identity, GNAP resource rights, current
team membership and query policy are separate boundaries. Membership checks alone
do not authorize releasing retained evidence under a changed field policy.

The site grant holder keeps separate requests for each browser session and resource scope.
On transport throttling, the grant start and continuation routes return HTTP 429 with
`Retry-After` in seconds and the error code `site_grant_rate_limited`. A Check
during that interval reads the remaining delay from the holder. Once it elapses,
the holder can retransmit the original prepared operation. A validated GNAP error
with a replacement continuation uses the replacement URI, token and wait.
If a continuation returns HTTP 409, the holder re-signs the same prepared
operation once while it is valid. Only a response that echoes its operation ID
once can advance that request after a conflict. A persistent conflict returns
HTTP 409 with `site_grant_conflict` and leaves the next check to the user.
A terminal GNAP error ends the current operation. Data reads still require an
issued, bound access token and successful resource-server authorization.

`crates/lookout-access` binds native signed GNAP grants to the original OIDC
browser session and current policy. It requests only permitted investigation
rights, checks the incoming session owns the grant, and retains the exact request
target and authorization metadata. The embedded authorization server enables
immediate redirect continuation only for the provisioned browser client keys.
[RFC 9635 §§3.1 and 5](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.1)
apply the `wait` interval to continuing an existing grant. Omission means
five seconds. The host measures the full advertised interval from receipt
on a monotonic clock, including time spent processing consent. It also
checks the authority clock. A redirect by itself never cancels a wait. The embedded server
explicitly uses zero for this allowlisted redirect because it receives a
verified completion reference after local consent. Regular polling keeps
the five-second default. The five-second recommendation is a SHOULD NOT
for shorter intervals. This narrow exception follows
[RFC 2119 §4](https://www.rfc-editor.org/rfc/rfc2119.html#section-4).
The signed client cannot poll on this path. It must present the single-use
interaction reference and bound continuation token after local consent.
A zero interval would allow excessive polling if used for ordinary pending
requests, so the server restricts it to the exact key and redirect-only mode.

A separate local abuse limit covers starts of new browser grants. The
first eligible request starts immediately. Concurrent starts and attempts
within five seconds of the previous start receive HTTP 429 with
`grant_rate_limited` and `Retry-After`. Failure and cancellation preserve
the original deadline. Local policy refusal before signing and reuse of
a current grant consume no slot. Each provisioned issuer and subject has
a separate LO application key. All sessions of that identity share the
same limit, keyed by the signer's public material. This process-local limit
resets on restart and cannot coordinate replicas sharing keys. See
[browser key management](GNAP-HOST.md) for admission bounds,
online rotation, revocation and placement. The indexed host can share
one conditional creation commit among up to four compatible requests
on one store. Each caller still needs its own independent proof.

Original authorization is refreshed before each actual TCP write poll. An
expired proof or replaced policy cannot extend a lease. Flushing a raw TCP
stream sends no bytes. An abandoned admission fails closed on flush.
PostgreSQL traffic and protected HTTP responses use this boundary. Typed
statements avoid a separate prepare round trip. The local inbox resolves
the actor and current memberships in one statement, and a case overview
reads its bounded sections from one snapshot under the existing locks.

To time a signed inbox read, use the same disposable `lookout_slice_test`
database, ledger executable and native environment as the workflow tests.
The test resets the fixture schema. Run
`python3 scripts/native.py cargo test --release --locked -p lookout-api --test workflow signed_inbox_latency -- --ignored --nocapture --test-threads=1`.
Sample zero includes opening the grant. The next five requests use the same
session. Each sample checks the HTTP status and alert content. Delivery includes
the loopback socket and reading the complete response. These samples exclude
test key provisioning, browser sign-in, service startup and external HTTPS.

`Lease::bind_data_policy` prepares a complete managed selection from
the verified issuer and subject. Lowering shares its immutable owner, and guarded
writes additionally hold its current business-policy fence. Failed or cancelled
preparation cannot fall back to an unbound request. This does not make a remote
database commit atomic with authorization.
`Lease::enroll` consumes that exact request authorization into the maintained
native enrollment lifecycle. `EnrolledSocket` holds the business, GNAP and enrolled
source checks around each actual TCP write. Its unbuffered TCP flush publishes no
bytes and grants no authority evidence; it refuses abandoned staged writes.
Request cancellation closes that child; current source withdrawal denies work
that depends on the source. This composition is tested with signed identities and
a synthetic fenced participant and, in a separate owned live campaign, the
native ClickHouse participant and actual PostgreSQL-extension query transaction.
The native runtime constructor bounds workers and supplies 16 MiB worker
stacks to accommodate the pinned AS's debug dispatcher. Request tasks must run on
those workers, including in tests.

`crates/lookout-api` implements the member's alert inbox and retry-safe case
creation. It derives the actor from the verified session and rejects supplied
actor fields. A case-creation retry uses the same key; changed content conflicts.
Uncertain database acknowledgements return `outcome_unknown`, so the caller can
resolve the original operation without creating another case. Cancellation stops
the per-request database driver.

`POST /api/cases/{id}/queries` accepts only SQL and an increasing time window.
It checks the signed-in analyst's GNAP rights and case membership, consumes that
original request into the configured native enrollment, executes and retains the
result, then delivers the execution ID, rows, query and completion status through
the same enrolled authority. Complete source and policy receipts remain protected
in PostgreSQL. Dropping or cancelling delivery closes the child request.
The host supplies current `DataPolicy`, `QuerySource` and actual signed
`SourceEnrollment`; browser fields cannot supply targets, policies or enrollment.
`DataPolicy` binds its field catalogue to the configured compiler mapping. An unconfigured source
returns unavailable. The live native HTTP test verifies the received projection
and independently reads the committed actor/case/result/provenance from PostgreSQL.

`POST /api/cases/{id}/evidence` selects rows from a confirmed execution belonging
to the signed-in analyst and atomically saves the evidence and attributed note.
The request contains `query_id`, `row_indices`, `label`, `note` and `request_key`;
it cannot supply replacement rows or provenance. Repeating the same key and
content returns the existing evidence/note identifiers. Changed content conflicts.
Each request binds a fresh current managed policy under its original GNAP lease
before storage and delivery; saving does not rerun the source query.
Current data policy is configured independently of native execution. Saving rows
from an existing confirmed execution and reading saved evidence require that
policy, but do not require an executor, native target or source enrollment provider.
Missing current policy remains unavailable; stored receipts grant no authority.
A signed HTTP/PostgreSQL test verifies this configuration using explicitly seeded
history: save/replay, an independently authenticated reader, current row-policy
refusal and membership revocation. That test does not establish native provenance.
The separate live native API campaign executes and saves a real result, stops that
service, and constructs a service with current data policy and the case database
only. Another analyst reads the same attributed evidence and note; denied access
and revoked membership still refuse it, with one execution and one enrollment in
total. This particular test reuses authentication/host owners; the separate
two-process browser test below verifies a complete process restart.

Protected executions retain every mandatory row policy and its original inputs.
`ManagedQueryPolicy::retained_access` compares that historical domain with the
current reader's domain using the maintained PDP over a bounded complete equality
basis. Incomplete comparisons refuse access. Current field checks include the
original projection, filters and ordering; wildcards expand under the historical
field permissions so a new projection cannot hide forbidden stored columns.
Historical documents never create current authority. The original current policy
fence is checked independently, including after the comparison.
The comparison is conservative: it covers the entire original business-policy
domain, without using the analyst's SQL filter or selected row indices to narrow
the proof. A more restrictive reader can therefore be refused even when a more
precise analysis might admit those particular rows.

`GET /api/cases/{id}` returns case metadata and up to 20 recent evidence
references and activities, with explicit `has_more` flags. References contain
authors and recording times, without evidence labels, rows or note text.
`GET /api/cases/{id}/evidence/{evidence_id}` separately checks current case
membership and the reader's complete row/field policy, then returns the selected
rows, label, original author, query and up to 20 attributed notes. The original
time window also requires access to the time field. Source and policy receipts
remain private. Denied or unavailable evidence is an error, never an empty result;
opening it does not execute telemetry or request another native enrollment.
Pagination beyond these recent lists remains outstanding.
The local native HTTP campaign verifies a separate signed-in analyst reading the
saved rows and original author's note under explicitly broader current data
rights. A member with insufficient row rights is refused, and revoking the
authorized reader's membership also refuses access. The campaign observes one
native enrollment and one stored execution across query, save, replay and reads.

`Service::serve` accepts a loopback HTTP/1.1 listener behind the configured HTTPS
origin. It bounds connections, headers, bodies and time, rejects ambiguous message
framing, and closes each connection after one request. Run it on workers from
`lookout_access::runtime()`. `Service::with_site(StaticSite::load(build_directory)?)`
attaches the public Astrok build to that same listener. Startup loads only
`index.html` and supported `_astro` assets, with limits of 256 files, 4 MiB per
asset and 16 MiB of total payload. Requests use an immutable asset map, check the
configured Host and never resolve client paths on disk. The deployment owner must
keep the build directory unchanged while it is loaded. Authentication and API
responses retain their existing authorization and publication paths.
The [application host](../crates/lookout-server/README.md) supplies an explicit
initializer, migration command, retained GNAP authority and bounded HTTPS front.
Its default listener is local. The [private-network profile](PRIVATE-NETWORK.md)
serves remote browsers. Native query service requires [separate operator
approvals](../crates/lookout-server/SOURCES.md).

Backend tests cover PostgreSQL handoff, signed OIDC/HTTP sessions and native GNAP
with separate analyst permissions, wrong-session rejection, logout, policy
replacement and proof expiry. The network test exercises login, callback, session,
alert read and logout through the actual listener. Its manually supplied secure
cookies, native keys and scripted OIDC accounts are fixtures; it does not qualify
a deployed HTTPS site or a real browser's cookie behavior.

The maintained [`web/`](../web/README.md) UI uses Astrok's SolidJS 2 integration and
published, locked dependencies. It presents the alert inbox, case creation, SQL
and UTC event window, selected evidence with an attributed note, and another
analyst's saved-evidence view. Explicit retries preserve the original mutation;
queries are never retried automatically. Session changes and logout clear client
data. A browser contract test covers the compiled UI with controlled HTTP replies,
including shared links through sign-in, uncertain saves, denied/unavailable reads
and mobile layout. These fixtures do not qualify actual browser authentication
or native execution.

A separate native campaign runs the compiled UI in Chromium against the Rust
listener, a signed test OIDC provider, GNAP and a qualified PostgreSQL/Antalya
source. Alice signs in, creates a case from an alert, executes a query and saves
selected rows with a note. Bob signs in independently, reads Alice's evidence,
then executes a distinct query and appends his own evidence and note. Reopening
Alice's contribution preserves her original rows, note and attribution. Charlie
is refused under his current row policy. Logout clears the displayed
evidence. The browser handles the Secure/HttpOnly session cookies itself, with no
route interception or cookie injection. Independent PostgreSQL checks confirm
both authors, distinct executions, the case revision and contribution history.
There are exactly two executions and source enrollments for the two deliberate
queries; opening evidence adds neither. The test uses scripted identities, a
synthetic policy clock and an
explicitly untrusted laboratory TLS certificate; it does not qualify production
identity provisioning, certificate trust or deployment load. The newer local
host uses a real dedicated Keycloak realm and system clock for investigation
work. Its optional native-source configuration reuses those ownership contracts,
but has not yet repeated this native campaign against an actual deployment.
The retained-policy comparison is integrated with evidence saving
and individual evidence reads. The separate ignored
knowledge experiment supplies no production authentication, query authority or
product dependency.

The SQLCoord compiler and policy lowering are extracted into `lookout-sql` and
`lookout-policy-sql`; `lookout-policy-fields` and `lookout-query` carry the field
catalogue and plan checks. Original source hashes are in
[`crates/sqlcoord-source.json`](../crates/sqlcoord-source.json). The build uses pinned
dependencies and maintained workspace crates, without sibling or experiment paths.
These retain the demo's explicit source profile and native mapping contracts.
The `pg_clickhouse` profile retains its full-pushdown `Remote SQL` validator.
The explicit `pg_wildcard` profile admits one bounded scan with local rechecks,
aggregation, sorting and limits, using its actual `ClickHouse SQL` and in-band
terminal drain. Both profiles require the original native adoption, independent
qualification and current analyst/source authority; compiler support alone
cannot authorize execution.

Wildcard metadata comes from an exactly checked foreign relation through the
same bearer mapping as the data. It observes identity, original policy/command,
schema and native scan budgets. Native user type guards protect actual scans;
unknown routes, schema changes, candidate/pruning plans and unbounded resource
profiles refuse. PostgreSQL's local `LIMIT` is not used as a remote scan bound.
The exact supported schema, transport and settings are documented in
[`SOURCES.md`](../crates/lookout-server/SOURCES.md). Component and local demo
verification do not establish deployed production qualification.

`lookout-native` contains the extracted PostgreSQL and ClickHouse participant and
query-target contracts, runtime policy-type guards, and Iceberg catalog and
snapshot checks. Its local Linux/Docker process and service observers are written
in Rust and use an explicit Unix socket plus kernel process identity. The service
observer binds bounded configuration hashes to an explicit owned configuration
directory; cancellation or configuration drift permanently closes that observer.
`lookout-executor` connects native query execution to the authenticated request
owner. It owns restricted transaction preparation, managed query lowering,
remote-plan admission and result provenance. Analyst SQL uses guarded writes;
fixed preparation and terminal metadata use SQLCoord’s closed proof phases.
The live test separately qualifies and pins the same source, then verifies
analyst-owned rows, provenance, request-byte and field refusal, cancellation,
wrong-role refusal and an independent successful request afterward. This is
local contract evidence, not deployed qualification. Receipts distinguish the
original captured authority witness from final verification; retaining a receipt
does not authorize storage or delivery under a later policy.

An executor-created `Completed` result owns that same request lease and exposes
immutable protected inspection. Consuming `retain` writes its rows and complete
receipt to an explicitly configured loopback `CaseDatabase`. The issuer, subject
and investigation come from the original admitted request. PostgreSQL resolves
the actor and checks active membership atomically with insertion; callers cannot
substitute another actor, case, receipt or lease through this interface. Guarded
writes and cancellation retain the original deadline. A lost acknowledgement is
an unknown outcome, with no automatic retry. The native test verifies committed
rows/provenance and cancellation before polling with no additional insertion.
The query API delivers that execution ID under its original enrolled authority;
a later evidence save or another analyst's read requires its own current
authority and data/field checks.

Cold queries pin the snapshot in the PostgreSQL transaction before planning.
The original enrolled request retains its observer through result storage and
public delivery. Reopening the case or reading evidence requires fresh analyst
authority. The operator provisions the native cold graph and its retained
adoption through the [Iceberg source profile](../crates/lookout-server/SOURCES.md#cold-iceberg-timestamps).
Deployment load and timing qualification remain outstanding.
The baseline local release-profile campaign passed all four selected tests:
participant qualification, native HTTP with service reconstruction, the browser
handoff with two contributions, and native query controls. The latter verifies
query retention and final publication under the original authority, refusal of
changed request bytes and forbidden fields, cancellation, wrong-role refusal and
a subsequent independent query. An earlier development-profile browser run expired
during Alice's query, before saving. The release campaign used the same source,
authorization deadlines and generated UI assets; no timeout was increased.
The separate `native_process_restart_preserves_investigation` test previously passed
with pg_clickhouse, published alert context and corrected protected-response delivery.
Restart on the current pg_wildcard artifact is still pending; a first attempt
expired during its setup query, before any restart.
Its first process performs both analysts' contributions with disk-backed GNAP
and business-policy stores, then exits. A distinct process reopens the existing
stores using the original application identity and checkpoint, constructs fresh
authentication owners and requires new OIDC sign-in. Bob reads both original
contributions; Charlie remains refused. The original session is refused before
its expiry, and an unexpired consumed nonce cannot be reused. The second service
has no query source and confirms the execution count stays at two.
The fixture's parent IdP and children share a precise clock epoch; startup does
not reset elapsed time. No production expiry check or authorization lifetime was
relaxed to obtain this result.

This is disposable local integration evidence, not deployment startup or a
latency guarantee. Earlier attempts failed under observed host contention, at
different query stages; one lost HTTP confirmation after retaining its execution.
The UI reported that uncertainty without retrying. An earlier successful baseline
campaign had less than two seconds remaining after final query delivery.
Operational timing qualification remains outstanding.
The disposable native participant test executes an actual signed policy change,
binds its terminal evidence to the original controller journal, and verifies
refusal after schema, table, policy, privilege or readonly-profile changes.
Restoring those settings cannot reopen a failed observer. An observed participant
still requires its pinned qualification artifact before enrollment.

## Product design carried forward

- **TheHive:** shared case ownership, attributed contributions, history and handoff.
- **Howler:** contextual alert triage and explicit missing information.
- **Nano / nano-rs:** evidence/source inspection and proposals bound to their original
  target, with bounded structured context for AI assistance.
- **Tracecat:** focused review when a proposed operation exceeds delegated rights.

Workflow status, analytical conclusion, evidence availability and source coverage
are distinct. A missing approval is unknown; a historical case conclusion is not
a reusable fact. Event time is distinct from the team's activity timeline. Human
and AI clients will use the same domain operations under their own authority.

For the first workflow, these ideas mean the alert explains the investigation
context and missing information; saved evidence opens alongside its original
query and source references; and the next analyst sees attributed notes, activity
and the remaining question. Opening retained evidence must not silently rerun
its query. A newly executed query produces a separate result. These are acceptance
criteria for the combined browser/native integration. Earlier local native browser
campaigns verified the first handoff and the second analyst's independent appended
contribution, in addition to the separate screen and backend contract tests.
Published explanatory context and an explicit missing-context state complement
the alert title and source references. PostgreSQL migration, controlled browser
coverage and signed API checks pass. Before the dossier/decoy changes, the final
rerun of all 42 compiled workspace
test binaries passes 215 tests with zero failures; nine opt-in tests remain
ignored. This rerun includes the corrected test-only logical relation and rebuilt
native integration harness described above. Separate native participant
qualification and the complete
two-process browser campaign pass with the current context assertions. Formatting,
affected Clippy checks and a targeted delivery review also pass.

Protected HTTP delivery now combines headers with a bounded body prefix, using
at most 64 KiB of additional staging. Previously, even a small response required
separate native authority observations for headers and body; the browser could
receive status 200 and then lose the body. Small replies can now complete in one
authorized write. Every actual write and partial-write retry still uses the
original authority checks. Native source freshness and request deadlines are
unchanged. Tests cover complete bytes, pending/partial writes, refusal after a
partial write, bounded staging, empty bodies and large headers.

The development-profile regression attempt failed
`grants_bind_signed_in_analysts_and_current_policy` with unavailable enrolled
authority; the same test passes in release. Earlier native runs also failed at
execution, retention or delivery under varying host conditions. The successful
current campaign is local integration evidence, not a latency guarantee or proof
that every earlier failure had the same cause. Opt-in phase timings retain typed
failures without logging query data or adding executor destructor I/O.

The deployment baseline preserves separate PostgreSQL and Antalya stores per
tenant, with a unified authorized MSP console and federated reads later. The
first slice exercises one tenant with several independently authenticated analysts.

The knowledge experiment evaluates SSTorytime's PostgreSQL representation with
ordinary OKF authoring and Astrok rendering. It remains in its own Git repository
under ignored `local/experiments`; the maintained product cannot depend on it.

## Storage verification

Use a disposable PostgreSQL database named exactly `lookout_slice_test`. Tests
drop and recreate its `lookout` schema; never use a retained product database.
Put the database volume and Rust build output in an owned, non-symlink directory
under `/tmp/lookout/<run>/`.

```sh
export CARGO_TARGET_DIR=/tmp/lookout/<run>/target
export LOOKOUT_TEST_DATABASE_URL=postgresql://postgres@127.0.0.1:<port>/lookout_slice_test
cargo test --locked -p lookout-store
```

The tests cover two contributors, an unrelated denied actor, provenance and row
selection, retries, concurrent appends, rollback after a database error, reopening
through a fresh connection and membership revocation. They are storage tests,
not proof of OIDC sign-in or live extension query enforcement.

For grant and policy tests, [build the matching ledger node](../crates/lookout-server/README.md#deployment-verification)
and export `LO_LEDGER_NODE`. The authentication crate uses GNAP's native cryptography toolchain. With its
reviewed native packages installed, the wrapper verifies the host checkout
from `scripts/native.py fetch-tests` against the locked host package. Cargo
selects the private GNAP releases in the lockfile. The host and ledger
launcher pins include the complete versions, archive digests and full source
revisions. Keep `grant-index` enabled when testing the buffered ledger path.
The ledger test executable matches the Commons revision pinned in the
[workspace](../Cargo.toml).

```sh
python3 scripts/native.py cargo test --release --locked --workspace --all-features --no-fail-fast
```

Keep `CARGO_TARGET_DIR` set to the owned run directory above. The wrapper refuses
other output locations. Missing native packages fail explicitly; it does not
replace the cryptography provider with a fixture implementation.
The release profile is the verified workflow profile; time-bounded cryptographic
tests can fail in development builds on this shared host. Neither profile extends
the authorization deadlines.
