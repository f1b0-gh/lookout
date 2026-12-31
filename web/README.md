# Investigation workspace

An analyst who opens a teammate's case needs to know which rows were saved and
which came from a new search. The workspace shows the original author's
observations separately from the reader's live results. See the
[investigation handoff](../ARCHITECTURE.md#follow-a-handoff).

The Astrok/SolidJS 2 UI uses the Rust service's `/auth/*` and `/api/*` routes. No sample
records, alternate authentication, credentials or business policy live in the
application bundle. The package lock resolves published packages independently of
the sibling Astrok checkout and ignored experiments.

[Architecture](ARCHITECTURE.md)

Use Node 24. Run from the repository root, with `LOOKOUT_RUN` set to an existing,
owned, non-symlink `/tmp/lookout/<run>` directory:

```sh
python3 scripts/web.py ci --ignore-scripts --no-audit --no-fund
python3 scripts/web.py run check
python3 scripts/web.py run test
python3 scripts/web.py run build
CHROME_PATH=/usr/bin/google-chrome python3 scripts/web.py run test:browser
python3 -B scripts/tests/test_web.py
```

Without `CHROME_PATH`, install Playwright's Chromium into the same run using
`python3 scripts/web.py exec -- playwright install chromium`.
Source staging, installed packages, generated site, screenshots, npm cache and
browser temporary files stay under the run directory. Staging synchronizes copied
source files, including deletions, while retaining dependencies and build outputs.
Do not run two builds against the same staging directory concurrently.

`python3 scripts/web.py run preview -- --port 4348` serves the static build on
loopback. It has no authentication or API service of its own: integration requires
the Rust backend behind the **same HTTPS origin**, with `/auth/*` and `/api/*`
forwarded unchanged and the configured `Host` and browser `Origin` preserved.
The [local Rust host](../crates/lookout-server/README.md) now composes those services
and loopback TLS; use its `init`, `migrate` and `serve` commands. Configure the
original enrolled source and managed policy through the private
[`source_file` deployment reference](../crates/lookout-server/SOURCES.md).
Unconfigured or unqualified native queries are refused.
The Rust service can load this build with
`Service::with_site(StaticSite::load(build_directory)?)`. It serves `/` and
supported `/_astro/` assets with framing restrictions, `nosniff`, no-referrer and
cache revalidation headers. The build emits a hashed CSP, including Solid's exact
installed hydration bootstrap. External static hosting must supply equivalent
HTTP headers; HTML meta CSP cannot enforce framing restrictions.

The UI discovers the verified session and keeps CSRF and investigation data in
memory. Only a validated case navigation fragment is saved in tab-local
`sessionStorage` while crossing the sign-in redirect, then consumed. Logout,
expiry, a changed session and HTTP 401 erase protected client state; late replies
cannot restore it. A session check requested during another operation is coalesced
and run after that operation settles.

Creating a case, changing its status and saving evidence use frozen commands with stable request keys.
An uncertain acknowledgement offers an explicit retry of that exact command;
the form is locked while confirmation is pending. No automatic retries occur.
Pending commands and drafts are intentionally not persisted: keep the tab open
until confirmation. An uncertain query response is shown as such; rerunning would
create another execution. Saved evidence is opened through its own read endpoint,
with denied and unavailable states distinct from an empty result. Notes render as
text, with original author and recording time. Event windows are separately
identified, including when the reader cannot see the original time bounds.

The browser test exercises the real compiled UI with explicit HTTP fixtures:
sign-in navigation, alert selection, case creation and its uncertain retry, query
row selection, evidence/note retry, signed-out shared-link recovery, another
analyst's view, restricted time bounds, escaped note content, denial,
unavailability, logout and mobile layout. It does **not** establish OIDC, GNAP or
native query authority; those are tested by the Rust suites and the separate
native browser campaign below. Investigation activity, evidence and query-history
lists disclose the current API's recent-item limits; further pages for those
lists remain to be added. Saved searches use signed cursor paths. Returned-row
pagination stays within the already confirmed result and preserves evidence indices.

`tests/local-demo.mjs` checks the running demo at `https://localhost:4349` in
headless Firefox, with its actual Keycloak login and an isolated profile that
trusts the local CA. It never bypasses TLS verification, injects sessions or
intercepts API responses. It opens existing investigations, checks their UTC
creation dates, loads saved searches and all examples without execution, and
verifies that the account without permissions is refused. It creates no cases.
When the selected investigation has a saved result for the analyst, it reopens
that result under current policy and checks that historical recovery adds no
fresh SQL guard claim. Read-only checks must not submit any mutations.
See [local TLS qualification](../crates/lookout-server/TLS.md) for profile setup.
The optional native contract adds explicit queries, exact permitted rows,
field refusals and catalogue checks. It must contain a future `expires_at` from
the actual source enrollment, a UTC window and nonempty `alice`/`bob` query
arrays. Its report distinguishes real native execution from navigation-only
checks. An unconfigured text2sql provider is checked as unavailable, not as a
successful generation.

`tests/native-workflow.mjs` is a separate driver for the ignored Rust
`native_browser_investigation_handoff` campaign. It takes the fixture's TLS port,
synthetic policy-clock seconds and output JSON path. It performs no route
interception or cookie injection. The Rust fixture owns the signed test IdP,
loopback TLS gateway, application listener and independently verified database;
the source must first pass the native qualification campaign. Use the owned run's
built `dist` and staged script as `LOOKOUT_WEB_DIST` and `LOOKOUT_BROWSER_SCRIPT`.
The certificate is explicitly self-signed and browser trust errors are ignored
only in this test driver. This is local integration evidence, not deployment or
certificate-trust qualification.

The default browser is Chromium. `LOOKOUT_TEST_BROWSER=firefox` selects the
explicit test-only CONNECT proxy in `tests/native-browser.mjs`, which maps only
`client.example:443` to the owned TLS listener without changing TLS or application
bytes. Stage that helper beside both native drivers. Bounded transport diagnostics
record API paths/statuses/failure names and fetch cancellation state, never bodies,
headers or credentials. The current Firefox laboratory attempt received a native
authority refusal under host load; successful native Firefox delivery remains
unverified.

The native campaign passes sign-in, alert selection, case creation, an actual
extension query, selected-row evidence/note saving, Bob's independent sign-in,
read and new query/evidence/note contribution, Charlie's current-policy refusal,
and logout. Bob reopens Alice's original contribution after saving his own.
PostgreSQL independently confirms both authors, distinct executions, revision
and history. Exactly two deliberate queries execute; handoff reads add no query
or source enrollment. Application restart/reopen remains outside this browser
campaign's coverage.

The separate Rust `native_process_restart_preserves_investigation` test runs that
workflow in one process and `tests/native-reopen.mjs` in a second process. The
second browser requires fresh OIDC sign-in, reads both retained contributions
under current policy and verifies Charlie's refusal. The test reopens the
disk-backed authority stores and original application identity; it does not
provision replacement authority. The earlier pg_clickhouse two-process campaign passed. Restart on the current
pg_wildcard artifact remains pending; its first attempt expired during setup. Its
second service has no query source, and reading evidence adds no execution.
The restart driver asserts published alert context and the unchanged
unassessed conclusion before and after restart; those assertions have not yet
completed on the current pg_wildcard artifact. Protected small responses use
the API's bounded combined header/body write; partial writes remain subject to
fresh authority checks. Both analysts' contributions and restart checks passed with that correction in
the earlier pg_clickhouse campaign; this is not current pg_wildcard restart evidence.

The investigation loop adds versioned questions with active team assignment and
same-case evidence links. Save retries keep the exact question ID, revision and
idempotency key. A confirmed save clears the form even if refreshing the case
fails afterward.

Successful live queries can include a small receipt-derived SQL guard summary.
The collapsed “SQL guard and query” section shows the number of selected Cedar
row-policy layers, the concrete field evaluator (Cedar or Dogwood), its field
check and read-only execution, alongside submitted
SQL and its UTC window. Raw policies, rewritten SQL and remote plans remain in
protected diagnostics. Historical responses without this summary do not acquire
a new policy claim in the browser. The SQL compiler profile remains Cedar;
Dogwood is a separately configured concrete field evaluator. Its display requires
matching protected-definition and evaluator languages in the original receipt.
See the [analyst demonstration](DEMO.md) for SQL and natural-language examples
that compare row filtering, field access, explicit execution and recovery.

Each query submission allocates an operation ID before sending. Recovery uses a
GET under current `query.read` and data-policy authority; it never retries SQL.
Historical delivery is unknown, and only a completed browser response is shown
as received locally. Recent history comes from confirmed responses or server
metadata; provisional submissions are displayed separately. Reopening a case
reloads its own history, and logout clears all operation state.

Pivots are editable drafts from authorized displayed rows or manually entered
alert entities. Automatic preparation accepts simple column projections without
aliases, named sources, scalar values and timestamps representable to milliseconds.
It discloses replaced filters and widened windows. A current permission refusal
clears derived drafts. Execution still requires the explicit Run query action.


## Alert workspace

The workspace is an alert explorer with context, SQL and results on one screen.
Alert selection is read-only and seeds the event window from its observed timestamp
when present. Running explicitly creates the required attributed investigation
with the alert title, then executes only after confirmed creation and metadata
read. “Save investigation” starts shared work without a query. Uncertain creation
retries keep their original command and never run SQL automatically. A confirmed
case identifier survives failed reads, so later save/run requests reopen it.

The notebook contains questions, saved evidence and activity in collapsible
sections. Query history opens when recovery is needed. Collapsing a section or
reselecting the active unsaved alert preserves the draft; switching investigation
context or losing authority clears protected state. Scalar pivots focus the
visible editor without executing. Evidence remains an explicit current-authority
read, and its completed save form is hidden after confirmation.

Technical operation IDs and historical delivery states are expandable. Normal
history actions say Open result or Check result; uncertain completion stays
explicit. An evidence label is displayed only for the currently authorized loaded
record, never fetched eagerly from overview metadata. Session/access notices stay
global; save/read feedback stays within the investigation workspace.

Saved searches contain SQL and private/team visibility, with optimistic revisions
and explicit replay of uncertain writes. Loading one preserves the current UTC
window. “Tell us what you're looking for” uses a separate authorized catalogue and
generation API: question, preview/clarification, then Apply to the same SQL editor. Run remains
explicit. The backend verifies generation/search references and records actual
execution provenance; expired generation references remain usable as manual SQL.

Returned events have inline details and bounded UTF-8 byte previews. Click a
column heading to sort the returned rows before paging in groups of 25. Open
Table columns to hide fields or pin one field while scrolling horizontally.
Saving evidence uses each selected row’s original position in the query result.
If the server sees a 201st row, it returns the first 200 and flags the result
as truncated. The warning follows the result through recovery and appears
when another analyst opens evidence from it. Older results that contain 201
rows have no lookahead flag and may have more matches.
The optional time distribution describes only the returned rows, never a total
over the source. Selecting a bin prepares a new interval without execution.
Provider credentials and source/operator configuration are absent from the UI.

The local-account decoy is a separate Rust service. It adds no fake login,
administration controls, credentials or route references to this UI. Its output
can enter the usual investigation workflow after ingestion through Pipelinr.

An explicit `authority_changed` response clears the whole case, inbox, pending
commands and in-memory forms/results while keeping the verified login. Reload
access obtains fresh reads. An item-specific denial remains distinct. Query
recovery is blocked during an uncertain save so its confirmation cannot be shown
under a different execution. SolidJS 2 confirmation effects use memoized keys;
unrelated session checks must not close an unsaved question form.
