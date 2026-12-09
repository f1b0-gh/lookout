# Case indicator hunts

Hunts use the signed-in investigation and the current GNAP actions `hunt.create`,
`hunt.read` and `hunt.release`. Add those actions and corresponding rights
to the operator's policy for the intended analysts. The server accepts the
optional `hunts_file` deployment reference alongside `source_file`.

The private JSON file binds an investigation team to one source. This example uses the DMZ source.

Use the [team profile template](../../config/hunts.example.json) for a new
enrollment. It enables ECS host ID and host name for the example team. Set
the team ID, socket paths and authorized payload fields for your deployment.

For ECS host filters, configure `ecs-host-v1` on the team and the worker, enroll
`host_id` and `host_name` as native `Nullable(String)` columns with nullable,
deterministically collated PostgreSQL `text` columns, and classify them in the
managed field policy. Include each host field the team may read in
`payload_fields`. A team may expose either field independently. Every create,
view and release requires current access to every configured field before the
server discloses counts, rows or provenance. A legacy deployment can omit
`event_metadata_projection` and keep its existing column inventory.

For destination filtering, enroll `dst_ip Nullable(String)` on the native
table and a nullable PostgreSQL text column with deterministic collation.
Classify it, add `dst_ip` to `payload_fields`, and set
`"destination_ip_filter": true` in both the team and worker profiles. Grant
both endpoint columns to search **Either endpoint**. This option works with
or without the ECS host projection and defaults to false for existing teams.
Every published row still needs a string `src_ip` for the native schema.

Keep the pinned table until existing holds have been released or expired and
cleanup is confirmed. Enroll the new generation with a separate worker state.

The example's DNS indicator is extracted from the original message. Bind
every searchable component and context member to its actual classified source
column. Set the worker's source profile, field projection, and callback socket
to the same deployment. Give each same-UID service its canonical private
socket directory, mode 0700. Both listeners use mode 0600. An existing
authority socket requires reconciliation with its previous listener before
restart. For separate hosts, configure [mutual TLS for worker calls and authority callbacks](HUNT-TRANSPORT.md).

The current profile requires the enrolled physical MergeTree
`logs.events_ice_v` through the existing `pg_clickhouse` route, and a native
row policy limited to the team's one hot host group. Search admission requires
current PostgreSQL `ReadLogs` for that host group's hot and cold scopes,
and current native and business access to ID, event timestamp, tier, host
group, payload and indicator columns. Every mandatory Cedar layer must allow
the complete source scope after specialization to the authenticated analyst.
A remaining row-dependent rule refuses that hunt. The worker's physical
publisher must verify the same destination and original source bindings.
Lookout resolves each available hot ID through native governed queries,
checks unique identity, UTC timestamp, host group, tier and returned values,
then exposes the allowed fields. For an enrolled destination it checks both
an absent original field and an explicit JSON null against SQL NULL. The
returned payload preserves which of those the original carried, as well as
the spelling of a present address. The browser receives decimal hot IDs to
preserve full signed 64-bit precision.

The three case endpoints accept JSON POSTs at
`/api/cases/{case_uuid}/hunts`, `/hunts/view`, and `/hunts/release` under
that case. The worker receives the corresponding private `/v1/hunts`
requests with a server-bound actor and source. Create accepts
`request_id`, `hunt_reason`, `start_us`, `end_us`, and typed ECSpect
`lookups`. An optional `hunt_id` attaches a new request to an existing hunt with the
same immutable reason, time window and indicator query. Each actor holds and
releases their own request. Separate hunts may use different reasons. Release accepts the requesting analyst's `request_id`. View
accepts opaque row, history and provenance cursors. The browser can continue older
history or one row's provenance independently of the log page. A changed case
revision invalidates the cursor and the first page is fetched again.

In **Indicator hunts**, enter an IP and select **Source** (the default),
**Destination** or **Either endpoint**. Combine it with an owner, host ID or
host name. This request searches one hour for a DNS indicator on the named
host with the given IPv6 address on either side of the event.

```json
{
  "request_id": "0947ec42-3f29-4f05-91da-48f0229cab51",
  "hunt_reason": "Trace relay.example on Blue Team events",
  "start_us": 1793491200000000,
  "end_us": 1793494800000000,
  "lookups": [{
    "ioc": "relay.example",
    "definition": "name",
    "predicates": [{"scope": "component", "name": "name", "op": "equal", "value": "relay.example"}]
  }],
  "event_filters": [
    {"field": "owner", "value": "Blue Team"},
    {"field": "either_ip", "value": "2001:db8::7"},
    {"field": "host.id", "value": "endpoint-42"},
    {"field": "host.name", "value": "Relay.Example"}
  ]
}
```

Each field can appear once. All supplied filters must match the same original.
Owner, host ID and host name comparisons are exact
and case-sensitive, including spaces. The value must contain 1–256 UTF-8
bytes and cannot contain control characters. The IP filters accept one IPv4 or IPv6 address.
`src_ip` checks the original source and `dst_ip` checks the original
destination. `either_ip` checks both and accepts a match on either side.
Lookout requires access to both physical fields for `either_ip`. Separate
source and destination terms require both conditions on the same event. Equivalent IPv6 spellings match. A mapped IPv6 address
retains its IPv6 identity. A missing, null or malformed IP fails on that side. `host.id` and `host.name` use the original ECS values in `host_id`
and `host_name`. The selected fields must belong to the team's authorized
`payload_fields`. Leaving all inputs empty preserves the ordinary hunt.
Use the same filters, values and order when renewing or attaching a request.

Filtered creates use the private worker route `/v1/hunts/filtered` with the
ordinary create grant. An older worker refuses this route. Deploy the worker
and search executable with event-filter support before enabling filtered
creates in Lookout. When `ecs-host-v1` or `destination_ip_filter` is enabled, Lookout binds the sorted
physical filter-column list to each private create, view and release. The worker and
its authority callback must agree with this field set.

Before continuing a protected effect the worker calls
`POST /v1/authority/check` on the authority socket with the original
`authority_id`, actor, case, tenant, producer, host group and request ID
when present. The service checks the original enrolled lease, business
selection, current case membership and native scope and field grants.
An operator may set `request_proof_seconds` in the private configuration from
1 to 120 seconds. It defaults to 30 seconds. The signer caps each original
hunt resource proof at the current session, key, token, policy and source
ceilings. The original business store keeps the deadline of the SlateDB
transaction that captured its policy. Set `business.store.observation_seconds`
in the private native source document to provision this duration (1–120
seconds, default 30). The server signs a hunt for at most the lower of the
requested proof and the configured observation duration. The issued token,
actual policy expiry, native controller and investigation may shorten it.
An attended resubmission obtains a fresh observation. Final HTTP writes use
the remaining original grant. The loopback HTTPS proxy allows the HTTP
connection budget plus its five-second handshake budget. Every callback and response write retains the original finite
grant. Case membership row locks are held through callback and HTTP delivery.
An expired lease pauses worker authorization. Resubmitting the original
intent under the same request ID can admit new work. Opening an existing
case or polling the results only obtains read authority. The service verifies the
worker's native server and table UUIDs against the enrolled target on every
page. Each socket write also checks the earliest active disclosure deadline.
Hunt operations share the server's enrolled native destination. The server
serializes its native checks and output for all configured analysts and teams.
The enrolled participant can hold one native publication fence at a time.
Overlapping callbacks and case reads wait for that fence, including the last
write to the analyst's connection. Each operation keeps its original grant
deadline while queued. The server releases the fence while Huntr performs the
lookup. This qualification covers one configured native destination.
With `LOOKOUT_TRANSPORT_TIMINGS` enabled, hunt operation outcomes include allowed,
denied, rejected or unavailable after HTTP delivery, without logging case contents.

### Read an Ursus case revision

Open **Indicator hunts** in the investigation, enter the enrolled **Ursus case
revision**, and select **View case revision**. The table shows each zero-based
position, occurrence ID and UTC event time. Clear the revision and submit to
return to the ordinary hunt view.

An API client sends `{"ursus_revision":"case/r1"}` to
`POST /api/cases/{case}/hunts/view` with its current session and CSRF token.
The additional `ursus_page` object contains the exact requested `revision` and
its ordered `rows`. Each row contains `ordinal`, `occurrence_id` and signed
integer `event_time_us` measured from the Unix epoch. Repeated occurrences
keep their individual positions, up to 64 per revision. An authorized empty
revision returns an empty row list.

Huntr resolves the enrolled grant for the current actor, case, source and
revision using its private grant file. A missing or revoked grant returns
HTTP 403. An incompatible or unavailable worker returns HTTP 503. Combining
a revision with a request-scoped read returns HTTP 400. Each read uses the
existing `hunt.read` permission, native target verification and final
case-membership and delivery checks.

### Read one request’s originals

On `POST /api/cases/{case}/hunts/view`, a client can send one
`X-Lookout-Hunt-Request` header containing the canonical lowercase request UUID.
The JSON body accepts the usual source `cursor` and `page_size`.
Huntr seeks the selected request in the authorized case, returns its history
record, and includes only that request’s attribution on each source. Use the
same header with every source cursor. Other request history and per-source
attribution continuations belong to the full case view.

A scoped response echoes the UUID in `source_request_id`. An older Lookout or
Huntr may serve the full case view and omit the marker. Clients supporting both
forms must check the selected request and each original’s attribution. Case
membership, native row and field checks, delivery authorization and the
earliest active case disclosure deadline apply to both forms.

For a successful POST to a hunt view, a reader can request gzip by sending a single `Accept-Encoding: gzip` field. The default is identity. Lookout uses gzip level 1 on the fully projected or compact replay JSON under the original delivery lease. At most one encoding operation per service holds the native output gate. Its bounded destination buffer adds at most 4 MiB during encoding. Encoded headers and body then pass through its guarded socket. The reader must bound both encoded and decoded bodies to 4 MiB. Lookout uses identity if the encoded representation would exceed this limit. Replay digests and checkpoint stamps always refer to the canonical uncompressed representation.

To replay a ranked page, send the same scoped view and one
`X-Lookout-Hunt-Replay` header. Its value is the 64 lowercase hex characters
of the SHA-256 digest of the **exact prior full JSON bytes after content decoding**, optionally
followed by a semicolon and comma-separated zero-based row positions, for
example `<digest>;0,4,19`. Send the digest alone for a page with no winners.
Positions must use canonical decimal digits, increase strictly, and select at
most 100 entries within the page (0–499). Malformed headers and out-of-range
positions return HTTP 400.

Lookout reads and projects every original under current authority on each
replay. A changed public body returns HTTP 409 with `result_changed`. A matching
page returns `rank_replay: "v1"`, `sha256`, `source_request_id`, `requests`,
`valid_until_us`, `next_cursor`, the full `row_count`, the requested `positions`
and their corresponding `rows`. This form requires an applied request scope.
Older servers may send an ordinary page. Check the version marker before
using a compact response.
The same native output and membership guards cover delivery through the final
socket write.

### Checkpoints for broad ranked hunts

An indexed reader can request `X-Lookout-Hunt-Checkpoint: v1` with the same scoped view and optional replay header. An eligible reply carries an opaque `X-Lookout-Hunt-Checkpoint` header for the verified source page. Its ordinary body, SHA-256 and delivery lease retain their usual meaning. On a cold cache, a reader receiving `X-Lookout-Hunt-Checkpoint-Prepared: v1` can send the same request once with `capture-v1` to acquire Lookout's snapshot under a fresh grant. Lookout accepts one authorized capture for that scope during the 30-second Prepared window. The accepted request can complete its native projection and snapshot under its original grant deadline. Eviction or expiry of its cache slot withholds the proof. Cancelling the request frees the slot for a retry within the original Prepared window. The publisher and Lookout capture in separate requests.

The worker confirms the request ledger, registry and unfiltered native originals. Lookout independently checks every projected row against a bounded snapshot of native IDs and hashes under the actor's current enrolled role and data policy. A membership header is evidence about that snapshot. To finish a ranked read, send the first scoped page with `X-Lookout-Hunt-Checkpoint: current-v1`. Lookout checks its native data again before the worker checks current publisher data, release status and registry. Only a matching `X-Lookout-Hunt-Current-Checkpoint` closes the fast read. The usual catalogue, case membership and output guards still apply.

Lookout retains up to 16 entries keyed by the actor, case, request, team, profile and native target. An 80 MiB budget covers retained snapshot records, checkpoint strings and their reference-counted owners. Slot metadata is separately bounded to 16 entries. The native output gate admits one in-flight capture, whose transient database buffers and unpublished map are additional to the cache budget. A full cache evicts least recently used entries. An idle captured map expires after two minutes. Ineligible profiles, ambiguous identities, resource limits or an unavailable capture leave the ordinary page available. Destination IP profiles require the enrolled `dst_ip` grant. The publisher and analyst scans commit the nullable value even when only source IP was used to select the hunt. Readers must recheck all source pages if any required proof is missing or changes. A refusal or a changed original withholds the result.

The enrolled reader checks its bounded native settings before each capture or current scan. It verifies those settings and the native server and user again in the scan. A current check on one million visible originals returns 123 group hashes and one metadata row. It still reads the visible data under the enrolled role. A short grant can expire before both authorities finish. The worker checks its ledger after its final scan. That check observes releases committed up to that point. Case membership, the grant and expiry remain guarded through delivery.

## Reproduce the joined native case test

Use the independent Lookout native fixture tools, a local Docker engine, the
Huntr source checkout, and the built `huntr-search` and `pipelinr` executables.
The probe creates a new private PostgreSQL and Antalya environment. The test-only native launchers and their recorded source hashes live in
`scripts/tests/fixtures/`.
The native test and participant qualification must use the same executable.
The fixture installs a 12-second metadata read budget at startup for its
PostgreSQL, Antalya and Docker process checks. The fixture reads container
identity and process topology from the local Docker Engine Unix socket. It
checks the same fields before and after each observation, together with the
kernel process identity. To select this transport on the server, set
`clickhouse.process.metadata_transport` to `"engine_api"` in the private
native source configuration. The default is `"cli"`. Both production modes
use the standard 2- and 3-second budgets. Every signed request retains its original deadline.

Run these commands from the Lookout checkout with the native build environment active.

```sh
export LOOKOUT_RUN=$(mktemp -d /tmp/lookout/huntr-case.XXXXXXXX)
export CARGO_TARGET_DIR="$LOOKOUT_RUN/target"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
HUNTR_JOIN_RUN=$(mktemp -d /tmp/huntr/joined.XXXXXXXX)
python3 scripts/native.py cargo test --locked -p lookout-access --test grants --no-run
GRANTS=$(find "$CARGO_TARGET_DIR/debug/deps" -maxdepth 1 -name 'grants-*' -type f -executable -print)
python3 scripts/tests/joined_hunts.py \
    --huntr "$HUNTR_CHECKOUT" --grants "$GRANTS" \
    --search "$HUNTR_SEARCH" --pipelinr "$PIPELINR" --worker-run "$HUNTR_JOIN_RUN"
```

The driver discovers the exact disposable PostgreSQL container from its
loopback port and native test network. It provisions the case database
and hot/cold read scope, then starts the Huntr worker after independent native
qualification. On success the Lookout run contains `hunt-http-receipt.json`,
the reporter's independently pinned native qualification, and the worker log.
The driver's final physical readback writes `hunt-purge-receipt.json` after
the released cold row is removed and all three native originals are checked.
The fixture stops its own PostgreSQL, Antalya and worker processes. Keep failure
journals until their outcomes have been reconciled.

The default joined run enrolls the two nullable host columns. Use
`--scenario shared` to exercise the earlier seven-column enrollment.
Among four originals containing the same DNS indicator, the combined host
ID, name, owner and source IP match one hot original and one lake original.
The signed case checks their returned payloads, a case-only mismatch and
refusal for an analyst who can read every configured field except host name.
An ID-only hunt returns three originals, including one whose host name is null.

Use `--scenario checkpoint` with a Huntr checkout that contains the 501-original fixture to exercise the signed ranked-read protocol. It uses the seven-column profile and crosses the ordinary worker eligibility threshold. The test checks every original ID across signed source pages and requires the same stamp on capture, continuation and a fresh current check. It verifies the compact winner, a narrow grant and a release. Add `--destination-ip` to enroll an eighth nullable column with text, explicit null and absent original values. That run withholds the current checkpoint after a losing row changes destination and denies an actor who can read every other column.

Pass `--scenario retention` to the joined driver for distinct signed hunts.
It admits 16 original logs into an independent Iceberg snapshot. Alice searches
for one exact DNS name and Charlie searches for a relay subdomain pattern.
One log matches both requests. The normal ingestion command admits that log
and an unheld control under the same finite native deadline. The worker sweeps
both while the two investigation holds are active. A third original has
permanent native retention. Its row and intake ownership are checked at every
physical observation, including after the broad hunt's release. A governed case read checks
the visible payload, timestamp and each active request's reason and actor.
The common finite deadline defaults to 240 seconds from enrollment. On a slow
fixture host, set `LOOKOUT_HUNT_NATIVE_LEAD_SECONDS` to a value from 30 through
600 before launching the driver. Both distinct holds must reach ready status
before that deadline, including when a longer lead is selected.
The driver releases Alice, waits for her exclusive row's physical removal,
restarts the worker against the same state and releases Charlie. A snapshot-only
read verifies the archived originals after final-owner removal. A third
single-indicator hunt exercises a broad wildcard. The HTTP receipt records each
request's elapsed time to the first returned, verified available row and to all
of its expected results.

For the signed batching comparison, use a Huntr checkout containing
`benchmarks/signed_rank_timer.py` and set `HUNT_TEST_BATCH_ARM` to `fixed` or
`adaptive` for each fresh retention run. Both arms run the same width planner.
The fixed arm caps its result at eight originals per read. In each hunt timing
receipt, `first_visible.elapsed_ms` runs from submission to the response with
the first verified original. `ready_to_ranked_ms` starts with the first ready
response and includes the helper's final comparison against the signed rows.
Within that interval, `ranked_page.cli_ms` measures the analyst CLI process,
including its scoped collection and replay. Unset the variable for the
ordinary signed retention run.

The default retention run reads candidates from the prepared hot and Iceberg
sources. Repeat the command with `--scenario retention --indexed` in fresh
private directories to install the typed member indexes and n-gram Bloom filters
over the same sixteen original logs. Each run records the successful hot and
lake candidate queries from Antalya's query log in `signed_candidate_reads` at
the shared native expiry and after the broad hunt. Post-purge verification
opens the original Iceberg snapshot directly in both runs.

The opt-in `--scenario scale` uses the real signed case and independent publisher to time the analyst's cold and warm ranked pages plus a continuation. Pass `--matches 501`, `100000` or `1000000`. The `--background-rows 1000001` option independently raises physical table size. `--message-padding`, `--batch-arm` and `--encoding` select the message and transport experiment. The scale client measures encoded and decoded bytes directly on the signed HTTP socket. The supervisor withholds expired or incomplete responses and the fixture checks refusal under a narrower grant and again after release. The worker and benchmark scripts must come from a Huntr checkout that supports the scale scenario. [Joined fixture launcher](../../scripts/tests/joined_hunts.py)

For 100,000 or 1,000,000 matches, the fixture polls through the worker's enrolled 600-second pending lifetime. An authorization wait uses the original signed submission to renew the request proof. Renewal preserves the original pending deadline. The receipt distinguishes a signed terminal state, an HTTP refusal and the supervisor's 630-second polling limit.
