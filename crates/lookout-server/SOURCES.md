# Configurable native sources

The operator-owned Nickel deployment selects optional `source_file` and
`generation_file` paths. Both refer to canonical private owned JSON files;
omission disables the corresponding service. Configuration is read once at
startup, never from browser inputs and never evaluated per query. The analyst
selects SQL and a UTC interval, with no physical storage selector.

[`source.example.ncl`](../../config/source.example.ncl) and
[`generation.example.ncl`](../../config/generation.example.ncl) show the descriptor
shapes. Export private operator copies with Nickel as part of deployment. The
source template's zero pins, identities and expired approval are deliberately
invalid: it describes fields, not a provisioned source. The ordinary deployment
exporter applies only to `deployment.example.ncl`; source/model descriptors are
checked by their separate typed Rust loaders. Keep their exported JSON private.

## Existing source and custody

`source_file` has `version: 1` and three sections:

- `source`: the PostgreSQL read connection file, request role, explicit native
  profile and original ClickHouse participant/process configuration.
- `business`: the existing protected policy store, its independently pinned
  identity and protection key, complete deployment contracts, consumer, field
  mapping and field policy. The compiler derives each principal from the current
  OIDC issuer and subject; the descriptor cannot supply an analyst identity.
- `control`: the existing GNAP/control store, retained issuer and client trust,
  exact signed release request, original release operation/journal, selected
  deployment contract and independently approved verified session attribution.

A pinned file is `{ "path": "/absolute/private/file", "sha256": "64 lowercase hex digits" }`.
Historical 32-byte array pins remain readable. Every referenced file is bounded,
private, owned and canonical. Hashes belong to independently approved deployment
input; a requester cannot establish approval by hashing a file they supplied.
Store identities, protection keys, original journals and replay records must
already exist. Startup does not create missing custody, apply SQL policies,
approve operations, rotate keys or repair substituted history.

The protected business/control roots, release/native journals and application
GNAP root must be distinct and non-overlapping. Startup failure and shutdown
close acquired stores. Read requests share the original live source enrollment
while retaining independent analyst authority. Sharing does not renew the parent
deadline. An expired or consumed release proof must be replaced through the
existing approved control workflow; restarting the application never authorizes
a replay. A source-process restart requires actual native re-adoption.

### Finite local demo release schedules

The explicit `demo-release` operator command can approve a finite schedule with
`release_operations: 1..64` and `lifetime_seconds: 300..14400`. Omitting
`release_operations` retains the one-proof workflow. The verified editor and
activator select one immutable catalogue containing every exact operation; the
verified release approver attributes each operation separately. Every operation
binds the original native cohort, plan, command bytes and its own consecutive
release-journal revision. A schedule is not permission to invent later operations.

The operation count is also constrained by LO's unchanged 32,768-byte conditional
intent budget. That envelope retains the selected policy and activation revisions,
the full execution plan and the command; policy document bytes expand into JSON
byte arrays.
The numeric maximum of 64 is not a guarantee that a catalogue fits. In the current
demo contract, the policy document alone occupies 69,724 serialized bytes for
64 operations, 35,256 for 32, 26,620 for 24, and 18,006 for 16, before the plan
and remaining metadata. The 24-operation deployment also exceeds the full budget.
The admitted 16-operation demo retains a 27,028-byte complete intent, including
the 5,764-byte encoded execution plan, leaving 5,740 bytes below the LO ceiling.
An exported descriptor still requires successful source admission; export does
not currently preflight the complete retained envelope. Oversized admission
refuses before reserving a journal revision. Use a smaller freshly approved
catalogue, preserving the refused descriptor and its original history.

Its private source descriptor includes `control.release.schedule` with the
operation count and a pinned `signing_seed`. This is explicit controller signing
custody, separate from analyst authority. The original protected GNAP store,
release journal, issuer history, public key checkpoint, native journal and
business policy remain the owners across all scheduled releases and restarts.
The startup approval, key and contract expiries still apply; none is extended.

On source admission with at most 60 seconds remaining, the owner obtains a new
exact GNAP grant, signs a fresh request with a unique nonce, and records the next
approved local enrollment. Proof freshness remains 300 seconds. Existing queries
retain their old parent and original ceiling; they are never rebound to the new
operation. At most 64 original parents remain owned until server shutdown.
Rotation is on demand and creates no background fixture.
Restart selects the next unused journal revision and authenticates new proofs.
Unsettled work, exhausted schedules, expired approvals, substituted custody and
changed native evidence refuse. A failed rotation closes the running owner;
repeated analyst requests cannot keep issuing controller grants. An explicit
restart still requires a fresh unused approval and settled original history.
The native source must remain independently
owned for the desired demo duration; its transport lifetime grants no authority.

The startup log reports both each release ceiling and the approved schedule end.
With normal traffic each approved operation covers approximately four minutes;
restarts consume additional operations, and earlier participant, policy or actor
expiry still wins. The maintained OIDC code-flow verifier currently caps a
verified actor session at one hour, even if the issuer's token lasts longer.
Consequently the current synthetic approver limits this demo schedule to at most
one hour from verification. The logged approval end is authoritative; configuring
a four-hour transport or catalogue does not extend that attribution. Continuing
past it requires independently verified actor reauthentication and a new approved
release manifest on the retained owners, which this command does not automate.
This bounded demo workflow does not provide indefinite
deployment renewal or native-process recovery. Historical one-proof demo roots
did not retain their controller signing seed and cannot be upgraded by replay.

## Supported execution profiles

The **`pg_clickhouse` profile** uses the qualified direct MergeTree logical-logs
route. It requires a restricted `soc_api` PostgreSQL
connection, the configured request role, the existing `logs.events_ice_v` route,
original ClickHouse adoption/journal and independent qualification artifact,
plus a matching local Docker process observation. The remote native role must
match the selected request role. This profile binds the PostgreSQL service,
roles and FDW route within its ClickHouse native evidence; it does not invent an
ordinary-table PostgreSQL RLS adoption for a foreign relation.

The endpoint and custody are configurable within that supported profile; this
does not qualify arbitrary schemas, transports or FDWs. The current loopback
transport, schema/field proofs, full-pushdown plan validation and terminal result
checks remain mandatory. Unsupported profiles fail startup.

The **`pg_clickhouse_iceberg` profile** binds the restricted pg_clickhouse
connection to the cold-only `logs.events_ice_v` view over the `logs.events_cold`
table in the `ice` database. The independently pinned participant configuration
must set `adoption.target` to `iceberg_cold`. Existing MergeTree and wildcard
adoptions use `logical_logs`, the default for original documents that omit the
field. The source loader checks the role and policy target against the original
document before opening the participant journal.

The qualified cold view exposes `owner` as `Nullable(String)`. An owner-based
Cedar policy must declare the mapped attribute as `owner?: String`. For an
analyst who may read their own events, use
`resource has owner && resource.owner == principal.subject`. A row without an
owner fails that condition. Declaring the attribute required causes schema
qualification to refuse the query before execution.

Set `source.iceberg` in the private source descriptor as shown below. Supply the
real container names and numeric private IPv4 addresses observed by the same
local Docker daemon as the query engine.

```json
{
  "service_root": "/absolute/private/services",
  "catalog_bearer": {"path": "/absolute/private/catalog-token", "sha256": "<approved SHA-256>"},
  "services": [
    {"kind": "rustfs", "container": "rustfs", "address": "172.20.0.2"},
    {"kind": "ice-catalog", "container": "ice-rest", "address": "172.20.0.3"},
    {"kind": "storage-proxy", "container": "storage-proxy", "address": "172.20.0.4"}
  ]
}
```

The service root is a private canonical directory containing the catalog's
read-only YAML mount and the storage proxy's read-only script. The bearer file
contains the catalog token. The observers bind both service upstreams to the
same RustFS instance and derive the catalog and proxy HTTP endpoints from their
observed addresses (ports 5000 and 8080). Setting `metadata_transport` to
`engine_api` loads all three service configurations from the local Docker socket.
Both transports recheck the original mount contents on each capture.
On Linux the cold Engine observer pins the Docker container's init process and its
leaf cgroup v2 directory (`/system.slice/docker-<id>.scope` or `/docker/<id>`).
It reads every member's PID, parent, command and start time twice around the
kernel process checks. If a process starts or exits between these reads, the
observer closes. This includes a transient process launched by `docker exec`.
A moved member, a live or dying child cgroup, or loss of access to the pinned
directories also closes the observer. The local Docker process table is used
when the initial container observation finds another cgroup layout.
The reader checks the native view,
catalog route, table schema, partition specification and sort order against
the qualified graph. The original journal must contain its matching Applied
terminal. To check the current observer twice with the actual server executable,
export the private `source` section on its own and run the following command.

```sh
printf 'current\nquit\n' | lookout-server probe-native /absolute/private/native-source.json
```

The first response gives the qualification candidate, original requirement,
observed participant state and writer-exclusion result. The second reports
whether that same observer remains current. Serving also requires an independently
pinned qualification artifact for that binary and target, an approved release
and current analyst authority.

At request admission the catalog reader selects a private snapshot. The query
transaction must install that exact snapshot and verify it against the native
graph. The supported private local service deployment requires Antalya
26.6.8.20004.altinityantalya for its nanosecond v3 graph.

The explicit **`pg_wildcard` profile** uses pg_wildcard 0.2.3 and the framed
Antalya 26.8.34.20001 build. It retains the original ClickHouse participant,
journal, current analyst policy and release authority. It is a separate FDW
execution profile; it does not make the pg_clickhouse plan validator permissive.
The supported logical schema is `id` Int64, `ts` DateTime64(6, UTC), and
`host_group`, `tier`, `owner`, `src_ip`, `message` as native non-null String.
PostgreSQL text columns require C collation.

Provision `lookout_native.snapshot(section integer, document text)` on the same
foreign server and current-role bearer mapping as `logs.events_ice_v`. Its only
table option must exactly equal
`lookout_native::native_wildcard::metadata_source_sql(&original_adoption)`.
This fixed query observes native service identity, table definition, complete
policy inventory, original command terminal, schema and resource limits. Startup
and refresh bind the metadata relation, extension, mapping digest and actual
native observations. An arbitrary HTTP diagnostic or configured identity cannot
replace them. The original operation must be selected before provisioning this
metadata source; metadata SQL itself grants no authority.

The native user remains readonly=1. Its fixed `additional_table_filters` must
match `native_wildcard::schema_filters()`: actual data scans reject native type
drift even after preflight. Native scan limits must refuse overflow, allow at
most 10,000 rows / 4 MiB read, 64 MiB memory, five seconds and two concurrent
queries. The published FDW sets 1,000,000 result rows / 64 MiB; those transport
settings need exact readonly exceptions, while independent scan limits and the
application's 201-row and 2 MiB execution bounds remain in force. Lookout
uses row 201 to detect truncation. It returns and retains at most 200 rows
with a `truncated` flag. These result bounds do not limit the remote scan.

The wildcard foreign server requires exactly `batch_bytes='65536'`,
`database='logs'`, `settings='max_threads=1,max_execution_time=5'`,
`terminal_policy='in_band'`, `timeout_ms='10000'` and a numeric private IPv4 HTTP
endpoint on port 8123. IPv6 URLs currently refuse during process binding; IPv6
qualification is deferred. Its data table option is only
`table='logs.events_ice_v'`. Local rechecks, sorting, aggregation and limits over
one admitted scan are supported under the observed resource envelope. Scope,
time and every compiled policy must still hold in the actual `ClickHouse SQL`;
unknown plans, multiple scans and optional candidate/pruning plans refuse.
Non-null native guards permit simplification of generated policy equalities for
pushdown. They never simplify analyst SQL or remove its local rechecks.

The raw `wc_match` profile binds the extension-owned
`public.wc_match(text,text,text)` C function and its exact
`public.wc_rewrite_support(internal)` support function. Their OIDs, protected
ownership, library entry points, volatility, strictness and extension membership
are checked through the same PostgreSQL route before and after execution. Calls
use explicit qualified text types and an explicit raw view; arbitrary functions
or matcher views do not enter this profile.

Both adapters require their independently qualified source artifact and original
custody. Component or synthetic demo tests do not qualify a deployed source.
The adoption operator and server must use compatible native evidence contracts.
Build and pin the operator from the current contracts when preparing a new
deployment: an older helper can omit required matcher identities even when its
own tests pass. The server must refuse that incomplete receipt; never rewrite
the retained digest or weaken the current observation to admit it.
Iceberg, automatic partition/corpus resolution and wildcard index candidates
remain separate profiles. Detector partition contracts stay in Detectr and
RSigma-Antalya; they are not replaced with a time-based hot/cold UI distinction.

## Cold Iceberg timestamps

The cold catalog accepts Iceberg formats 2 and 3. On the qualified Antalya
26.6.8.20004 graph, a v3 `timestamptz_ns` field requires
`DateTime64(9, 'UTC')` in both the physical table and the invoker view, with
`toDateTime64(ts, 9, 'UTC')` as the view expression. Both ends of the graph
must match the catalog schema. Format upgrades change the enrolled source
identity. A v3 snapshot must report zero live delete files, position deletes
and equality deletes before the reader selects it. [Graph and catalog checks](../lookout-native/src/native_clickhouse/iceberg_graph.rs)

For direct ClickHouse SQL on that source, select the `clickhouse-nanos`
dialect in `sql-scope` and supply signed `Int64` Unix nanoseconds for the
`scope_from_ns` and `scope_to_ns` parameters. The window includes its lower bound and
excludes its upper bound. Pinned file-index consumers use
`compile_with_pinned_search_index_nanos` for file exclusions and evaluate
the full time predicate on the remaining files. The PostgreSQL executor accepts
microsecond-aligned bounds. It sets the chosen Iceberg snapshot in the restricted
FDW transaction before planning. Its protected receipt includes the table identity,
snapshot ID, manifest location and original metadata digest under `iceberg_snapshot`.

The original GNAP request keeps the catalog observer through case storage and
response delivery. Each guarded write checks that the original snapshot is still
retained alongside the current analyst and native source authority. A newer head
may coexist with the original snapshot. Loss of the pin closes that request.
[Compiler](../lookout-sql/src/main.rs) · [Executor](../lookout-executor/src/lib.rs) · [Publication guard](../lookout-access/src/enrolled.rs)

## Text-to-SQL configuration

`generation_file` contains the explicit `GenerationConfig` described by
[`lookout-generation`](../lookout-generation/README.md): approved worker/artifact,
bounded deadlines and an explicit provider mode. The `codex_session` mode uses
the supported local Codex app-server and its existing ChatGPT login; Lookout
neither reads authentication contents nor copies an API key. Its approved
disclosure destination is `https://chatgpt.com`. Alternatively, the HTTP provider
mode uses an exact HTTPS endpoint, matching disclosure destination and private
API credential. These are operator deployment settings, not browser inputs.

The exact `model` is configurable in both modes. Codex session configuration
also selects `reasoning_effort`; the
[`Codex session example`](../../config/generation.codex-session.example.ncl)
uses `gpt-6.2-astra` with `low` effort. An available lighter model can be selected
later by changing the reviewed deployment configuration. There is no compiled-in
model alias or automatic credential discovery.

A configured model also needs a configured, currently authorized native
catalogue. Model context consists of the submitted question, chosen UTC window,
current reference time, permitted native columns/types and an explicitly selected
previous SQL draft. Rows, alert text, notes and conversation transcripts are not
automatically disclosed. Proposals are temporary; applying one edits the same
SQL draft and execution still requires an explicit Run under current authority.

The initial catalogue uses full native schema qualification. Repeated generation
checks compare a private fingerprint of the original PostgreSQL service, roles,
relation, column types/collations and effective column privileges. The same live
native and business owners guard these checks before and after observation.
Column GRANT changes refuse disclosure even when the native cohort is unchanged;
the private metadata and fingerprint are not sent to the model or browser.

Use local generation host/provider deadlines below 30 seconds so source
preparation and final checks fit the API's 40-second outer request budget. That
budget never extends the original policy/source lease. The private descriptor
is referenced from the deployment rather than exposed in an operator UI.
