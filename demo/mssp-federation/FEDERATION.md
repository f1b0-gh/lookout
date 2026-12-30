# Cross-search from Y into X1 and X2

Y sends the same IP search and UTC event window to X1 and X2. Each beneficiary has a local case, a separate authorization server and its own PostgreSQL and Antalya containers. Y has a third PostgreSQL and Antalya pair. Each PostgreSQL instance has one foreign server pointing to the Antalya instance on its own private network.

The command-line fixture operator provisions all six database containers and can inspect each site's private evidence. Its local control pipes carry setup commands, revocation, and verification metadata. Y's analyst requests and released results travel through WIC. The tenants share a Linux host and filesystem owner in this experiment. A single rendezvous relay carries the traffic between Y and both beneficiaries. The experiment adapter accepts the Lookout case-query HTTP/JSON shape and uses Lookout's maintained query-input parser and remote SQL guard. Y submits a query against the public logical relation `logs`. The beneficiary admits one parameterized shape over a canonical IPv4 address, with event ID, event time and source IP as its output columns. The actor is a provisioned workload representing the analyst. The production Lookout HTTP handler uses an OIDC-backed browser session. Human-to-workload delegation and the production handler are separate integration work.

## Recorded run on 29 November 2026

Y opened one mutually authenticated WIC stream to X1 and another to X2 through the same relay. Linux recorded nine blocked direct-path probes. Each tenant had its own internal two-container network. The receiver stored one released count revision from each beneficiary. On a fresh run, inspect `results.json` and `transport.json` in the printed run directory.

| Search or control | X1 | X2 |
| --- | --- | --- |
| Search for `203.0.113.7` | Events 101 and 102 | Events 201 and 202 |
| Search for `203.0.113.8` supplied on the command line | Event 106 | Event 206 |
| Search for `203.0.113.99` | Completed, zero rows | Completed, zero rows |
| Disconnect X2's HTTP backend and repeat the first search | Events 101 and 102 | Unavailable |
| Restore X2's backend | Events 101 and 102 | Events 201 and 202 |
| Revoke X2's analyst and repeat on the same streams | Events 101 and 102 | Denied before a new Antalya read |

PostgreSQL and Antalya records accounted for six source executions at X1 and four at X2 across these controls. Y contained matching events 301 and 302 and performed zero additional local investigator reads during the federation. A changed signed body, foreign grant, wrong case, additional column and missing incident each produced a refusal. Y received an authorized count of two from each beneficiary after the late alert arrived. The run records database report paths and hashes in `materializations.json` and X2’s decisions in its private `policy-decisions.json`.

The 4 December 2026 campaign exercised the Rust HTTP receiver at both customers. The selected IP returned two events per customer. Disconnecting X2’s HTTP socket marked only X2 unavailable, restoring it recovered both answers, and revoking X2’s grant denied the next search without a new X2 source read.

## Operating the rendezvous relay

**Who initiates traffic?** X2 opens an outbound authenticated connection and registers its alias. Y opens a second outbound connection to the same relay and asks for X2. The relay checks who may register or open that alias and pairs the two legs. X2 accepts Y’s inner WIC stream over that connection. From then on X2 waits for bytes. Y requests a summary or issues a search, and X2 sends the HTTP reply on the established stream. A late alert updates X2’s local aggregate immediately. Y sees it on its next authorized summary request. There is no customer polling interval or background upload. [Relay policy and pairing](transport/relay.rs) · [Customer registration and Y’s open](transport/peers.rs)

**What does the operator manage?** The demo runs one TCP listener, pins three workload identities and grants each alias one registering customer plus an opening MSSP. The relay holds pending registrations and active sockets in memory. Each peer has a connection and byte budget. The run report records accepted and refused legs, reasons for wrong-owner refusal, pending registrations and reclaimed capacity. The fixture accepts five legs and exits. A continuously running service would need a supervised accept loop, identity rotation, monitoring of waiting aliases and exhausted budgets, and client re-registration after a lost connection. During failover both ends must rendezvous at the same live relay. A relay restart drops its active streams. A lost search reply can follow completed execution at the customer. [Relay lifecycle](transport/relay.rs) · [Verified counters](transport/network.py)

**What does a relay cost?** Opening a route requires two authenticated relay legs, pairing and the inner end-to-end handshake. Those steps are paid at connection setup. Each subsequent request and reply follows Y → relay → X2 and back. On a WAN, the network component of the added round trip is approximately RTT(Y, relay) + RTT(relay, X2) − RTT(Y, X2). Forwarding, encryption, queueing and message size also affect observed latency. Place and size the relay using measured paths to both ends. The cross-customer campaign deliberately blocks direct connections.

The optional loopback benchmark opens direct and relayed WIC streams with the same endpoint identities. It alternates which route goes first, discards ten warm-up pairs, validates 100 pairs of 256-byte requests and replies, and reports p50/p95 in microseconds plus the signed paired differences. Connection setup has a separate one-shot timing. It excludes HTTP authorization and SQL. Run it from a private operator-owned directory on the presentation host, using the transport binary from the build instructions.

On 4 December 2026 two runs on the same shared Linux host produced these warm round-trip times. The last row subtracts the direct time from the relayed time for each matched pair before computing percentiles.

| Warm round trip | Run 1 median | Run 1 p95 | Run 2 median | Run 2 p95 |
| --- | ---: | ---: | ---: | ---: |
| Direct WIC | 0.264 ms | 2.555 ms | 0.274 ms | 3.020 ms |
| WIC through one relay | 0.644 ms | 85.546 ms | 0.557 ms | 83.067 ms |
| Added time per pair | 0.311 ms | 84.666 ms | 0.275 ms | 82.809 ms |

Fresh route setup took 3.08 s direct and 8.67 s relayed in run 1, then 2.42 s direct and 9.14 s relayed in run 2. Each setup was timed once per route per run, after identity provisioning. Reusing the paired stream amortizes that setup across searches. The second run started after the six-container campaign exited. The cause of the recurring high p95 is unverified. For a deployment estimate, repeat the test between the intended sites with the chosen relay, representative payloads and concurrency.

```sh
umask 077
bench_dir=$(mktemp -d /tmp/lookout/relay-latency.XXXXXXXX)
TMPDIR="$bench_dir" "$transport_run/transport" --ignored --exact latency::warm_loopback --nocapture > "$bench_dir/latency.log"
```

## Live search

For the wire framing and the handoff from X2’s relay connection to its HTTP handler and local authority, see [How X2 receives a signed HTTP request](HTTP_RECEIVER.md).

1. Y signs a grant request for each beneficiary. The two issuers independently admit Y and issue sender-bound GNAP access tokens. Y uses each token at the corresponding recipient.
2. Y sends `POST /api/cases/{id}/queries` over each admitted WIC stream. The request contains SQL and a half-open 15-minute UTC window. X1 and X2 have distinct local case IDs.
3. The beneficiary checks the proof, grant, Cedar decision and Dogwood condition. Its operator records the local incident-open event with the native query ID of a local alert-count read. Dogwood checks the actor, case, active state and recorded history. The wire API gives Y no incident-administration operation.
4. An admitted search reads through the beneficiary PostgreSQL foreign table. The fixture checks the remote statement against SQLCoord, enforces the native restricted reader and records the matching Antalya query-log completion. The beneficiary rechecks authority before releasing the result and binds the release to the outgoing bytes.
5. Y keeps the responding tenant and source execution on every returned row. A successful zero has a source completion. A refusal or unavailable beneficiary has a separate outcome. Y's local source contains a matching IP to detect accidental inclusion in the cross-search.

The operator also withdraws the X2 HTTP socket while both WIC streams remain open. Y must report X2 as unavailable and still return X1's rows. Restoring the socket must restore both answers. This control exercises a beneficiary HTTP outage. Loss of a relay process or an entire network is a separate failure class.

The controls use a foreign token, a valid grant for the wrong case, a modified signed body, missing Dogwood history and withdrawal of X2's grant. The final search repeats the SQL and event window on the existing WIC streams with fresh request signatures. X1 can still answer after X2 withdraws its grant.

The temporal policy applies to live searches. Summary delivery checks the analyst's summary-read grant and Cedar permission, then the beneficiary worker's separate grant and Cedar permission to export the named projection to Y. Callback cleanup releases admission state when a source fails or a response is withheld.

## Where the counts live

For the same rule and window, both implementations must agree after PostgreSQL refreshes. The database qualification observed the following values on X1, X2 and Y.

| Event in the synthetic alert stream | PostgreSQL before refresh | PostgreSQL after refresh | Antalya through PostgreSQL |
| --- | ---: | ---: | ---: |
| Initial eligible alert | Unpopulated | 1 | 1 |
| Replay of the same alert revision | 1 | 1 | 1 |
| Second alert arriving late in the same window | 1 | 2 | 2 |
| Replay of the late alert | 2 | 2 | 2 |

The authorized export reads X1’s PostgreSQL materialized view and X2’s Antalya rollup through its restricted PostgreSQL foreign table. The independent database controls exercise both implementations at all three tenants. [Physical objects, reader roles and qualification](DATABASES.md)

Both materializations compute the distinct alert IDs for the authorized rule, source scope and 15-minute event window. They are two implementations of one summary contract. Live IP searches read the underlying eligible events. An alert count cannot answer those searches.

| Location | Physical objects | When the result changes |
| --- | --- | --- |
| Each tenant's PostgreSQL | The `pg_clickhouse` foreign table reads that tenant's Antalya alert table. `released.rule_counts` stores the result in PostgreSQL. | The restricted exporter runs `REFRESH MATERIALIZED VIEW`. Until refresh, the previous count remains available. |
| Each tenant's Antalya | An insert-triggered materialized view sends distinct-alert aggregate states to an `AggregatingMergeTree` table. A read view merges the states for the rule and event window. | Eligible inserts update the state. Repeated copies of an alert ID contribute once in that group. |
| Y's PostgreSQL | `mssp.publication` and `mssp.window_cursor` store received, versioned counts by customer, source, projection, rule and window. | The campaign admits one count revision per beneficiary, then replays it to check idempotence. The original two-customer campaign also exercises a later revision. |
| Y's Antalya | The local Y event and alert tables belong to Y. | They follow Y's own publication path. The remote search checks that Y's investigator query log does not advance. |

The comparison uses fresh tables and an immutable rule, scope and window for each alert ID. It tests a duplicate, a late alert in the same window and a replay of that late alert. Moving an alert to a different window, retracting it, changing an export policy or starting over historical data requires an explicit rebuild, backfill or compensating revision. Background merges and a distinct-ID state alone do not establish those semantics. Counts carry provisional coverage because the fixture has no Pipelinr completeness watermark. [PostgreSQL refresh](https://www.postgresql.org/docs/current/sql-refreshmaterializedview.html) · [ClickHouse incremental materialized views](https://clickhouse.com/docs/materialized-view/incremental-materialized-view)

## Reproduce

For the receiver alone, run `uv run --locked python -B check_receiver.py /path/to/authority` after building the native binary below. It opens the real Rust Unix listener with a real signer and issuer. A controlled source reply lets the check withdraw approval between admission and release without starting the databases.

Run from this demo directory on a Linux host with uv, Docker, the two digest-pinned images, user and network namespaces, nftables, the pinned Rust toolchain and compatible Lookout build artifacts. Build the server with `--features lookout-server/demo-ledger` and export `LO_LEDGER_NODE` pointing to the matching QUIC voter executable. Build the server and SQL guard together from the Lookout repository root in the configured native environment. Set `LOOKOUT_SERVER_FINGERPRINT` to that server build’s `bin-lookout-server.json` and `MSSP_SQL_SCOPE` to the resulting `sql-scope` executable. Use the same Rust toolchain as the server build. The optional third argument to the authority builder identifies the matching executor fingerprint when the build cache contains more than one. The transport builder fetches the pinned LO revision from a local Cargo Git cache when available.

From the Lookout repository root, with `CARGO_TARGET_DIR` set to the guest’s private build directory, build both executables under Lookout’s pinned native OpenSSL environment.

```sh
export LOOKOUT_ROOT="$PWD"
python3 -B scripts/native.py cargo build --locked --release -p lookout-server --bin lookout-server -p lookout-sql --bin sql-scope
export MSSP_SQL_SCOPE="$CARGO_TARGET_DIR/release/sql-scope"
```

Then run these commands from the demo directory.

```sh
umask 077
mkdir -p -m 700 /tmp/lookout
test ! -L /tmp/lookout && test -O /tmp/lookout || exit 1
authority_run=$(mktemp -d /tmp/lookout/fx-authority.XXXXXXXX)
transport_run=$(mktemp -d /tmp/lookout/fx-transport.XXXXXXXX)
python3 -B "$LOOKOUT_ROOT/scripts/native.py" python3 -B "$PWD/authority/build.py" "$authority_run" "$LOOKOUT_SERVER_FINGERPRINT"
python3 -B "$LOOKOUT_ROOT/scripts/native.py" python3 -B "$PWD/transport/build.py" "$transport_run"
uv run --locked python -B federation.py --authority "$authority_run/authority" \
  --transport "$transport_run/transport" --sql-scope "$MSSP_SQL_SCOPE" --ip 203.0.113.7
```

The final `results.json` records Y's fan-out, per-tenant execution IDs, matched native query IDs and the refusal controls. `transport.json` contains network and stream observations. `materializations.json` identifies and hashes the three tenant-local reports containing DDL, refreshes, append stages and observed counts. Each beneficiary retains its source plans, local query log observations, per-execution provenance and policy decisions in a separate private run directory.
