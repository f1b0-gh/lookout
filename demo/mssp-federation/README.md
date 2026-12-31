# Cross-customer triage with materialized views and a rendezvous relay

“Both customers reported two alerts. Did either see this IP, and can I still ask after one customer withdraws access?” Start with that question. Y is the managed security service provider (MSSP). X1 and X2 are customers with their own case, authority, PostgreSQL and Antalya. This headless Lookout experiment uses synthetic data. The 4 December 2026 run with the Rust HTTP receiver reproduced the original campaign’s counts, live search, outage and withdrawal outcomes.

[Architecture](ARCHITECTURE.md)

Run commands from `demo/mssp-federation/` in Lookout or from the unpacked source kit. [Build and run the live campaign](FEDERATION.md#reproduce) · [Package it for an offline presentation](PACKAGING.md)

![Y reaches X1 and X2 through one rendezvous relay. Inside X2, the WIC bridge forwards HTTP over api.sock to the Rust receiver. It evaluates X2’s authority and asks the private database fixture to read Antalya through PostgreSQL.](architecture.png)

## Open the queue and explain the count

Show one number per customer for `rule-42` in the Paris hot tier, from 09:00 inclusive to 09:15 exclusive UTC on 28 November. Each customer counts distinct customer-issued alert IDs. Ask the audience to predict both readings when a second alert arrives late for that window.

| Operator input at one customer | PostgreSQL before refresh | Antalya after insert | PostgreSQL after refresh |
| --- | ---: | ---: | ---: |
| Initial fixture | Unpopulated | 1 | 1 |
| Replay the first alert revision | 1 | 1 | 1 |
| Insert a late alert with a new ID | **1** | **2** | **2** |
| Replay the late alert | 2 | 2 | 2 |

Both views start from the same tenant-local Antalya alert table. At X1, PostgreSQL stores the answer in `released.rule_counts`. When Y requests a summary, X1’s exporter executes `REFRESH MATERIALIZED VIEW` over the foreign table and reads the new count. At X2, Antalya’s insert-triggered view adds `uniqExactState(alert_id)` to an `AggregatingMergeTree` table. A restricted PostgreSQL reader fetches the count from an Antalya view that runs `uniqExactMerge`. X2 can return the late alert as soon as the insert completes. [View definitions, roles and correction semantics](DATABASES.md#materialization)

For the queue, Y requests the named projection with a signed `POST /api/summaries/alerts-per-rule-15m-v1`. Each site checks both the analyst’s right to read and its worker’s right to export to Y. Although the operator compares both implementations at every site, each customer releases a single count for its window. Y stores that revision in its own PostgreSQL. Delivering it twice leaves X1 at 2 and X2 at 2. The IP search below asks a new question and reads event rows.

For frequent polling, see [the cost of a refresh and an Antalya state read](DATABASES.md#serving-repeated-reads) and [the comparison with Elastic cross-tenant search](DATABASES.md#comparison-with-elastic-cross-tenant-search).

## Follow one request through the relay

Y pulls counts and search results. The customers register once, then wait on their open streams. [Relay operations, push versus pull and latency measurement](FEDERATION.md#operating-the-rendezvous-relay)

Show X2 first. X1 uses the same relay with its own alias, service, case and issuer. All three endpoints dial out. The relay sees the workload identity, alias and role needed to pair a route. The inner WIC stream protects application bytes between Y and the selected customer.

```mermaid
sequenceDiagram
    participant Y as Y · MSSP
    participant R as Rendezvous relay
    participant X as X2 · customer
    X->>R: Outbound WIC · Register X2
    R-->>X: Registered, generation g
    Y->>R: Outbound WIC · Open X2
    R-->>X: Paired, generation g
    R-->>Y: Paired, generation g
    Note over Y,X: Endpoints establish inner WIC for lookout/X2/http via the relay
    Y->>X: Signed POST /gnap/grant
    X-->>Y: Sender-bound token issued by X2
    Y->>X: Signed POST /api/cases/{X2 case}/queries
    X->>X: Check authority and case, run scoped query, check release
    X-->>Y: Outcome, execution ID and permitted event rows
```

The relay runs `lo-routing`’s `Rendezvous` behind `lo-hop`’s `WicRelay`. On the authenticated relay leg, the encoded request for `Open X2` is `4c 52 52 31 02 00 02 58 32` (LRR1, open, two-byte alias length, “X2”). The relay refuses X1’s attempt to register X2’s alias. The fixture records four accepted legs for the two pairs, one refused registration and nine blocked direct-path probes. [Pinned rendezvous encoding](https://github.com/f1b0-gh/lo-commons/blob/ae60f1c18631195598861f74a7d40c25f472a451/crates/lo-routing/src/rendezvous/wire.rs) · [Pinned WIC relay](https://github.com/f1b0-gh/lo/blob/701bb6ae3ecc2400ffb036d3fa4762a2ad9e9a68/crates/lo-hop/src/routing/wic.rs)

Inside that stream the fixture carries one HTTP/1.1 request or reply per frame, prefixed with its four-byte big-endian length. Y signs each request for its intended recipient. Both customers get this query body, with different case URLs and tokens.

```json
{"from":"2026-11-28T09:00:00Z","sql":"SELECT id, ts, src_ip FROM logs WHERE src_ip = '203.0.113.7' ORDER BY id","to":"2026-11-28T09:15:00Z"}
```

### What runs at the receiver

At X2, the Rust WIC bridge opens a fresh connection to `api.sock` for each request. The Rust HTTP receiver verifies Y’s signature and authorizes the read with X2’s in-process authority. It sends a typed read to the Python database fixture over `source.sock`, then checks authority again before releasing the result. The local socket closes, and the same WIC stream carries the next request. That is why X2 can withdraw access while Y is still connected. [Receiver endpoints, authorization checks and failure responses](HTTP_RECEIVER.md)

## Ask the audience what an empty result means

| What the presenter shows | X1 | X2 |
| --- | --- | --- |
| Search for `203.0.113.7` | Events 101, 102 | Events 201, 202 |
| Search for control IP `203.0.113.99` | Complete, 0 matches | Complete, 0 matches |
| Disconnect X2’s HTTP backend and repeat the first search | Events 101, 102 | Unavailable |
| Restore X2 and repeat | Events 101, 102 | Events 201, 202 |
| Withdraw X2’s analyst grant and repeat on the same streams | Events 101, 102 | Denied |

Close on the last row. X1 still supplies evidence. X2 refuses the freshly signed request before another investigator read reaches Antalya. For the zero-match control, both customers have execution IDs that resolve to native query completions. An outage leaves X2’s answer unknown. Even a completed zero describes only the fixture data available in that window. Y has matching local events 301 and 302, and its investigator log gains zero reads during the remote searches.

## Present from a run

For a live talk, prepare a Linux VM with the three native tools and two digest-pinned database images. The guest runs the relay and coordinator, and Docker starts one PostgreSQL/Antalya pair per tenant. [VM preparation and offline rehearsal](PACKAGING.md#prepare-the-guest-once)

The runner prints `PASS` and the path to `results.json`. From that report’s parent directory the operator can bring up each observation with these read-only commands.

```sh
jq -r '.stages[] | [.stage, (.pg_count_before_refresh // "unpopulated"), .native[0].count, .postgres[0].count] | @tsv' "$(jq -er '.X2.report' materializations.json)"
jq '{relay: (.relay | {accepted_legs, denied_legs, refusals}), blocked_direct_probes: (.direct_paths_blocked | length)}' transport.json
jq '{hit: .first.outcomes, zero: .absent_ip.outcomes, outage: .during_X2_HTTP_outage.outcomes, restored: .after_recovery.outcomes, withdrawn: .after_X2_revocation.outcomes, X2_query_log_unchanged}' results.json
```

For a provenance question, pick a returned event and follow its tenant and execution ID to the native query that produced it.

```sh
jq '. as $run | .first.rows[] | {tenant, id, execution, native_query_id: $run.beneficiary_native_queries[.tenant][.execution]}' results.json
```

The recorded campaign ran on one Linux host, with separate network namespaces and a private database pair per tenant (PostgreSQL 18.6 and Antalya 26.8.34.20001). A provisioned workload represents the analyst. The adapter uses Lookout’s query-input parser and SQL guard. The browser-session handler and human delegation need their own integration run.

## A second relay as a follow-up experiment

Give X2 a second relay on its path while X1 keeps the original path. Cut X2’s extra hop *after* X2 records the completed execution and *before* Y receives the response. Ask “Did X2 execute the search?” Y knows the reply is missing when its request times out. The operator can match X2’s execution journal to its Antalya query log to show that the search finished. After the route recovers, retry and count how many executions X2 records. This proposed test distinguishes transport recovery from application-level recovery. The outage in the recorded run disconnected X2’s HTTP backend while both WIC streams stayed open.
