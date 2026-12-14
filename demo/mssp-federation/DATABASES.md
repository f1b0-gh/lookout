# Tenant databases and 15-minute rule counts

Each of X1, X2 and Y owns a PostgreSQL database, an Antalya database and a private Docker network. The label `antalya` resolves to the peer on that tenant's network. PostgreSQL listens on its local Unix socket and uses its single `customer` foreign server to read the peer. The database harness inspects Docker membership, network IDs, effective port bindings and the PostgreSQL foreign-server catalog. A fixture operator can inspect all three environments through the host Docker daemon. Beneficiary deployment and analyst authority are exercised by the federation campaign.

## Search

The authorized IP pivot reads `logs.events_ice_v` through the beneficiary PostgreSQL `investigator` role and pg_clickhouse. The synthetic logical relation is backed by a hot MergeTree table. The fixed SQL checks Paris (native host group `dmz`), hot tier, canonical IPv4 equality and a half-open UTC time window. PostgreSQL's remote plan is checked by the maintained Lookout SQLCoord guard. Each completed read has an Antalya query ID and exact executed SQL. For `203.0.113.7` the independent seeds return IDs 101 and 102 in X1, 201 and 202 in X2, and 301 and 302 in Y. Only X1 and X2 participate in the federated search. Y's own results are a local control.

## Materialization

The released projection counts distinct customer-issued alert IDs for `rule-42`, Paris hot-tier data, from 09:00 inclusive to 09:15 exclusive on 28 November 2026 UTC. Each pair has its own release scope. Both implementations group inside the customer boundary. A customer-issued ID retains its rule, event window and scope across revisions in this fixture.

| Implementation | Physical objects | Work and freshness |
| --- | --- | --- |
| PostgreSQL materialized view over pg_clickhouse | PostgreSQL `released.rule_counts` over foreign table `logs.alerts` | A scoped `exporter` refresh executes the defining aggregate over Antalya. The local result stays at the previous count until the next successful refresh. |
| Antalya incremental materialized view, read through PostgreSQL | Antalya `released.accumulate_rule_counts` writes to `released.rule_counts_state`. The ordinary native view `released.rule_counts_15m` is mapped as PostgreSQL foreign table `antalya_release.rule_counts_15m`. | Inserts feed exact distinct-ID states per rule and 15-minute UTC bucket. The read view merges the states. The PG `summary_reader` maps to the restricted native reader, which can read the released count only. A dedicated non-login view definer reads the state table. |

### What a summary request does

- **X1 serves a PostgreSQL snapshot.** The operator creates the materialized view with `WITH NO DATA` under the `exporter` role. On an authorized summary request, the exporter issues `REFRESH MATERIALIZED VIEW released.rule_counts`. Its defining query counts distinct alert IDs in the scoped foreign table. PostgreSQL stores the resulting rows until the next successful refresh. This demo refreshes on request. [PostgreSQL definition and refresh](source.py)
- **X2 serves an Antalya rollup.** The operator installs the insert-triggered view before seeding `logs.alerts`. Each eligible block contributes distinct-ID states to the target table. The read view merges states from all blocks, so a replay cannot count the same alert twice, even before background merges finish. PostgreSQL’s foreign table reads the finished count directly using `summary_reader`. It stores no second copy. [Antalya DDL and restricted read](database_summary.py)
- **Y stores a released revision.** The analyst requests `alerts-per-rule-15m-v1` over the relay. The demo fixes the export path by tenant and checks reader and worker permissions before release. Y records the count and its revision in ordinary PostgreSQL tables keyed by tenant, source, projection, rule and event window. A higher revision replaces the visible count, an identical replay has no effect, and conflicting contents for an accepted revision are refused. Creating the views and comparing their counts are private operator actions. [Tenant selection and release](beneficiary.py) · [Receiver transaction](store.sql)

Choose the PostgreSQL path when a refresh at a known point suits the consumer. Choose the Antalya path when new eligible inserts must appear on the next local read and the alert’s rule, scope and window are stable. Either path still needs an authorized delivery for Y’s queue to advance. Neither the local refresh time nor the delivery revision establishes event-time completeness.

The qualification sends the same publication twice and then delivers a previously unseen alert for the earlier event window twice. It checks counts 1, 1, 2 and 2 against both PostgreSQL entrypoints and an independent native read. It confirms that the physical input really grows on replay and that the PostgreSQL materialized view retains its old value until refresh. Both queries group eligible alerts by rule, so an empty input yields no group. The summary export in this fixture expects one populated group. The zero-match search in the walkthrough is a separate event query.

The fixture provisions the native trigger before the first insert. Applying this design to existing data requires a coordinated backfill. Moving or retracting an alert across windows, rules or customer policy scope requires rebuilding affected states or a separately qualified replacement protocol.

The 29 November 2026 run observed PostgreSQL 18.6, pg_clickhouse extension version 0.11 and Antalya 26.8.34.20001.altinityantalya. All three tenants produced 1, 1, 2 and 2 through both PostgreSQL paths. At the late arrival, the native projection read 2 while the PostgreSQL copy still contained 1 before refresh. The standalone database check writes this comparison to `results.json` in its private run directory.

The recorded query-log rows and bytes describe these synthetic reads. Coverage is provisional without a Pipelinr publication checkpoint. Production retention, correction and capacity policies require separate qualification.

## Serving repeated reads

The PostgreSQL plan already pushes the time window, scope filters and distinct count into Antalya. Only the aggregate row crosses the foreign-data boundary. The repeated cost at X1 is re-executing that aggregate on every accepted summary request. For a frequently polled queue, refresh once per published source revision, coalesce concurrent refreshes and store the covered revision alongside the count. Serve that snapshot within an explicit freshness budget. A late alert dirties its event-time bucket, even if it arrives in a later batch. PostgreSQL refresh replaces the entire materialized view. For many independently changing windows, a summary table keyed by scope, rule and bucket lets a worker replace just the affected buckets in one transaction. These are deployment options. The demo deliberately refreshes X1 on demand to show when the count changes. [PostgreSQL refresh](https://www.postgresql.org/docs/18/sql-refreshmaterializedview.html)

At X2, batch source inserts and read the merged exact state for the requested rule and bucket. Size the state for the number of distinct IDs per bucket and account for background merges and insert cost. Across both paths, keep computation local and recheck the caller’s authority on every release of a cached value. Y can display an already delivered revision from its own queue with its observation time. A new search for an IP still requires fresh customer authorization and an event read. [Antalya view definition](database_summary.py) · [Incremental materialized views](https://clickhouse.com/docs/materialized-view/incremental-materialized-view)

In the recorded X2 database qualification, after replaying the late alert, the foreign aggregate used for PostgreSQL refresh read 10 source rows and 330 bytes. The Antalya projection read via PostgreSQL touched 4 state rows and 816 bytes. Both returned one row with count 2. Those are Antalya query-log counters from a ten-row synthetic input. To choose a production path, hold the exact count, late-arrival behavior and permitted staleness constant. Vary polls per publication and distinct IDs per bucket. Record source rows and bytes, insert and refresh time, state size, and end-to-end p50/p95 including the release check. [How to reproduce the counters](#reproduce)

## Comparison with Elastic cross-tenant search

The comparison assumes each customer owns a separate cluster or Serverless project. A deployment that separates tenants by index inside one Elasticsearch cluster can use a local search across the permitted indices.

| Presenter’s question | Lookout federation demo | Elasticsearch equivalent |
| --- | --- | --- |
| Did either customer see this IP? | Y signs each tenant’s fixed case query and combines permitted rows with their tenant and execution IDs. | With one Serverless project per customer, route one ES\|QL request to the selected linked projects. Ask for execution metadata and source index to inspect coverage and provenance. Self-managed clusters use cross-cluster search. |
| Who decides what leaves a site? | Each site checks the holder-bound grant, the local Cedar permission and the search incident. It refreshes authority before releasing response bytes. | Serverless projects apply their own permissions. In API-key-based self-managed CCS the remote key sets the maximum scope and the querying user’s local role further restricts it. |
| How do we open the queue cheaply? | Y reads previously released revisions from local PostgreSQL. Repeated polls at Y need no customer fan-out. | A destination index populated by a continuous transform or by the publisher can serve a comparable summary. Match the refresh/checkpoint lag and exact alert-ID semantics. For an exact fixture comparison, index one document per customer alert ID with a deterministic document ID and count eligible documents. Replays then replace the same document. Elastic’s cardinality aggregation is approximate. |
| What if a customer drops out? | Y distinguishes a completed zero, denied access and an unavailable customer. | Inspect per-project or per-cluster execution metadata. Self-managed CCS with an optional remote can return a successful search with that cluster skipped. |

The companion experiment ran Elasticsearch 9.5.6 on two self-managed single nodes. The scoped local pivot matched Lookout’s two event IDs and the control returned zero. Elastic’s summary documents were seeded. The Basic license refused the cross-cluster API key and federated ES|QL request. A throughput or latency ranking requires a successful federated comparison on equivalent data, authorization, coverage and result shapes.

[Elastic Serverless project routing](https://www.elastic.co/docs/reference/query-languages/esql/esql-cross-serverless-projects) · [Serverless project access](https://www.elastic.co/docs/deploy-manage/cross-project-search-config/cps-config-access-and-scope) · [Self-managed cross-cluster search](https://www.elastic.co/docs/explore-analyze/cross-cluster-search) · [Transform checkpoints](https://www.elastic.co/docs/explore-analyze/transforms/transform-checkpoints) · [Cardinality semantics](https://www.elastic.co/docs/reference/aggregations/search-aggregations-metrics-cardinality-aggregation)

## Reproduce

Build Lookout’s `sql-scope` executable with the [native build instructions](FEDERATION.md#reproduce). Then run the standalone database check from this demo directory on a host with the cached Docker images.

```sh
MSSP_SQL_SCOPE=/path/to/sql-scope python3 -B check_databases.py
```

The program prints the private run directory under `/tmp/lookout`. Its `results.json` records the three isolated networks, foreign servers, controls and comparisons. Under each `source-<tenant>/`, `roles.json` identifies the engine versions, reader roles, settings and image digests. Numbered read receipts match PostgreSQL plans to native query-log completions. `materialization.json` contains the native DDL, PostgreSQL view definition, fixed scope, previous counts and outcomes.

Beneficiary-side Python calls use `Sources(run, tenants=(tenant,))` for a single deployment. `sources.pivot(tenant, ip)` performs the live search, `sources.summary(tenant)` refreshes the PostgreSQL materialized view, and `database_summary.read_native_summary(sources, tenant)` reads the native preaggregation through PostgreSQL. Both summary functions return rows with `rule`, `count`, `window_start` and `window_end`. The disposable operator check `qualify_materializations(sources, tenant)` appends the replay and correction inputs.
