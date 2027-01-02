# GNAP performance roadmap

Lookout should be able to issue an interactive grant and authorize its first
use in **five ledger calls**, whether the store holds five grants or five
million. Evicting a grant from memory may add disk latency. It should leave
the number of remote calls unchanged.

These are proposed experiments across Lookout, GNAP and the ledger. The
[current architecture](../ARCHITECTURE.md) describes the shipped boundaries.
Lookout owns the signed workflow and measurements. GNAP owns authorization
decisions. Ledger changes must preserve the confidentiality of GNAP records.

## Count every remote operation

| Observable step | Target calls |
| --- | ---: |
| Consume the nonce, register the client if needed and create the grant | 1 |
| Claim the browser interaction | 1 |
| Record consent | 1 |
| Consume the continuation nonce and issue the token | 1 |
| Authorize first use against current authority and consume the proof nonce | 1 |

Count every remote read, header check and submission from the executor to
the ledger. The target applies to successful requests on a synchronized
system. Report replication traffic, transport retries, conflicts and recovery
separately. Each later protected output keeps its own fresh authorization
check. Explore one submission for preauthorized issuance when the grant
requires no interaction. First use still requires independent authorization.

## 1. Make each step atomic after eviction

- [ ] Trace the [signed grant workflow](../crates/lookout-access/tests/grants.rs)
  across cache and directory capacity limits. Deduplicate exact dependencies,
  including absent keys. Prefetch against one revision and pin the working
  set until the step finishes. Bound memory per command and test eviction
  during preparation. See TigerBeetle's [prefetch and cache design](https://github.com/tigerbeetle/tigerbeetle/blob/main/src/lsm/cache_map.zig).
- [ ] Give the trusted GNAP executor a recoverable local index over committed
  ciphertext. Verify its revision at startup and after failover. Fetch cold
  records locally so execution can proceed without remote reads. Keep
  decryption keys out of the voters.
- [ ] Run each transition deterministically after prefetch. Commit nonce
  consumption, business changes, indexes, counters and the receipt together
  against the exact parent. Publish the local successor only on confirmation.
  Reconcile uncertain outcomes by request ID and payload. Preserve replay
  protection on rejected requests and confirm stale negative decisions
  before returning them.

## 2. Reduce storage and lookup costs

- [ ] Compare binary identifiers and compact dCBOR with the existing encoding.
  Keep mutable authorization fields separate from immutable evidence. Verify
  old records remain readable and signed bytes round-trip exactly. Test a
  provisional budget of 1.25 KiB per grant for operational state and indexes.
  Report audit history, encryption overhead and physical storage separately.
- [ ] Maintain exact grant, client and token lookups, sparse expiry indexes
  and incremental usage counters in the transaction. Enforce expiry even
  when cleanup stops. Evaluate [ordered index intersections](https://github.com/tigerbeetle/tigerbeetle/blob/main/src/lsm/scan_merge.zig)
  and bounded pagination for queries that still require scans.
- [ ] Benchmark separate object and block caches, CLOCK eviction and reusable
  buffers. Reserve space for in-flight transactions independently of the
  shared cache. Measure peak memory under concurrent starts.

## 3. Improve throughput and tail latency

- [x] Decouple grant preparation concurrency from ledger batch size. Preserve authorization checks and abuse protection while allowing more independent work to execute concurrently.
  See the [per-store controls and signed comparison](GNAP-HOST.md#tune-preparation-independently).
- [x] Let selected requests run on separate workers while keeping one
  conditional submission for compatible writes. [Signed trials](GNAP-SERVICE.md)
  cover the shared store.
- [ ] Reach the first-authorization p95 targets of 250 ms at 16 callers
  and 500 ms at 128. Measure time spent serving groups that include
  resource requests separately from time waiting for the store.
- [ ] Measure [pipelined replication](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/ARCHITECTURE.md),
  concurrent disk writes and replication, and group commit. Batch independent
  commands already queued, preserve individual outcomes and dispatch idle
  requests immediately. Keep browser and publication boundaries intact.
- [ ] Test parallel cold reads, incremental checkpoints and
  [paced compaction](https://github.com/tigerbeetle/tigerbeetle/blob/main/src/lsm/forest.zig).
  Reserve maintenance capacity and measure recovery after an interrupted
  checkpoint. Evaluate checksummed block repair under simulated corruption.

## Acceptance tests

1. Model duplicate delivery, racing nonces, quota exhaustion, withdrawal,
   foreign writes, lost acknowledgements and recovery in Atka. Verify that
   each nonce succeeds at most once and stale state cannot grant access.
   Replay the cases against Rust and extend the
   [freshness tests](../crates/lookout-access/tests/grant_freshness.rs).
2. Run signed workflows at 5, 5,000, 500,000 and 5 million stored grants.
   Exercise warm, cold and forcibly evicted records, random old grants and
   both shared and distinct signing keys. Record the maximum calls **per
   step** so a median cannot hide a capacity threshold.
3. Compare with PostgreSQL under matched durability, authorization and
   concurrency. Publish p50, p95 and p99 latency, throughput, bytes, disk
   flushes and peak memory. Report browser time and protocol waits separately
   from execution time. Keep primary-only and replicated results separate.
   Record capacity limits explicitly if a workload cannot run.
