# Initial demo scan review

The initial publication was scanned with LO's pinned Antislop 1.0.0
(revision `f0079bdeadd1e4d77a7a9f34a7bdff3b2a4ca775`), its runner and policy.
The scan roots were adapted to `crates`, `scripts`, and `web`; upstream vendored
code and generated dependencies/build outputs were excluded. The scanner's raw
result contains 13 findings. These were reviewed as contextual false positives,
not a clean scanner result:

| Location | Review |
| --- | --- |
| `crates/lookout-api/src/generation.rs` | “Temporary proposals” describes expiring SQL drafts, not unfinished implementation. |
| `crates/lookout-api/src/query.rs` | “cannot implement that authority” rejects historical receipts as current authority; it is not an unimplemented hook. |
| `crates/lookout-auth/tests/support/mod.rs` | The test explicitly identifies its simulated OIDC identities and real signatures. This is not deployed authentication evidence. |
| `crates/lookout-generation/tests/worker_admission.rs` | The comment requires a real isolated inspection instead of a simulated reply. |
| `crates/lookout-native/src/native_clickhouse/diagnostics.rs` | “incomplete observations” names interrupted operations whose timing is recorded on drop. |
| `crates/lookout-sql/src/lib.rs` | The fixed-schema compatibility entry point is implemented; the API uses actual server columns and privileges. |
| `scripts/tests/fixtures/native-extension-fixture.py` | The temporary PostgreSQL initialization server is an image lifecycle phase, not unfinished fixture code. |
| `web/src/components/ReturnedTimeline.tsx` | A null histogram is the deliberate state before a field is selected or when timestamps cannot be represented. |
| `web/src/workspace.ts` (three findings) | Undefined represents HTTP 204; null represents an invalid/missing UTC instant or an unavailable SQL proposal. Other branches implement the operation. |
| `web/tests/local-demo.mjs` | A missing browser page has no failure-state snapshot. |
| `web/tests/local-tls.mjs` | Temporary browser profiles isolate certificate trust during real TLS tests. |

These findings do not justify weakening authority checks, hiding unsupported
capabilities, or presenting fixture results as deployed behavior. Re-run the
pinned scanner when source changes; this review covers the initial demo only.
