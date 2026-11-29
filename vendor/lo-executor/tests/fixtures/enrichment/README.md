# Enrichment composition fixture

Apache-2.0 test code for the local distributed composition workload. This pinned
WASI 0.3 component has no external capabilities. All four exports compute data;
the task host must separately authorize and dispatch any provider update.

| Task action | Export | Input | Output |
|---|---|---|---|
| `alert.risk` | `risk` | `incident`, `repeated` booleans | `risk` integer, 0–100 |
| `alert.confidence` | `confidence` | Same minimized projection | `confidence` integer, 0–100 |
| `alert.join` | `join` | Both scores | `escalate` boolean |
| `case.update` | `decision` | `escalate` boolean | `decision`: `escalate` or `observe` |

An incident scores risk 60 and confidence 70; repetition raises those to 90 and
95. Without an incident the scores are 0 and 10. The join requires risk at least
60 and confidence at least 70. These are fixed synthetic test semantics, not a
production alert policy. The maintained host domain must bind these meanings to
the installed interfaces. Inputs reject unknown/duplicate fields, wrong types,
out-of-range scores and payloads over 1024 bytes. Error strings omit input values.

Rebuild the committed descriptor and content-addressed component:

```sh
python3 crates/lo-executor/tests/fixtures/enrichment/build.py
cargo test --offline --locked --manifest-path crates/lo-executor/tests/fixtures/enrichment/Cargo.toml
cargo test --release --offline --locked -j1 -p lo-executor --test enrichment
```

The build script selects the existing `nightly-2026-10-29` toolchain and
`wasm32-wasip3` target. The standalone lockfile pins fixture dependencies.

`observe-worker.py` is a test-only launcher for the real `lo-executor-worker`. Tests copy it into a private directory containing `observer.json` with absolute
`worker` and `log` paths. It records successful OS process launches separately
for `Inspect` and `Execute`, plus process exits. Records contain action names,
PIDs and payload/reply digests; they omit payloads and credentials. A rejected
guest call still counts as a physical execution attempt. A process launch alone
does not prove that the guest ran or its result was accepted. The worker's
existing confinement and parent-death binding remain active.

The isolated fixture test checks a four-row independent truth table, malformed
inputs, exact physical process counts and host refusals that start no worker. It does not qualify GNAP task authority, remote disclosure, the full graph
workflow, remote machines or failover. Those require the native composition
scenario and its separate task/input/result/provider oracles.
