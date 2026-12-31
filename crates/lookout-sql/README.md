> Extracted SQLCoord source profile. Run commands from the Lookout root with
> `CARGO_TARGET_DIR` set to an owned `/tmp/lookout/<run>/target`. Source hashes
> are recorded in `crates/sqlcoord-source.json`. Native qualification remains
> a separate requirement; these libraries do not start a query service. Native
> campaigns described below belong to the original SQLCoord experiments, not
> verification of this Lookout extraction.

# Bounded SQL query guard

The default library/API path accepts trusted scopes and version1 requirements,
resolves every analyst field use, scopes each base log relation and caps output. It does not accept caller-authored authorization SQL. Native capabilities,
current authority and execution/result-release checks belong to the gateway.

## Experimental compiled-policy integration

Feature `policy-compiler` enables `policy::compile`, which accepts the privately
constructed LO-1 `Program`, a trusted attribute/column mapping, native column
access and forbidden columns. It reuses the existing query and field guard. Policy dependencies may be read privately by the native role without becoming
available to analyst projections, wildcards, filters, joins or ordering.

The result contains three inseparable parts:

- `query`: scoped analyst SQL and guarded-source count.
- `policy`: the emitted allow/error expressions, schema contracts and runtime obligations.
- `error_probe_sql`: a one-row error probe over the native scope and requested
  time domain, independent of analyst filters, aggregates and limits.

The probe deliberately does not apply the policy allow predicate: that would hide
malformed records by filtering them out. An error must withhold the whole result,
including for an analyst query with `LIMIT 0`. The one-row cap bounds probe output,
not its scan cost. The consumer must qualify the read domain, consistent data and
authority across the probe and query, plus native type/collation checks. Executing
them on unrelated snapshots does not meet the contract. Required nullable fields refuse in that profile; no separate probe is executed.

`validate_remote_with_policy` adds compiled-policy implication to the existing
native source/shape/cap/scope/time validator. It models String equality classes,
NULL and a separate unmentioned-value representative for each policy variable. Unknown native expressions remain conservative; unknown expected permission is
never sufficient. The proof is bounded to1024 inspected expression nodes,
64 named strings and65536 assignments. State-budget overflow refuses; it never
falls back to checking only scopes. Existing remote backslash/shape restrictions
remain in place. This is a predicate proof under qualified schema/comparison
assumptions, not optimizer safety, full-plan admission or current authorization.

`validate_remote_with_policy_under_schema` additionally accepts explicit mapped
non-null guarantees, allowing PG optimizer removal of redundant null checks. The host must establish and preserve these guarantees using actual native
schema/execution guards. A PG foreign NOT NULL declaration alone is insufficient. Unknown/unmapped evidence refuses; the default entry point assumes no such
guarantees. This is a SOC adapter contract, never analyst input or a permission token.

The SQL compiler restores ClickHouse backslashes when rendering parsed policy
literals. Analyst backslash syntax remains outside its existing admitted profile. Rewritten SQL is capped at1MiB; all existing input, nesting and source limits apply.

## Verification and ownership

```sh
python3 scripts/native.py cargo test --locked -p lookout-sql --features policy-compiler -j2
```

`examples/policy-query.rs` is a bounded local/test compiler harness. Its inputs do
not establish authority and its fixed remote-proof timestamps are fixture values. It is not a public policy endpoint. Native evidence uses ordinary tables and team
readers; it makes no Iceberg or deployed gateway claim.

This package
and its native predicate proof remain SOC adapters.

## Managed mandatory layers

The optional `managed-policy` feature enables `policy::compile_managed` and
`validate_remote_with_managed_policy_under_schema`. They consume
`ManagedSqlPolicy` from the SQL adapter, which retains LO's complete selected
layer set, original source fence and pinned mapping. Rewriting applies the
intersection to every base relation; the probe unions errors from all layers
before analyst operations. Remote admission runs the existing bounded implication
proof against every layer and refuses if any cannot be proved. Native non-null
evidence must still come from qualified execution guards.

These functions return diagnostics, not new authority. The host must keep the
original managed selection current and independently enforce caller/GNAP rights,
field access, native participant state and output delivery. Legacy entry points
remain available to the existing single-program fixture; deploying the managed
path requires explicit gateway integration.

The `managed-query` example is a synthetic host fixture for native conformance. `managed-policy-compiler.py --query-artifact ...` checks rewritten queries and
actual FDW remote SQL over quiescent ordinary tables. An error is withheld by the
test driver; this does not prove production gateway behavior or concurrent data
snapshot safety. Actual Iceberg qualification remains a separate campaign.

[Architecture](ARCHITECTURE.md)
