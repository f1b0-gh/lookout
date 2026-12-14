`native.rs` is the deterministic test-key fixture from
`crates/lo-gnap/http/examples/support/mod.rs` in
[GNAP revision 8391239c](https://github.com/f1b0-gh/gnap/tree/8391239c2f5a58763d593aebb5c0f14df38940a8),
under the accompanying Apache-2.0 license. These deterministic controller keys,
application keys, clock and trust checkpoints are used only by tests.

Production construction accepts independently configured signer, keyset, history,
checkpoint, policy and store owners. No test key is a production default.

`enrollment/lab.rs` adapts the signed control/deployment fixture from
`crates/lo-control/tests/journal_support/lab.rs` at the same GNAP revision.
It shares this test's immutable key material and trusted clock. The synthetic
fenced participant in `enrollment/mod.rs` tests resource/enrollment composition;
it is not evidence of native PostgreSQL or ClickHouse qualification.

`enrollment/native_participant.rs` adapts the original signed-command and native
participant campaign in SQLCoord's
`apps/api/src/authorized_gateway_tests/native/remote_participant.rs`. It uses
the maintained Rust process observer and a separate disposable single-policy
profile. It records actual native component assertions and refuses unqualified
release; it does not substitute a synthetic qualification artifact.
