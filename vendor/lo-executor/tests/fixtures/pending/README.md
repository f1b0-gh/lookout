# Suspended executor fixture

This test-only WASI 0.3 component exports an async operation that never resolves. It has no provider access or host capabilities. The parent-death regression uses
it to keep the isolated runtime observable while killing its trusted launcher. The test also stops that runtime through a pidfd before killing the launcher,
so normal completion and graceful cancellation cannot explain its exit.

Rebuild from the repository root:

```sh
python3 crates/lo-executor/tests/fixtures/pending/build.py
```

The build uses the existing pinned `nightly-2026-10-29` toolchain,
`wasm32-wasip3`, and `wit-bindgen = 0.63.0`. `artifact.json` records the
component hash and approved descriptor pin. `components/` contains only the
installed component. The enclosing worker's existing process deadline remains
in force; this fixture does not increase fuel, memory or time allowances.

Run its lifecycle tests with:

```sh
cargo test --release --offline --locked -p lo-executor --test parent_death
```

These tests establish local process cleanup under the tested Linux deployment. They do not produce task retirement evidence or release remote orphan charges. The fixture and test source are Apache-2.0; dependencies retain their licenses.
