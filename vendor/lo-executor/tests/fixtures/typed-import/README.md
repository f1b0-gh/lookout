# Typed import fixture

Apache-2.0 test component with an actual asynchronous WIT import and export. The
export forwards arguments and all bridge outcome variants to/from the imported
arithmetic tool. Kind 6 attempts 33 calls to exercise the independent 32-call
runtime and transport ceilings. It has no networking or credential imports.

Run `python3 crates/lo-executor/tests/fixtures/typed-import/build.py` from the
repository root. The script generates the reviewed tool WIT, adds the proxy world,
builds with pinned `nightly-2026-10-29` and `wit-bindgen` 0.63.0, and retains the
component digest and binding pin. `tests/typed_import.rs` counts parent calls,
checks consumed-launch correlation, sends malformed frames in both directions,
and exercises deadlines and real delegated cgroup cleanup.

The parent oracle is test infrastructure. This fixture does not qualify MCP
networking, GNAP/task authorization, provider accounting or remote hosts.
