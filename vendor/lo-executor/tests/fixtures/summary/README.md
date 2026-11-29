# Pure summary component test fixture

This source-built WASI 0.3 component replaces the removed experimental fixture
used by the launch and package tests. It counts alert/inventory matches and
high-severity alerts on business-critical assets. The native tests compare its
output against an independent seeded reference and exercise substitution,
consumption and isolation failures. It has no external effects or host imports.

Run `python3 build.py` with the pinned `nightly-2026-10-29` toolchain and
`wasm32-wasip3` target. The lockfile pins dependencies; `artifact.json` records
the component digest and descriptor pin. This is a newly maintained artifact,
not a claim to reproduce the missing historical experimental binary.
