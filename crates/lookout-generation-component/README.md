# SQL proposal component

A real `wasm32-wasip3` Rust component with one typed async import and one export.
`binding.json`, generated `wit/bridge.wit` and `bindings.rs` retain the reviewed
SQLCoord capability contract. The maintained builder verifies WIT against the
pinned LO compiler, builds with `wit-bindgen = 0.63.0` and records installed hashes
in the explicitly selected run's `generation-artifacts/artifact.json`. The host
checks this mapping against the operator's descriptor pin; the isolated executor
verifies actual imports and exports and refuses unexpected capabilities.

`src/prompt.txt` is the provider system template. The component prepares the
`soc-logs-v1` structured input and strictly decodes the provider envelope. Shared
native contract types live in `src/lib.rs`. HTTP/TLS and credentials remain in
the host; the component has no SQL execution, filesystem, arbitrary network,
database or policy authority. Generated wit-bindgen glue is dependency-generated
code; the authored contract implementation contains no unsafe code.

The workspace Cargo lock pins the native and WASI dependency graph. Build and
qualification commands, host configuration and cancellation limitations are in
[the host README](../lookout-generation/README.md). Source extraction hashes for
both packages are in [SOURCE.json](../lookout-generation/SOURCE.json).

[Architecture](ARCHITECTURE.md)
