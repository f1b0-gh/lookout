# Typed async bridge fixture

This Apache-2.0 fixture exports the generated async `arithmetic.add` interface. The reviewed binding defines bounded integer inputs and a structured integer
output. The guest also emits distinct tool/protocol/cancellation/unknown/unsupported
outcomes and an actual trap for qualification. It has no provider effects.

Rebuild from the workspace root:

```sh
python3 crates/lo-executor/tests/fixtures/typed/build.py
```

The script generates WIT and its mapping pin using `lo-mcp-wit`, compiles the
guest with the pinned WASI 0.3 toolchain and offline lockfile, and records the
component digest in `artifact.json`. `bindings.rs` and `wit/bridge.wit` are
generated inputs. Component bytes are retained under `components/` by digest.

`oversized-artifact.json` selects the separate `oversized` feature build, whose
successful kind-0 reply contains a 1 MiB string. Rebuild it with
`python3 crates/lo-executor/tests/fixtures/typed/build_oversized.py`; the script
reuses the retained reviewed WIT and binding and honors `CARGO_TARGET_DIR`. It preserves the ordinary fixture's artifact selection. `oversized_wit.rs`
checks refusal after the real ABI conversion, execution-slot restitution over
20 calls, and the same behavior in fresh isolated workers. This is a particular
large-value regression, not a measurement of maximum host RSS or all WIT shapes.

The executor tests admit the real ABI and execute the component in memory and
through fresh isolated worker processes. They independently count worker PIDs,
refuse invalid input before launch, and refuse replaced component/mapping files
after installation. Private replies retain text and structured data separately.

`typed_launch.rs` additionally checks session-bound launch consumption, fresh
clocks, replay refusal and conservative retirement after failure. Its explicitly
delegated cgroup tests observe kernel population during registration/closure and
recover retained scope identity after expiry or failed closure persistence. These local tests do not qualify authenticated MCP routing, host-mediated imports,
or original typed task/provider accounting. Those boundaries remain in the plan.
