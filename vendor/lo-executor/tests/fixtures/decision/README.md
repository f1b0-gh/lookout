# Decision fixture

This Apache-2.0 test component accepts exactly `{"incident":true}` and returns
`{"decision":"disable"}`. It has no external capabilities. Its output does not
authorize an effect: the task host validates it and the original agent must
resume its retained invocation under current authority.

Rebuild with `python3 build.py`. This uses the existing pinned
`nightly-2026-10-29` toolchain, `wasm32-wasip3` target and locked `wit-bindgen`
0.63.0. The script records the component digest and package action-map pin in
`artifact.json`; the native computation network test checks that package through
the maintained isolated worker.

From the repository root, build the worker before the network test:

```sh
cargo build --release --offline --locked -p lo-executor --bin lo-executor-worker
RUST_MIN_STACK=67108864 cargo test --release --offline --locked \
  -j 1 --config 'profile.release.package.lo-tasks.opt-level=0' \
  --config 'profile.release.package.lo-gnap-mcp.opt-level=0' \
  -p lo-tasks -p lo-gnap-mcp --features distributed-executor \
  --test domain_computation native_network_client
```

The four network scenarios use separate client processes, native WIC socket
connections and isolated computation. They cover lost replies, SIGKILL after
start consumption, source withdrawal after acceptance, and SIGKILL after a lost
acceptance acknowledgement. A replacement process must reject a replayed old
start; accepted-result observation works even without the local runtime/package. Reopening the task and provider verifies charges, unresolved orphans and dispatches.

The authority still runs in the test process with a synthetic task witness and
controlled logical task time. These are functional checks, not performance or
deployment-clock qualification. They do not qualify a guest surviving its launcher,
authority failover, credential rotation or a multi-machine deployment.
