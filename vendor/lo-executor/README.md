# Execute WebAssembly components for LO tasks

Optional WASI 0.3 component execution for LO task hosts. Wasmtime 50.0.2 is pinned
centrally. The separate crate keeps the compiler/runtime out of ordinary
`lo-tasks` consumers and portable LO cores.

## Integration

Enable `lo-tasks/wasip3-executor`. Provision the `lo-executor-worker` binary and a
trusted flat artifact directory. A `Descriptor` binds format 1, the SHA-256 of
one component and a one-to-one map of domain actions to inspected exports. Review and retain `Descriptor::pin()` independently; receiving a descriptor or
installing it grants no authority. `WorkerPackage::admit` verifies the exact
bytes and interface inside the confined worker. Set the task `Manifest` runtime
to `Runtime::Wasip3` and `artifact_digest` to that approved descriptor pin, then
construct `Plugin::wasip3` and install/enable it with the existing manager.

On restart, the manager retains inventory but requires explicit attachment of
the same inspected package. Native handlers keep `Plugin::new` and the compatible
`NativePlugin` alias. Builds without the feature can inspect retained WASI records
but cannot attach a WASI handler. There is no native fallback.

The manager authenticates through its injected `Admission` contract and holds
its guard and lifecycle lock through the bounded synchronous worker exchange. The component receives serialized domain arguments and returns JSON data. `Returned` is not evidence of an external effect. Providers retain authorization,
source validation, transaction/fencing, receipts and reconciliation. A timeout or
malformed result becomes `Dispatch::Unknown`; no effect allowance is refunded. The existing governed SOC scenario exercises native GNAP/`DispatchPermit` and
provider recovery around this computation boundary.

The one-shot IPC exchange multiplexes nonblocking Unix pipes in the caller's
thread. The standard profile's four-second deadline covers worker startup,
compilation, execution, stdin backpressure, stdout EOF and direct-child exit;
wire output is limited to 65536 bytes. The explicit analysis profile below uses
a 30-second total exchange deadline and a 1 MiB wire limit. No helper I/O thread can
survive a timeout or failed exchange, and both parent pipe handles are closed
on return. Non-Unix hosts refuse this IPC before spawning a process. This
does not prove that descendants terminated: the cgroup supervisor remains
the source of process-scope closure evidence.

## Typed bridge packages

`typed::TypedDescriptor` pins component bytes and exact import-slot/export-action
references to reviewed `lo-mcp-wit` bindings. Each reference contains a binding
pin and tool name; multiple server mappings can belong to one descriptor. Aliases
within either direction, missing/extra bindings and unsupported formats are
refused. `typed::TypedPackage::admit` inspects the actual interface names, async
`invoke` signature and every exported type. Installation grants no task rights.

`typed::WorkerPackage` runs inspection and each export in a fresh process through
the existing bubblewrap isolation, cleared environment, parent-death binding and
process deadline. The installed flat catalog contains `<component-digest>.wasm`
and `<binding-pin>.binding.json` files. The confined process rereads and verifies
both before use. Inputs are checked before launch and again inside the worker;
outputs are checked against the schema and in the parent. The profile retains
5 million fuel, 8 MiB per-memory bounds, 8192 input bytes and a 4096-byte encoded
outcome ceiling, in addition to schema-specific limits.

Text and structured values remain separate. Protocol/tool errors, traps,
cancellation, unknown outcomes and unsupported results stay distinct. None proves
provider non-application. The private wire representation preserves structured
JSON null separately from absence; it is not an MCP response envelope.

`Launch::execute_typed` consumes the same session-bound launch handle and applies
the same fresh clock, package and retirement checks as pure execution. The
Linux `typed::WorkerPackage::admit_supervised` and
`Launch::execute_typed_registered` methods use the shared supervisor transport:
retain the exact joined group before release, persist closure before unlinking,
and keep recovery identity when registration or closure persistence is uncertain. A failed unsupervised worker does not supply retirement evidence. Qualified
process cleanup remains separate from the tool or provider outcome.

`execute_with_host` links approved typed imports through framed private pipes. The parent resolves the installed slot, validates arguments and results, and owns
host dispatch. No endpoints, credentials or task identifiers are accepted in guest
call frames. `Launch::execute_typed_with_host` and its `_registered` counterpart
supply the exact consumed request to `launch::ImportHost` on every call.

`execute_with_reply_host` adds a separate `typed::ReplyHost::emit_reply` callback
at the actual reply write. After validating the outcome, the broker prepares the
complete bounded frame and lends a one-use `ReplyEmitter` to the callback. The
host must obtain fresh original task/source/recipient admission, charge the
original disclosure ledger, and retain that admission through `emit()`. The
emitter exposes the exact serialized outcome for accounting and attempts one
nonblocking write. It never polls, retries or defers bytes until after admission. Backpressure, partial writes, expired deadlines, missing emission and duplicate
emission fail the exchange. A failed write cannot refund a possible disclosure. `Launch::execute_typed_with_reply_host` and its `_registered` counterpart pass
the same consumed request to both `launch::ReplyImportHost` callbacks. The
ordinary `Host` interface is not automatically treated as reply admission.

The duplex profile permits 32 calls, 65536 bytes per frame and 512 KiB total
bidirectional framed traffic per execution. The four-second deadline covers
partial frames, pipe backpressure, host waits and final EOF. Nonblocking parent
pipes need no detached reader/writer threads. Host futures must yield while
waiting; dropping a timed-out future is not evidence of provider non-application. The intermediary inherits only the private pipes into the existing credential-free
sandbox. Supervised success and timeout use the same retained scope and actual
closure proof as pure execution. The one-shot API still refuses host imports.

These low-level host interfaces grant no task or provider authority. Authenticated
MCP routing and original typed task/provider accounting remain integration work. The existing pure string package and its task integration remain available.

## Live launch consumption

Concurrent responses consume a request once before producing a non-cloneable
launch handle. Cancellation, failure or dropping the handle never restores it. Transport retries reuse the original request. Replacement computation requires
a new authority-admitted, charged attempt. A consumed handle also checks its
remaining monotonic start deadline immediately before isolated execution. Both consumption and execution require a fresh local clock callback returning
an upper bound on authority time. `time_upper_bound` rounds a full-precision
sample plus the deployment's qualified skew bound upward to seconds. Sampling
happens after session-lock acquisition; the monotonic interval begins before
the clock read. Clock failure, regression and a forward jump past expiry refuse
launch. The callback must not perform network I/O or reenter the session. Restart creates a new incarnation and cannot resume an earlier assignment.

`Session::retire` permanently closes the incarnation and invalidates pending
responses. It returns a private, nonserializable `Retired` value only after every
consumed handle has been discarded before execution or completed with proven
local quiescence. Racing execution holds the session nonquiescent until its handle is dropped. Unsupervised backend errors or panics conservatively leave uncertainty. The
optional cgroup profile below can prove cleanup even when execution failed. `Worker::retire` in the
native MCP client also prevents subsequent offer/start transport calls. The optional task adapter uses this local value to reconcile retained occupancy
without refunding attempts, disclosures or effects. It cannot establish that a
crashed or remote launcher and its children terminated.

`Session::discard(&request)` atomically removes one exact pending request and
returns a private `NotStarted` receipt. `None` supplies no proof: consumption may
already have won. `Launch::discard(self)` consumes a unique, unexecuted handle. The Promise adapter accepts either receipt without retiring unrelated work in the
same session. Possibly started executions still require exact-scope closure;
staging and provider obligations keep their independent lifetimes.

On Linux, `WorkerPackage` now supplies its launcher PID over private process
configuration. Before reading IPC, the outer `lo-executor-worker` requires that
binding, arms `PR_SET_PDEATHSIG` with `SIGKILL`, then checks the expected parent
again. An absent/mismatched parent refuses startup; death after arming kills the
worker. The existing bubblewrap `--die-with-parent` and PID namespace link the
running isolated runtime to that worker. The launcher must run outside PID 1 and retain
its synchronous spawning thread throughout the exchange. Linux also signals
parent-thread exit; see the [Linux parent-death signal contract](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html). This supplements the process deadline and does not create retirement evidence,
authorize replacement, or refund an uncertain attempt. Privileged restoration
and a malicious launcher remain outside this profile. Without cgroup containment, a limitation remains during bubblewrap 0.9.0 startup: stopping its
namespace setup process before its own parent-death signal is armed can leave
that process alive after launcher death. A qualified supervisor must contain and
reconcile that startup cut as well; this mechanism does not prove universal
process-tree cleanup.

### Optional cgroup supervision

`WorkerPackage::admit_supervised` accepts an explicitly provisioned writable
cgroup-v2 root. Each inspection and execution creates a fresh random leaf. A
trusted single-threaded helper joins its exact directory identity before exec;
subsequent worker and sandbox processes inherit that membership. The supervisor
retains directory/control handles and allows one launch only. It does not change
root membership or enable controllers, and it never adopts an existing group.

Cleanup permanently closes launch admission, signals the owned child and group,
reaps the child, and kills the group again to cover a join racing with teardown. Only an empty `cgroup.events` population and removal of the same leaf produce a
private `Terminated` value. Timeout or any failure produces no evidence. Kernel
group killing also covers stopped processes and concurrent forks; see the
[cgroup-v2 contract](https://docs.kernel.org/admin-guide/cgroup-v2.html). The explicit cleanup wait is at most two seconds. If it fails, dropping the
supervisor makes one further bounded best-effort cleanup attempt; neither failure
supplies evidence. These waits can add up to four seconds to the existing
four-second execution/IPC bound. Supervision alone does not establish a CPU or
fleet-concurrency budget.

`WorkerPackage::admit_profiled` additionally binds a validated
`resources::Profile` to inspection and every execution. It maps reservations to
CPU bandwidth and resident-memory limits, disables swap, and reads back controls
before launch. `Profile::new_with_io` creates a version 2 profile with a boxed
`IoMapping`: one explicit block device and per-unit read/write BPS and IOPS. All rates must be finite and positive; device and `io.max` readback are checked
before launch. Missing controllers or devices poison the scope and refuse launch. Version 1 profiles keep their original JSON without an I/O field. Network/provider
traffic needs its own enforcement. `io_usage` is observational and missing device
counters are unknown, never closure evidence. Bind the same immutable profile in `launch::Binding::resource_profile`;
the Promise adapter retains it with the execution definition. Cloned bindings
share the immutable profile through `Arc`. Kernel usage measurements never release
reservations. See the [managed execution guide](../lo-promise/execution-host.md)
for safety, recovery, capacity and recipient contracts.

Use `profile.with_task_limit(64)?` to promote a valid profile to version 3 and
pin a finite process/thread limit. The count must be positive and at most
`i64::MAX`; it includes the trusted launcher and every thread in the execution
leaf. Before launch, the supervisor writes and reads back `pids.max`. Missing
PID control or a failed readback permanently fences that leaf. Version 3 can
retain an I/O mapping; versions 1 and 2 keep their original encodings and pins
and do not promise a task limit. Choose the count for the actual worker runtime:
64 is an example, not a universal minimum. Ancestor limits still apply, and
privileged host migration is outside the containment contract.

An internally verified cleanup lets a failed `Launch::execute` release its live
session's uncertainty. `Session::retire` must still permanently close that
session before the task adapter can release occupancy. Attempt, disclosure and
provider charges remain unchanged. The standalone `Terminated` value identifies
only the owned group; it cannot retire a task assignment or be serialized into
a remote receipt. Supervisor loss, arbitrary process migration by a privileged
host, and restored/cloned supervisors do not have a recovery proof in this profile.

The cgroup qualification tests require an explicitly selected delegated root:

```sh
LO_EXECUTOR_CGROUP_ROOT=/path/to/delegated/cgroup \
  cargo test --release --offline --locked -p lo-executor \
  --test supervisor qualified_ -- --ignored
```
For durable local recovery, the original task policy must explicitly approve
`supervision: "local_cgroup_v1"`. `Launch::execute_registered` commits a private
scope event through the host callback while the helper is gated, then checks the
clock and deadline again before release. It records physical closure before
removing the group. Failed or uncertain persistence leaves the attempt and its
charges intact; the original task journal must be reopened before recovery.

The retained snapshot binds the boot, root, group directory and random name. `Recovery::validate_snapshot` checks that identity without signalling a process. `Recovery::open` provides termination only, using an authenticated original task
record and a trusted local root. It never reconstructs a launch. Unclosed groups
must still exist with the same identity; only durable closure permits cleanup
after removal. `Engine::recover_computation_scope` records exact-attempt retirement
without refunding attempts, disclosures or provider reservations. A configured
root mismatch refuses before changing retirement, even after durable closure.

## Managed Promise attempts

On Linux, `lo_executor::promise` connects managed `lo-promise` attempts to the
registered native execution APIs. It returns trusted-host commands for the
Promise machine or `lo_promise_server::Service::execution`; it does not accept
worker assertions of termination. The host authenticates requests, validates
the execution context, configures the original containment root and enforces
the resources represented by its reservations.

1. Register the Promise operation with its immutable input digest and resource
   policy. Apply `promise::bind(&request)` before any acquisition. This pins the
   invocation, deployment, package, action, input and context. Native `attempt`
   and `generation` both equal the Promise claim version. The executor deadline
   is in seconds; the bridge checks its conversion against the Promise deadline
   in milliseconds.
2. Read the retained `Operation` with `Command::Get`, then apply
   `promise::acquire(&operation, &request, ttl)`. Commit the reservation before
   launching the exact request. A stale read grants no authority: the command
   rechecks the version, definition, input, budgets and recipient barriers.
3. Use `Launch::execute_typed_registered` or its supported registered equivalent. For each private `ScopeEvent`, obtain the retained operation, call
   `promise::observe(&operation, &event, &root)`, and durably commit the command
   before acknowledging the callback. Registration stores the original scope
   snapshot before the helper releases computation.
4. Closure records termination evidence but retains the reservation. Publish the
   immutable result through the managed Promise publication gate, then apply
   `promise::retire(&operation, &id, version)` using a fresh operation record. Publication may be rejected if the claim was superseded; retirement still
   applies to that exact attempt. Staging storage requires separate cleanup or
   transfer evidence and a separate release command.
5. After an uncertain closure acknowledgement, reopen the authenticated journal. Use `Recovery::open` with the retained snapshot and original root, then
   `terminate` to obtain the private `Terminated` receipt. Apply and persist
   `promise::terminated(&operation, &id, version, &receipt)` before unlinking
   the scope, and retire explicitly. A missing group cannot mint this receipt;
   previously retained closure can still support an idempotent retirement retry.

For a reservation that never registered a scope, permanently close the original
`Session` with `Session::retire`. If it returns `Some(Retired)`, pass that private
receipt to `promise::retired(&operation, &id, version, &receipt)`, persist the
observation, and then use `promise::retire`. The receipt must cover the retained
request's worker, deployment, incarnation and sequence. A held launch or uncertain
execution withholds the receipt. A different session, a missing scope or an expired
deadline cannot replace it. This permits recovery after a discarded or expired
prelaunch attempt while preserving its retry history and staging obligation.

Claim loss and resource retirement remain independent. Soft expiry does not
release capacity or prove stop. A replacement can overlap a possibly running
attempt only when the operation's policy and retained budgets permit it. The
bridge does not prove that remote effects stopped; recipient fences and retained
unknown-outcome reconciliation remain necessary.

The `typed_launch` test target contains the Promise binding test and explicit
`promise::qualified_` containment tests. Run the latter only under the delegated
qualification runner; ignored tests are not termination evidence.

## Composition and limits

The maintained profile accepts async `string -> result<string,string>` exports. A precomposed component is admissible: its digest binds the embedded component
graph. Every public export must appear in the approved action map. Additional
external imports are refused, except compiler-retained WASI 0.3 diagnostic/clock
interfaces that are linked to traps. No filesystem, network, clock or credential
capability is granted to the guest. Typed compatibility does not establish domain
semantics or safe provider effects. Dynamic effectful linking and remote graph
placement remain in the experiment; no registry/resolver service is added here.

`Package` is the explicit in-process primitive for trusted hosts and tests;
`WorkerPackage` is the isolated task adapter. Within each host process, the normal
pure and typed package APIs share 32 live package slots and 16 execution slots. Package admission precedes engine construction; execution admission precedes
host value conversion and store creation. Slots follow the native owners until
drop, including cancelled futures. Saturation returns `native_package_capacity`
or `native_execution_capacity`. The low-level `runtime::engine()` remains a
trusted host API whose caller owns engine admission.

These counts do not cap the bytes of a single native compilation or WIT value. In-process execution also has no wall deadline. Untrusted components therefore
require the isolated adapter. The following process bounds apply to
`WorkerPackage`. Linux requires bubblewrap and
util-linux `prlimit` at `/usr/bin/bwrap` and `/usr/bin/prlimit`. Each invocation
uses the host-selected `ComponentProfile`, bound immutably at admission and
checked against the trusted command-line selection at each IPC boundary:

| Profile | Component bytes | Input / output bytes | Fuel | Wire bytes | Total exchange / native CPU seconds |
|---|---:|---:|---:|---:|---:|
| `standard-v1` (default) | 2 MiB | 8192 / 4096 | 5 million | 65536 | 4 / 4 |
| `bounded-analysis-v1` | 4 MiB | 65536 / 131072 | 50 million | 1 MiB | 30 / 30 |

Both retain 2 GiB native address space, 16 MiB scratch space, 8 MiB per guest
memory (at most four memories), and a 256 KiB Wasm stack. Output limits cover
successful and guest-error strings. Wire limits separately cover JSON escaping;
for example, 128 KiB of NUL output needs over 768 KiB on the wire. The exchange
deadline includes startup, compilation, execution and IPC; it is not a separate
execution-only timer. Cleanup retains its independent bounds. Native limits are
inherited by the sandbox, covering validation and JIT compilation too. No worker
credentials are mounted for task computations. Namespace isolation fails closed.

Use `WorkerPackage::admit_with_component_profile(executable, directory,
descriptor, approved, ComponentProfile::BoundedAnalysisV1)` for reviewed larger
computations and inspect the selected budget with `component_profile()`. Existing
`admit`, `admit_supervised` and `admit_profiled` APIs keep `StandardV1`; typed
packages retain their existing limits. Unknown names and command-line/request
mismatches fail closed. An absent request profile selects `standard-v1`.

Trusted in-process hosts can use `Package::admit_with_component_profile(bytes,
descriptor, approved, runtime::Profile::Local, ComponentProfile::BoundedAnalysisV1)`.
The engine deployment choice remains separate from the component resource budget;
in-process calls have no wall deadline. The low-level process transport offers
`process::run_command_with_limits(command, bytes, limit, timeout)` with a maximum
1 MiB wire limit and a positive timeout of at most 30 seconds. Existing
`process::run_command` retains its 65536-byte/four-second bounds.

The caller provisions trusted executable, artifact directory and deployment
configuration. Same-UID administrative replacement and privileged coherent
rollback remain outside this local profile. Normal worker and process IPC APIs
share 16 worker slots per host process, refusing with `native_worker_capacity`
before spawn. A slot remains charged until the child is reaped or the supervised
scope is confirmed terminated; an uncertain cleanup permanently consumes its
slot. Direct low-level `Supervisor` users own their admission. Deployment-wide
budgets still belong to the task host: independent host processes have separate
quotas. Cancellation cannot establish that an upstream effect did not
occur. Networked/HA workers and other OS profiles are not qualified.

## Reproduce

For immutable component updates and retained execution across broker processes,
see the [pure-component broker](broker.md). Its host must supply task admission,
outer containment and independently bounded persistent storage.

### Explicit outer sandbox entry

`lo-executor-worker compute-external DIRECTORY [COMPONENT_PROFILE]` uses the same pinned pure
component request and structured result as `compute`, with
`runtime::Profile::OuterSandbox`. It copies initial guest memory instead of
using memfd-backed copy-on-write images. Component inspection, digest checking,
fuel, guest memory and input/output bounds follow the explicitly selected
component profile (standard when omitted). `run` and `compute` accept the same
optional profile argument, which must match the private request. The default engine,
`compute` and `WorkerPackage` keep the local profile; failure never selects the
external entry automatically.

This is a trusted deployment primitive. Its caller must arrange outer process
containment, native compilation budgets, wall deadlines, admission and cleanup.
Invoking it directly supplies none of those properties. A successful process
exit can carry a component error and proves neither task authority, remote
effect completion nor scope retirement. `Package::admit_with_profile` exposes
the same explicit choice to trusted in-process hosts.

`cargo test --release --offline --locked -p lo-executor --test external_sandbox`
checks the request/result contract and default launcher refusal.
`cargo test --offline --locked -p lo-executor --test component_profiles` and
`cargo test --offline --locked -p lo-executor --lib worker::tests` exercise explicit
budget selection, raw/escaped/wire boundaries, fuel exhaustion and profile mismatch
refusal. These tests
alone do not qualify an OpenShell deployment.

### Local worker qualification

Run from the repository root. Keep the same `CARGO_TARGET_DIR` for the worker
build and task tests, which locate the worker beside their test executable.

```sh
CARGO_TARGET_DIR=target ./scripts/with-native-openssl cargo build --release --offline --locked -p lo-executor --bin lo-executor-worker
CARGO_TARGET_DIR=target ./scripts/with-native-openssl cargo test --release --offline --locked -p lo-executor --test packages
CARGO_TARGET_DIR=target ./scripts/with-native-openssl cargo test --release --offline --locked -p lo-executor --test launch
CARGO_TARGET_DIR=target ./scripts/with-native-openssl cargo test --release --offline --locked -p lo-tasks --features wasip3-executor --test executor
CARGO_TARGET_DIR=target ./scripts/with-native-openssl cargo clippy --release --offline --locked -p lo-executor -p lo-tasks --features lo-tasks/wasip3-executor --lib --bins --no-deps -- -D warnings
```

Tests use the maintained [pure summary fixture](tests/fixtures/summary/README.md). Its pinned `build.py` rebuilds WASI 0.3 source with `nightly-2026-10-29`; its
independent guest build stays outside the host workspace. It replaces an absent
experimental artifact without claiming to reproduce that historical digest. The package tests compare computed results with an independent oracle over 300
seed streams, reject changed mappings/bytes/interfaces, replace an admitted file,
refuse symlink mounts and exercise the pipe deadline. Task tests cover admission,
enablement, restart attachment and 300 lifecycle streams. The isolated SQLite
provider and its separate lock are solely test infrastructure, never runtime
or root dependencies.

Run the maintained [package tests](tests/packages.rs) and task regressions using
the commands above. Retain each run's commands, source and tool identities and
limitations separately. Full Linux verification is required at promotion;
focused results alone do not qualify other deployments.

## Dependency ownership

LO Executor maintenance owns Wasmtime 50.0.2 and the associated Cranelift 0.137.2
family. No third-party fork is added. Review on a Wasmtime release or advisory,
and by 2026-12-10. Dependencies inherit root pins.

The [workspace manifest](../../Cargo.toml) and [root lockfile](../../Cargo.lock)
record the maintained executor's dependency declarations and exact resolved
identities. The table below summarizes selected families in the full root lock;
it is not an active-target graph. Review dependency parents and each maintained
fixture lock using the
[dependency review procedure](../../docs/knowledge/development.md). Keep
upstream-required version families and the ownership/review deadline above;
do not introduce forks merely to merge versions. Existing unrelated split debt
remains subject to the root dependency policy.

| Family | Versions in the full root lock |
|---|---|
| `embedded-io` | 0.4.0, 0.6.1 |
| `hashbrown` | 0.12.3, 0.14.5, 0.15.5, 0.16.1, 0.17.1 |
| `object` | 0.39.1, 0.40.0 |
| `sha2` | 0.9.9, 0.10.9, 0.11.1 |
| `wasm-encoder`, `wasmparser` | 0.261.0, 0.262.0 |

Historical promotion scans do not establish current advisory status. Repeat
advisory checks for the root and every maintained independent lock under the
development procedure. Earlier maintenance findings still require separate
review; absence from the current root lock does not resolve another lock's
finding. The dependency bans check does not run advisory scans, and a version
pin or successful build is not a security assessment.

`process::run_command` is a low-level transport for trusted launchers. The caller
must arrange descendant cleanup (the maintained launcher uses Bubblewrap's
parent-death handling and PID namespace). Its deadline bounds the caller's wait;
it cannot reclaim arbitrary descendant-held pipes or detached I/O threads from
an unrelated executable. It is not a general subprocess-tree supervisor.

The explicit resource qualification runner enables CPU and memory controls and
accepts `--io` and `--pids` to require and enable those additional controllers
only inside its disposable delegated unit. It
restores its own controller settings and membership and refuses unexpected
surviving leaves. `qualified_direct_io_rates_constrain_reads_and_writes` uses a
regular scratch file and direct reads/writes; no raw device is written. Run it
with the I/O profile overlap/reopen test on each deployment's intended filesystem
and device. The [kernel I/O contract](https://docs.kernel.org/admin-guide/cgroup-v2.html)
allows temporary bursts, and buffered/shared-inode attribution has additional
limits; profile readback alone is not a workload qualification.

The `task_limits` target exercises real process and thread refusal, kernel PID
counters, independent sibling progress, and single-task gated startup. Run its
three positive cases with `--pids`; run
`qualified_missing_pids_controller_fences_launch_and_reconfiguration` separately
without `--pids` to verify refusal after CPU/memory configuration. The retained
`typed_launch` task-profile owner also checks both live leaves during replacement
after state restoration. See the [development guide](../../docs/knowledge/executor-resources.md)
for invocation and cleanup requirements. Ignored tests and serialization checks
alone do not establish process containment.

### Durable native delivery across hosts

On Linux, `native_journal::Journal` owns a locked, bounded launch ledger separate
from task scheduling. `prepare` is idempotent; `execute` commits intent and
supervisor registration before application release. A repeated Execute or an
agent restart cannot recreate a consumed launch session. Cumulative receipts
retain sequence numbers, scope identity, closure, cleanup, bounded outcome and
failure details. The journal retains a returned outcome before cleanup, so a
failed cgroup removal does not discard it. `recover` operates only on the exact
original scope; a missing registration is uncertainty, not proof of shutdown.

The host must authenticate and authorize commands before invoking the ledger.
`promise::remote::Observation::admit` checks request correspondence and monotonic
receipt history, with an explicit host admission callback. It translates only
validated evidence into original Promise attempt commands. Remote bytes never
construct a local private `ScopeEvent`; retirement requires confirmed cleanup
and matching committed observations. Receipts are not self-authenticating.

See `tests/native_journal.rs`. The ignored
`qualified_native_journal_keeps_output_across_cleanup_failure_and_restart` test
requires an explicit delegated `LO_EXECUTOR_CGROUP_ROOT` and owned
`LO_NATIVE_JOURNAL_TEST_ROOT`; it injects a real cgroup removal failure and checks
result retention, restart and cleanup even when the observer disconnects.
The ledger is single-owner local custody, without HA epochs, rollback protection
or arbitrary stdout/stderr collection. Task admission and domain artifact custody
remain the caller's responsibility.

[Durable native control](native-journal.md) describes concurrent retained views,
receiver fencing, bounded stderr diagnostics and terminal archival.
