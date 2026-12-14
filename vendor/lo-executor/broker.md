# Retained pure-component broker

The Linux broker entry runs pinned WASI components inside a separately provisioned
sandbox. It stages immutable versions, refuses duplicate dispatches and retains
results across process restart. It is a trusted-host primitive: neither its JSON
requests nor an installed package grant LO task authority.

```sh
lo-executor-worker broker /control /artifacts /incoming
```

The three directories must already exist and have distinct identities. Keep them
private to the trusted broker. Their parents, the executable and its arguments
are provisioning inputs, never fields supplied by a component. Provision hard
storage bounds independently for artifacts and control records. The incoming
upload area also needs its own bound. A capacity observation or an 80% warning
does not enforce a hard cap.

The entry reads one JSON envelope, at most 16,384 bytes, and writes one JSON
`Result<Reply, String>`. Unknown or duplicate request fields are refused. A
transport exit status is separate from both the operation response and the
component's structured result.

## Operations

Every envelope has `format: 1` and an `operation` with one of these `kind` values:

| Kind | Fields | Meaning |
| --- | --- | --- |
| `initialize` | `token` | Reserve lifecycle storage in an empty control root; never reopen a sealed generation |
| `seal` | `token` | Permanently stop mutations after active broker writers finish |
| `stage` | `descriptor`, `approved` | Verify incoming bytes and publish an immutable package |
| `inspect` | `pin` | Verify the installed descriptor, bytes and component interface |
| `execute` | `start` | Consume a new dispatch identity and run its exact installed package |
| `observe` | `request`, `request_digest` | Recover a previously retained observation |

Before staging, call `initialize` with a 64-character lowercase hexadecimal
correlation token. The reply contains that `token` and `accepting`. Publish a new
deployment only when `accepting` is true. This protocol requires a fresh control
root; it does not migrate control history from an older broker version. Tokens
are correlation values, not authorization or deployment identities.

Upload component bytes through the separately admitted binary-input entry:

```sh
lo-executor-worker broker-upload /control /artifacts /incoming COMPONENT_SHA256 < component.wasm
```

The host selects the three original roots and the expected lowercase SHA-256.
The entry reads at most 2 MiB plus one byte, refuses empty, oversized or mismatched
input, then creates `/incoming/<component-sha256>.wasm` without replacement. It
synchronizes the complete file and directory before returning
`Result<Uploaded, String>`; `Uploaded` contains `component` and `bytes`. Check
both fields against the original input and check transport success separately.
The ordinary JSON envelope limit remains 16 KiB. The host must verify the original
environment/session and admit intake separately from staging and execution.

Existing complete or partial files cause refusal, including exact retries.
After a lost upload reply, independently admitted Stage may verify a complete
original file. It cannot repair a partial file. Preserve partial input for export
and original-environment cleanup; do not truncate it to make a retry succeed.

Staging checks the approved descriptor pin, the component digest and the pure
async export interface before publishing. It uses create-only publication, never
a mutable active-version pointer. An accepted request for an older pin continues
to select that version after another package is staged. Symlinks, special files,
hard-linked files and files over the component limit are refused.

`execute.start` is the existing `launch::Start`: the original request binding and
input. The broker resolves the descriptor from `binding.package`; a caller cannot
substitute another descriptor during execution. The full canonical `Start` is
hashed as `request_digest`. The separate dispatch key binds worker, deployment,
incarnation and sequence. Reusing that identity always refuses execution,
including when the original invocation died or supplied different content.

A package reply contains `pin` and `descriptor`. An execution reply contains a
`record` with the original `request`, `request_digest` and `phase`. The
`completed` phase additionally contains `result`, a `Result<String, String>` from
the pure computation. `uncertain` means the durable barrier exists without a
published result. An unreadable or incomplete barrier returns an error and still
occupies its dispatch identity. Observe rather than issuing another Execute.

## Admission and containment

Before delivery, the host must admit the original task/Promise attempt and
consume its live launch. The broker cannot replace these checks. The deployment
must qualify its clock against the request's authority time domain; deadline
checks run before inspection and again after synchronizing the dispatch barrier.
Native cgroup resource profiles are refused by this entry, rather than being
silently treated as applied inside another sandbox.

The engine uses explicit outer-sandbox memory initialization. Guest input,
output, memory and fuel limits remain those of the pure executor. External
imports are refused except the existing compiler diagnostic imports linked to
traps. Give the guest no ambient filesystem, network or credential capability.
The outer supervisor must bound native compilation, wall time, process count
and memory. This entry neither creates containment nor proves its termination.

Result publication does not retire an LO session, release Promise occupancy or
prove provider application. Lost replies, partial input and client death remain
uncertain until the original retained result or separately qualified lifecycle
evidence resolves the relevant question. Never evict dispatch history to make
space for another attempt.

## Seal before export

Before deletion, the host fences receivers and incoming uploads, then calls
`seal`. Upload, Stage and Execute hold shared locks on the original control directory for
their entire operation. Seal takes a nonblocking exclusive lock: active writers
return `broker_busy`, leaving the generation open. Once successful, Inspect and
Observe remain available, but every subsequent Upload, Stage or Execute refuses.

Initialization reserves `.lifecycle/open` as an empty directory. Seal removes it
and synchronizes the containing directory, allocating no blocks or inodes. It
therefore works even at ENOSPC. Existing `.lifecycle` without `open` is permanently
sealed, including an initialization interrupted before creating the marker.
Repeated initialization never reopens it. Missing lifecycle metadata is
uninitialized; neither mutations nor sealing succeeds. A symlink or unexpected filesystem error while inspecting a marker is not
treated as absence.

Keep the running sandbox and its bounded mounts alive during export. A trusted
exporter takes the same exclusive control-directory lock and verifies the sealed
marker before reading. Preserve empty dispatch directories and partial files as
well as completed records. Verify and durably retain the complete export before
unmounting volatile storage. Seal does not fence out-of-protocol host file writes,
prove task retirement or release LO accounting. Host lifecycle policy and original
runtime/volume verification remain required.

## Storage and reproduction

Stage writes into a private temporary directory, synchronizes its files and
publishes the complete directory without replacing an existing name. Dispatch
creates and synchronizes its permanent identity before executing; result writes
use a separate partial file and create-only publication. ENOSPC may leave a
partial dispatch, which remains occupied. A killed stage may leave an uninstalled
temporary directory; it is not an executable package. Export recovery evidence
and verify original environment identity before operator reclamation.

```sh
./scripts/with-native-openssl cargo test --release --offline --locked \
  -p lo-executor --test broker
./scripts/with-native-openssl cargo test --release --offline --locked \
  -p lo-executor --lib broker::store::tests
./scripts/with-native-openssl cargo test --release --offline --locked \
  -p lo-executor --test broker qualified_disk_ -- --ignored --nocapture
./scripts/with-native-openssl cargo test --release --offline --locked \
  -p lo-executor --test broker_upload
./scripts/with-native-openssl cargo test --release --offline --locked \
  -p lo-executor --test broker_upload actual_enospc_ -- --ignored --nocapture
```

The unit subprocess test exits abruptly after synchronizing the original dispatch
barrier, before computing or publishing a result. Its fault point is compiled only
into the test executable; the production worker has no fault-injection setting.

The explicit disk qualifications require bubblewrap user namespaces. The broker
disk test runs real subprocesses
with separate 256 KiB artifact and 64 KiB control tmpfs mounts. It checks ENOSPC
during package staging and dispatch recording, retrieval of the original result,
refusal to rerun an incomplete dispatch, and sealing while the control filesystem
is still full. Its mounts die
with the namespace and its owned incoming fixtures are deleted. This qualifies
filesystem behavior; LO admission and actual OpenShell deployment require their
own integration tests.

The intake disk test uses a separate 64 KiB incoming tmpfs. An actual ENOSPC
write leaves the original partial bytes in place. After removing only synthetic
padding, enough space exists for the full input but the repeated upload still
refuses to overwrite those bytes. A subsequent permanent seal refuses new intake.
