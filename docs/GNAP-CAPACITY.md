# GNAP capacity at 50 million pending grants

On 1 January 2027 a disposable three-zone Azure deployment recovered
**50,000,000 encrypted pending grants**. The audit verified each primary
record and its signer binding. Separately, 68 signed grant flows ran on
one populated stream. Every flow needed five ledger adapter calls through
first authorization. One call can involve several network messages and
durable writes.

This is a storage and authorization benchmark. The population contained
synthetic signers and pending grants. The experiment did not issue
50 million tokens, simulate concurrent browser users or test object storage.

## How long did a signed grant take?

At 50 million pending grants, the median time from starting a grant to
authorizing the first resource request was **69.74 ms**. The p95 was
**91.56 ms**. Creating the grant alone took **15.93 ms** at the median.

The same registered signer ran 32 flows with the release build at each
occupancy. The first sample ran during growth, before the selected stream
grew. The second ran at 50 million pending grants across the deployment.
Numbers are elapsed milliseconds. The p95 is the 31st ordered observation
in a sample of 32. Each total was timed as a whole flow.

| Step | Calls | 610 local grants, median | 6,005 local grants, median | 6,005 local grants, p95 |
| --- | ---: | ---: | ---: | ---: |
| Consume nonce and create grant | 1 | 14.30 | 15.93 | 20.93 |
| Claim browser interaction | 1 | 7.69 | 8.50 | 20.41 |
| Record consent | 1 | 7.65 | 8.37 | 14.50 |
| Consume continuation nonce and issue token | 1 | 16.54 | 17.60 | 27.41 |
| Authorize the first resource request | 1 | 13.94 | 15.05 | 24.14 |
| **Complete flow** | **5** | **61.81** | **69.74** | **91.56** |

The slowest of the final 32 flows took 137.92 ms. Four additional
development-profile controls ran at five million and fifty million,
two at each size. Their median totals were 498.50 and 519.00 ms.
The first control included registration. Across all 68 flows the
ledger advanced five revisions per flow. Both nonce replays were denied
and a wrong route was rejected before contacting the ledger.

The driver used signed local authorization-server dispatch and remote
voters. Timings exclude key generation, service startup, human interaction
and external browser transport. The fixture clock advanced between grants.
These samples do not measure burst throttling or establish a browser
latency objective.

## How often can a browser start a grant?

Lookout starts the first eligible grant immediately. The
[process-local limit](../crates/lookout-access/src/grant_spacing.rs)
requires five seconds between starts with the same signing key. It adds
no sleep to an accepted grant. A second start during that interval or
while the first grant is in progress receives
[HTTP 429](../crates/lookout-api/src/lib.rs#L694-L711) with `grant_rate_limited`
and `Retry-After`. Refusals do not restart the clock.

The [embedded host](../crates/lookout-server/README.md#browser-signing-keys)
assigns a distinct LO application key to each verified issuer and subject.
All sessions for the same identity share **12 new starts per minute** in
steady use. Other users have independent timers. For example, Alice can
start at second zero and Bob at second one. A new session for Alice must
still wait until second five and until her previous start has finished.

The host defaults to [16 concurrent openings](GNAP-HOST.md#set-admission-limits)
across all users.
Reusing a valid grant consumes no start slot. A continuation follows the
authorization server's [separate wait interval](IMPLEMENTATION.md#current-implementation).
The Azure timings above predate per-user provisioning and do not measure
concurrent issuance.

## How long does a burst of signed grants take?

### What changed for a provisioned user?

The [host](GNAP-HOST.md#provisioned-and-legacy-clients) now verifies a
signed LO manifest when loading a group. It resolves a private client
reference without reading or rewriting the dynamic registry. Each
application signature and current authority still undergo verification.
The signing key, nonce, session and authorization remain specific to each
request.

In a separate capacity probe the host installed **4,097 real LO application
keys** in 257 groups on one store. Installation took 1,395.879 seconds
while other jobs were running. One session used the last key and reached
first authorization in **650.174 ms** with five ledger commands. No
dynamic registry checkpoint existed after the run. Only one user started
a grant in that probe. The [GNAP regression test](https://github.com/f1b0-gh/gnap/blob/714abfa00e573e139c19c4102d02fc7f1cb418fe/crates/lo-gnap/as/tests/flow_cases/provisioned_appkeys.rs)
separately checks a signed key alongside 4,096 synthetic descriptors,
a reopen, a mismatched reference and removal of the key.

### What changed when all five steps could batch?

The [single-VM comparison](GNAP-STEPS.md) used the same signed path
and a fresh loopback ledger for each wave. A single user still needed
five ledger commands. With 16 simultaneous signers, batching creation
alone took 69 commands. Combining the remaining steps as well took 21
in the first three sweeps. First authorization p95 fell from 1,474.8 to
483.6 ms at the median across those sweeps.

The 128-user results exposed a separate wait. A token could be ready
while the first resource proof waited behind every new opening. See
the [queue comparison](GNAP-STEPS.md#how-did-separate-preparation-capacity-change-the-result)
for the follow-up, including overload failures. These timings use a
different machine and workload from the three-zone population trial.

### How many simultaneous requests completed?

The creation-only baseline used the [local release fixture](GNAP-HOST.md#reproduce-the-local-concurrency-tests)
with a fresh indexed, six-process ledger per wave, four runtime workers,
a creation batch width of four and at least one opening per user.
Each caller already had a signed OIDC session and a distinct LO key.
The common timer covers grant opening and authorization of the first
resource request. It excludes enrollment, OIDC, ledger startup, browser
transport and SQL. The host retained its 30-second opening deadline.
No request was retried. The default service admits fewer simultaneous
openings than these overload runs.

All times below are milliseconds. First authorization percentiles include
only successful callers. All-outcome p95 includes failures. The 1,000-user
failures were opening timeouts. A timeout can follow a committed operation.

| Local index saves | Users | Authorized | Under 1 s | Commands | First auth p50 / p95 | All outcomes p95 | Target p95 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Immediate | 1 | 1 | 1 | 5 | 294.7 / 294.7 | 294.7 | 100 |
| Immediate | 16 | 16 | 0 | 69 | 1,332.8 / 2,161.8 | 2,161.8 | 250 |
| Immediate | 128 | 128 | 7 | 545 | 6,561.9 / 12,452.6 | 12,452.6 | 500 |
| Immediate | 1,000 | 202 | 0 | 867 | 16,665.4 / 28,988.9 | 31,176.8 | 1,000 |
| Grouped | 1 | 1 | 1 | 5 | 430.2 / 430.2 | 430.2 | 100 |
| Grouped | 16 | 16 | 0 | 69 | 1,750.3 / 3,164.7 | 3,164.7 | 250 |
| Grouped | 128 | 128 | 0 | 545 | 9,226.5 / 17,127.3 | 17,127.3 | 500 |
| Grouped | 1,000 | 336 | 0 | 1,429 | 15,211.0 / 29,106.2 | 30,917.5 | 1,000 |

**Both sweeps missed all four latency targets.** Grouped saves remain
opt-in. There was one wave per cell, with immediate saves first. The
shared Ryzen 5 PRO 4650U host reported 12 logical CPUs. Its one-minute
load readings ranged from 14.79 to 22.46 across the two sweeps.
Treat the differences between modes as observations under varying load.

### Why does one ledger limit the burst?

The earlier scheduler combined up to four creations. It handled each
claim, consent, continuation and first authorization separately. In the
128-user runs it made 33 creation submissions and 512 further commands. The immediate run spent 12.59 seconds
in total, about 23 ms of elapsed time per command including host work and
queueing. This ratio does not measure network latency.

That creation-only design required at least 4,038 serialized commands
to complete the first 950 of 1,000 fresh flows. The one-second p95 goal
allows about 248 microseconds per command on a single store, including
all other work on that path. The current [dedicated signer ledgers](GNAP-HOST.md#place-signers-on-dedicated-ledgers)
can run independent owners concurrently. A larger opening queue alone
cannot remove that serialization.

### Did independent ledgers help?

With 16 simultaneous signers, 12 runtime workers and grouped saves,
the same binary ran three consecutive waves in this order.

| Run | Signer ledgers | Authorized | Commands | First auth p95 | One-minute load before / after |
|---|---:|---:|---:|---:|---:|
| `shared-3` | 1 | 16 | 69 | 4,651.6 ms | 24.48 / 24.28 |
| `parallel-3` | 16 | 16 | 80 | 1,289.8 ms | 27.60 / 30.52 |
| `shared-4` | 1 | 16 | 69 | 2,819.1 ms | 27.41 / 27.41 |

The 16-ledger layout had more commands and lower p95. Each independent
store handled one signer and five calls. The control ledger received
no grant traffic. Two earlier 16-ledger runs reached 833.9 and 988.4 ms
at lighter load. All three missed the 250 ms target. The 16-store layout
uses 16 separate three-voter and three-broker clusters plus a control
cluster. The fixture starts them before releasing callers. These observations
cannot establish a linear scaling factor or a production service level.

### How do the controls compare?

* The previous release on this machine completed 88 of 128 and 120 of
  1,000 users. Its retained dynamic registry grew to 229,898 and 311,441
  bytes respectively. In both new sweeps the checkpoint stayed absent.
  The old binary did not record per-wave load. Its two 16-user p95 values
  ranged from 2,484.8 to 7,516.3 ms.
* With immediate saves and the new directory, the earlier compiler
  settings yielded 3,245.9 and 4,464.2 ms at 16 users. With the adjusted
  release settings the two readings were 2,161.8 and 1,746.3 ms. CPU
  contention varied, so these runs cannot isolate the compiler effect.
* With a client window of four, all 64 users completed in 288 commands
  over 11.32 seconds. From entry into the window, 57 took under a second
  and p95 was 1,129.5 ms. The timer for that control excludes time waiting
  for a client slot.

The [aggregate CSV](GNAP-PROVISIONED.csv) records workload settings,
commands, completion counts, grant and authorization percentiles,
preparation times and load where available. Rows `full-1` and `whole-1`
are the two sweeps above. The release build uses Rust 1.101.0, the
[benchmark settings](../config/gnap-benchmark.toml) and the same QUIC
node in all runs. The node SHA-256 was
`222edc8a924cbeffe2581d745495696901f19891a4aa9d2d555d913b4541806a`.
The `baseline` binary came from [Lookout #56](https://github.com/f1b0-gh/lookout/commit/bcf17dad566fa28a2c3eed746d0e8a4ffad4095a).
The `provisioned` binary includes the new directory with the earlier
compiler settings. The `release` binary also compiles selected signing
dependencies with one code generation unit. The population probe and
four-user checks ran during other local verification work. The timed
sweeps ran after our builds finished. The `strict-1` control rejected
both measured sizes as expected. Blank load fields indicate missing
observations. A blank registry size indicates an absent checkpoint.

### Earlier dynamic registration measurements

The following [original measurements](GNAP-CONCURRENCY.csv) used the
prior dynamic registry and different host load. Times are milliseconds
from simultaneous release. Percentiles use successes in each named stage.

| Users | Grants | Authorized | Under 1 s | Calls | Grant p50 / p95 | First auth p50 / p95 | All outcomes p95 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 1 | 1 | 5 | 776.9 / 776.9 | 912.9 / 912.9 | 912.9 |
| 16 | 16 | 16 | 0 | 69 | 2,121.7 / 6,207.8 | 3,720.2 / 6,928.9 | 6,928.9 |
| 128 | 54 | 54 | 0 | 268 | 9,167.1 / 23,377.1 | 10,287.6 / 31,237.4 | 30,416.2 |
| 1,000 | 52 | 52 | 0 | 256 | 16,981.3 / 29,860.3 | 18,297.7 / 30,465.5 | 32,142.4 |

* At 128 users, 73 openings timed out and one returned unavailable.
* At 1,000 users, 948 openings timed out.
  The fixture spent 442.78 seconds installing LO keys in 63 groups
  and 40.04 seconds signing users in before starting the timer.

The host's 30-second opening timeout covers the private exchange. A
queued task may start later than the common release. First authorization
has its own work after issuance. An unavailable or timed-out operation
may already have committed. The fixture never retried a grant. A successful
test exit means the measurement completed, including refusals.

**The latency targets were missed.** The proposed first-authorization
p95 goals were 100, 250, 500 and 1,000 ms respectively. The single-user
entry is one observation. The machine was shared with several compiler
jobs. The one-minute load average was 43.95 before the four waves
and 32.04 at the end. CPU contention varied throughout the trials.
These results describe overload on this host. They cannot establish production p95,
the independent effect of batch size or maximum supported concurrency.

### What changed under contention?

* Before serializing competing unbatched operations at one store, only
  one of 16 simultaneous callers completed. Fifteen returned unavailable.
  The revised unbatched path completed all 16 in 80 ledger commands,
  with median first authorization of 10,710.3 ms and p95 of 12,234.0 ms.
  The four-wide run saved 11 commands. Separate stores have independent
  queues. There is no timer to fill a batch.
* With 64 users and four requests in flight, 45 completed and 19
  returned unavailable before the [registry size check](GNAP-HOST.md#batch-compatible-grant-steps).
  With the check, **64 of 64** completed in 312 calls. The final
  registry occupied 158,239 bytes. Median first authorization was
  3,635.9 ms and p95 was 5,615.6 ms, measured from entry into
  the client window. All 64 took 61.71 seconds including time queued
  in the generator. These staggered arrivals test continued progress
  as the registry grows. They do not measure a simultaneous burst.
* With one request in flight in the earlier unguarded run, 64 of 64
  completed in 320 calls. Median first authorization was 711.5 ms,
  p95 was 1,593.3 ms and 52 finished in under a second.
* With four opening permits, 16 simultaneous arrivals produced four
  authorizations in 18 calls and 12 explicit capacity refusals. The
  refusals consumed no grant starts. A low opening budget prevents a
  burst from occupying the host until the grant deadline.
* A separate routing check used two distinct signer homes and a control
  ledger. Each flow used five commands on its selected ledger and zero
  on the other two. It rejected a wrong stream, duplicate provisioning
  and a missing home. This was an isolation check, with no distributed
  throughput claim.

Keep a bounded opening budget, monitor the full outcome distribution and
test independent signers across multiple homes before increasing admission.
The earlier Azure measurements used a different driver and workload.

## How the population was built and verified

The fixture used four D4as v5 machines in France Central. Three voters
in separate zones each had 640 GiB of data disk. The driver had 384 GiB.
The driver assigned ten million synthetic signer IDs to 8,192 independent
streams by a 13-bit signer mapping. Each signer had five pending grants.
The loader committed up to 256 valid encrypted grants with their events
and accounting per batch. Only eight groups ran at once. All replica
files remained on disk as the active groups rotated.

| Phase | Pending grants | Live rows | Logical GiB | Allocated GiB per voter |
| --- | ---: | ---: | ---: | ---: |
| Initial load | 5,000,000 | 10,057,344 | 7.81 | 546.16 |
| After restart | 50,000,000 | 100,058,434 | 78.01 | 546.16 |

The final counts include the signed histories. Adding 45 million grants
took 3 h 23 min including pauses, about 3,695 grants per second. That is
bulk import throughput. A restart audit of all 8,192 streams took 63 min
22 s including the interrupted first pass. The audit reopened each stream,
checked the authoritative revision and verified every expected pending
grant against a fresh snapshot. It submitted no grant writes.

Five of the first 203 groups returned unavailable during eight-way
startup. The harness checked process liveness after a fixed delay.
It did not observe voter readiness. All five reopened individually at
the expected revisions and verified 30,145 grants. The remaining 7,989
passed with four concurrent starts. The failure cause is unresolved.
Limit concurrent cold starts, check readiness and reconcile uncertain
writes before retrying. In a separate five-stream comparison, rebuilding
the local index from scratch took a median 1,066 ms. Reopening the
retained index took 165 ms.

## What limits capacity?

The audit established that this deployment could recover 50 million
pending grants. It did not establish the maximum number of issued grants,
concurrent users or signed grants per second.

* **Browser assignments.** The [private LO roster](GNAP-HOST.md#provisioned-and-legacy-clients)
  holds 65,536 assignments including revocations. New groups use
  pre-registered keys. Legacy groups still occupy a dynamic registry,
  limited to 4,096 clients and 4,096 ML-DSA-44 identities per registry.
  Simultaneous sessions have a separate configurable ceiling of 4,096.
  The 50-million population used synthetic signer IDs.
* **Records per store.** The [embedded store](../crates/lookout-server/src/state.rs)
  uses the [GNAP default](https://github.com/f1b0-gh/gnap/blob/714abfa00e573e139c19c4102d02fc7f1cb418fe/crates/lo-gnap/db/src/store.rs#L109-L119)
  of 100,000 records unless configured through the private capacity
  file. The Azure driver set a budget of 160,000 records
  per store across 8,192 streams. One grant can occupy several records,
  including events, tokens and replay receipts.
* **Indexed stream size.** The [pinned ledger](https://github.com/f1b0-gh/lo-commons/blob/dba00f84fbb2483a3c35a2f65120f088eb703b5b/crates/lo-ledger/engine/src/atomic/indexed.rs#L18-L19)
  caps each stream at 262,144 records or 256 MiB of encoded data,
  whichever comes first. The largest stream in the restart audit held
  6,795 pending grants in 13,597 rows totaling 10.86 MiB.
* **Placement.** The local index can retrieve exact keys after eviction.
  Every independent decision still needs a fresh check or a conditional
  commit. Place the signer, grant, nonce, token and receipt under one
  authority. Additional streams do not split a hot signer or make
  cross-stream commits atomic.
* **Physical space.** The tested voter reserved 71,581,696 bytes per
  stream before growth. In a separate density trial of 11,235, 12,200,
  12,800 and 13,195 grants, all 49,430 records passed the audit.
  At each of the two largest sizes one voter grew to 2,084,855,808 bytes.
  Checkpoint and log history differed across voters. At the measured
  546.16 GiB allocation, each 640 GiB disk had room for at most 50 such
  expansions before filesystem overhead and recovery space.
* **Issued grants.** At an illustrative 9.8 kB of retained state per
  issued grant, 50 million would need about 456 GiB of logical storage
  per copy. Two full checkpoint banks alone would need about 913 GiB.
  Measure the actual rights, lifecycle records and retention periods
  before sizing a deployment. Archiving acknowledged grant history can
  reduce live bytes. It cannot release a preallocated voter file.
  Keep live authorization, revocation, management and replay protection
  on the ledger.

The driver used Rust 1.101.0 and the trial voter used Rust 1.99.1.
This run predates the issued-history archive option and subsequent
integration changes. It used the original fixed reservation policy.
The group was deleted after verification. The results describe this
fixture and these builds only.

## Follow-up test of issued history

A separate six-process loopback fixture issued one grant and acknowledged
one grant-created delivery. With compact encoding and the optional
issued-history policy, archiving it changed the logical store from 14
rows and 4,405 bytes to 13 rows and 4,131 bytes. That saved **274 bytes**
after publishing the archive root. The fixture used a short test
signature. Actual savings depend on delivery size, number of transitions,
and how many events share the archive index.

The tests first left the delivery unacknowledged, then tried the default
policy, a failing upload and a grant version change during transfer.
Each case retained the hot row. After a successful transfer the reader
recovered the original delivery. During a simulated outage the history
read failed, the next token event stayed available and token revocation
succeeded. The tests used in-memory object storage and a failing loopback
S3 endpoint. They did not exercise a live cloud bucket.

The option belongs to the GNAP archive worker. Enabling Lookout's
`grant-index` feature does not start the worker or send data to a bucket.
Keep the object store outside the live authorization path and retain
the archive keys and objects needed by backups.
