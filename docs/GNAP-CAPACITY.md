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

The [local release fixture](GNAP-HOST.md#reproduce-the-local-concurrency-tests)
released one waiting task per user against a fresh indexed six-process
ledger. Each caller had a verified session and an individual LO signing
key. The host could batch up to four creations. Opening capacity matched
the wave size, with a minimum of four. The [default host limits](GNAP-HOST.md#set-admission-limits)
would reject excess requests sooner.

Times are milliseconds from the common start. Grant times end after
issuance. First authorization includes grant creation and the first
resource proof. Neither includes key provisioning, OIDC sign-in, a
database query or browser delivery. Percentiles use only successes in
that stage. Counts include every caller. The [aggregate measurements](GNAP-CONCURRENCY.csv)
include the maximum and p99 in microseconds plus setup in milliseconds.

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
  returned unavailable before the [registry size check](GNAP-HOST.md#batch-compatible-grant-creations).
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

* **Clients per registry.** The [host roster and GNAP registry](GNAP-HOST.md#manage-users-without-stopping-the-host)
  have different limits. Lookout can index 65,536 assignments including
  revocations. Each GNAP registry accepts at most 4,096 clients. The
  50-million population used synthetic signer IDs, so it does not
  demonstrate that many registered clients on any one ledger.
* **Records per store.** The [embedded store](../crates/lookout-server/src/state.rs)
  uses the [GNAP default](https://github.com/f1b0-gh/gnap/blob/7a87326dd683ed4d8b3e3b587e141ab70404af1b/crates/lo-gnap/db/src/store.rs#L109-L119)
  of 100,000 records unless configured through the private capacity
  file. The Azure driver set a budget of 160,000 records
  per store across 8,192 streams. One grant can occupy several records,
  including events, tokens and replay receipts.
* **Indexed stream size.** The [pinned ledger](https://github.com/f1b0-gh/lo-commons/blob/74590b667edb7595a4440b4b54a0e38cee815f52/crates/lo-ledger/engine/src/atomic/indexed.rs#L18-L19)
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
