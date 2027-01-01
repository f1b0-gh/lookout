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

* **Placement.** The local index can retrieve exact keys after eviction.
  Every independent decision still needs a fresh check or a conditional
  commit. Place the signer, grant, nonce, token and receipt under one
  authority. Additional streams do not split a hot signer or make
  cross-stream commits atomic.
* **Physical space.** The tested voter reserved 71,581,696 bytes per
  stream before growth. In a separate density trial of 11,235, 12,200,
  12,800 and 13,195 grants, all 49,430 records passed the audit.
  At each of the two largest sizes one voter grew to 2,084,855,808 bytes.
  Checkpoint and log history differed across voters. Budget for
  growth, rebuilds and recovery on every disk.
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
