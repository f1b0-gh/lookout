# GNAP service time under concurrent sign-in

On 2 January 2027 the [signed fixture](../crates/lookout-server/src/state/users/tests/scale.rs)
measured the effect of reusing encrypted rows and validated grants on
one shared ledger. Each user had an independent LO signing key. Timing
excluded key generation, OIDC, startup, SQL and response publication.
The candidate is local to the GNAP database. Lookout still uses the
released database.

## Signed results

The [14 signed waves](GNAP-SERVICE.csv) completed **866 of 866**
authorizations. The median caller waited less in the concurrent trials.
The slowest callers saw no consistent benefit. The candidate had a
lower p95 in one of three pairs at each concurrent size. Neither build
met the p95 targets of 100 ms, 250 ms and 500 ms respectively.

| Users | Build | Calls per wave | Median wait | p95 wait | Busy time | Under 1 s |
|---:|---|---:|---:|---:|---:|---:|
| 1 | Released | 5 | 486 ms | 486 ms | 367 ms | 1/1 |
| 1 | Candidate | 5 | 484 ms | 484 ms | 244 ms | 1/1 |
| 16 | Released | 21 | 1.59 s | 2.46 s | 2.34 s | 4/48 |
| 16 | Candidate | 21 | 1.32 s | 2.56 s | 2.47 s | 16/48 |
| 128 | Released | 161 | 8.59 s | 14.28 s | 14.14 s | 4/384 |
| 128 | Candidate | 161 | 7.69 s | 14.37 s | 14.31 s | 0/384 |

Wait runs from simultaneous release through authorization for
`GET /api/alerts`.
Each duration is the median of that metric across three waves per build
at 16 and 128 users. The single-user check ran once per build. One-minute
load at release ranged from 16.93 to 31.50 on 12 logical CPUs. These
results describe a contended host. They cannot establish production
latency or isolate small effects on tail latency.

With 128 callers, the candidate spent a median 39 ms between groups
with work waiting. The p95 wait for an opening permit was 13.27 seconds.
This overlaps time spent serving earlier requests. Adding more work to
the queue cannot by itself remove the cost of those serialized groups.
The CSV records the wait for permits, signing, verification and individual
steps in microseconds. The step percentiles overlap and cannot be summed.

## Does a smaller worker pool help?

Two further pairs used only the released database. Each process ran
`LOOKOUT_SIGNED_LOAD=16,128` on separate fresh stores with the same limits
as above. Only `LOOKOUT_LOAD_WORKERS` changed. All 576 authorizations
succeeded. Each 16-user wave used 21 commands and each 128-user wave
used 161.

| Run order | Workers | 16 users p95 | 128 users p95 | 1-minute load at 128-user release |
|---:|---:|---:|---:|---:|
| 1 | 1 | 0.92 s | 13.35 s | 16.75 |
| 2 | 4 | 1.44 s | 15.59 s | 18.84 |
| 3 | 4 | 1.39 s | 12.25 s | 25.40 |
| 4 | 1 | 1.68 s | 7.19 s | 19.10 |

One worker had lower p95 in both large waves and also ran under
lighter load each time. The smaller waves split. This gives insufficient
evidence to change the worker default.

## What changed inside a group?

The indexed store discarded its encrypted working set after
every successful write. A subsequent step had to ask the blocking index
worker for rows the service had just written. Reading a grant also
deserialized the record again after validating it.

The local GNAP change `a8566d057b5031a62fa4dc7a5f543c69caf7202b` addresses
both costs. It carries at most 128 entries and 64 KiB of charged row data
from an exact indexed parent into a draft, applying replacements and
deletions before exposing the new pin. Only a fresh publication and a
successful local install make the draft available. A replay, lost reply
or conflict leaves the slot empty. An independent authorization still
checks the authoritative ledger. The per-key abuse limit is unchanged.

### Local index work

Two instrumented 16-user waves toggled encrypted row reuse alone.
Both authorized all 16 users with 21 ledger commands. A local lookup
can ask for several keys. Counts include missing keys and repeated
requests for the same key. The interaction row covers claim and consent.

| Phase | Worker calls before | After | Keys before | After |
|---|---:|---:|---:|---:|
| Create | 125 | 121 | 211 | 135 |
| Interaction | 152 | 47 | 288 | 63 |
| Issue | 176 | 115 | 290 | 151 |
| First authorization | 93 | 58 | 171 | 58 |
| **Total** | **546** | **341** | **960** | **407** |

These are local index operations. The counters ran at `local_get` and
`local_many` between signed dispatches, separately from the journal.
This diagnostic used an unoptimized OIDC host outside the timed interval.
The instrumented 128-user control reached 88 authorizations, 35 opening
timeouts and five unavailable responses. The reuse run reached 128.
A separate sampling run of the control reached 56 with 72 timeouts.
Different completion counts and host contention preclude a timing
comparison for those diagnostics.

The completed 128-user trace with row reuse recorded 18.50 seconds
serving groups. The group futures spent 13.31 seconds inside `poll`,
which includes any time the OS descheduled that worker. The ledger
worker spent 3.55 seconds in 161 calls to `journal.publish`, 285 ms
installing the local index changes and 171 ms performing local reads.
Worker timers can overlap the group timers. These measurements explain
why eliminating more index reads alone is unlikely to meet the target.

### Grant decoding

The typed reader returns the grant that passed validation. It still
checks the original JSON for duplicate fields, explicit context and
access shapes before deserializing and validating the grant and actor.
The strict parser now supplies its parsed value directly to the shape
checks. No decoded grant survives the read in the row cache.

For the 1,216-byte retained plaintext from
`mobile_retained_bytes_validate_before_value_decode`, median CPU time
per decode fell **35.8%**, from 131.79 to 84.66 µs. A standalone Rust
driver compared the released validator followed by typed deserialization
with the new typed validator. Both returned the original grant. Ten
alternating pairs ran 10,000 decodes per arm per pair with input and result
passed through `black_box`. CPU time includes user and system time of the
child process, divided by the number of decodes. This excludes decryption,
signing, storage and all network traffic.

## How to reproduce the signed comparison

Both builds used Lookout `986b460`, Rust 1.101.0 and the release benchmark
profile. The baseline uses the locked `lo-gnap-db` 0.1.7+lo.g914afa0d9d64.
To reproduce the candidate in a disposable copy, start with that packaged
crate, overlay the database source changes from GNAP `3b85e5e7` to the
local revision above, and enable its direct dependency on the existing
`lo-parser` 0.1.1 with the `json` feature and default features disabled.
Point the copy's `[patch.gitea]` at that crate. Check that the lockfile
only changes the database source and adds that dependency edge. The
maintained Lookout lockfile still uses the released package.

Follow the [signed fixture instructions](GNAP-QUEUE.md#how-to-repeat-the-comparison)
with four workers, width four, buffered index and eight permits per
preparation pool. Give the single-user check 16 openings. Otherwise
match openings to callers. Follow the CSV order
with a new store each time. Each wave started three brokers and three
durable voters on loopback QUIC. All six processes used the Commons
`dba00f84` release node with QUIC and default features disabled. Node SHA-256 was
`5b5d16487785db053d94534baf2b2f982877efddaa832e2a909fd91a864c9226`.

## Verification limits

The candidate passed 163 active Lookout tests and 26 GNAP database tests
without default features. Three additional six-process tests passed with
the index enabled. They covered cold reopen, a competing writer in both
persistence modes and independent live proofs. The two reopen tests
also inspected the cached encrypted grant immediately after publication
and after a nonce-only write. The cache was empty after a rejected stale
write.

The full GNAP database library run with `test-support,ledger-index`
had 99 passes, five failures and 52 ignored tests. The five tests ran
again serially on the candidate and the unchanged parent
`3b85e5e7`. Two initial availability failures passed on both. The same
three assertions still failed on both revisions.

| Test | Unresolved assertion |
|---|---|
| `replay_cleanup_releases_expired_slots_while_general_pages_contend` | A fresh nonce still hit the budget after the expected reclamation. |
| `output_fence_read_capture_enforces_row_and_key_bounds_and_one_multisite_handle` | A 16,385-byte key did not yield the expected limit error. |
| `output_fence_read_capture_repeated_read_change_is_permanent` | A changed second read did not yield the expected conflict error. |

These failures limit what the signed success counts establish about
cleanup and output protection. The candidate has no release or deployment
qualification from these trials.
