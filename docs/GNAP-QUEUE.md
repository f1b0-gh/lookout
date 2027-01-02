# Signed GNAP queue trials

With 16 simultaneous callers, the final scheduler cut time lost between
groups in all six paired trials. The median reduction was **97.1%**.
First authorization p95 fell in five pairs, with a median reduction of
**12.8%**. Each wave still took 21 ledger adapter calls. The store spent
most of its time serving groups, and the 250 ms p95 target remains open.
At 128 callers, handoff gaps also shrank but the median wave p95 rose.

## Why hand off directly?

The [scheduler](../crates/lookout-access/src/batch.rs) used to put every
caller in line for the same store lock. A request could get its answer
as a member of an earlier group and still be next in line for the lock.
The next group then had to wait until that caller ran again. In an
isolated test the next caller stayed blocked through 1,000 manual polls.
Polling the completed member once released the lock.

The store now selects one caller to run a group. The oldest pending job
gets the next turn. Cancelling the selected caller passes that turn on.
If dispatch has already started, cancellation leaves the selected jobs
with an unknown outcome. The scheduler never submits them again on its own.
After waking the next caller the driver yields its worker once, so the
next group can start before the driver begins more signing work. An idle
store skips the yield. There is no timer to gather more requests.

In parallel, callers can check their LO signatures under the existing
preparation permits. [Verification](../crates/lookout-access/src/private_proof.rs)
pauses at the replay check. The signed step rechecks authority and resumes
the same verifier. Only then can it stage the nonce on the current ledger
parent. Dropping queued work cannot consume a nonce. The limits on starts
per signing key and the separate decisions for claim and consent still apply.

## Work within a group

The original scheduler polled the selected requests in one task. A long
poll in one request delayed all of its siblings. The [service
comparison](GNAP-SERVICE.md) examines a second change that lets workers
process independent requests within the same group. Each request still
checks its own authority. One leader submits compatible changes against
the same ledger parent. The driver collects answers in input order.
Cancelling the driver aborts unfinished tasks and keeps the store locked
until those tasks stop. Dynamic registration stays in the driver.

## What the tests measured

On 2 January 2027 the [signed fixture](../crates/lookout-server/src/state/users/tests/scale.rs)
released 16 users with independent LO keys simultaneously on a shared
Linux machine with 12 logical CPUs. Timing ran from release through grant
opening and the first authorization for `GET /api/alerts`. Each success
had to match the expected owner and token key. Key generation, OIDC,
startup, browser traffic, SQL and response publication were outside the
measurement.

Each wave used a fresh ledger with three durable voters and three brokers
over loopback QUIC. The index used buffered saves. Every build used Rust
1.101.0, the [release benchmark profile](../config/gnap-benchmark.toml)
and the same locked Commons release node. Four application workers served
as many request slots and global openings as there were callers, including
in the larger test below. The follow-up pool stayed at
eight permits and the batch limit stayed at four.

The [wave data](GNAP-QUEUE.csv) gives execution order, load, counts and
durations in microseconds. The store serves one group at a time. Busy
time counts each group once, even when it carries several requests. A
gap starts at the end of the previous group or the first queued arrival
in the next group, whichever is later. It ends when the next group starts.
It excludes idle time with no queued work. A caller's queue wait can
also include several busy groups. Service, queue and signature intervals
overlap.

## Results with 16 callers

Each row covers three 16-caller waves. Durations are medians of the three
wave statistics, in milliseconds. Nearest-rank p95 for 16 callers is
the slowest caller. The percentages above use each pair's relative change,
then take the median across all six pairs in the final comparison.

| Comparison | Opening permits | Scheduler | Total gap | Total busy time | First auth p50 | First auth p95 | Under 1 s |
|---|---:|---|---:|---:|---:|---:|---:|
| Direct handoff | 8 | Original | 128.40 | 1,886 | 1,366 | 2,101 | 8/48 |
| Direct handoff | 8 | Direct | 87.72 | 1,622 | 1,165 | 1,773 | 16/48 |
| Direct handoff | 16 | Original | 87.19 | 1,521 | 1,586 | 1,734 | 16/48 |
| Direct handoff | 16 | Direct | 34.10 | 849 | 859 | 934 | 32/48 |
| Worker yield | 8 | Original | 35.54 | 767 | 551 | 854 | 48/48 |
| Worker yield | 8 | Direct with yield | 1.43 | 638 | 438 | 686 | 48/48 |
| Worker yield | 16 | Original | 39.23 | 863 | 902 | 958 | 36/48 |
| Worker yield | 16 | Direct with yield | 0.76 | 711 | 704 | 763 | 48/48 |

All 384 callers passed the owner and key checks. Each wave had 17 groups.
Four groups performed both claim and consent, each with a separate
conditional submission. No group exceeded four members. In the slowest
relative result for the final scheduler, first authorization p95 went
from 624 to 639 ms even though the total gap fell from 25.55 to 0.51 ms.

Both experiments used the original scheduler as their control. The
one-minute load at the start of each wave ranged from 17.37 to 28.74 in
the first experiment and from 15.13 to 27.19 in the second. The results
do not isolate the effect of yielding alone or predict deployed latency.
Preparation now includes signature verification, so use the full
authorization time to account for work moved out of the store.

## Results with 128 callers

The larger test kept both preparation pools at eight. All 1,280 callers
passed across five pairs. Each wave used 129 groups and 161 commands.
The gap fell in every pair, with a median reduction of 90.9%. First
authorization p95 improved in three pairs. The median of the five p95s
**rose from 4.83 to 6.19 seconds**. No wave met the 500 ms target.

| Pair | Original gap, ms | Final gap, ms | Original first auth p95, s | Final first auth p95, s |
|---|---:|---:|---:|---:|
| 1 | 247.4 | 38.7 | 4.35 | 7.19 |
| 2 | 279.8 | 5.3 | 4.83 | 4.76 |
| 3 | 253.2 | 6.5 | 4.29 | 4.05 |
| 4 | 269.5 | 28.0 | 5.09 | 6.19 |
| 5 | 278.1 | 25.4 | 26.17 | 12.01 |

The store took longer to serve the groups in four pairs. Median busy
time rose from 4.54 to 6.14 seconds. The median wave p95 for a caller
waiting to start preparation rose from 4.36 to 5.59 seconds. These
durations overlap. The last pair alone spent 26.05 and 11.95 seconds
serving groups. The timers cover the whole signed operation inside
each group, including processing, replication and persistence. They
cannot identify how much each contributed to the variation.

## Check with the released GNAP database

The paired trials used the lockfile from [PR #60](https://github.com/f1b0-gh/lookout/pull/60).
After integrating [PR #61](https://github.com/f1b0-gh/lookout/pull/61),
Lookout `9cd53fa` used the released `lo-gnap-db` 0.1.7 and the matching
GNAP tools. Three additional waves at each size checked compatibility.
Both preparation pools had eight permits. The request and opening limits
were 16 for the single caller and matched the caller count otherwise.
One-minute load at release ranged from 6.38 to 12.59. These runs had no
paired control, so they cannot isolate the effect of the database update.

Gap and busy time are medians of the three wave totals. The three p95
values appear in execution order for each size. Counts cover all waves
except the commands column, which was identical across the three runs.

| Callers | Authorized | Commands per wave | Median gap | Median busy time | First auth p95 by wave, ms | Under 1 s |
|---:|---:|---:|---:|---:|---|---:|
| 1 | 3/3 | 5 | 0.03 ms | 91 ms | 108 / 130 / 466 | 3/3 |
| 16 | 48/48 | 21 | 0.59 ms | 634 ms | 857 / 690 / 549 | 48/48 |
| 128 | 384/384 | 161 | 7.32 ms | 4,833 ms | 4,867 / 4,202 / 7,527 | 48/384 |

At 128 callers even the slowest wave spent only 73 ms between groups
with work waiting, compared with 7,432 ms serving groups.

The follow-up [GNAP service comparison](GNAP-SERVICE.md) measured
what happens inside those groups. Reusing encrypted rows reduced local
index lookups. The [worker comparison](GNAP-SERVICE.md#four-workers)
then measured scheduling independent jobs on separate workers under
one store turn. The median wave p95 fell at both sizes. It remained
above target, and the number of subsecond results at 128 callers fell
from 64 to 61 out of 640.

## How to repeat the comparison

Use the [local test instructions](GNAP-HOST.md#reproduce-the-local-concurrency-tests)
with `--features lookout-server/grant-benchmark`. Set `LOOKOUT_SIGNED_LOAD=16`,
`LOOKOUT_LOAD_OPENINGS=16`, `LOOKOUT_LOAD_WORKERS=4`,
`LOOKOUT_BATCH_WIDTH=4`, `LOOKOUT_LOAD_INDEX=buffered` and
`LOOKOUT_FOLLOWUP_PREPARATIONS=8`. Set `LOOKOUT_OPENING_PREPARATIONS`
to 8 or 16. Leave the arrival window unset.

For the larger test, set both `LOOKOUT_SIGNED_LOAD` and
`LOOKOUT_LOAD_OPENINGS` to 128 and `LOOKOUT_OPENING_PREPARATIONS` to 8.
Use the same node executable for both arms. Run each pair on new stores
in the recorded order. Reverse the middle pair at each opening limit
for 16 callers. At 128 callers, start with the final version and
alternate the order in each subsequent pair.
Compare each change with its own control. The original scheduler is
[the main commit after PR #60](https://github.com/f1b0-gh/lookout/commit/30ab3dfb565e5e522805f2b3c57c9d492229abcd)
with measurement counters added in `4975240`. Revision
`9a89867` includes direct handoff and signature preparation. Revision
`da640ad` adds the conditional yield. In the CSV, `direct` and `yield`
identify those comparisons. The `scale` rows repeat the second comparison
at 128 callers. `load1` and `load2` are one-minute load
averages before and after each wave. A `_full` column counts callers in
full groups.
