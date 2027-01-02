# How much does a signed grant write to disk?

In a burst of 128 users, the lowest measured voter traffic was **143,488
bytes per grant and first authorization** with up to 16 ready users per
group. The four-user baseline wrote about 393,000 bytes. The wider groups
and experimental persistence settings together reduced writes by 63.5%
and first authorization p95 by 37.3%. Only 112 of 384 callers in the
16-user configuration finished in under a second, compared with 120 in
the baseline. **Every configuration missed the 500 ms p95 target.**

The [supported scheduler](GNAP-HOST.md#batch-compatible-grant-steps) defaults
to one and accepts at most four. The larger groups and experimental voter
settings below were confined to disposable test builds. These measurements
predate the hybrid TLS migration. See [the scheduler comparison](GNAP-STEPS.md)
for the separate trial at the supported widths.

## What did the callers do?

On 2 January 2027, four application workers released 128 provisioned users
at a common barrier. Each used a distinct LO signing key, completed the
browser grant and presented a first signed resource proof. The test checked
the returned owner and key identifier. It retained per-key abuse protection,
deadlines, nonce checks and live authorization checks. Queueing counts
toward latency. Provisioning, key generation, OIDC login, browser network
time, SQL and response delivery are outside the timer.

One Azure D16as v5 VM in France Central hosted the application, three
brokers and three durable voters over loopback QUIC. The three 32 GiB
Premium SSD v2 disks each had 3,000 IOPS and 125 MB/s with host caching
disabled. The baseline placed the three voter directories on one disk.
The other rows below used one disk per voter, parallel persistence,
multi-slot suffix records and page digests. All used a buffered local
projection on the OS disk. A VM failure would affect all voters together.

The test used Rust 1.101.0, Lookout `7de0849f`, GNAP `2c3fa160` and
the broker client from Commons `74590b66`. The test voter and direct
replay driver used experimental Commons `8c217f35`. Test-only changes
raised the group limit and exposed encrypted proposal capture in separate
runs. Each signed wave started with fresh state and credentials.

## What changed as groups widened?

| Maximum ready users | Calls | Syncs | Voter KB per user | First authorization p50 / p95 / p99 in seconds | Under 1 s out of 384 |
| ---: | ---: | ---: | ---: | --- | ---: |
| 4 baseline | 161 | 528 | 393 | 1.634 / 3.396 / 3.411 | 120 |
| 4 | 161 | 498 | 230 | 1.405 / 3.112 / 3.127 | 136 |
| 8 | 81 | 249 | 170 | 1.154 / 2.504 / 2.504 | 144 |
| 16 | 41 | 126 | 143 | 1.105 / 2.130 / 2.130 | 112 |
| 19 | 37 | 114 | 148 | 1.282 / 2.158 / 2.171 | 114 |
| 24 | 31 | 96 | 160 | 1.480 / 2.017 / 2.017 | 144 |
| 25 | 31 | 96 | 163 | 1.533 / 2.007 / 2.025 | 150 |
| 26 | 27 | 84 | 164 | 1.581 / 2.085 / 2.092 | 156 |
| 27 | 26 | 81 | 323 | 1.694 / 2.168 / 2.169 | 135 |
| 32 | 21 | 64 | 357 | 1.128 / 2.047 / 2.048 | 64 |

Use the [wave records](GNAP-STORAGE-WAVES.csv) for the individual results.
Select passing `live` and `wide` rows, using `stock/shared` for the
baseline and `digests/split` for the others. Each figure is the median
of three waves, except the final column which sums callers. Percentiles
use nearest rank within a wave. Calls include adapter reads. Syncs count
successful voter fsync and fdatasync calls per wave. Device KB count
sectors written across the voter disks in units of 1,000 bytes, excluding
the OS disk. Three waves give little precision for ranking widths 24 and 25.

* **Disk placement.** Keeping the default voter policy at width four,
  moving to three disks changed p95 from 3.396 to 3.421 seconds. At eight
  it changed from 2.920 to 2.837 seconds. Separating disks alone gave no
  consistent improvement.
* **Local persistence.** With three disks, parallel extents and width four,
  synchronous projection saves took 5.382 seconds at p95, compared with
  3.028 seconds buffered. The authoritative voters retained durability.
* **Entry size.** At widths 26 and 27, median device writes rose from
  164,032 to 322,592 bytes per user. In [separate captures](GNAP-STORAGE-BODIES.csv)
  the largest proposal grew from 260,231 to 270,210 bytes. Four proposals
  at 27 exceeded the 262,128-byte suffix allowance even before framing.
  A full checkpoint could explain the jump. To test it, measure actual
  framed entries and bound the bytes of independent followers while keeping
  every conditional command intact.
* **Queueing.** The [phase measurements](GNAP-STORAGE-PHASES.csv) show a
  p95 wait of 1.425 seconds for an opening permit alone at width 16.
  Changing group size in this experiment also changed the permit count.
  The current host can [vary preparation independently](GNAP-HOST.md#tune-preparation-independently).

## What survived a restart?

Of 140 cases, 83 signed waves completed 10,504 first admissions, including
the smaller pilot. The initial width-19 attempt hit a socket collision
and the observer could not inspect a missing voter directory. Its record
remains in the CSV without a credited time. A fresh fourth attempt supplied
the third successful wave.

The other 56 cases replayed previously acknowledged encrypted proposals
directly against the voters. All recovered the expected head and every row
after forced termination, with 101,640 row comparisons including repetitions.
These timers exclude signing. With 161 updates, median replay duration rose
from 487 ms for serial extents to 533 ms with pipelining and page digests.
With 81 updates it fell from 323 to 305 ms. The signed broker path used
no direct pipeline.

A separate ledger test on experimental Commons `82272d25` observed a
cold restart returning revision 3 after revision 18 had been acknowledged
and a view change had occurred. Keep the experimental schedules out of
serving deployments pending recovery tests covering view changes, delayed
voters and partial submissions. Reconcile uncertain outcomes before retrying.

## How much state remains?

The [row breakdown](GNAP-STORAGE-FAMILIES.csv) gives about 16.7 KB of
indexed state per user. Security events account for 4,914 bytes, the
grant for 4,364 and the operation record for 3,257. Moving the grant
alone to object storage would address only about 26% of this payload.
Any archive must preserve verification, revocation, replay protection
and audit recovery. This trial moved no data to an archive.

At this density, five million issued grants would take roughly 78 GiB
per logical copy and fifty million about 780 GiB. Those estimates exclude
journals, replication, snapshots, reservations, local indexes and later
growth. The three ring files alone started near 215 MB per group. The
largest measured wave here held 128 grants. See the [capacity study](GNAP-CAPACITY.md)
for the different workload used to measure a larger population.
