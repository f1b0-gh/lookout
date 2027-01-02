# Signed GNAP concurrency on one VM

The final [indexed scheduler](../crates/lookout-access/src/batch.rs)
used **21 ledger commands for 16 concurrent users** and **161 for 128**.
The creation-only version used 69 and 545. The following table compares
the observed delays to the actual goals. Each value is the median of
the corresponding percentile from three SSD waves using the final
scheduler. The 1,000-user runs failed their final registry check.

| Simultaneous users | Final first authorization p50 | Final p95 | Target p95 |
| ---: | ---: | ---: | ---: |
| 1 | 116.1 ms | 116.1 ms | 100 ms |
| 16 | 262.1 ms | 487.7 ms | 250 ms |
| 128 | 2,174.5 ms | 4,475.3 ms | 500 ms |
| 1,000 | Incomplete | Incomplete | 1,000 ms |

**The latency targets remain unmet.** The one-user p95 in each sweep
is a single observation. The [queue comparison](#how-did-separate-preparation-capacity-change-the-result)
explains where the command savings came from. Read the
[overload results](#what-happened-at-the-opening-deadline) before
raising concurrency limits. A [separate storage trial](GNAP-STORAGE.md)
compares disk placement, voter persistence and wider groups.
Both studies used the scheduler before the hybrid TLS migration.
The measured timings do not establish latency for the current TLS stack.

## What does one call cover?

In the [indexed host](GNAP-HOST.md#batch-compatible-grant-steps), one
uncontended interactive grant still uses five ledger commands through the
first resource decision. Each can include multiple network messages,
replica writes and a local index update.

| Decision | What has to succeed before the caller can proceed |
| --- | --- |
| Create | Verify the signed proof and commit its nonce and grant, including registration when required. |
| Claim | Bind the browser interaction to that pending grant. |
| Consent | Check the binding, rights and current policy and commit the decision against the acknowledged child. |
| Issue | Consume the continuation nonce and issue the token. |
| First use | Verify the signed resource request and consume its own nonce. |

Each compatible group uses one conditional submission per decision.
A member keeps its own identity, checks, result and lease. A later
operation cannot consume provisional results. A conflict or missing
acknowledgement never authorizes a retry. The two interaction decisions
use separate commits. A continuation follows the advertised wait even
when others are ready. The [five-second limit per signing key](GNAP-CAPACITY.md#how-often-can-a-browser-start-a-grant)
still applies to new starts.

## What ran?

The comparison used a temporary Azure Standard D16as v5 VM in France
Central with 16 logical CPUs, Ubuntu 24.04 and a Standard SSD OS disk.
The application, loopback OIDC issuer, three brokers and three voters
ran together. The driver created a fresh store and fresh LO keys for
each wave. This setup differs from the [three-zone storage trial](GNAP-CAPACITY.md#how-long-did-a-signed-grant-take).
No 50-million-record population was present here.

The [fixture](../crates/lookout-server/src/state/users/tests/scale.rs)
releases all callers at the same time. It checks each successful lease
against its expected subject and key. Grant time ends when the application
has the token. First authorization includes that time and the first
signed request for `GET /api/alerts`. Neither includes enrollment,
OIDC, voter startup, human interaction, browser transport, SQL or a
subsequent protected response write. Each such write has its own live
authorization boundary.

The [per-wave data](GNAP-STEPS.csv) records microseconds for latency,
milliseconds for setup and elapsed time, and counts of ledger commands,
successful grants, successful authorizations and outcomes under one
second. The fixture takes nearest-rank percentiles among successes at
each stage. All-outcome latency includes failures. Empty target fields
mean the wave has no defined target. A target requires **all** users to
succeed as well as meeting the p95 bound.

## How to reproduce the comparison

Follow the [signed test instructions](GNAP-HOST.md#reproduce-the-local-concurrency-tests)
with Rust 1.101.0, the [release profile](../config/gnap-benchmark.toml),
`LOOKOUT_LOAD_INDEX=buffered`, provisioned users and one ledger. Use four
runtime workers, a width of four and at least one opening per caller
except in the named controls. Production defaults keep immediate local
index saves and a width of one. No client window, synthetic wait or
automatic retry was used.

* `before` is Lookout [a2b54aff](https://github.com/f1b0-gh/lookout/commit/a2b54aff)
  with the published GNAP dependency `d2a3ba19`. It batches creation.
* `after` adds batching across the other decisions but uses a single
  preparation pool. `timing` adds phase recording to that version.
* `fair` separates capacity for openings and resource requests. Each
  store admits up to twice the batch width into each preparation pool.
  A caller that has to wait for a continuation releases its permit and
  uses the resource pool when it resumes. Both pools share one ordered
  submission queue.
* `gather` keeps both preparation pools and lets each leader select
  compatible followers within a bounded part of the queue. The original
  `fair` and `gather` trials used private test builds at `68cd4ac` and
  `7de0849`, respectively, with GNAP `2c3fa160`. The current checkout
  carries their scheduler forward on the hybrid TLS dependencies.
  Use the current lockfile for functional tests.
* `stock` is the release QUIC node at Commons `74590b667edb`. Both home
  layouts use the same experimental `cohost` node at `af889fc90acc`.
  It keeps per-stream storage, credentials, listeners and consensus.
  The manifest extension requires that separate build.

For all shared-ledger controls, use `LOOKOUT_SIGNED_LOAD` with the listed
user counts, `LOOKOUT_BATCH_WIDTH` for the width and `LOOKOUT_LOAD_WORKERS`
for runtime workers. The width-one control disables grouped dispatch.
The layout controls use `LOOKOUT_LOAD_LAYOUT=homes` or `cohost`. Counts
of serving processes omit the six idle control processes. Each result
is an observation on this fixture. A VM restart can change underlying
hardware and storage performance.

## Which change reduced the command count?

The first comparison ran three paired sweeps in alternating order
(`b1/a1`, `a2/b2`, `b3/a3`). It used one shared ledger. These are medians
of the individual waves' percentiles in milliseconds. One user contributes
one observation per wave. Durations are measured from release, so each
first authorization already includes the grant.

| Users | Commands, creation only → five steps | Grant p50 / p95, five steps | First auth p50 / p95, creation only | First auth p50 / p95, five steps |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 5 → 5 | 93.0 / 93.0 | 108.4 / 108.4 | 106.9 / 106.9 |
| 4 | 18 → 7 | 112.9 / 122.9 | 327.6 / 362.2 | 130.7 / 139.1 |
| 16 | 69 → 21 | 207.5 / 398.8 | 793.1 / 1,474.8 | 444.0 / 483.6 |
| 128 | 545 → 161 | 1,931.8 / 3,940.2 | 5,259.3 / 10,614.0 | 4,437.2 / 4,815.7 |

All requests in those waves succeeded. With 16 users, the 21 commands
in the instrumented run were five creations and four submissions for
each of the four remaining stages. One group had one creation, another
had three and the remaining three had four each. Waiting to fill a batch would
delay an isolated caller.

At 128 users the first revision improved p95 but made the fastest
callers wait. **Zero of 384** reached first authorization within a second,
down from 24 of 384 in the baseline. A grant released its preparation
permit after issuance and needed to acquire another permit for the
resource proof. New openings already filled the queue. This observation
led to separate preparation capacity.

## Which controls helped?

* With width one, 16 openings took 80 commands and first authorization
  reached 1,511.5 ms at p95. Raising the host worker count to 12 with
  width four gave 493.3 and 489.7 ms at 16 users and 4,508.0 and
  4,457.0 ms at 128. The worker count did not change command counts.
* In the [cached-grant checks](GNAP-STEPS-CACHED.csv), 16 concurrent
  requests used the same token. Each required its own signed resource
  proof. The first three batched runs took 94.7–106.2 ms for the whole
  group with five commands. Width one used 16 commands in 300.3 ms.
  This measures the whole group including evidence checks. It excludes
  any later response writes.

### What did sharing processes save?

A separate fixture ran each home with its own voter files and one user.
Both modes used 12 host workers, the same node executable and two waves
per cell with the order reversed. All completed and each home received
five commands. The idle control ledger received none.

| Signer homes | Separate processes | Shared processes | Separate p95, ms | Shared p95, ms |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 24 | 6 | 274.5, 270.5 | 280.4, 276.5 |
| 16 | 96 | 12 | 883.4, 883.6 | 879.6, 895.5 |

Sharing up to eight homes saved processes. It did not lower p95
consistently. All homes still wrote to one physical disk. The single
shared ledger could combine work across users and needed fewer commands.
A process failure now affects one slot in every colocated home. Keep
different slots on separate failure domains in any deployment evaluation.

### How much did persistence cost?

The two extra paired runs (`ramb1/rama1`, `rama2/ramb2`) put the voter
fixture directories in a temporary 2 GiB RAM filesystem. The host index
remained on disk. Both arms retained the signed proof path, consensus
protocol, network stack and per-stream layout. Median first authorization
p95 in milliseconds changed as follows.

| Users | Creation only, SSD | Creation only, RAM | Five steps, SSD | Five steps, RAM |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 108.4 | 67.7 | 106.9 | 64.3 |
| 16 | 1,474.8 | 406.4 | 483.6 | 292.7 |
| 128 | 10,614.0 | 4,654.6 | 4,815.7 | 2,708.8 |

A RAM filesystem loses voter state across power failure. This control
estimates sensitivity to storage placement. The SSD and RAM runs were
sequential and provide no direct measurement of individual sync costs.
The remaining delay includes proof processing, contention and consensus.
Both batched 16-user RAM runs exceeded the 250 ms target.

## Where did the elapsed time go?

The [phase observations](GNAP-STEPS-PHASES.csv) came from separate
instrumented runs. Each service duration covers the entire group that
included the caller. A width column counts members, so 16 members at
width four mean four groups. Queue time starts after preparation when
a job joins the store. A claim and its consent are parts of a single
interaction interval. Their durations overlap with the interaction timer.
Do not sum percentiles, member times or nested timers.

| Stage | One user on SSD, ms | One user on RAM, ms | 16 users on SSD, median service, ms | 16 users on SSD, median store wait, ms |
| --- | ---: | ---: | ---: | ---: |
| Sign one request | 0.94 | 0.93 | 0.97 | — |
| Create | 20.82 | 14.41 | 21.92 | 19.35 |
| Interaction | 25.18 | 9.94 | 32.17 | 34.38 |
| ↳ Claim | 10.15 | 3.10 | 13.95 | — |
| ↳ Consent | 15.01 | 6.83 | 18.21 | — |
| Issue | 21.35 | 13.46 | 28.72 | 35.41 |
| Resource proof | 15.14 | 4.15 | 19.68 | 22.39 |

Signing reports the median of three signatures per caller. The one-user
SSD wave reached a usable token in 88.58 ms and first authorization
in 105.19 ms. These are single samples. The creation step alone took
20.82 ms. The two measurements answer different questions.

## How did separate preparation capacity change the result?

After deallocation and restart of the same VM we repeated the initial
scheduler. We also measured two changes designed to reduce the wait
between grant issuance and first use.

1. `fair` allows resource proofs and continuations returning from a wait
   to prepare even while every opening permit in the preparation pool is
   occupied. In the 128-user `queues` sample, the wait for opening
   preparation had a median of **2,219 ms** and a p95 of **4,973 ms**.
   The wait for a resource permit was below one microsecond at p95.
   Joining the store queue after signing still took 46 ms at the median
   for resource proofs.
2. With the two pools running, requests for different stages arrived
   interleaved. At 128 users, only 40 of 128 creations and 44 of 128
   resource checks were in full groups of four in the `queues` sample.
   The `gather` trial lets the oldest job select compatible followers
   already in the queue. It looks ahead at most four times the width,
   keeps skipped jobs in order and never crosses a legacy registration.
   It adds no time to collect more requests.

All three versions keep single-request checking, authorization and
commit rules. The starting permit bounds work before signing. It does
not extend the 30-second opening deadline. The raw `queues` records in
the [phase file](GNAP-STEPS-PHASES.csv) cover the separate pools before
the change in group selection. Their permit timers measure only the
wait to prepare. The first experiment's `instrument` and `ramtiming`
records do not include those timers.

### What changed after the VM restarted?

The following rows use three sweeps each after restart. `repeat1–3`
used the original preparation pool, `f1–3` used separate pools with
consecutive groups, and `g1–3` also selected compatible jobs. The table
uses medians of command counts and per-wave percentiles. Under one
second counts every successful caller across the three waves. All
callers in these rows completed.

| Users | Preparation and selection | Commands | Under 1 s | First auth p50 / p95, ms |
| ---: | --- | ---: | ---: | ---: |
| 16 | Shared pool | 21 | 48/48 | 461.7 / 503.9 |
| 16 | Separate pools | 25 | 48/48 | 375.0 / 610.3 |
| 16 | Separate pools, compatible jobs | 21 | 48/48 | 262.1 / 487.7 |
| 128 | Shared pool | 161 | 0/384 | 4,269.4 / 4,664.2 |
| 128 | Separate pools | 215 | 67/384 | 2,823.4 / 5,512.4 |
| 128 | Separate pools, compatible jobs | 161 | 76/384 | 2,174.5 / 4,475.3 |

The extra `again` control measured 209 commands and 5,252.6 ms at p95
for 128 callers with separate pools and consecutive groups. The final
scheduler returned to 161 commands in all three trials. At 128 callers
its grant p95 rose from 3,760.7 to 4,283.4 ms relative to the single
preparation pool. Resource proofs could use the ledger earlier, so first
authorization improved while some grants finished later.

The one-user result with the final scheduler was 103.4 ms for a usable
token and 116.1 ms through first authorization. Four users required seven
calls at the median and completed in 143.1 ms at p95. The final
cached-grant checks completed 16 fresh proofs in 90.8–100.7 ms per wave
with five calls each.

Two additional 16-user placement checks after restart used different
numbers of signer homes. `newhomes` placed two signers on the same home,
giving 15 homes and 77 commands. `newcohost` used 16 homes and 80 commands.
They are recorded separately from the matched process counts above.

### What about 512 simultaneous users?

All 512 reached first authorization in each of the three diagnostic
waves. Each row is a single run. The opening limit was raised to 512.

| Wave | Preparation and selection | Commands | Under 1 s | First auth p50 / p95, s |
| --- | --- | ---: | ---: | ---: |
| `mid1` | Shared pool | 641 | 0 | 21.18 / 22.94 |
| `mid2` | Separate pools | 883 | 16 | 12.34 / 26.74 |
| `mid3` | Separate pools, compatible jobs | 641 | 24 | 10.09 / 20.72 |

The theoretical minimum with width four is 640 commands for this
workload. Further gains at this size depend on the cost of each decision,
the amount of independent work that can run concurrently and the
qualified batch size. Raising the opening limit again cannot reduce
the number of decisions per grant.

## What happened at the opening deadline?

The shared-store overload test allowed 1,000 concurrent openings. Each
caller had a 30-second opening deadline. A lost acknowledgement or
timeout can follow a committed operation. The fixture never resubmits
one. It also checks for a registry checkpoint after every wave. If that
observation fails, the sweep fails even when callers have received
authorizations. Missing registry data cannot establish that a checkpoint
was absent.

### Which 1,000-user runs passed the registry check?

Only verified waves enter the [main CSV](GNAP-STEPS.csv). In this table,
`authorized` counts callers with a verified subject and signing key.
Latency includes only successes in the first auth column. The final
column includes every outcome.

| Run | Scheduler | Authorized | Under 1 s | Commands | First auth p95, s | All outcomes p95, s |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `b2` | Creation only | 346 | 5 | 1,479 | 28.89 | 30.26 |
| `f4` | Separate pools | 560 | 16 | 947 | 28.62 | 30.30 |

The baseline ran before VM deallocation. Each trial used fresh keys,
a fresh ledger and the same CPU model. Hardware and storage performance
can vary between runs. No wave of 1,000 users satisfied the target.

### What failed?

The first all-step scheduler (`a2`) ended with `Unavailable` and no
timed summary for 1,000 users. Its earlier, smaller waves had passed
the registry check. The later fixture retains timed counts when the
final registry observation fails. The table distinguishes those
incomplete measurements from completed checks. Authentication errors
include the private replay path. The available error code cannot
identify the underlying failure.

| Run | Registry check | Observed authorizations | Timeout | Authentication error | Unavailable |
| --- | --- | ---: | ---: | ---: | ---: |
| `b2` | Passed | 346 | 654 | 0 | 0 |
| `f2` | Failed | 584 | 285 | 128 | 3 |
| `f4` | Passed | 560 | 430 | 0 | 10 |
| `g2` | Failed | 672 | 233 | 93 | 2 |
| `g4` | Failed | 672 | 219 | 102 | 7 |

Both final runs observed 672 successful first authorizations, including
16 under one second. The p95s among those successful callers were 28.60
and 28.71 seconds. Both subsequent registry reads returned `Unavailable`.
Those counts describe what callers saw before the check. They establish
neither a verified throughput rate nor a fixed limit of 672 grants.
A useful diagnostic is to record the first replay-store failure and
ledger session retirement relative to the deadline, then repeat at
lower concurrency. Do not retry an uncertain grant to obtain a sample.

### What if only 16 openings are allowed?

With `LOOKOUT_LOAD_OPENINGS=16`, the `limited` and `limited2` waves each
refused 984 of 1,000 simultaneous callers with `OpeningCapacity`.
All 16 admitted users succeeded within 640 ms using separate pools
and within 534 ms using compatible followers. In the latter wave the
all-outcomes p95 was only 24.2 ms because refusals predominated.
This is why capacity decisions need both the success count and the
latency of admitted users. These checks exercised the opening limit in
the signed fixture. They did not run the HTTP listener.

Keep [admission limits](GNAP-HOST.md#set-admission-limits) small enough
for the available resources. Measure both latency and refusals under
the intended workload. A failed registry observation requires a fresh
authoritative check before drawing conclusions about stored state.
