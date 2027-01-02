# Operating the GNAP browser host

Lookout holds a separate LO application signing key for each verified
OIDC issuer and subject. Browser requests cannot choose a key, enroll a
user or select a ledger. The [authorization boundary](../crates/lookout-access/ARCHITECTURE.md)
still checks current session, policy, withdrawal and expiry for each effect.

Use [browser signing keys](../crates/lookout-server/README.md#browser-signing-keys)
to initialize the roster or upgrade an old shared-key installation.
Use the [capacity measurements](GNAP-CAPACITY.md) to distinguish signed
latency, simultaneous arrivals and bulk storage.

## Set admission limits

Set the optional `capacity_file` in the private deployment configuration
to an absolute, canonical, owner-only JSON file. Restart the host after
changing capacity. Omitted fields use these defaults.

```json
{
  "sessions": 128,
  "requests": 16,
  "openings": 16,
  "workers": 2,
  "https_connections": 32,
  "http_connections": 64,
  "records": 100000,
  "ready_batch": 1,
  "buffered_index": false,
  "open_homes": 32
}
```

| Field | Accepted values | What it bounds |
| --- | --- | --- |
| `sessions` | 1–4,096 | Active local logins. One principal gets at most half rounded up, capped at eight. |
| `requests` | 1–4,096 | Concurrent application requests. Security events have separate admission. |
| `openings` | 1–`requests` | Grants opening across all signers and stores. Existing grants consume no opening. |
| `workers` | 1–64 | Tokio runtime workers with 16 MiB thread stacks. |
| `https_connections` | `requests`–8,192 | Incoming TLS connections. |
| `http_connections` | `https_connections`–8,192 | Internal HTTP connections. |
| `records` | 1–262,144 | GNAP records per store. A grant needs several records. The ledger byte cap still applies. |
| `ready_batch` | 1–4, up to `openings` | Ready compatible operations at one indexed store. |
| `opening_preparations` | Optional, 1–`openings` | New grants preparing concurrently on each store. |
| `followup_preparations` | Optional, 1–`requests` | Resource proofs and continuations returning from a wait on each store. |
| `buffered_index` | Boolean | Group local index saves when using `grant-index` and an independently durable journal. |
| `open_homes` | 1–8,192 | Signer stores held open together, excluding the control store. |

These are [validation bounds](../crates/lookout-server/src/config/capacity.rs).
A large limit reserves no CPU, memory, descriptors, database connections
or ledger space. Set all related bounds together. Keep the cap on
simultaneous OIDC exchanges in mind. It is the smaller of 16 and
`sessions`. Check the registration, byte and record capacity of every
store before increasing admission. A full roster, saturated host and
full ledger require different responses.

* Missing or locally revoked signer assignments deny protected requests
  with HTTP 403. Check the exact subject and issuer with the operator.
* A saturated request or opening limit returns HTTP 429 with `capacity`.
  Reduce concurrent arrivals before increasing limits.
* Repeated starts by the same signing key return HTTP 429 with
  `grant_rate_limited` and `Retry-After`. The process enforces five
  seconds between starts and one in progress per key. A GNAP continuation
  follows its own server-supplied wait. Changing capacity affects neither.
* An unavailable store or lost answer can leave a committed operation
  unconfirmed. Keep the original authority and receipts for reconciliation.
  Never submit an uncertain write as a fresh operation on another store.

On a multithreaded runtime, an indexed store can run up to `ready_batch`
compatible jobs on separate workers within a group. Each request still
needs its own live authorization. Single requests and dynamic registration
run inline. Increasing the preparation limits lets more callers prepare
their proofs while the group runs. It cannot create a second writer on
the same store. See the [signed measurements](GNAP-SERVICE.md).

## Manage users without stopping the host

Run the operator as the service account. It reads one JSON command from
standard input. The [local operator](../crates/lookout-server/src/state/users/admin.rs)
checks the peer UID on a private Unix socket under the locked state directory.
Use a short state path that fits the platform Unix socket limit. Keep the
terminal and output private.

```sh
server="$CARGO_TARGET_DIR/release/lookout-server"
config=/absolute/private/config.json
browser_users() {
  python3 scripts/native.py "$server" browser-users "$config"
}

printf '%s\n' '{"action":"sync"}' | browser_users
printf '%s\n' '{"action":"status","subject":"alice"}' | browser_users
```

Use the **exact OIDC subject**, which may differ from the display name.
`sync` adds new active PostgreSQL actors from the configured issuer.
It preserves existing assignments and explicit revocations. It never
automatically revokes a missing actor. PostgreSQL still checks current
actor and team membership independently.

Before each change read `result.key` from `status` and pass that exact
identifier in `expected`. The following are independent examples.

```json
{"action":"rotate","subject":"alice","expected":"<current key>"}
{"action":"revoke","subject":"alice","expected":"<current key>"}
{"action":"restore","subject":"alice","expected":"<revoked key>"}
```

Rotation and restoration require an active actor and issue a new LO key.
Revocation can run while PostgreSQL is unavailable. The owner waits for
any synchronous publication using the retired key before acknowledging
the change. An old cached grant or lease can no longer publish through
that host. An unchanged user keeps their host and live grants. A rotated
user can use an existing valid OIDC session with the replacement key.

This operation retires the **local assignment**. It does not erase
immutable key material, terminate external identity sessions, revoke
tokens at other services or undo committed effects. For a compromise,
also withdraw the authority through GNAP and block the actor and affected
sessions through the identity and policy controls.

Each [roster](../crates/lookout-server/src/state/users/roster.rs) holds
up to 65,536 retained assignments including revocations. Version one
remains readable on the original layout. An update writes immutable
pages of at most 256 entries and switches a single root after syncing
its files. The digest index limits page changes, while a sync still
reads the actor list and compares the roster. Startup verifies all
active groups.

### Provisioned and legacy clients

New [signing groups](../crates/lookout-server/src/state/users.rs) register
their LO application keys with the private authorization server at load
time. Each key gets a random 32-byte instance secret. An LO controller
signs the operational keyset and a commitment to the ordered assignments
of subject, key ID and secret. The host checks both events and reconstructs
the commitment before it accepts the group. Each request still requires a
fresh signature, the exact current authority, an active session, policy
approval and replay protection. Keep the private references with the seeds.
See [RFC 9635 §2.3](https://www.rfc-editor.org/rfc/rfc9635.html#section-2.3)
and [§3.5](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.5).

These keys spend no dynamic registration slots. The 65,536-assignment
limit includes revoked subjects. Limits on sessions, grants, records,
bytes and open stores still apply independently.

Earlier groups retain their signed history and use the dynamic registry,
which allows up to 4,096 clients and 4,096 ML-DSA-44 identities per
registry. Byte budgets can bind sooner. Upgrading alone leaves these
keys unchanged. For a gradual migration, use the normal operator rotation
with the expected current key. Confirm the new key in status and have the
user obtain a new grant. Rotation retires the old host and leaves historical
registrations intact. Never edit a stored group or copy a legacy key into
a provisioned directory.

Back up the complete private state, including `authority.json`,
`browser-keys/` and any home identities. Never expose the signing seeds.
A lost reply requires a fresh status check. If activation is uncertain,
the host stops. Inspect the retained root, pending files, ledger and
backup before restarting. Do not delete uncertain custody files to force
a retry. Enrollment does not extend the authority's original expiry.

## Batch compatible grant steps

Build with `--features grant-index` and set `ready_batch` above one to
opt in. Start with a low opening limit and compare on the same hardware.
The [scheduler](../crates/lookout-access/src/batch.rs) takes up to that
many compatible requests already waiting on one store. It adds no timer.
The default width is one. Different stores proceed independently.
The host signs before taking the store turn. A continuation waits for its
advertised time outside that turn and starts from a fresh private scope.

### Tune preparation independently

The host can prepare more requests than it submits at once. For example,
these settings let twelve new grants prepare on one store, reserve a
separate pool of four permits for follow-up work and submit at most
four compatible jobs per ledger group.

```json
{
  "requests": 16,
  "openings": 16,
  "opening_preparations": 12,
  "followup_preparations": 4,
  "ready_batch": 4
}
```

Both settings work with serial dispatch too. When omitted, a pool imposes
no additional limit at width one. With batching enabled, each omitted
pool defaults to eight permits, with new openings capped by `openings`.
This keeps the previous width-four defaults. At widths two and three,
set both pools to four or six respectively to retain the previous limits.
Global request and opening limits still apply across all stores.

The host reserves the signing key before waiting for a preparation slot.
The 30-second opening deadline includes the queue. An immediate continuation
keeps its opening preparation permit. A required protocol wait releases
that permit while retaining the global opening and key reservation.
On resumption the host acquires a follow-up permit and rechecks the
session and policy before signing. An issued grant can use the follow-up
pool while new openings are queued.

### What changed under load?

On 2 January 2027, all 192 callers in [12 signed waves](GNAP-PREPARATION.csv)
reached first authorization. Each wave of 16 independent LO keys took
21 ledger adapter calls in total. The largest group always contained four
jobs. Doubling either pool let 16 callers hold permits concurrently, up
from eight. Both comparisons showed shorter waits for the enlarged pool
and longer waits for the ledger.

| Pool varied | Opening permits | Follow-up permits | Opening wait p95 | Resource permit wait p95 | First authorization p95 | Under 1 s |
|---|---:|---:|---:|---:|---:|---:|
| Opening | 8 | 8 | 511 ms | 2 µs | 1,043 ms | 28/48 |
| Opening | 16 | 8 | 3 µs | 111 ms | 1,207 ms | 0/48 |
| Follow-up | 16 | 8 | 1 µs | 95 ms | 870 ms | 48/48 |
| Follow-up | 16 | 16 | 2 µs | 1 µs | 1,050 ms | 32/48 |

Each p95 is the median of three wave p95s. With 16 samples the nearest-rank
p95 is the slowest caller. Each comparison reversed the order for the middle
pair. Compare rows within each pair of settings. One-minute load averages
on the shared 12-CPU host ranged from 17.52 to 22.19 in the opening tests
and 13.41 to 16.87 in the follow-up tests.

With more opening permits, the p95 queue time for token issuance rose
from 101 to 324 ms. With more follow-up permits, the p95 ledger queue
time for resource authorization rose from 143 to 206 ms. None of the
waves met the 250 ms target. Keep the width-four defaults unless
[measurements on the intended host](#reproduce-the-local-concurrency-tests)
show a benefit.

The same Rust 1.101.0 release build used four host workers, 16 request
slots and 16 global openings. Each wave used a fresh buffered index,
three brokers and three durable voters over loopback QUIC. Timing covered
grant opening through first authorization for `GET /api/alerts`. It
excluded key generation, OIDC sign-in and startup. The fixture did
not run a browser or execute the alerts query.

### What the ledger combines

Each interactive grant still has five distinct steps through first use.
Creation, browser binding, consent, token issuance and resource admission
each require their own successful decision. The queue keeps legacy and
provisioned creations separate, and drains subsequent steps independently
of creations. The oldest waiting operation sets the type of the next
group. The scheduler looks ahead up to four times the width for matching
jobs. Skipped jobs retain their place ahead of new arrivals. A legacy
registration stops the search. No job can claim a different user's result.

Each caller can check its LO signature while the previous group uses the
ledger. Verification pauses before nonce consumption. The host checks the
session and policy again when the job runs. Only the signed step can
resume verification and stage its nonce. When a group finishes, the oldest
pending caller can start immediately, even if someone in the previous
group has yet to collect their result. See the [signed queue trials](GNAP-QUEUE.md)
for the measured cost of handing off a busy store.

Browser binding and consent use two separate submissions
within one private operation. Acknowledged binding lets the host check
the returned identity, rights, policy and redirect before it can request
consent. The decision must still match that exact revision. Losing either
response stops the flow.
Provisioned clients consume no registry space.

Jobs share one exact ledger parent. Each retains its signer, session,
policy checks, dependencies and result. A conflicting later write or read
can fail. A lost reply can follow a committed operation. The host never
automatically replays the group. An uncontended indexed flow targets five
calls. Four perfectly aligned grants can share five submissions in the
best case. Immediate drains and mismatched arrivals usually need more.

A session slot serializes replacement of a cached grant. Each incoming
request obtains a separate proof with a fresh nonce and its own lease.
Only constructing the request locks the client flow. An older request
that fails after replacement cannot discard the new grant. Publication
still checks the original lease and obtains a fresh fence for each effect.

For legacy keys the indexed store limits a staged creation to 64 KiB of input.
A large client registry can cause simultaneous creations to fall back
to competing individual submissions. With batching enabled, the host
reads the retained registry size once per newly opened store before
admitting signers. It allows up to 48 KiB for the registry, charging
3 KiB per distinct signing key seen since opening. This reserves 16 KiB
for other inputs. Once the estimate would exceed that budget the queue
drains one creation at a time until the store is reopened. Cancellations
and rotations do not refund the estimate.

The estimate controls scheduling only. GNAP still checks the exact
encoded size, parent, signatures and receipts. Other writers can change
the registry. This guard cannot guarantee the success of a batch.
Inspect the [staggered trials](GNAP-CAPACITY.md#what-changed-under-contention)
before tuning the queue.

## Choose local index durability

With `grant-index`, the default saves each acknowledged change to the
rebuildable local index immediately. To reduce syncs, set
`"buffered_index": true` in the capacity file. The journal must also
support deferred local saves. An interrupted host can lose unsynced local
index changes and take longer to reopen. The adapter verifies its parent
and refreshes a stale index from the journal. Both modes wait for ledger
acknowledgment, require fresh authorization and keep uncertain writes
unresolved until reconciled.

## Place signers on dedicated ledgers

Use this opt-in layout **only on a new installation** with `grant-index`.
Set `homes` in the capacity file to an absolute, canonical private directory
before `init`. The roster pins the choice of layout. Existing installations
require a separately reviewed, fenced migration of all dependent state.
Changing the flag cannot migrate a customer.

1. Provision the ordinary control ledger as in the
   [server instructions](../crates/lookout-server/README.md).
   Run `init` and keep the service stopped.
2. Run `printf '%s\n' '{"action":"plan"}' | browser_users`. The
   [GNAP routing function](https://github.com/f1b0-gh/gnap/blob/714abfa00e573e139c19c4102d02fc7f1cb418fe/crates/lo-gnap/db/src/store/home.rs)
   maps each canonical signing key ID to one of 8,192 slots. Provision
   only the distinct slots returned. Preserve the integer stream numbers
   exactly with a 64-bit capable parser. Check `open_homes`, disk and
   descriptor budgets first.
3. For each slot prepare its own trusted broker set and dedicated fresh
   stream. Under `<homes>/<four-digit-slot>/` install private
   `credentials/` and `endpoint.json` with that exact numeric `stream`,
   three distinct `brokers` socket addresses and the absolute path of
   that `credentials` directory. Use owner-only directories and files.
4. For each planned slot run the explicit creation command, substituting
   its number for 42 in `printf '%s\n' '{"action":"provision-home","slot":42}' | browser_users`.
   [Provisioning](../crates/lookout-server/src/state/users/homes.rs)
   saves `identity.pending` before contacting the voters. Success pins the
   endpoint, authority, slot, owner and protection key in `identity.json`.
   Investigate an interrupted creation on the original quorum.
5. Start `serve`. The owner reopens each assigned home and a local
   `index/rows.redb` projection. A missing or mismatched home prevents
   startup. The projection is rebuildable from that quorum. No fallback
   to the control store or to another home is allowed.

Online enrollment or rotation may return `changed:false`, a private
`ticket` and a list of `needed` destinations. Check which listed
destinations already have a trusted identity. Prepare only missing ones
as above. Submit `{"action":"activate","ticket":"<ticket>"}` to recheck
the active actors and install the assignment. A restart, later staged
operation or successful roster change invalidates an old ticket. Recheck
status before starting again. Previously opened homes stay open until
shutdown and count against the budget.

One busy signer remains on one ledger. Splitting a stream across homes
would break the atomic nonce, client and grant transition. The
[50-million-grant test](GNAP-CAPACITY.md#how-the-population-was-built-and-verified)
rotated small groups of streams. It did not open 8,192 stores in one
Lookout server.

## Reproduce the local concurrency tests

Use [the native prerequisites](../crates/lookout-server/README.md#verify-browser-signing-keys)
and a fresh owned `LOOKOUT_RUN`. Set `LO_LEDGER_NODE` to the release QUIC
binary built from the locked Commons checkout. The signed trials used
Rust 1.101.0 and the [benchmark profile](../config/gnap-benchmark.toml)
for Lookout. The earlier local comparison used a node compiled with
optimization level 2, 128 code generation units and LTO disabled. The
[single-VM comparison](GNAP-CAPACITY.md#what-changed-when-all-five-steps-could-batch)
used release builds of the node with only the QUIC feature enabled.
Keep the same binary for every voter and reopen.
Run from the repository root.

```sh
signed_test() {
  python3 scripts/native.py cargo test --release --locked \
    --config config/gnap-benchmark.toml -p lookout-access -p lookout-auth \
    -p lookout-server -p lookout-api --lib --bins --test browser \
    --features lookout-server/grant-index,lookout-server/demo-ledger \
    -- "state::users::tests::scale::$1" --ignored --exact --nocapture --test-threads=1
}

signed_test signed_signer_homes
LOOKOUT_SIGNED_LOAD=4 LOOKOUT_LOAD_ROSTER=mixed signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=16 LOOKOUT_LOAD_ROSTER=legacy signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=1 LOOKOUT_LOAD_POPULATION=4097 signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=1,16,128,1000 LOOKOUT_LOAD_VERIFY=1 LOOKOUT_LOAD_INDEX=buffered signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=1,16,128,1000 LOOKOUT_BATCH_WIDTH=4 signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=1,4,16,128 LOOKOUT_BATCH_WIDTH=4 LOOKOUT_LOAD_INDEX=buffered signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=1,4,16 LOOKOUT_BATCH_WIDTH=1 LOOKOUT_LOAD_INDEX=buffered signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=16 LOOKOUT_LOAD_WORKERS=12 LOOKOUT_LOAD_INDEX=buffered signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=16 LOOKOUT_LOAD_WORKERS=12 LOOKOUT_LOAD_LAYOUT=homes LOOKOUT_LOAD_INDEX=buffered signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=16 LOOKOUT_BATCH_WIDTH=4 LOOKOUT_LOAD_OPENINGS=4 signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=64 LOOKOUT_BATCH_WIDTH=4 LOOKOUT_LOAD_OPENINGS=16 LOOKOUT_LOAD_WINDOW=4 signed_test signed_concurrency
```

To compare preparation limits, keep the same ledger width, index policy,
admission limits and follow-up pool. For example, run the following from
the same shell with the `signed_test` function above.

```sh
for permits in 8 16; do
  LOOKOUT_SIGNED_LOAD=16 LOOKOUT_LOAD_OPENINGS=16 LOOKOUT_BATCH_WIDTH=4 \
    LOOKOUT_OPENING_PREPARATIONS="$permits" LOOKOUT_FOLLOWUP_PREPARATIONS=8 \
    LOOKOUT_LOAD_INDEX=buffered signed_test signed_concurrency
done
```

For the follow-up comparison, hold `LOOKOUT_OPENING_PREPARATIONS` at 16
and vary `LOOKOUT_FOLLOWUP_PREPARATIONS` between 8 and 16 instead.
Compare first authorization p95, completion counts and ledger calls
together. A shorter wait to prepare may move time into the store queue.
Each `SIGNED_LOAD` record identifies both pool limits. A null value means
that pool is disabled. With `grant-benchmark`, `peak_occupied` records
the largest observed number of occupied permits on a single store at
acquisition. It includes work waiting for the ledger.

The [fixture](../crates/lookout-server/src/state/users/tests/scale.rs)
defaults to one fresh indexed six-process store per wave and four host
runtime workers. Set `LOOKOUT_LOAD_WORKERS` to an integer from 1 to 64 to
vary the runtime. With `LOOKOUT_LOAD_LAYOUT=homes` the fixture provisions
a separate six-process ledger per distinct signer home and one control
ledger. It checks that the control ledger receives no grant commands.
This mode accepts up to 16 provisioned users and requires substantial
disk and process headroom. Just the initial voter reservations can occupy
about 3.4 GiB at 16 distinct homes plus the control store.
Each synthetic account performs OIDC with a loopback
test issuer and real signatures. Each receives an individual LO key.
Bulk enrollment prepares up to four independent controller groups at
once, bounded by the configured worker count. This setup, OIDC login
and ledger startup finish before the synchronized release.

With a compatible ledger executable, set `LOOKOUT_LOAD_LAYOUT=cohost`
to group up to eight signer homes in six processes per group. The fixture
keeps separate journals, keys, listener addresses and revision checks.
A process failure can affect every member. This test layout still needs
the same storage per stream. It requires the cohost manifest extension
and fails on the original node. The server does not select it automatically.

A one-user wave runs a separate 16-request cache check after the timed
opening. `CACHED_LOAD` reports its makespan and commands. To include
phase diagnostics, use `--features lookout-server/grant-benchmark` in
the test command. The `phases` field includes signing, the time spent
waiting for preparation capacity, the store queue wait and elapsed time
per shared drain. An `open_permit`, `resume_permit` or `resource_permit`
entry contains only queue time. The interaction interval includes
both claim and consent. The latter two timers also report their individual
elapsed times. Members overlap. Never sum their durations to estimate CPU
or network time.

The `verify` interval ends at the request to consume the nonce.
The `drain` record counts each group once, including a group that combines
claim and consent in two ledger calls. `total_service_us` sums those group
durations. `backlog_gap_us` measures time between successive groups on
the same store while at least one member of the next group was queued.
The first group contributes zero. `total_gap_us` sums those gaps. With
multiple stores these intervals can overlap.

The clock starts once all tasks are waiting. Every caller attempts
one opening and, on success, first authorization for `GET /api/alerts`.
The fixture checks the owner and token key. It sends no browser
traffic and performs no investigation query. The counters cover
GNAP adapter commands, excluding provisioning, internal replica traffic
and the additional authorization checks required for subsequent effects.

Each `SIGNED_LOAD` JSON record reports key installation, sign-in, calls,
opened grants, first authorizations, outcomes under one second and
categorized failures. The registry size in bytes is read after the
timed interval. The opening and final size checks are excluded from
the per-flow command count. Grant and authorization percentiles use successes
for that stage. The all-outcomes distribution includes refusals.
Read the counts even when the test exits successfully. Overload is an
observed outcome. Small unsaturated controls must complete successfully.
If the final registry observation fails, `INCOMPLETE_LOAD` preserves
the timed counts, marks the failing check and fails the test. An absent
registry measurement proves nothing about client registration.

Use `LOOKOUT_LOAD_VERIFY=1` for a pass or fail check. It requires every
request to succeed and first authorization p95 at or below 100, 250, 500
and 1,000 ms for 1, 16, 128 and 1,000 simultaneous users respectively.
It rejects staggered arrivals and sizes without a defined target.
The report includes the available CPU count and, on Linux, one-minute
load averages before and after each wave. Record the machine and other
workloads when comparing results.

The default fixture uses new provisioned groups and immediate index saves.
`LOOKOUT_LOAD_POPULATION` enrolls a larger roster for one wave and selects
evenly spaced assignments including the last. Generating thousands of real
keys can take a long time. `LOOKOUT_LOAD_ROSTER=legacy` selects a group of
up to 16 old-format keys. `mixed` creates both formats for 2–32 users.
A provisioned-only wave must leave the dynamic registry absent.

To compare with staggered arrivals, set `LOOKOUT_LOAD_WINDOW` to the
number of outstanding clients. In that mode each clock starts on
entry into the window. The report also includes total elapsed time
including the generator's queue, and the ordinal of the first failed
completion if any. This option changes the offered workload. It never
extends a deadline or resubmits a failed operation.

The [optional native CI job](../.github/workflows/checks.yml) selects
the routing test and one- and four-user controls, including a
four-user run with batching disabled. The larger trials are manual.

To exercise live changes, also prepare a disposable
PostgreSQL actor table as for [the enrollment test](../crates/lookout-server/README.md#verify-browser-signing-keys).
Choose a free loopback port and export it as
`LOOKOUT_ROSTER_TEST_ISSUER_PORT`. Insert active `alice` and inactive
`bob` with issuer `http://127.0.0.1:<port>`. Set
`LOOKOUT_ROSTER_TEST_DATABASE_URL` to this private fixture and run
`signed_test live_roster_from_postgres`. The test reads the actor table
and owns its temporary signing state, broker sets and voter disks.
