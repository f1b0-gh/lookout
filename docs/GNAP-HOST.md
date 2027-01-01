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
| `ready_batch` | 1–4, up to `openings` | Compatible creations already waiting on one indexed store. |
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

A single GNAP registry accepts at most [4,096 clients](https://github.com/f1b0-gh/gnap/blob/7a87326dd683ed4d8b3e3b587e141ab70404af1b/crates/lo-gnap/as/src/clients.rs#L249-L257)
and [4,096 ML-DSA-44 identities](https://github.com/f1b0-gh/gnap/blob/7a87326dd683ed4d8b3e3b587e141ab70404af1b/crates/lo-gnap/as/src/clients/identity.rs#L6).
Byte budgets can bind sooner. Local retirement does not free a GNAP
registration. Budget for rotations and check actual occupancy per store
before enrolling more users. Use [dedicated signer ledgers](#place-signers-on-dedicated-ledgers)
on a new installation if a single registry cannot accommodate them.

Back up the complete private state, including `authority.json`,
`browser-keys/` and any home identities. Never expose the signing seeds.
A lost reply requires a fresh status check. If activation is uncertain,
the host stops. Inspect the retained root, pending files, ledger and
backup before restarting. Do not delete uncertain custody files to force
a retry. Enrollment does not extend the authority's original expiry.

## Batch compatible grant creations

Build with `--features grant-index` and set `ready_batch` above one to
opt in. Start with a low opening limit and compare on the same hardware.
The default path serializes private grant exchanges and resource
admissions within a store to avoid invalidating each other's parent
revision. Other stores proceed independently. At higher widths the
[scheduler](../crates/lookout-access/src/batch.rs) immediately takes
up to that many queued creations at one store. It adds no timer.
At most two batches can prepare per store at a time, so completed
creations have an opportunity to continue during a burst.
Every grant has its own signature, nonce, session, operation ID and
result. The GNAP store validates dependencies against one parent and
commits compatible changes together. Claims, consent, continuation and
first resource admission remain separate. A single uncontended indexed
flow targets five ledger operations. Sharing the first submission
across four grants can reduce 20 calls to 17. The four-user control
used 18 calls because the queue drains as soon as it can. Stale or
incompatible work can fail. Lookout does not retry it automatically.

The indexed store limits a staged registration to 64 KiB of input.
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
   [GNAP routing function](https://github.com/f1b0-gh/gnap/blob/7a87326dd683ed4d8b3e3b587e141ab70404af1b/crates/lo-gnap/db/src/store/home.rs)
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
binary built from the locked Commons checkout. The trials used Rust
1.101.0, the [benchmark profile](../config/gnap-benchmark.toml) and a
node compiled with optimization level 2, 128 code generation units
and LTO disabled. Keep the same binary for every voter and reopen.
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
LOOKOUT_SIGNED_LOAD=1,16,128,1000 LOOKOUT_BATCH_WIDTH=4 signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=16 LOOKOUT_BATCH_WIDTH=1 signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=16 LOOKOUT_BATCH_WIDTH=4 LOOKOUT_LOAD_OPENINGS=4 signed_test signed_concurrency
LOOKOUT_SIGNED_LOAD=64 LOOKOUT_BATCH_WIDTH=4 LOOKOUT_LOAD_OPENINGS=16 LOOKOUT_LOAD_WINDOW=4 signed_test signed_concurrency
```

The [fixture](../crates/lookout-server/src/state/users/tests/scale.rs)
creates a fresh indexed six-process store per wave and uses four host
runtime workers. Each synthetic account performs OIDC with a loopback
test issuer and real signatures. Each receives an individual LO key.
Bulk enrollment prepares up to four independent controller groups at
once, bounded by the configured worker count. This setup, OIDC login
and ledger startup finish before the synchronized release.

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
