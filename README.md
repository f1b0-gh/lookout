# Lookout

Lookout lets analysts open an alert, investigate it and hand the case to a teammate. In the local demo, Alice and Bob can sign in with separate Keycloak accounts and share an investigation stored in PostgreSQL 19. An unassigned account demonstrates access refusal. The seeded alerts are synthetic.

The Linux demo runs on loopback with two browser profiles. To share case links
across machines, use the [private-network deployment](docs/PRIVATE-NETWORK.md).
See [how Lookout checks a handoff](ARCHITECTURE.md#follow-a-handoff).

Build from the [reviewed source](https://github.com/f1b0-gh/lookout/tree/5a018f586b68c4bd3fbdecf6f475f8f8bf8e4450) for the hybrid TLS instructions.
Record the checkout with `git rev-parse HEAD` before building. The server requires
[GitHub and Gitea access](#development-and-access) and a configured ledger.

## Start the demo

Follow **[the demo guide](docs/DEMO.md)** to build, configure and launch it.
Once initialized, run the server in the foreground. Use a second terminal for status and shutdown.

```sh
python3 scripts/demo.py init --help
python3 scripts/demo.py serve --run "$LOOKOUT_RUN"
python3 scripts/demo.py status --run "$LOOKOUT_RUN"
python3 scripts/demo.py credentials --run "$LOOKOUT_RUN"
python3 scripts/demo.py stop --run "$LOOKOUT_RUN"
```

Ports and accounts come from [Nickel settings](config/demo.example.ncl). Credentials,
CA keys, database volumes, state and build output stay in an owned private
`/tmp/lookout/<run>/` directory. Nothing generated for a deployment belongs in Git.
The tools refuse to adopt unrelated services or overwrite an initialized instance.

The default setup supports authenticated investigations and saved searches.
**Native SQL, `wc_match`, text-to-SQL and hunts require their explicit source/provider
configuration.** Missing integrations remain unavailable; demo setup never invents
approvals or silently substitutes query results. The source contract, policy checks
and original authority journals remain in force when those services are connected.

For a headless MSSP demonstration, follow a 15-minute alert count from two customer
databases into the triage queue, then trace a signed IP search through the
rendezvous relay. [Run and present the MSSP federation demo](demo/mssp-federation/README.md)

## Hand an investigation to Bob

Use the default accounts in separate browser profiles. Use synthetic data
because team members can read the entire saved SQL, including literals.

1. Sign in as Alice and open an alert. Enter `SELECT id FROM logs LIMIT 5`
   and choose **Save investigation**. Copy the **Share investigation** link.
2. Open **Saved searches**, name the search `Review alert`, select **This team**
   and choose **Save current SQL**. In the **Investigation notebook**, add
   a question for Bob and save it.
3. Open the link as Bob. Load **Review alert** under **Saved searches**.
   Loading a search preserves Bob’s UTC window and sends no event query.
   **Run query** requests a new result under Bob’s permissions. The default
   demo reports that no source is available. The case stays open.
4. Choose **Mark waiting** to record that more information is needed.
   **Close case** and **Reopen case** also update the activity history.
   For an older demo, [upgrade its policy](docs/DEMO.md#enable-case-status-changes-in-an-older-demo).

With an [approved source](crates/lookout-server/SOURCES.md), Lookout retains
the result in the case. It returns up to 200 rows and warns if more matched.
Choose rows and **Save evidence and note** to share an observation.
See the [workspace guide](web/README.md) for recovery and access checks.

## Configuration tools

| Task | Tool / documentation |
| --- | --- |
| Trace a Detectr finding to its Sysmon Event 10 record and access rights | [Source-backed alert details](crates/lookout-store/README.md#source-observations-for-sysmon-processaccess) |
| Create accounts, storage, CA and application state | [Demo lifecycle](docs/DEMO.md) |
| Generate a CA, issue a server certificate, export public trust | [TLS tools](crates/lookout-server/TLS.md) |
| Configure the Rust server with private Nickel inputs | [Application host](crates/lookout-server/README.md) |
| Sign in with a debug password or explicitly enroll FIDO2 keys | [Keycloak tooling](crates/lookout-server/KEYCLOAK.md) |
| Connect PostgreSQL extensions and original approved source policies | [Native sources](crates/lookout-server/SOURCES.md) |
| Select an isolated text-to-SQL provider | [Generation service](crates/lookout-generation/README.md) |
| Configure GNAP security-event invalidation | [Security events](config/security-events.md) |
| Configure case indicator hunts | [Hunts](crates/lookout-server/HUNTS.md) |

Each debug analyst signs in with their own generated Keycloak password. An operator
can explicitly enable hardware authentication after enrolling and verifying the keys.
Restarting keeps investigations and authority state; it never renews expired trust
or approvals. A disposable reset creates a new instance rather than rolling back
retained authority journals.

## GNAP latency and capacity

In the [three-zone Azure test](docs/GNAP-CAPACITY.md#how-long-did-a-signed-grant-take),
a signed grant through first authorization took **69.74 ms at the median**
and **91.56 ms at p95** across 32 runs with 50 million pending grants.
Each flow used five ledger calls. Timings exclude browser transport,
human interaction, startup and key generation.

In the [single-VM concurrency test](docs/GNAP-STEPS.md), 16 concurrent
users needed 21 ledger commands with batching across all five steps,
down from 69 with creation batching alone. First authorization took
262 ms at the median and 488 ms at p95 in the final sweeps. At 128
users all completed, with a p95 of 4.48 seconds. Both missed their
latency targets. Batching is opt-in. Review the [overload results](docs/GNAP-STEPS.md#what-happened-at-the-opening-deadline)
before changing the [admission limits](docs/GNAP-HOST.md#set-admission-limits).
A separate [storage experiment](docs/GNAP-STORAGE.md) measured how larger
batches affect write volume. The supported maximum remains four.
Operators can [tune grant preparation independently](docs/GNAP-HOST.md#tune-preparation-independently)
of ledger batch size. See the [GNAP performance roadmap](docs/ROADMAP.md#3-improve-throughput-and-tail-latency)
for further experiments.

New [provisioned clients](docs/GNAP-HOST.md#provisioned-and-legacy-clients)
consume no dynamic registry slots. A separate probe enrolled 4,097 real
LO keys and used the last key for a five-call grant and first authorization.
Existing groups keep their original keys and registry until rotation.

The host [provisions a separate LO application key](crates/lookout-server/README.md#browser-signing-keys)
for each analyst. Alice and Bob can start grants independently. All of
Alice’s sessions share her [five-second limit](docs/GNAP-CAPACITY.md#how-often-can-a-browser-start-a-grant).
Reusing a grant consumes no start slot. Operators can
[enroll, rotate or revoke one analyst’s key](docs/GNAP-HOST.md#manage-users-without-stopping-the-host)
while Lookout serves other users. Review [admission limits](docs/GNAP-HOST.md#set-admission-limits)
and [storage and recovery limits](docs/GNAP-CAPACITY.md#what-limits-capacity)
before sizing a deployment.

## Development and access

Use Jujutsu (`jj`) for repository history and publication, with its Git backend
for GitHub. An existing Git checkout can be adopted with `jj git init --colocate`.

The [build prerequisites](docs/DEMO.md#prerequisites) include Linux x86-64,
Docker, Python 3.11+, Node 24, Nickel, Nix and the pinned Rust environment.
[Cargo.lock](Cargo.lock) pins the [GNAP database](https://github.com/f1b0-gh/gnap/tree/b7c8655264a8a3577221789dfd35b2b54e5ae7d7/crates/lo-gnap/db)
and four supporting libraries to the same private Git revision. Keep all
five patches together so the host and server share the same Rust types.
The [queue trials](docs/GNAP-QUEUE.md) describe how independent requests
share a conditional ledger submission.
The [native launcher](scripts/native.py) needs GitHub read access to
`f1b0-gh/gnap` and `f1b0-gh/lo-commons` to fetch the corresponding tools.
It compares the registry URL, version and archive checksum of the host and
ledger packages with the [workspace metadata](Cargo.toml). Update that
metadata and the lockfile together.

The [web build](web/README.md) uses published npm packages independently.

The [CI workflow](.github/workflows/checks.yml) runs web checks on pushes and
pull requests. For native checks, configure `LOOKOUT_DEPENDENCIES_READ` with
read-only access to the two GitHub repositories and `CARGO_REGISTRIES_GITEA_TOKEN`
with the registry's read-only Bearer credential as Actions secrets. Run the
workflow manually on the default branch. Set the repository variable
`LOOKOUT_NATIVE_CI=true` to run native checks on every push to that branch.
Only the dependency fetch step receives the credentials.

[Implementation notes](docs/IMPLEMENTATION.md) describe investigation objects,
query enforcement and earlier qualification campaigns. [AGENTS.md](AGENTS.md)
contains contributor constraints. The [initial Antislop review](docs/ANTISLOP.md)
records contextual scanner findings. Experiments belong in separate repositories
under ignored `local/` and are not required to build the maintained application.

## License

Lookout-owned code is licensed under [Apache-2.0](LICENSE).
Third-party code and fixtures retain their own licenses and notices.
Vendored executor sources include their upstream licenses, revision, hashes and
recorded patch in [vendor/lo-executor/LOOKOUT.md](vendor/lo-executor/LOOKOUT.md).
Its checked-in WASM files are upstream test fixtures, not generated demo artifacts.
Extracted SQL/generation source provenance is retained alongside those crates.

[Rust crate reference](docs/rust-crates.md)
