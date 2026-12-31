# Lookout

Lookout lets analysts open an alert, investigate it and hand the case to a teammate. In the local demo, Alice and Bob can sign in with separate Keycloak accounts and share an investigation stored in PostgreSQL 19. An unassigned account demonstrates access refusal. The seeded alerts are synthetic.

[Architecture](ARCHITECTURE.md)

The Linux demo runs on loopback. Build it from the reviewed main revision. [lookout source, `7056c2de`](https://github.com/f1b0-gh/lookout/tree/7056c2de858e8305531f7e36fe0abe44a65da55d)

## Start the demo

Follow **[the demo guide](docs/DEMO.md)** to build, configure and launch it.
The main operator commands are:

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

## Try a handoff

1. Sign in as Alice and open an alert. Check its source and event time. Save an investigation, add a question or note, and copy the case link.
2. Open the link in Bob's own signed-in session. His contribution is recorded under his identity. An account outside the team cannot read the case.
3. For an investigation that needs SQL, configure an approved source first. A saved search restores its query and time window. Select **Run** to request a new result. [Workspace guide](web/README.md) · [Native source setup](crates/lookout-server/SOURCES.md)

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

## Development and access

Use Jujutsu (`jj`) for repository history and publication, with its Git backend
for GitHub. An existing Git checkout can be adopted with `jj git init --colocate`.

Linux, Docker, Python, Node 24, Nickel and the pinned Rust/native cryptography
build environment are required. Cargo dependencies include private `f1b0-gh/gnap`,
`lo`, `lo-commons` and `promise` repositories: cloning Lookout alone does not grant
access to those dependencies. The locked host transport also reads the LO Rustls
0.23.49 provider from Gitea. See [prerequisites and validation](docs/DEMO.md).

[Implementation notes](docs/IMPLEMENTATION.md) describe investigation objects,
query enforcement and earlier qualification campaigns. [AGENTS.md](AGENTS.md)
contains contributor constraints. The [initial Antislop review](docs/ANTISLOP.md)
records contextual scanner findings. Experiments belong in separate repositories
under ignored `local/` and are not required to build the maintained application.

Vendored executor sources include their upstream licenses, revision, hashes and
recorded patch in [vendor/lo-executor/LOOKOUT.md](vendor/lo-executor/LOOKOUT.md).
Its checked-in WASM files are upstream test fixtures, not generated demo artifacts.
Extracted SQL/generation source provenance is retained alongside those crates.

[Rust crate reference](docs/rust-crates.md)
