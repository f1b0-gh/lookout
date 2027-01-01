# Application host

`lookout-server` serves the built Astrok/SolidJS application and existing Rust
investigation API from one HTTPS origin. It composes the maintained OIDC verifier,
native GNAP server and resource policy, and PostgreSQL case storage. It does not
use the independent local-account probe service for authentication.

Optional `security_events_file` configures public SET-role trust from the same GNAP AS;
see [security events](../../config/security-events.md) for invalidation and coverage limits.

The Linux host defaults to loopback. The [private-network profile](../../docs/PRIVATE-NETWORK.md)
serves remote analysts on a named HTTPS origin. Optional `source_file` and
`generation_file` references configure the original native source/policy owners
and isolated text-to-SQL provider. See [source configuration](SOURCES.md) and the
Nickel templates. Omitted services remain unavailable. Identity rotation and
live configuration reload remain separate work.

## Enrolled site alert reads

A private `site_alerts_file` limits the investigation API to `GET /api/alerts`. The browser must have a current OIDC session. The client workload forwards the original bound GNAP token with its RFC 9421 ES384 signature for the public resource URI. The independent resource server signs each online introspection with its own key and pins the authority TLS CA.

A profile with `reviewed_binding_id` selects tenant review. It requires the canonical AS `https://gnap.gnappy.org`, separate enrolled native LO AppKeys for client and resource server, and an AS that implements the reviewed-subject introspection response. The RS compares the verified browser `(issuer, subject)` with the original subject of the grant and checks the registered RS alias, application, binding, tenant, site, audience, resource, action, holder key and operation digest. This route reads the source profile's exact publications under the active tenant registry and requires no local actor, team membership or Keycloak application group. It introspects once to admit the scoped read. The trusted database socket checks the original decision and browser session locally at each write. Before each response chunk the owner introspects again, including retries after backpressure. A withdrawal during SQL staging prevents publication. Other investigation routes remain closed.

Omitting `reviewed_binding_id` selects account-based introspection. That profile requires native `alerts.read`, an active Lookout actor and team membership, and an AS operation bound to the locally resolved actor UUID. The GNAP SDK used by this source is pinned in the workspace Cargo manifest.

Register the GNAP access description with type `lookout-site-alerts`, action `read`, the exact resource URI as its sole location and the scoped resource ID as its identifier. The private resource profile has these fields. Replace the illustrative values with the reviewed registration, custody paths, validity windows and source digest before activation.

```json
{
  "applicant_issuer": "https://login.gnappy.org/realms/A",
  "authority_origin": "https://gnap-0.gnappy.org",
  "authority_ca_file": "/run/private/home/central-gnap-ca.pem",
  "resource_server": "registered-rs-alias",
  "resource_id": "lookout:tenant:A:site:site-a1:alerts",
  "audience": "registered-resource-audience",
  "resource_uri": "https://home.gnappy.org/lookout/api/alerts",
  "source_profile": "/run/private/home/site-a1-publications.json",
  "source_sha256": "sha256-of-exact-data-owner-file",
  "presenter": {"file": "/run/private/home/rs-p384.pkcs8", "not_before": 0, "not_after": 1},
  "holder": {"file": "/run/private/home/holder-public.sec1", "not_before": 0, "not_after": 1}
}
```

For a site whose AS requires LO application keys, set both presenter and holder to the AppKey form. Both profiles trust only the supplied CA roots for introspection over TLS 1.3.

```json
{
  "presenter": {
    "trust": {"path": "/run/private/rs-trust.json", "sha256": "<approved SHA-256>"},
    "scalar_file": "/run/private/rs-p384-scalar"
  },
  "holder": {
    "trust": {"path": "/run/private/holder-trust.json", "sha256": "<approved SHA-256>"}
  }
}
```

Each trust file pins its binding, keyset and independently observed checkpoint. Version 1 supplies an ordered list of KEL events. Version 2 supplies a pinned `operational_packet`.

For a long-running ES384 holder or presenter, select version 3 and add `checkpoint_file` to the version 2 profile. Set it to the canonical absolute path of a private file owned by the process user. The deployment observer must reopen the enrolled KEL head, then atomically replace this file with its `aid`, `sequence`, `digest`, `observed_at` and `valid_until`. Each observation covers at most 300 seconds. Both signing and verification require a current observation of the enrolled head. When the observer recovers, both resume on the same process. A change to the head requires a newly verified packet and profile.

Register the holder and resource server separately under their approved LO parents. Give each a distinct P-384 signing key with application purpose and domain `hsig-lo-http-v1:<GNAP authority host>`. Keep the resource server’s raw 48-byte big-endian scalar in its private file. The holder retains its own signing key. Lookout checks both trust chains at startup, rejects mixed proof profiles, verifies each incoming signed request with the pinned holder and replay store, and signs introspection with the resource server’s bound key. The authority must admit both real registrations and confirm the exact current operation for the session’s actor and site. Supply renewed evidence through the protected deployment configuration before expiry.

The source profile contains `tenant`, `site`, and a `publications` array of exact `publication_id`, `receipt_sha256` and `source_event_id` SHA-256 values admitted by the data owner for that site. The operator pins the file against the original acquisition and projection receipts. An empty array releases zero alerts. The SQL projection returns identifying and event metadata from matching findings. It omits unscoped cases, advice, context and source payload. Actor, membership and tenant registry rows stay locked through response delivery. Each new read performs live introspection. The current reply remains bounded to its original AS observation and authenticates the holder at every write.

## Ledger placement

Set `LOOKOUT_LEDGER_CONFIG` to an absolute path to a private JSON file
before initialization and serving. Start the matching authenticated VSR
groups first. Each has three brokers and three durable voters. The
[route table](src/placement.rs) takes one to 32 entries and at most
64 KiB. For example, an application using `/srv/private/state` as its
state directory could use this single entry.

```json
[{
  "root": "/srv/private/state/gnap",
  "endpoint": {
    "stream": 13,
    "brokers": ["10.1.0.4:6100", "10.2.0.4:6100", "10.3.0.4:6100"],
    "credentials": "/srv/private/application-client"
  }
}]
```

Replace the example addresses, stream and client credential directory
with the deployment pins. Match the absolute root exactly. A configured
native source requires additional entries for `control.store.root` and
`business.store.root`. Use disjoint custody directories, distinct streams
and separate credentials. The business example uses `<root>/store` and
the demo control bootstrap uses `<root>/gnap`. Initialization requires a
fresh stream. A serving process never provisions a missing stream.
The first accepted table is fixed until process exit.

For a large local grant stream, build the server with
`--features grant-index`. At serve time the local authority opens a
private encrypted projection in `<state>/gnap/index`. Give the service
exclusive access on trusted storage. Plan for a full read of the stream
at first start or after a divergent head. A matching index reopens after
a fresh header check. The projection supplies preparation reads only.
Every commit and independent authorization still contacts the voters.
An inaccessible or corrupt index fails startup. Stop the service and
investigate before replacing a damaged projection. Never delete the
authority material or the voter files as part of rebuilding an index.

See [GNAP capacity measurements](../../docs/GNAP-CAPACITY.md) for the
cost of reopening streams and the limits of the test.

## Configuration and lifecycle

Use a canonical absolute configuration path, owned by the current Unix user with
mode 0600. Referenced policy, certificate, private-key and authority files have the
same requirement. Keep the state directory private (0700). Files are limited to
256 KiB; symlinks and unknown configuration fields are rejected.

The operator-owned Nickel document is authoritative. Copy
[`config/deployment.example.ncl`](../../config/deployment.example.ncl) to a private
file, replace its paths and export it once before startup:

```sh
chmod 600 /absolute/private/deployment.ncl
python3 scripts/config.py /absolute/private/deployment.ncl /absolute/private/config.json
```

Nickel 1.18 or newer must be available as `nickel`, or supplied with
`--nickel /absolute/path/to/nickel`. The exporter applies the maintained
[`deployment-contract.ncl`](../../config/deployment-contract.ncl), rejects unknown
fields and writes a new 0600 JSON file in an existing private owned directory.
It refuses existing destinations, symlink paths and public input files. Evaluation
is bounded to 10 seconds (configurable up to 30), 5 CPU seconds, 512 MiB address
space and 256 KiB output. Diagnostics omit evaluator output because it can contain
credentials. Nickel is trusted operator code, not an untrusted-code sandbox.
The server consumes the exported typed JSON; Nickel is never evaluated per query.

Use exactly one of `database` (an inline connection string for compatibility) or
`database_file` (a canonical absolute path to a private UTF-8 connection string).
The latter remains a reference in the exported JSON. Rust reads it during
configuration loading, permits a trailing line ending, rejects empty or oversized
files, then applies the existing loopback database checks. Use separate secret
files for runtime and migration roles. No configuration or secret is exposed in
the analyst UI. Exporting checks structure; startup still validates HTTPS,
listener scope, identity settings and deployment paths.


Register an OIDC public client using S256 PKCE, `openid profile` scopes and the
exact redirect URI for the chosen origin. The local example uses
`https://localhost:4349/auth/callback`. Only the local profile can use an
HTTP loopback issuer. PostgreSQL `hostaddr` overrides are rejected.
The application origin must use HTTPS. Provision and trust
a local certificate explicitly. The host never disables certificate verification
for provider HTTPS requests.

See [local CA provisioning](TLS.md) and [Keycloak sign-in](KEYCLOAK.md) for
per-user debug passwords, optional hardware enrollment and recovery.
For database deployment and major-version changes, see the
[PostgreSQL upgrade procedure](POSTGRES.md).

The policy file is a native `lo_gnap_policy::PolicySnapshot` document: version,
generation, expires_at, Cedar source, action names, and the catalogue produced by
`lookout_access::catalogue(resource)`. Match both issuer and explicit subject IDs
in local demo permits. GNAP authorization does not replace database actor/team
membership. Seed demonstration alerts through a separate operator step, clearly
identified as synthetic; production alert publication belongs to Pipelinr.

The current action catalogue includes `case.status`, `catalogue.read`, `sql.generate`,
`search.read` and `search.write` alongside the investigation/query rights.
Update the operator policy's declared actions and catalogue deliberately during
upgrade; permit the new rights only to their intended analysts. Loading a saved
search grants no telemetry execution access. Sharing a search discloses its SQL,
including literals, to the selected team.

To let an analyst close, reopen or mark a case waiting, include `case.status`
in both the action list and the catalogue and permit it for that principal.
The [demo launcher](../../scripts/demo.py) provisions it for members on a
fresh initialization. Restarting an existing demo preserves its policy.
The [workflow](../../ARCHITECTURE.md#how-the-team-changes-a-case) also checks
current membership and the expected case revision.

```sh
# Run from the repository root. Set an existing owned run/target directory.
export CARGO_TARGET_DIR="$LOOKOUT_RUN/target"
python3 scripts/native.py cargo build --release --locked -p lookout-server
python3 scripts/native.py "$LOOKOUT_RUN/target/release/lookout-server" migrate /absolute/private/migration-config.json
python3 scripts/native.py "$LOOKOUT_RUN/target/release/lookout-server" init /absolute/private/config.json
python3 scripts/native.py "$LOOKOUT_RUN/target/release/lookout-server" serve /absolute/private/config.json
```

`migrate` applies checksum-verified migrations using separately supplied operator
credentials. Grant the runtime role schema usage, table DML and sequence access;
retain database ownership and DDL privileges with the migration operator.

`init` is create-only. It generates cryptographic material from OS randomness,
provisions protected GNAP state on the selected VSR stream, and retains application binding,
controller history and trusted checkpoint. The local trust lifetime is seven
days; reopening never extends it or silently replaces missing authority. This is
an initial local bootstrap, not a controller rotation/recovery or HSM service.
Partial initialization is left for inspection. Protect and retain the state
including its store encryption keys, owner identity and the independent voter disks.

`serve` only reopens that state and holds an exclusive process lock. Restart with
the same command after Ctrl-C/SIGTERM. Browser sessions expire at process restart;
PostgreSQL investigations and GNAP replay state persist. The resource-policy file
is loaded on startup and its expiry remains enforced. Do not run multiple hosts
against the same local state. HTTPS admits at most 32 connections, with a 5-second
handshake and 50-second connection deadline; the API keeps its existing stricter
request, grant, body and database limits.

## Browser signing keys

Before `init`, add the intended analysts to `lookout.actor` with their
exact OIDC issuer and subject. The runtime role needs read access to that
table. Initialization provisions a separate LO application key for each
active actor of the configured issuer. The server keeps custody of these
keys. No browser supplies a signing key or chooses another user's key.
A missing assignment denies access, even if a policy would otherwise allow it.

To upgrade from the old shared key, stop the host and use the same
private configuration and database.
Keep the original authority, ledger and database intact.

```sh
server="$CARGO_TARGET_DIR/release/lookout-server"
python3 scripts/native.py "$server" provision-users /absolute/private/config.json
python3 scripts/native.py "$server" serve /absolute/private/config.json
```

The [provisioning command](src/state/users.rs) takes the exclusive owner
lock and adds missing keys. It preserves existing assignments and the
original seven-day trust deadline. It does not rotate keys, revoke grants,
or change policy or team membership. The paged roster retains up to
65,536 identities, including explicit revocations. Each new group holds
at most 16 keys and binds each subject to its own private GNAP instance
reference in the LO operational manifest. New keys consume no dynamic
client slots. The 4,096-client limit still applies to the dynamic
registry used by earlier groups. [Rotate legacy keys](../../docs/GNAP-HOST.md#provisioned-and-legacy-clients)
through the operator if needed. Store byte limits can bind earlier.

Use the [local operator](../../docs/GNAP-HOST.md#manage-users-without-stopping-the-host)
to enroll, rotate or revoke an assignment without restarting. The same
guide covers the optional private `capacity_file`, dedicated signer stores
and creation batching. Keep the original layout across restarts.

Protect and back up the complete `<state>/browser-keys/` directory with
`authority.json`. Its files contain private signing seeds. If a previously
enrolled roster is lost, restore it from trusted backup. A changed or
incomplete roster prevents startup. Inspect an interrupted installation
before retrying.

### Verify browser signing keys

Use the [native test environment](../../.github/workflows/checks.yml)
with a private `LOOKOUT_RUN`, `CARGO_TARGET_DIR` and the pinned
`LO_LEDGER_NODE`. From the repository root, run

```sh
python3 scripts/native.py cargo test --locked -p lookout-access --lib grant_spacing
python3 scripts/native.py cargo test --locked -p lookout-server --bin lookout-server \
  --features grant-index,demo-ledger state::users::tests -- --test-threads=1
```

The first test suite controls the clock. The [signed fixture](src/state/users/tests.rs)
uses a loopback OIDC issuer and six ledger processes. It reopens the roster,
checks the two token key IDs and rejects cross-user and cross-session use.
The elapsed grant time excludes key generation.

The separate PostgreSQL test reads a disposable local database. Set
`LOOKOUT_ROSTER_TEST_DATABASE_URL` to its private connection string. Populate
`lookout.actor` with active `alice` and disabled `bob` at
`http://127.0.0.1:4450/realms/lookout` and active `carol` at another issuer.
Use an otherwise empty actor table. Run

```sh
python3 scripts/native.py cargo test --locked -p lookout-server --bin lookout-server \
  --features grant-index,demo-ledger state::users::tests::provision_from_postgres -- --ignored --exact
```

## Deployment verification

The opt-in `web/tests/local-backend.mjs` uses a real local Keycloak registration
and identities, without intercepted routes or injected login cookies. It checks
unauthenticated refusal, actual OIDC sign-in, GNAP-protected case creation,
shared questions and saved searches, CSRF refusal, an unassigned identity's
refusal, unavailable native queries, and fresh login with retained work after
application restart. Loading a shared search preserves the UTC window and does
not execute SQL; restart recovery also checks this separation.
Run the harness with a private browser configuration, credentials and result path:

```sh
node web/tests/local-backend.mjs browser.json credentials.json result.json create
```

The browser configuration specifies `app_origin`, the exact Keycloak `issuer`,
`ca_certificate`, and a private `run_dir`; `certutil` can select an NSS executable.
The credentials are a private JSON array of `{name,password}` records. Firefox
uses a fresh profile trusting only the supplied local CA in addition to its normal
trust roots. The harness checks the issuer page and form action before entering
credentials; it does not bypass TLS validation.

The output must be a fresh `.json` file in a private owned directory. Run `create`,
then `prepare` immediately before stopping the host, restart it, and run `reopen`
with the same artifact. The result briefly retains an old session token and removes
it after checking restart refusal. That check requires the old session to remain
within its original lifetime, so expiry cannot masquerade as restart invalidation.
The harness does not log page bodies or capture authenticated screenshots. Do not
publish these private files. See [the demo guide](../../docs/DEMO.md) for setup.


For Rust recovery tests, set `CARGO_TARGET_DIR` and `TMPDIR` inside the owned
run as described in the [build guide](../../docs/DEMO.md#build). Fetch the
matching test executable sources from GitHub. The fixture launches three
authenticated voters and three brokers with disposable storage.

```sh
python3 scripts/native.py fetch-tests
(cd "$LOOKOUT_RUN/lo-commons" && cargo build --locked \
  -p lo-ledger-vsr --no-default-features --features quic --bin lo-ledger-node)
export LO_LEDGER_NODE="$CARGO_TARGET_DIR/debug/lo-ledger-node"
python3 scripts/native.py cargo test --locked -p lookout-server -- --test-threads=1
```

## Commission the site reader

Each holder owns its P-384 key. Run `lookout-server holder-key DIRECTORY` inside the assigned container and role-specific persistent volume. Use an absolute, private directory owned by the process. The result is the uncompressed SEC1 public point, encoded with unpadded base64url. Repeated and concurrent initializations preserve the key. Send this public point to the workload's independent LO controller to anchor an ES384 application binding on `hsig-lo-http-v1:gnap.gnappy.org`. Keep the scalar in its role volume.

Use `site_alerts_staging_file` to select the future RS site profile while keeping authenticated investigation routes closed. The active `site_alerts_file` and the staging field are mutually exclusive. In the RS assignment set `custody` to `{"role":"resource_server","server_config":{"path":"/absolute/private/config.json","sha256":"…"}}`. The process opens the same site profile and presenter scalar as introspection. Both role assignments include the complete public catalogue `slot`, `tenant` and `deployment_uid`. The configured RS alias, resource, path and audience must match. The applicant's independently trusted public AppKey must differ from the RS point.

A presenter or client using a guarded WIC operational delegation supplies a version 2 trust file. Include authenticated file pins for `binding`, `keyset` and `operational_packet`, plus `checkpoint` with `aid`, `sequence`, `digest`, `observed_at` and `valid_until`. Read the DID and head independently from the protected source with `lo-hsm wic-keyset-inspect`. Supply the canonical `history.packet` written by `lo-hsm wic-keyset-apply` (maximum 1 MiB). Lookout validates the packet, its current operational-key commitment, the selected ES384 binding and the checkpoint window before admitting the key. A direct event anchor continues to use version 1 and `events`.

The `workload_keyset` example constructs public input for this operation. Pass the guarded parent DID and two Unix timestamps, and supply the holder's 97-byte uncompressed P-384 public point on standard input. Its JSON output contains the LO KeyID and the base64url-encoded binding and complete keyset. The workload keeps the private scalar. Its bound challenge, the independent current head and the operator's enrollment decision are checked separately.


For the client, run `lookout-server holder-agent DIRECTORY` in its own container. The Unix socket is private to the role. Its `DIRECTORY/assignment.json` uses `custody` with `role` equal to `client`, the client's pinned `trust` and `scalar_file` equal to `DIRECTORY/appkey.scalar`. A public-key inquiry works before LO returns the signed keyset. Only this container mounts the client bearer and private volume.

Send a JSON request via stdin to the RS with `holder-enroll ASSIGNMENT` or `holder-renew ASSIGNMENT`. Enrollment takes `{"challenge":"…"}`. Preserve the exact public response bytes. Renewal takes `{"challenge":"…","dossier":"…"}`, using a fresh collector nonce and the unpadded base64url encoding of the original response bytes. The process verifies its original signature, binding, deployment and full slot before signing the digest. For the client, call `holder-query DIRECTORY` with the same fields and `method` equal to `enroll` or `renew`. A sole `method` of `public_key` requests the public point. The commissioning transport separately carries the role's short-lived projected bearer to the collector in a private channel. These commands produce public evidence. Authority registration and the reviewer's current decision are verified by the commissioning service.

### Verify revocation for an open browser session

The acceptance operator runs `lookout-server holder-query DIRECTORY` in the client holder. Keep the browser open on the reviewed application. Record a successful read of the selected alert or source log. On a private channel, bind that browser to the SHA-256 of its session cookie value and the SHA-256 of the full consent link it followed for that scope. Hash the exact ASCII bytes and encode each digest as lowercase hexadecimal. Keep cookies, interaction URLs and session references out of retained receipts.

Send this JSON on standard input, with `scope` set to `alerts` or `source`.

```json
{"method":"grant_receipt","scope":"alerts","session_ref":"<session digest>","interaction_ref":"<interaction digest>"}
```

An `issued` response contains `grant_ref`, the SHA-256 of the authority's grant ID, and an `expires_at` Unix timestamp when known. After the operator authorizes withdrawal of this token, send the same selectors with `method` set to `revoke` and `expected_grant_ref` set to the returned digest. The holder signs the DELETE for token zero and records `revoked` after the authority returns 204. If the reply is lost, retry the same selectors and expected reference while the checkpoint is live. An unresolved revocation suspends reads for this grant.

Repeat the original read in the same authenticated browser before expiry and record its status. Check that the other scope can still be read with its own grant. A separate session and grant are used for the second withdrawal.

[Architecture](ARCHITECTURE.md)
