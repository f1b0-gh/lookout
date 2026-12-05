# Local application host

`lookout-server` serves the built Astrok/SolidJS application and existing Rust
investigation API from one HTTPS origin. It composes the maintained OIDC verifier,
native GNAP server and resource policy, and PostgreSQL case storage. It does not
use the independent local-account probe service for authentication.

Optional `security_events_file` configures public SET-role trust from the same GNAP AS;
see [security events](../../config/security-events.md) for invalidation and coverage limits.

This deployment profile is Linux and loopback only. Optional `source_file` and
`generation_file` references configure the original native source/policy owners
and isolated text-to-SQL provider. See [source configuration](SOURCES.md) and the
Nickel templates. Omitted services remain unavailable. Remote deployment,
identity rotation and live configuration reload remain separate work.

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
loopback endpoints, identity settings and deployment paths.


Register an OIDC public client using S256 PKCE, `openid profile` scopes, and the
exact redirect URI `https://localhost:4349/auth/callback`. HTTP is permitted only
for a loopback issuer; PostgreSQL `hostaddr` overrides are rejected. The application origin must use HTTPS. Provision and trust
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

The current action catalogue includes `catalogue.read`, `sql.generate`,
`search.read` and `search.write` alongside the investigation/query rights.
Update the operator policy's declared actions and catalogue deliberately during
upgrade; permit the new rights only to their intended analysts. Loading a saved
search grants no telemetry execution access. Sharing a search discloses its SQL,
including literals, to the selected team.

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
provisions encrypted disk-backed GNAP state, and retains application binding,
controller history and trusted checkpoint. The local trust lifetime is seven
days; reopening never extends it or silently replaces missing authority. This is
an initial local bootstrap, not a controller rotation/recovery or HSM service.
Partial initialization is left for inspection. Protect and retain the state
including its store encryption keys together.

`serve` only reopens that state and holds an exclusive process lock. Restart with
the same command after Ctrl-C/SIGTERM. Browser sessions expire at process restart;
PostgreSQL investigations and GNAP replay state persist. The resource-policy file
is loaded on startup and its expiry remains enforced. Do not run multiple hosts
against the same local state. HTTPS admits at most 32 connections, with a 5-second
handshake and 50-second connection deadline; the API keeps its existing stricter
request, grant, body and database limits.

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


Run targeted Rust checks with `LOOKOUT_RUN` and `CARGO_TARGET_DIR` set to an owned
run directory: `python3 scripts/native.py cargo test --locked -p lookout-server`.
The browser harness safeguards run with `python3 scripts/web.py run test`; type
checking uses `python3 scripts/web.py run check`.

Case indicator hunts use the authenticated investigation and the qualified hot log source. [Hunt deployment and source contract](HUNTS.md)
