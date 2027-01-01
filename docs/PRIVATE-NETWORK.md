# Share an investigation across machines

Use this profile for a team on a private IPv4 network or VPN. One Linux host
runs Lookout and its case database. Each analyst reaches the same HTTPS name
from their own browser. The [local demo](DEMO.md) stays on loopback.

## Choose a stable origin

1. Reserve one private IPv4 interface address and a DNS name that resolves to
   it for the analysts. The [example](../config/private-network.example.ncl)
   uses `10.40.1.5` and `https://lookout.team.example:4349`. Replace both
   values. Permit the chosen port only from the analyst network. Leave the
   internal HTTP listener and PostgreSQL on loopback.
2. Provision a browser-trusted certificate whose DNS subject alternative names
   include that exact name. The [TLS profile](../crates/lookout-server/TLS.md)
   requires TLS 1.3 with X25519MLKEM768, P-384 keys and ECDSA with SHA-384 throughout the presented
   chain. A wildcard alone will fail startup. For a test CA, use the issuance
   command in that guide with `--dns lookout.team.example` and trust the
   public root on each client.
3. Register a public OpenID Connect client with S256 PKCE, scopes `openid profile`
   and the exact callback `https://lookout.team.example:4349/auth/callback`.
   Both the server and analysts must reach the HTTPS issuer. For an internal
   CA, set `issuer_ca_file` to a private PEM bundle and install the public
   issuer trust separately in the browsers. The bundle replaces the server's
   default trust roots for this provider.

The [host](../crates/lookout-server/src/config.rs) checks the explicit
`private_network` selection, address, HTTPS origin, matching port and issuer.
The [TLS listener](../crates/lookout-server/src/tls.rs) accepts private IPv4
or loopback peers. It uses the actual socket address. Forwarding headers
cannot select a trusted peer or change the registered origin.

## Provision one host

Follow the [build steps](DEMO.md#build) with authorized GitHub access. Install
the built site at the configured path. Prepare a private operator directory
with mode 0700. Use mode 0600 for configuration, keys, certificate chain,
policy and database connection files. Keep this durable state outside the
temporary build directory.

Copy the [network example](../config/private-network.example.ncl) to
`deployment.ncl` there and set the real names and paths. Prepare
`migration.ncl` with the same settings and a separate migration role in
`database_file`. Use a PostgreSQL 19 case database on a numeric loopback
address. Follow the [host provisioning guide](../crates/lookout-server/README.md#configuration-and-lifecycle)
for the operator-owned GNAP policy. Bind permissions to exact issuer and subject
IDs. Include `case.status` only for analysts allowed to change workflow status.

Start the authenticated VSR groups and set `LOOKOUT_LEDGER_CONFIG` to the
[private ledger routes](../crates/lookout-server/README.md#ledger-placement)
for this host. Use a distinct stream and the actual application state path.
The separately commissioned site reader uses its own fixed service identities.
Leave `site_alerts_file` and `site_alerts_staging_file` unset for case sharing.

Run the following from the repository root with the build environment still set.
Choose the final origin before initialization. The saved authority is bound to
that origin and resource. Reusing the demo state with a renamed host will fail.

```sh
private=/srv/lookout/private
server="$CARGO_TARGET_DIR/release/lookout-server"
python3 scripts/config.py "$private/migration.ncl" "$private/migration.json"
python3 scripts/config.py "$private/deployment.ncl" "$private/config.json"
python3 scripts/native.py "$server" migrate "$private/migration.json"
```

Grant the runtime role schema usage, table DML and sequence access. Use the
migration operator to provision team membership and map the issuer and
subject IDs to active actors in the [case schema](../crates/lookout-store/migrations).
For a handoff test, provision a clearly labelled synthetic alert reference.
Run `init` once for a fresh state, then start the host.

```sh
python3 scripts/native.py "$server" init "$private/config.json"
python3 scripts/native.py "$server" serve "$private/config.json"
```

Initialization binds a distinct server-held LO application key to each
active actor of the configured issuer. Stop the host to upgrade a shared-key installation
with [provision-users](../crates/lookout-server/README.md#browser-signing-keys).
Use the [local operator](GNAP-HOST.md#manage-users-without-stopping-the-host)
to add actors and rotate or revoke keys online. Keep the original
authority and browser key files together.

## Verify a handoff

From two machines, sign in with separate member accounts. Have the first
analyst save an investigation and send the **Share investigation** link.
Have the second open it, mark it waiting and confirm that the first sees
the new activity after refreshing. Verify that an unrelated account cannot
read the same case. Check certificate and hostname validation on both clients.

Each login cookie lasts five minutes. The host tracks up to 16,384 used
callbacks and 16,384 replaced logins separately. At capacity, it refuses the
affected operation until markers expire. Keep ingress rate limits at the
network boundary. Lookout logs the first ten sign-in failures and every
hundredth failure thereafter with a status, category and cumulative count.

This profile retains the single-owner lock and seven-day bootstrap lifetime.
Restart with `serve`. Reinitializing, copying journals or changing the origin
cannot renew trust. [Native source enrollment](../crates/lookout-server/SOURCES.md)
and telemetry publication have their own approval process.
