# Configure and run the local demo

This profile targets Linux x86-64 and loopback access. It starts real Keycloak,
PostgreSQL 19 and the Rust application with native GNAP state. It seeds labelled
synthetic alerts, not fabricated query results. Source queries and model generation
require their own explicit deployment descriptors.

## Prerequisites

Start a disposable VSR group and set `LOOKOUT_LEDGER_CONFIG` to the private
[ledger routes](../crates/lookout-server/README.md#ledger-placement).
Use the expanded absolute path of `$LOOKOUT_RUN/state/gnap` for the
application root. The demo inherits this setting. It does not create,
stop or delete voter disks. Use a fresh stream for each new run.

- GitHub read access to `f1b0-gh/gnap` for the guarded database and native
  build scripts and to `f1b0-gh/lo-commons` for the ledger client and test executable.
  The [workspace](../Cargo.toml) pins the database, core, JWT, supervisor and
  validation libraries to one Git revision. The native tools still follow the
  registry host and ledger releases verified against [Cargo.lock](../Cargo.lock).
- A checkout of Lookout and read access to the private Gitea `ops` Cargo
  registry for the packages in [Cargo.lock](../Cargo.lock). The checkout
  [configures the index](../.cargo/config.toml). Supply `Bearer <read-token>` through
  `CARGO_REGISTRIES_GITEA_TOKEN` or `cargo login --registry gitea`. To use a replica of the locked source, configure
  [Cargo source replacement](https://doc.rust-lang.org/cargo/reference/source-replacement.html).
- Docker available to the operator, Python 3.11+, OpenSSL 3 CLI, Nickel 1.18+,
  Node 24/npm, Rustup, and Nix with `nix-prefetch-url`.
- Rust 1.101.0 is selected by `rust-toolchain.toml`. The native wrapper uses the
  pinned GNAP dependency's OpenSSL 4.1 environment; the system OpenSSL 3 executable
  used for CA provisioning is a separate tool.
- For headless browser qualification: Playwright Firefox and NSS `certutil`
  (`libnss3-tools` on Debian/Ubuntu). No browser trust bypass is needed.

GitHub CLI users can run `gh auth setup-git` for their already-authorized account.
Never put Git credentials, model keys or private deployment descriptors in this
repository. The pinned container images are fetched by Docker as needed.

## Build

Run commands from the repository root. The tools reject symlinked or foreign-owned
run directories. `/tmp/lookout` must belong to your operator account.

```sh
umask 077
mkdir -p /tmp/lookout
export LOOKOUT_RUN="$(mktemp -d /tmp/lookout/lookout-demo.XXXXXXXX)"
chmod 700 "$LOOKOUT_RUN"
export CARGO_TARGET_DIR="$LOOKOUT_RUN/target"
export CARGO_BUILD_JOBS=2
export CARGO_INCREMENTAL=0
export CARGO_NET_GIT_FETCH_WITH_CLI=true
export PYTHONDONTWRITEBYTECODE=1

cargo fetch --locked
python3 scripts/native.py setup
python3 scripts/native.py cargo build --locked --release -p lookout-server
python3 scripts/web.py ci
python3 scripts/web.py run check
python3 scripts/web.py run build
```

`native.py setup` fetches the pinned GNAP checkout into `$LOOKOUT_RUN/gnap`
and runs its setup tool. The source revision must match the pinned GNAP host release and archive digest.
Subsequent commands check the Git revision and reject local modifications.
The native guard requires the reviewed binary inputs. Build outputs stay
in the selected run. A fresh build takes substantial time and disk space.

## Choose ports and accounts, then initialize

```sh
cp config/demo.example.ncl "$LOOKOUT_RUN/demo.ncl"
chmod 600 "$LOOKOUT_RUN/demo.ncl"
# Edit the private copy before initialization.
python3 scripts/demo.py init \
  --run "$LOOKOUT_RUN" --settings "$LOOKOUT_RUN/demo.ncl" \
  --server "$CARGO_TARGET_DIR/release/lookout-server" \
  --site "$LOOKOUT_RUN/web/dist"
```

Use `--nickel /absolute/path/to/nickel` when Nickel is not on `PATH`. The default
ports are Lookout `4449`, Keycloak `4450` and PostgreSQL `4451`, all bound on
loopback. A fresh issuer is `http://localhost:4450/realms/lookout`, with a separate password
for each account. Configure accounts in the settings file:

```nickel
accounts = [
  {name = "alice", display_name = "Alice", member = true},
  {name = "bob", display_name = "Bob", member = true},
  {name = "outsider", display_name = "Unassigned analyst", member = false},
],
```

`member = true` grants the configured demo identity the investigation rights and
membership of the demo team. The unassigned account demonstrates denial. Passwords
are randomly generated, not supplied in the template or shared across instances.
Change the account list before `init`; initialization never overwrites an existing
deployment or treats a changed settings file as a live identity migration.

Initialization creates:

- A private CA and separate server certificate/key; `root.pem` exports only public trust.
- Labelled, isolated Docker containers with data under this run, including PostgreSQL 19.
- A real Keycloak realm, PKCE public client and accounts whose imported native IDs
  are verified before investigation actors and permissions are provisioned.
- Separate migration and restricted application database credentials, migrated
  schema, explicit team membership and synthetic alert context.
- A distinct server-held LO application key for each active investigation actor.
  Alice and Bob can start grants independently. The unassigned account has no key.
- A subject-scoped GNAP resource policy, encrypted application authority state,
  private Nickel/JSON runtime configuration, and `browser.json` for qualification.

Files are private and outside Git. `demo.json` identifies the owned resources,
including partial initialization. Inspect failed initialization before choosing a
fresh run; do not delete a marker to force adoption of existing services.

## Trust the CA and sign in

Inspect the exported public root and import it into the intended browser's
certificate-authority trust store. Only import `root.pem`; never distribute the
CA or server private keys. Trust installation remains an explicit operator action.

```sh
openssl x509 -in "$LOOKOUT_RUN/root.pem" -noout -subject -dates -fingerprint -sha256
python3 scripts/tls.py import-ca "$LOOKOUT_RUN/root.pem"  # Chrome on Linux, as the desktop user
python3 scripts/demo.py credentials --run "$LOOKOUT_RUN"
python3 scripts/demo.py serve --run "$LOOKOUT_RUN"
```

Open `https://localhost:4449/`, or the configured application port. The credentials
command deliberately displays the generated analyst and bootstrap-administrator
passwords; keep its output private. Initialization and status do not print them.

The foreground server reopens existing state. It does not regenerate a CA, add
identities, rerun initialization, renew policy expiry or replace native approvals.
The initial local GNAP trust/policy window is seven days; this is not an automatic
rotation service. TLS verification from another terminal:

```sh
curl --noproxy '*' --cacert "$LOOKOUT_RUN/root.pem" https://localhost:4449/
python3 scripts/demo.py status --run "$LOOKOUT_RUN"
```

Use the generated password for the selected analyst. An operator who chooses
key-only login can follow the
[WebAuthn preparation, real key enrollment and cutover](../crates/lookout-server/KEYCLOAK.md).
The fresh localhost profile can use direct WebAuthn; the two-realm compatibility
broker is only needed when retaining the older numeric-loopback issuer. OATH codes
are not part of the configured FIDO2 flow. Physical enrollment cannot be performed
by the headless virtual-authenticator tests.

## Upgrade a shared-key demo

After building the current server, stop the demo and add the member keys
before serving the existing run. Keep the original run and authority files.

```sh
python3 scripts/demo.py stop --run "$LOOKOUT_RUN"
python3 scripts/demo.py provision-users --run "$LOOKOUT_RUN" \
  --server "$CARGO_TARGET_DIR/release/lookout-server"
python3 scripts/demo.py serve --run "$LOOKOUT_RUN"
```

The command temporarily starts the owned database if necessary, reads
active actors and updates the recorded server digest after success.
Existing assignments and trust deadlines stay fixed. Preserve the private
[signer files](../crates/lookout-server/README.md#browser-signing-keys).

## Enable case status changes in an older demo

Fresh demos already include `case.status`. For an existing run, stop the host
before rebuilding the server and site. Keep the same `LOOKOUT_RUN`, target
directory and site location. To grant the existing demo members permission to
close, reopen and mark cases waiting, run these commands from the repository root.

```sh
python3 scripts/demo.py stop --run "$LOOKOUT_RUN"
python3 scripts/native.py setup
python3 scripts/native.py cargo build --locked --release -p lookout-server
python3 scripts/web.py ci --ignore-scripts
python3 scripts/web.py run build
python3 scripts/demo.py upgrade-status --run "$LOOKOUT_RUN" \
  --server "$CARGO_TARGET_DIR/release/lookout-server"
python3 scripts/demo.py provision-users --run "$LOOKOUT_RUN" \
  --server "$CARGO_TARGET_DIR/release/lookout-server"
python3 scripts/demo.py serve --run "$LOOKOUT_RUN"
```

The command checks the original generated policy and accounts, adds the new
action and catalogue entry, advances the policy generation once and records
the new server digest. A retry preserves that generation. The original issuer,
subject restrictions and expiry remain in force. The command refuses running
hosts, expired policies and custom rules. For a managed installation, use the
[operator policy instructions](../crates/lookout-server/README.md#configuration-and-lifecycle).

## Stop, restart and reset

```sh
python3 scripts/demo.py stop --run "$LOOKOUT_RUN"
python3 scripts/demo.py serve --run "$LOOKOUT_RUN"
```

Stop verifies ownership before stopping its process and containers. Restart retains
PostgreSQL investigations, identities, private credentials and original authority
state. The generated demo resource policy expires seven days after initialization;
restart does not extend it. Retire an expired disposable demo and initialize a new run. A process restart invalidates the application's process-local browser sessions.

A disposable reset is explicit retirement followed by initialization of a **new** run:

```sh
python3 scripts/demo.py destroy --run "$LOOKOUT_RUN" --confirm-run "$LOOKOUT_RUN"
# Keep the old run for inspection; choose a new private run and repeat setup.
```

Destroy removes only the recorded owned containers. It keeps run files, database
contents, keys and journals for inspection; it never restores old authority into a
new deployment. Resetting creates new identities, secrets and trust material and
requires trusting the new browser CA. Deployments using the optional hardware
flow also require new key enrollment. To reset only authentication settings
while retaining the same investigation identities, use the separate
[Keycloak reset procedure](../crates/lookout-server/KEYCLOAK.md#explicit-local-demo-reset).
No tool resets the physical YubiKey.

## Connect SQL, text-to-SQL, SET and hunts

The private Nickel settings accept `source_file`, `generation_file`,
`security_events_file` and `hunts_file`. These are references to existing private
operator descriptors, validated again by the Rust host. They are not generated
approvals or secret values embedded in the UI.

- [Source configuration](../crates/lookout-server/SOURCES.md) covers Antalya,
  PostgreSQL extensions, native read-only access, Cedar/Dogwood policy bindings and
  original source approvals. `pg_wildcard` must be built for the selected PostgreSQL
  major version; a server binary alone does not install that extension.
- [Text-to-SQL configuration](../crates/lookout-generation/README.md) selects the
  provider/model and isolated worker/component. It also requires an admitted source
  catalogue. Fetch locked Cargo dependencies before the component builder's offline
  build; install its specified `nightly-2026-10-29` and `wasm32-wasip3` target.
- [GNAP SET trust](../config/security-events.md) and [hunts](../crates/lookout-server/HUNTS.md)
  have separate explicit descriptors and authority requirements.

Without those descriptors, unavailable SQL/generation/hunt behavior is intentional.
The starter demo still exercises real authentication, authorization, team work and
persistence. The existing locally running advanced demo is not adopted by these tools.

## Verify an isolated deployment

Run the tests against a disposable demo, never retained investigations. The default
Alice/Bob/outsider accounts are required by this browser campaign.

```sh
LOOKOUT_RUN="$LOOKOUT_RUN" NICKEL="$(command -v nickel)" \
  python3 -m unittest discover -s scripts/tests -p 'test_*.py'
python3 scripts/web.py run test
python3 scripts/web.py run check
# Install Firefox into the owned run, after staging npm dependencies.
PLAYWRIGHT_BROWSERS_PATH="$LOOKOUT_RUN/playwright" \
  node "$LOOKOUT_RUN/web/node_modules/playwright/cli.js" install firefox
PLAYWRIGHT_BROWSERS_PATH="$LOOKOUT_RUN/playwright" \
  node "$LOOKOUT_RUN/web/tests/local-backend.mjs" \
  "$LOOKOUT_RUN/browser.json" "$LOOKOUT_RUN/credentials.json" \
  "$LOOKOUT_RUN/browser-result.json" create
```

If `certutil` is not `/usr/bin/certutil`, set its absolute executable path in the
private `browser.json`. The harness creates isolated Firefox trust profiles, imports
only the generated root, and pins the exact OIDC page/form origin before entering
credentials. HTTPS API calls also validate that CA. It exercises both analysts,
unassigned-user refusal, CSRF rejection, shared questions/searches and explicit
unavailability of unconfigured native queries.

For restart qualification, run phase `prepare` with the same arguments immediately
before `stop`, then restart with `serve` and run phase `reopen`. The saved old session
must still be within its original lifetime; expiry cannot count as restart proof.
The transient session value is retained only in the private result until the
reopen check removes it. Never publish credential files or browser result artifacts.

### Reviewed site alert access

A deployment that selects the reviewed site profile can attach the client holder's private browser socket. The reviewer approves the user's site read permission. In Lookout, choose **Request site alert access**, then **Open access request**. Review the request in the GNAP tab with the account you used to sign in to Lookout. The issuer and subject at both logins must match. Submit your decision and switch back to the inbox.

When the primary A1 client right is commissioned with the exact HTTPS callback `https://home.gnappy.org/lookout/_gnap/finish`, its operator can enable `redirect_finish` in the private browser holder profile. In this mode **Open access request** opens GNAP in the current tab. After approval, GNAP returns to the holder, which verifies the interaction against the original Lookout session, signs the continuation, and returns the user to the inbox. If the access service is temporarily unavailable during this return, keep the same tab open and select **Retry return to Lookout** when the service recovers. This retries the same access request. Deployments using the source-only binding request the log separately.

On a polling profile, if the GNAP tab fails to open or load, expand **Consent window missing?** and follow **Open access request in this tab**. It opens the same request. After submitting your decision, use the browser’s Back button to return to the inbox.

While the request is pending, the open inbox checks every five seconds and loads the alerts when the holder confirms approval. If the initial request or an approval check loses its reply, leave the inbox open. Lookout automatically checks the same request once after a failed reply. If that check also fails, automatic checks stop. Select **Check approval** when the service is available to resume the same request. If the approval service reports a conflicting update, automatic checks stop. Select **Check approval** for the inbox or **Check source log approval** on the alert card to resume the existing request. If the holder has no current request, the inbox offers **Request site alert access** again. If the access service limits requests, the inbox pauses automatic checks and shows the remaining seconds. When **Check approval** becomes available, select it to resume the same request. Lookout displays the consent link the holder confirms for the current request. If the first alert read fails after approval, choose **Refresh**. The inbox reads the alerts again under the existing grant and opens the first card when the read succeeds. After refreshing the page, **Show access request** retrieves the consent link for the current request. The inbox displays only the source publications approved for that site. A refused or unavailable alert read clears the prior inbox.

A browser read requires a current Lookout session. A GET of the inbox or a source occurrence without a session returns HTTP 401 with `WWW-Authenticate: GNAP`. The challenge is the same for every occurrence, including an unknown one. With a session, a missing or refused holder grant returns HTTP 403. A client presenting a GNAP proof directly on a registered resource receives a `WWW-Authenticate: GNAP` challenge if its presentation fails. A missing or invalid proof returns HTTP 401, and a contextual access refusal returns HTTP 403. An unavailable authority returns HTTP 503. The inbox and its linked source are separate protected resources. [RFC 9635 §9.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-9.1)

The server supplies the socket path as `browser_socket` inside the reviewed site profile. The client holder reads `browser.json` in its private role directory at startup. This file names the same socket, the pinned authority CA file (`authority_ca` with `path` and `sha256`), and the opaque `resource_reference` returned by the registered Lookout resource server. Provision a private socket-only directory mounted in both containers. Each role retains its own key volume. A holder without `browser.json` continues to provide its existing commissioning operations.

#### Read an A1 result with its linked log

A deployment can commission the A1 card and its pinned source occurrence as one result. Choose **Request site alert access** and approve the read in GNAP. Back in Lookout, **Open source log** reads the linked occurrence in the same session. Refreshing the card and reopening the log reuse the live grant. Each read is signed for its actual URL and checked by the resource server. Withdrawal of the grant affects both views.

Commission a new `lookout-alert-result` resource with action `read`, the result identifier `lookout:tenant:A:site:site-a1:alerts:<alert_id>:result-with-source:<source_event_id>`, and both exact locations (the inbox and the linked source event). Use the result binding `lookout-site-a1-result-<source_event_id>-read` on the two companion slots, the RS source-event profile and the reviewer’s entitlement. Configure the normal primary return on this binding. Set the holder’s `source_resource_reference` to the new registration and retain the original primary reference. The result view selects the published card by parent and occurrence and checks the private log’s pin.

Launching a hunt is a separate permission. SQL and wildcard matching select how a query runs. Text-to-SQL proposes SQL for review before the analyst executes it. The A1 result read grants access only to the two read locations.

#### Read the source log for a site alert

When a site operator has linked a source occurrence to a projected alert, the card includes **Open source log**. Select the link. If GNAP requests approval, choose **Request source log access**, follow **Open source log access request** and submit your decision using the same account. With the source return enabled, approval brings you back to the same alert and opens its log in the original tab. If the access request opened in another tab, return to the card and choose **Check source log approval**. If the access service limits requests, wait for the displayed interval and select **Check source log approval** on the same card. Lookout displays the original UTF-8 event as text. Opening the link again checks current access.

For a reviewed deployment, add `source_event` to the private site alerts profile. It takes the Lookout `alert_id` (the UUID of the card), the Detectr `source_event_id`, the distinct reviewed `binding_id`, the canonical private `file` path and its independently verified `sha256`. Mount the file on the resource server with mode 0600. The server verifies the pin on startup and checks the active tenant, site publication and occurrence for every read.

Appoint one source slot per existing holder role. The source resource uses the existing Lookout audience and resource-server alias. Its `lookout-source-event` read right identifies `lookout:tenant:<tenant>:site:<site>:alerts:<alert_id>:source-event:<source_event_id>` at the mounted `/api/alerts/<alert_id>/source-events/<source_event_id>` URL. Place the client slot assignment in its role directory as `source-assignment.json`. Set `source_resource_reference` in the client’s private `browser.json` to the registration reference for that source resource. Restart the holders after installing the reviewed inputs.
