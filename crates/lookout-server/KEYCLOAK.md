# Keycloak analyst authentication

## Default debug sign-in

For each account in the private demo settings, Lookout provisions a Keycloak user with a separate random password. Run `python3 scripts/demo.py credentials --run "$LOOKOUT_RUN"` in a private terminal, then select **Sign in** in Lookout and enter that analyst's username and password. Keycloak returns an authorization code to Lookout, which exchanges it using S256 PKCE. The issuer and subject identify the analyst. GNAP grants and team memberships govern access.

A new realm binds the single required **Username Password Form** execution in `lookout-debug-password-v1`. Its public Lookout client uses the standard authorization-code flow with direct password grants disabled. Use the bootstrap administrator only for realm administration.

### Existing debug realms

A previously bound hardware realm can return to password sign-in while preserving the original issuer, client, users and subjects. Follow the [local reset procedure](#explicit-local-demo-reset) for direct enrollment or the [broker reset procedure](#preserve-the-existing-demo-issuer) for a brokered realm. Both restore their captured pre-cutover settings.

If those settings do not already select password login, keep Lookout stopped and the realm disabled while configuring a top-level basic browser flow with one required **Username Password Form** execution on the original Lookout realm. Bind it as the browser flow, clear any Lookout client browser-flow override or identity-provider redirect, and keep S256 PKCE enabled and direct access grants disabled. Set a password on each existing analyst and clear passwordless registration requirements for these users. Retire old sessions and action links as described below, then check a member and an unassigned account before reopening access.

## Optional YubiKey authentication

Operators can explicitly switch a deployment to external FIDO2 keys, including compatible YubiKeys,
with discoverable credentials and mandatory user verification (PIN or biometrics).
The browser flow contains one required WebAuthn Passwordless execution. It has no
password, cookie, OTP, email, recovery-code or identity-provider alternative.
Direct password grants and self-service password reset are denied. Keycloak
provides authentication; GNAP remains the sole authorization server.

This is deployment tooling, not an assertion that the running demo has switched.
Physical enrollment and deployment-specific session retirement remain operator work. A virtual authenticator qualifies protocol behavior, not a physical
YubiKey or the strength of administrator identity verification.

The optional profile requires an authenticator that implements ES384 for its WebAuthn/FIDO2 application (COSE algorithm `-35`, curve P-384), discoverable credentials and user verification. Check the FIDO application's algorithm support on the specific device and firmware. Support for P-384 in another application on the same token does not establish FIDO2 support. A device offering only ES256 cannot enroll. Hardware support is independent of the default password realm.

For the hardware deployment commands and their tests, install `cbor2==6.3.0` and Python `cryptography` in the operator's Python environment. Preparation and binding validate the stored public keys of every passwordless credential on the hardware realm, including previously registered credentials. Retire incompatible credentials under the existing recovery procedure before preparing this profile. Direct and broker resets can still inventory and remove old credentials. [Keycloak WebAuthn credential storage](https://github.com/keycloak/keycloak/blob/26.8.2/services/src/main/java/org/keycloak/credential/CredentialPublicKeyConverter.java)

## Origin and policy

Choose the stable Keycloak DNS hostname before enrollment. Production uses HTTPS
with a browser-trusted certificate; HTTP `localhost` is supported only for local
demos and qualification. A WebAuthn RP ID is the hostname without scheme, port or path.
Installing Lookout's CA does not change Keycloak's origin or OIDC issuer.

Older demos may use `http://127.0.0.1:4350/realms/lookout`. Moving an existing issuer to
`localhost` changes the issuer: coordinate Keycloak hostname, Lookout OIDC config,
issuer-bound actor records, policies and GNAP sessions. Preserve subjects, actor
IDs, investigations and original journals. Do not recreate the realm or users.
The deployment tool refuses IP literals and discovery issuer mismatches.

Set `rp_id` in a deployment copy of
[`keycloak-webauthn.example.ncl`](../../config/keycloak-webauthn.example.ncl).
The tool accepts only the reviewed policy for that issuer and Keycloak 26.8.x.
The attachment setting requests an external authenticator. With attestation set
to `none`, this does **not** establish Yubico manufacturer provenance, enforce a
hardware inventory, or prove that credentials cannot be copied. Enforcing those
properties requires a separately qualified attestation policy. Do not describe
this profile as a hardware provenance control.

## Stage, enroll and cut over

Use an existing authorized Keycloak administrator bearer token issued outside the target realm in an owned private
file. Do not put passwords or tokens on command lines. Administrative accounts,
including the master realm, must use hardware-key authentication with user
verification and a separately controlled recovery procedure. Protect infrastructure
access that can replace these policies to the same assurance level. This tool cannot configure the master realm and does not attest the
administrator's authentication method.

Use an owned, non-symlink `/tmp/lookout/<run>/` directory with mode 0700. Keep token,
exported policy, enrollment record and mutation receipts private (0600). For example,
with `LOOKOUT_RUN` set to that directory and `LOOKOUT_ISSUER` to the chosen issuer:

```sh
umask 077
nickel export --format json config/keycloak-webauthn.example.ncl > "$LOOKOUT_RUN/policy.json"
python3 scripts/keycloak.py plan --issuer "$LOOKOUT_ISSUER"
python3 scripts/keycloak.py prepare --issuer "$LOOKOUT_ISSUER" \
  --policy-file "$LOOKOUT_RUN/policy.json" --token-file "$LOOKOUT_RUN/admin-token" \
  --receipt "$LOOKOUT_RUN/prepare.json"
python3 scripts/keycloak.py check --issuer "$LOOKOUT_ISSUER" \
  --policy-file "$LOOKOUT_RUN/policy.json" --token-file "$LOOKOUT_RUN/admin-token"
```

`prepare` creates two named flows and enables the native passwordless registration
action without binding the browser flow. It applies the passwordless policy and
disables self-registration, password reset and remember-me. It does not revoke
existing sessions. Existing flows with the same names but different executions are
refused. A partial failure may require administrator inspection of the receipt and
incomplete flow; the tool does not overwrite drift or automatically restore weaker
settings.

Enroll a primary key and a separately stored backup key per analyst using the
native **WebAuthn Register Passwordless** action. An ordinary WebAuthn second-factor
credential does not count. Initial enrollment is supervised provisioning before
authority is granted; existing password credentials are not an acceptable recovery
method after cutover.

Before cutover, use a dedicated qualification client with a browser-flow override
to `lookout-hardware-key-v1` and verify each analyst's keys in fresh browser sessions.
Remove that override/client afterward: binding refuses enabled client overrides.
Record every tested native passwordless credential ID and enabled human user ID in
the private enrollment record, with the policy digest and Unix test timestamp. The
record must be less than 24 hours old and match the complete credential inventory. This is an operator attestation of performed ceremonies, not a cryptographic
proof generated by the script. A credential count alone cannot establish usability,
user verification capability or the origin under which a key was enrolled.

```json
{
  "issuer": "https://identity.example/realms/lookout",
  "rp_id": "identity.example",
  "policy_sha256": "digest-from-the-plan-command",
  "verified_at": 1795900000,
  "users": [{"id": "native-user-id", "credential_ids": ["tested-native-credential-id"]}]
}
```

At the scheduled cutover, suspend affected authority and sessions in GNAP. Stop
new administrative enrollment/action-link issuance and drain ongoing identity
operations. Disable the analyst realm through the native administrator console or
API before running `bind`; the command refuses an enabled realm. Then bind the strict flows:

```sh
python3 scripts/keycloak.py bind --issuer "$LOOKOUT_ISSUER" \
  --policy-file "$LOOKOUT_RUN/policy.json" --token-file "$LOOKOUT_RUN/admin-token" \
  --enrollment-file "$LOOKOUT_RUN/enrollment.json" --receipt "$LOOKOUT_RUN/bind.json"
```

**Binding disables the analyst realm and leaves it disabled.** It installs strict
browser/direct-grant/reset bindings, logs out Keycloak user sessions and checks
readback. It deliberately does not reopen the realm. Already authenticated requests
waiting on a required action can otherwise finish under the previous password flow:
Keycloak `/logout-all` does not clear authentication sessions.

Before an administrator re-enables the realm through Keycloak's native API or console,
expire or invalidate every pre-cutover authentication session and outstanding action
token, using a maintenance procedure qualified for the deployed storage mode and
cluster. Login, required-action and administrator-issued action-token lifetimes are
different; an action link can carry an explicit lifetime. A generic sleep or a single
node restart is not sufficient evidence. Test a held pre-cutover required-action
form and old action links: neither may obtain access on resume. Recheck policy,
client overrides and fresh key login before restoring GNAP authority. Keep operator
records and native audit events. The script does not claim GNAP revocation or a
completed deployment.

## Explicit local demo reset

`reset-demo` is an operator maintenance command, never a sign-in fallback. It is
restricted to `localhost`, requires the realm to be disabled, and requires the
original private `prepare` receipt from this exact issuer and native realm ID.
It restores the captured authentication settings and flow bindings, deletes the
realm's passwordless credential records and removes passwordless registration
obligations. It preserves users, passwords, subject IDs, other credential types,
investigations and all GNAP/policy journals. The physical YubiKey is not reset;
credentials stored on it are managed separately by its owner. The unbound reviewed
flow templates can be reused by a later `prepare` operation.

```sh
python3 scripts/keycloak.py reset-demo --issuer "$LOOKOUT_ISSUER" \
  --policy-file "$LOOKOUT_RUN/policy.json" --token-file "$LOOKOUT_RUN/admin-token" \
  --baseline-file "$LOOKOUT_RUN/prepare.json" --receipt "$LOOKOUT_RUN/reset.json"
```

The realm remains disabled on completion or partial failure. Stop the local
Lookout service, retire its sessions/authority and quiesce identity operations
before resetting. Reopening follows the same authentication-session and action-token
procedure as initial cutover. Do not restore old GNAP or policy databases from a
backup to perform a configuration reset. The issuer is deliberately unchanged, so
reset does not require rewriting analyst identities again.

If all administrator access is lost, an authorized host operator can use Keycloak's
native `bootstrap-admin service` recovery command while every Keycloak node is
stopped. It needs the original database configuration and a private temporary
client secret; never place that secret on the command line. Remove the temporary
administration client after maintenance. This is privileged control of the local
demo host, not remote user recovery or a standing password bypass. See
[Keycloak administrator recovery](https://www.keycloak.org/server/bootstrap-admin-recovery).

## Preserve the existing demo issuer

The optional `scripts/keycloak_broker.py` profile is limited to a local demo. It
preserves the existing application issuer and native user IDs by delegating
parent-realm login to a separate `localhost` key realm. This avoids rewriting
issuer-bound investigation actors and immutable source-policy contracts. Fresh
production deployments can use the simpler direct WebAuthn profile above.

Both realms are served by the same Keycloak instance, with the same loopback port
inside and outside its container. The parent application issuer can remain
`http://127.0.0.1:4350/realms/lookout`; the child is
`http://localhost:4350/realms/lookout-keys`. Keycloak uses request-derived hostnames
for this loopback-only demo. These addresses work from the browser on the demo
machine. Remote users require a stable, browser-reachable HTTPS identity domain
and a separately planned issuer/RP migration; their keys stay on their own machines.

The broker verifies the exact child issuer, signature, nonce and token type. Its
confidential child client uses PKCE S256 and an exact parent callback. Only
operator-created subject links are accepted. First broker login denies unknown
subjects, and parent account-linking roles and actions are removed. Neither realm
has password or cookie alternatives after binding. The tool refuses enabled client
flow overrides, additional providers, and token-exchange/device/CIBA grant routes.
This is identity federation; GNAP still owns authorization.

Run `stage` with an existing prepared parent, a fresh child name and an explicit
private provisioning array containing `{ "id", "name", "password" }` for the
selected demo users. Keycloak generates the child IDs; the tool reads those IDs
back and links them to the selected parent IDs. Parent identities are never replaced. The provider remains disabled while the
child uses supervised initial enrollment. Keep `broker.json`, `child-prepare.json`
and the original parent `prepare.json` together in the private deployment directory.
`broker-intent.json` and `broker-created.json` retain partial-staging information;
failed staging requires operator inspection and is never silently adopted.

```sh
python3 scripts/keycloak_broker.py stage \
  --parent http://localhost:4350/realms/lookout \
  --child http://localhost:4350/realms/lookout-keys \
  --application-issuer http://127.0.0.1:4350/realms/lookout \
  --token-file "$LOOKOUT_RUN/admin-token" --users-file "$LOOKOUT_RUN/demo-users.json" \
  --record "$LOOKOUT_RUN/broker.json"
```

To suspend a linked analyst, disable the existing user in both realms. The
broker checks that both records retain their original IDs, username and matching
enabled status. The enrollment attestation covers every enabled human in the
child realm. For a suspended analyst to return, enable both records during
maintenance and verify their enrolled keys before rebinding.

Qualify every enabled analyst's child keys with the direct profile before recording
the enrollment attestation. Quiesce both realms and the application/authorization sessions; bind
the child with `keycloak.py bind`, then bind the parent with `keycloak_broker.py bind`
using the same broker arguments, `--enrollment-file` and a new `--receipt`.
Both commands leave the realms disabled. Reopening requires the cutover procedure
above for both realms. A count of enrolled keys does not complete that procedure.

For an explicit configuration reset, disable both realms and retire sessions first:

```sh
python3 scripts/keycloak_broker.py reset-demo \
  --parent http://localhost:4350/realms/lookout \
  --child http://localhost:4350/realms/lookout-keys \
  --application-issuer http://127.0.0.1:4350/realms/lookout \
  --token-file "$LOOKOUT_RUN/admin-token" --record "$LOOKOUT_RUN/broker.json" \
  --parent-baseline "$LOOKOUT_RUN/prepare.json" \
  --child-baseline "$LOOKOUT_RUN/child-prepare.json" \
  --receipt "$LOOKOUT_RUN/reset-broker.json"
```

This disables the managed provider, restores both captured authentication profiles,
forgets passwordless enrollments, and restores the captured parent account-link
roles/action. Users, issuer/subject IDs and the operator subject links are retained.
Both realms remain disabled, including on partial failure. Reset does not recreate
either realm, delete investigations, roll back authority journals, erase a physical
key or reopen the demo. Re-enrollment and strict rebinding are supervised maintenance.

## Lost key and recovery

With a backup key, authenticate normally, revoke the lost credential in Keycloak,
revoke affected GNAP authority/sessions as required by the incident, and enroll a
replacement key. Removing a Keycloak credential alone does not revoke already
issued GNAP grants.

With no remaining key, keep the account's authority suspended in GNAP, disable the
Keycloak account and terminate its sessions. An authorized administrator verifies
identity through the organization's supervised procedure, revokes lost credentials,
and arranges narrowly scoped enrollment of the replacement. A native signed,
short-lived Keycloak action link may transport enrollment; mailbox possession alone
must never authorize recovery or restore GNAP access. Verify the new key in person
or through an equally approved supervised process, test a fresh strict login, and
explicitly restore only the intended authority. Keep the recovery decision and
administrative events. This repository does not automate identity verification or
claim that GNAP suspension is performed by the Keycloak script.

There is no password, SMS or recovery-code fallback. The administrator and the
infrastructure capable of changing authentication remain trust boundaries: protecting
those accounts and the recovery procedure is part of the security model.

## Qualification

`LOOKOUT_RUN=/tmp/lookout/<run> PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.tests.test_keycloak -v` checks deployment refusals and
file handling. `web/tests/keycloak-passwordless.mjs` exercises native Keycloak
registration and authentication on a compatible ES384 test authenticator in a disposable realm.
For Chromium 156’s incompatible virtual device, use the explicit ES384 refusal test. It must never run against the live analyst realm. See the
[fixture runner instructions](../../scripts/tests/KEYCLOAK.md). Neither suite replaces physical
key enrollment and a deployment-specific cutover/recovery rehearsal.

A separate Keycloak 26.8.2 qualification registered a software P-384 authenticator, verified its stored COSE key during binding and completed the S256 PKCE exchange and subject check after an ES384 assertion. A SHA-256 assertion on the same key was refused. Physical YubiKey enrollment requires qualification on the intended device and firmware.

References: [Keycloak 26.8 administration](https://www.keycloak.org/docs/26.8.0/server_admin/),
[native administrator API](https://www.keycloak.org/docs-api/26.8.2/rest-api/index.html),
[WebAuthn RP ID rules](https://www.w3.org/TR/webauthn-3/#rp-id).
