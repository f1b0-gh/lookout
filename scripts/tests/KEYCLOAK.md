# Native passwordless qualification

The fixture runner creates a separate, bounded Keycloak 26.8.2 container, binds it
only on loopback, uses random credentials, and removes that container in `finally`.
All artifacts are in a fresh private `/tmp/lookout/webauthn.<random>/` directory.
It never adopts an existing realm. It requires Docker, Nickel, Node 24, the
repository's installed Playwright dependency and a Chromium executable that can
run with its sandbox enabled. Browser TLS checks and the browser sandbox are not
disabled. HTTP localhost is a WebAuthn secure-context exception used only here.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/tests/keycloak_fixture.py \
  --node /absolute/path/to/node \
  --nickel /absolute/path/to/nickel \
  --playwright-module /tmp/lookout/<web-run>/web/node_modules/playwright/index.mjs \
  --chrome /absolute/path/to/chrome
```

For Chromium 156's virtual USB CTAP2 authenticator, add `--expect-es384-refusal` to the command. The direct and `--broker` cases check the exact ES384 algorithm offered by Keycloak, the browser's refusal and the empty authenticator and realm credential inventories. This mode reports enrollment as unverified. Run the positive campaign without the flag on an ES384-capable test authenticator. The Python hardware tests and enrollment checks require `cbor2==6.3.0` and `cryptography`.

The positive campaign exports the maintained Nickel policy and executes
`web/tests/keycloak-passwordless.mjs`. The test calls the maintained deployment
script and native administrator API, then performs real registration/assertion,
PKCE code exchange and authenticated userinfo requests. The CTAP2 credentials are
virtual test keys held in memory; they are never enrolled on actual analyst accounts.
The test also exercises refusal paths, lost-credential deletion, backup access and
a held password-authenticated required-action form across a disabled-realm drain.
The explicit demo reset is then checked against the same native realm: user and
password identity are preserved, passwordless enrollment is removed, and reopening
restores the original demo password flow only after that operator reset.

The fixture has no external identity providers, outstanding email action tokens,
GNAP grants or real hardware. Its deliberately shortened authentication-session
lifetimes only qualify its isolated cutover. They are not a deployment recipe.
The test does not implement or qualify identity verification for administrator
recovery, actual YubiKey behavior, the live issuer migration, or deployed GNAP
session revocation. Deployment guidance is in
[KEYCLOAK.md](../../crates/lookout-server/KEYCLOAK.md).

Run the same fixture command with `--broker` for the separate localhost federation
profile (`web/tests/keycloak-broker.mjs`). Its container uses the same port internally
and on host loopback so native broker token/JWKS requests reach the exact pinned
child issuer. It qualifies original parent issuer/subject preservation, strict child
key admission, password/exchange/linking refusals and operator reset. These tests
still use virtual CTAP2 credentials, not physical YubiKeys or live GNAP authority.
