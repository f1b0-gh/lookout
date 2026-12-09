import { verifyEs384Refusal } from './keycloak-es384.mjs';
/** Native local federation preserves original identities and requires a fresh key ceremony. */
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
const [run, root] = process.argv.slice(2);
const { chromium } = await import(process.env.LOOKOUT_PLAYWRIGHT_MODULE);
const { origin } = JSON.parse(await readFile(`${run}/fixture.json`));
const secrets = JSON.parse(await readFile(`${run}/fixture-secrets.json`));
const parent = 'lookout-webauthn-test', child = 'lookout-keys';
const parentIssuer = `${origin}/realms/${parent}`, childIssuer = `${origin}/realms/${child}`;
const application = parentIssuer.replace('localhost', '127.0.0.1');
const callback = `${origin}/qualification-callback`;
const results = [];
let token;
async function refresh() {
  const r = await fetch(`${origin}/realms/master/protocol/openid-connect/token`, { method: 'POST',
    body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli',
      username: 'qualification-admin', password: secrets.admin_password }) });
  assert.equal(r.status, 200);
  token = (await r.json()).access_token;
  await writeFile(`${run}/admin-token`, token, { mode: 0o600 });
}
async function api(method, path, body) {
  const r = await fetch(`${origin}/admin/realms${path}`, { method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path}: ${r.status}`);
  const text = await r.text(); return text ? JSON.parse(text) : undefined;
}
function command(script, args) {
  try {
    return execFileSync('python3', [`${root}/scripts/${script}.py`, ...args,
      '--token-file', `${run}/admin-token`], { encoding: 'utf8',
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (error) { throw new Error(`operator command refused: ${error.stdout} ${error.stderr}`); }
}
function direct(verb, issuer, receipt, baseline = 'parent-prepare') {
  return command('keycloak', [verb, '--issuer', issuer, '--policy-file', `${run}/policy.json`,
    '--receipt', `${run}/${receipt}.json`, '--baseline-file', `${run}/${baseline}.json`,
    '--enrollment-file', `${run}/enrollment.json`]);
}
function broker(verb) {
  return command('keycloak_broker', [verb, '--parent', parentIssuer, '--child', childIssuer,
    '--application-issuer', application, '--record', `${run}/broker.json`,
    '--users-file', `${run}/users.json`, '--receipt', `${run}/broker-${verb}.json`,
    '--enrollment-file', `${run}/enrollment.json`]);
}
function passed(name) { results.push(name); console.log(name); }
await refresh();
await api('POST', '', { realm: parent, enabled: true, sslRequired: 'none', eventsEnabled: true });
await api('POST', `/${parent}/users`, { username: 'analyst', enabled: true,
  firstName: 'Test', lastName: 'Analyst', email: 'analyst@example.invalid', emailVerified: true,
  credentials: [{ type: 'password', value: secrets.user_password, temporary: false }] });
const [user] = await api('GET', `/${parent}/users?username=analyst&exact=true`);
await writeFile(`${run}/users.json`, JSON.stringify([{ id: user.id, name: 'analyst', password: secrets.user_password }]), { mode: 0o600 });
direct('prepare', parentIssuer, 'parent-prepare');
broker('stage');
const [childUser] = await api('GET', `/${child}/users?username=analyst&exact=true`);
assert.notEqual(childUser.id, user.id);
const [stagedProvider] = await api('GET', `/${parent}/identity-provider/instances`);
delete stagedProvider.config.clientSecret;
await writeFile(`${run}/provider-config.json`, JSON.stringify(stagedProvider, null, 2), { mode: 0o600 });
broker('check');
assert.equal((await api('GET', `/${parent}/identity-provider/instances`))[0].enabled, false);
passed('staging_cannot_admit_password_authenticated_child');
for (const realm of [parent, child]) {
  await api('POST', `/${realm}/clients`, { clientId: 'qualification', enabled: true,
    publicClient: true, standardFlowEnabled: true, directAccessGrantsEnabled: true,
    redirectUris: [callback], attributes: { 'pkce.code.challenge.method': 'S256' } });
}
const browser = await chromium.launch({ headless: true, chromiumSandbox: true, timeout: 120000,
  executablePath: process.env.CHROME_PATH });
try { await qualifyFixture(); } finally { await browser.close(); }
async function qualifyFixture() {
  async function session(credential) {
    const context = await browser.newContext(), page = await context.newPage();
    page.setDefaultTimeout(30000);
    await page.route(`${callback}?**`, route => route.fulfill({ body: 'Callback' }));
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
      protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true } });
    if (credential) await cdp.send('WebAuthn.addCredential', { authenticatorId, credential });
    return { context, page, cdp, authenticatorId };
  }
  async function begin(s, issuer, extra = {}) {
    const verifier = randomBytes(32).toString('base64url'), state = randomBytes(24).toString('hex');
    const query = new URLSearchParams({ client_id: 'qualification', redirect_uri: callback,
      response_type: 'code', scope: 'openid', state, code_challenge_method: 'S256',
      code_challenge: createHash('sha256').update(verifier).digest('base64url'), ...extra });
    await s.page.goto(`${issuer}/protocol/openid-connect/auth?${query}`);
    return { verifier, state, issuer };
  }
  async function complete(s, tx, expected = tx.issuer === childIssuer ? childUser.id : user.id) {
    await s.page.waitForURL(`${callback}?**`);
    const params = new URL(s.page.url()).searchParams;
    assert.equal(params.get('state'), tx.state);
    assert.ok(params.get('code'));
    const r = await fetch(`${tx.issuer}/protocol/openid-connect/token`, { method: 'POST',
      body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'qualification',
        redirect_uri: callback, code: params.get('code'), code_verifier: tx.verifier }) });
    assert.equal(r.status, 200);
    const tokens = await r.json();
    const info = await fetch(`${tx.issuer}/protocol/openid-connect/userinfo`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` } });
    assert.equal(info.status, 200); assert.equal((await info.json()).sub, expected);
    assert.equal(JSON.parse(Buffer.from(tokens.id_token.split('.')[1], 'base64url')).iss, tx.issuer);
    return tokens;
  }
  const enroll = await session();
  const tx = await begin(enroll, childIssuer);
  await enroll.page.locator('#username').fill('analyst');
  await enroll.page.locator('#password').fill(secrets.user_password);
  await enroll.page.locator('#kc-login').click();
  if (process.env.LOOKOUT_EXPECT_ES384_REFUSAL === '1') {
    await verifyEs384Refusal(enroll, () => api('GET', `/${child}/users/${childUser.id}/credentials`),
      run, browser, results);
    return;
  }
  enroll.page.once('dialog', dialog => dialog.accept('Virtual child key'));
  await enroll.page.getByRole('button', { name: /register/i }).click();
  await complete(enroll, tx);
  const credential = (await enroll.cdp.send('WebAuthn.getCredentials', { authenticatorId: enroll.authenticatorId })).credentials[0];
  await enroll.context.close();
  // Strict child verification precedes the operator's enrollment attestation.
  await api('PUT', `/${child}`, { browserFlow: 'lookout-hardware-key-v1' });
  async function keyLogin(s, issuer) {
    const tx = await begin(s, issuer);
    assert.equal(await s.page.locator('input[type=password]').count(), 0);
    await s.page.getByRole('button', { name: /sign in|authenticate|security key/i }).click();
    const tokens = await complete(s, tx);
    Object.assign(credential, (await s.cdp.send('WebAuthn.getCredentials', { authenticatorId: s.authenticatorId })).credentials[0]);
    return tokens;
  }
  const qualify = await session(credential);
  await keyLogin(qualify, childIssuer);
  await qualify.context.close();
  const keys = (await api('GET', `/${child}/users/${childUser.id}/credentials`)).filter(c => c.type === 'webauthn-passwordless');
  const plan = JSON.parse(execFileSync('python3', [`${root}/scripts/keycloak.py`, 'plan', '--issuer', childIssuer]));
  await writeFile(`${run}/enrollment.json`, JSON.stringify({ issuer: childIssuer, rp_id: 'localhost',
    policy_sha256: plan.policy_sha256, verified_at: Math.floor(Date.now()/1000),
    users: [{ id: childUser.id, credential_ids: keys.map(k => k.id) }] }), { mode: 0o600 });
  await refresh();
  for (const realm of [parent, child]) await api('PUT', `/${realm}`, { enabled: false });
  direct('bind', childIssuer, 'child-bind');
  broker('bind');
  for (const realm of [parent, child]) assert.equal((await api('GET', `/${realm}`)).enabled, false);
  passed('binding_keeps_both_realms_closed');
  // No held pre-cutover ceremonies/action links exist in this isolated broker fixture.
  for (const realm of [parent, child]) await api('PUT', `/${realm}`, { enabled: true });
  const s = await session(credential);
  const tokens = await keyLogin(s, application);
  passed('native_broker_keeps_original_numeric_issuer_and_subject');
  for (const issuer of [application, childIssuer]) {
    const r = await fetch(`${issuer}/protocol/openid-connect/token`, { method: 'POST',
      body: new URLSearchParams({ client_id: 'qualification', grant_type: 'password', username: 'analyst', password: secrets.user_password }) });
    assert.equal(r.status, 401);
  }
  passed('both_realms_refuse_correct_password_grants');
  const exchange = await fetch(`${application}/protocol/openid-connect/token`, { method: 'POST',
    body: new URLSearchParams({ client_id: 'qualification', grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: tokens.access_token }) });
  assert.ok([400, 403].includes(exchange.status));
  passed('token_exchange_refused');
  const accountRoles = await api('GET', `/${parent}/clients?clientId=account`);
  const roles = await api('GET', `/${parent}/users/${user.id}/role-mappings/clients/${accountRoles[0].id}/composite`);
  assert.ok(!roles.some(r => ['manage-account', 'manage-account-links'].includes(r.name)));
  const accountHeaders = { Authorization: `Bearer ${tokens.access_token}`, Accept: 'application/json' };
  const ownAccount = await fetch(`${application}/account/`, { headers: accountHeaders });
  assert.equal(ownAccount.status, 200, 'valid analyst token can read its own account');
  const unlink = await fetch(`${application}/account/linked-accounts/lookout-keys`, { method: 'DELETE',
    headers: accountHeaders });
  assert.equal(unlink.status, 403);
  const link = await fetch(`${application}/account/linked-accounts/lookout-keys?redirectUri=${encodeURIComponent(callback)}`,
    { headers: accountHeaders });
  assert.equal(link.status, 403);
  passed('analyst_cannot_unlink_operator_identity_binding');
  await s.cdp.send('WebAuthn.clearCredentials', { authenticatorId: s.authenticatorId });
  await begin(s, application);
  assert.ok(s.page.url().startsWith(childIssuer));
  assert.equal(await s.page.locator('input[type=password]').count(), 0);
  await s.page.getByRole('button', { name: /sign in|authenticate|security key/i }).click();
  await s.page.getByText(/failed|error|not found/i).first().waitFor();
  assert.ok(!s.page.url().startsWith(callback));
  passed('fresh_parent_and_child_sso_still_require_key');
  await s.context.close();
  for (const hint of ['', 'untrusted']) {
    const denied = await session(credential);
    await begin(denied, application, { kc_idp_hint: hint });
    assert.equal(await denied.page.locator('input[type=password]').count(), 0);
    assert.ok(!new URL(denied.page.url()).searchParams.get('code'));
    await denied.context.close();
  }
  passed('provider_hint_cannot_select_password_fallback');
  await api('DELETE', `/${parent}/users/${user.id}/federated-identity/lookout-keys`);
  const unlinked = await session(credential);
  await begin(unlinked, application);
  await unlinked.page.getByRole('button', { name: /sign in|authenticate|security key/i }).click();
  await unlinked.page.getByText(/denied|error|invalid|failed/i).first().waitFor();
  assert.ok(!unlinked.page.url().startsWith(callback));
  assert.equal((await api('GET', `/${parent}/users`)).length, 1);
  assert.deepEqual(await api('GET', `/${parent}/users/${user.id}/federated-identity`), []);
  passed('matching_email_never_auto_links_or_imports_user');
  await unlinked.context.close();
  await api('POST', `/${parent}/users/${user.id}/federated-identity/lookout-keys`,
    { identityProvider: 'lookout-keys', userId: childUser.id, userName: 'analyst' });
  const eventsPath = `/${child}/events?type=LOGIN_ERROR&client=lookout-parent-broker&max=100`;
  const beforeRevocation = new Set((await api('GET', eventsPath)).map(event => JSON.stringify(event)));
  await api('DELETE', `/${child}/users/${childUser.id}/credentials/${keys[0].id}`);
  const lost = await session(credential);
  await begin(lost, application);
  await lost.page.getByRole('button', { name: /sign in|authenticate|security key/i }).click();
  await lost.page.getByText(/failed|error|not found/i).first().waitFor();
  assert.ok(!lost.page.url().startsWith(callback));
  assert.ok((await api('GET', eventsPath)).some(event => !beforeRevocation.has(JSON.stringify(event))
    && event.details?.web_authn_authentication_error === 'webauthn-error-user-not-found'));
  await lost.context.close();
  passed('revoked_child_key_cannot_authenticate_parent');
  for (const realm of [parent, child]) await api('PUT', `/${realm}`, { enabled: false });
  await refresh();
  command('keycloak_broker', ['reset-demo', '--parent', parentIssuer, '--child', childIssuer,
    '--application-issuer', application, '--record', `${run}/broker.json`,
    '--receipt', `${run}/broker-reset.json`, '--parent-baseline', `${run}/parent-prepare.json`,
    '--child-baseline', `${run}/child-prepare.json`]);
  for (const realm of [parent, child]) {
    const config = await api('GET', `/${realm}`);
    assert.equal(config.enabled, false);
    assert.equal(config.browserFlow, 'browser');
    const id = realm === child ? childUser.id : user.id;
    assert.equal((await api('GET', `/${realm}/users/${id}`)).id, id);
    assert.equal((await api('GET', `/${realm}/users/${id}/credentials`))
      .filter(c => c.type === 'webauthn-passwordless').length, 0);
  }
  assert.equal((await api('GET', `/${parent}/identity-provider/instances`))[0].enabled, false);
  const restoredRoles = await api('GET', `/${parent}/users/${user.id}/role-mappings/clients/${accountRoles[0].id}/composite`);
  assert.ok(restoredRoles.some(r => r.name === 'manage-account'));
  passed('operator_reset_restores_demo_settings_without_recreating_identities');
  await writeFile(`${run}/browser-report.json`, JSON.stringify({ results, browser: browser.version(),
    physical_yubikey_tested: false, live_realm_changed: false }, null, 2), { mode: 0o600 });
}
