import { verifyEs384Refusal } from './keycloak-es384.mjs';
// Run only against a disposable Keycloak created for this test; no Lookout identities.
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { readFile, writeFile, stat, realpath } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
const { chromium } = await import(process.env.LOOKOUT_PLAYWRIGHT_MODULE || 'playwright');

const run = process.argv[2];
const root = process.argv[3];
assert.match(run ?? '', /^\/tmp\/lookout\/webauthn\.[A-Za-z0-9_]+$/);
assert.equal(await realpath(run), run);
const metadata = await stat(run);
assert.equal(metadata.uid, process.getuid());
assert.equal(metadata.mode & 0o077, 0);
process.env.TMPDIR = run;
const { origin, issuer } = JSON.parse(await readFile(`${run}/fixture.json`, 'utf8'));
const secrets = JSON.parse(await readFile(`${run}/fixture-secrets.json`, 'utf8'));
assert.match(origin, /^http:\/\/localhost:[0-9]+$/);
assert.equal(issuer, `${origin}/realms/lookout-webauthn-test`);
const realm = 'lookout-webauthn-test';
const results = [];
function passed(name) { results.push(name); console.log(name); }
let adminToken;
let adminTokenExpiresAt = 0;
async function adminTokenRefresh() {
  const response = await fetch(`${origin}/realms/master/protocol/openid-connect/token`, {
    method: 'POST', body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli',
      username: 'qualification-admin', password: secrets.admin_password }),
  });
  assert.equal(response.status, 200, 'isolated fixture admin authentication');
  const token = await response.json();
  adminToken = token.access_token;
  adminTokenExpiresAt = Date.now() + token.expires_in * 1000;
  await writeFile(`${run}/admin-token`, adminToken, { mode: 0o600 });
}
async function api(method, path, body) {
  if (Date.now() + 15000 >= adminTokenExpiresAt) await adminTokenRefresh();
  const response = await fetch(`${origin}/admin/realms${path}`, { method,
    headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body), redirect: 'error' });
  assert.ok(response.ok, `fixture admin ${method} ${path}: ${response.status}`);
  const text = await response.text();
  return text ? JSON.parse(text) : undefined;
}
function deploy(command, receipt) {
  return execFileSync('python3', [`${root}/scripts/keycloak.py`, command, '--issuer', issuer,
    '--policy-file', `${run}/policy.json`, '--token-file', `${run}/admin-token`,
    '--receipt', `${run}/${receipt}.json`, '--enrollment-file', `${run}/enrollment.json`,
    '--baseline-file', `${run}/prepare.json`], { encoding: 'utf8', env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    stdio: ['ignore', 'pipe', 'pipe'] });
}
await adminTokenRefresh();
// Creation must fail if the named realm exists: never reset or adopt another run.
await api('POST', '', { realm, enabled: true, sslRequired: 'none', eventsEnabled: true });
await api('PUT', `/${realm}`, { webAuthnPolicyPasswordlessCreateTimeout: 5 });
await api('POST', `/${realm}/clients`, { clientId: 'webauthn-test', enabled: true,
  publicClient: true, standardFlowEnabled: true, directAccessGrantsEnabled: true,
  redirectUris: [`${origin}/qualification-callback`],
  attributes: { 'pkce.code.challenge.method': 'S256' } });
await api('POST', `/${realm}/users`, { username: 'analyst', enabled: true,
  firstName: 'Test', lastName: 'Analyst', email: 'analyst@example.invalid', emailVerified: true,
  requiredActions: ['webauthn-register-passwordless'],
  credentials: [{ type: 'password', value: secrets.user_password, temporary: false }] });
const [analyst] = await api('GET', `/${realm}/users?username=analyst&exact=true`);
await writeFile(`${run}/enrollment.json`, '{}', { mode: 0o600 });
deploy('prepare', 'prepare');
await api('PUT', `/${realm}`, { enabled: false });
assert.throws(() => deploy('bind', 'refused'), error =>
  error.stderr.toString().includes('every enabled human'), 'binding must refuse unenrolled users');
passed('binding_refuses_unenrolled_user');
await api('PUT', `/${realm}`, { enabled: true });
const browser = await chromium.launch({ headless: true, chromiumSandbox: true, timeout: 120000,
  ...(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {}) });
try { await qualifyFixture(); } finally { await browser.close(); }
async function qualifyFixture() {
  async function session(credential, verified = true) {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.setDefaultTimeout(30000);
    await page.route(`${origin}/qualification-callback?**`, route => route.fulfill({ body: 'Authorized callback' }));
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    if (!verified) await cdp.send('WebAuthn.setResponseOverrideBits', { authenticatorId, isBadUV: true });
    if (credential) await cdp.send('WebAuthn.addCredential', { authenticatorId, credential });
    return { context, page, cdp, authenticatorId };
  }
  async function begin(s, action, client = 'webauthn-test') {
    const verifier = randomBytes(32).toString('base64url');
    const state = randomBytes(24).toString('hex');
    const params = new URLSearchParams({ client_id: client, redirect_uri: `${origin}/qualification-callback`,
      response_type: 'code', scope: 'openid', state,
      code_challenge_method: 'S256', code_challenge: createHash('sha256').update(verifier).digest('base64url') });
    if (action) params.set('kc_action', action);
    await s.page.goto(`${issuer}/protocol/openid-connect/auth?${params}`);
    return { verifier, state, client };
  }
  async function complete(s, transaction) {
    await s.page.waitForURL(`${origin}/qualification-callback?**`);
    const params = new URL(s.page.url()).searchParams;
    assert.equal(params.get('state'), transaction.state);
    assert.ok(params.get('code'));
    const response = await fetch(`${issuer}/protocol/openid-connect/token`, { method: 'POST',
      body: new URLSearchParams({ grant_type: 'authorization_code', client_id: transaction.client,
        redirect_uri: `${origin}/qualification-callback`, code: params.get('code'), code_verifier: transaction.verifier }) });
    assert.equal(response.status, 200, 'real PKCE code redemption');
    const tokens = await response.json();
    // Identity is confirmed by the real issuer's authenticated userinfo endpoint.
    const info = await fetch(`${issuer}/protocol/openid-connect/userinfo`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` } });
    assert.equal(info.status, 200);
    assert.equal((await info.json()).sub, analyst.id);
  }
  async function refused(s, client, reason) {
    const eventsPath = `/${realm}/events?type=LOGIN_ERROR&client=${client}&max=100`;
    const before = new Set((await api('GET', eventsPath)).map(event => JSON.stringify(event)));
    await Promise.all([
      s.page.waitForResponse(response => response.request().method() === 'POST'
        && new URL(response.url()).pathname === `/realms/${realm}/login-actions/authenticate`),
      s.page.getByRole('button', { name: /sign in|authenticate|security key/i }).click(),
    ]);
    const events = await api('GET', eventsPath);
    const denial = events.find(event => !before.has(JSON.stringify(event))
      && event.type === 'LOGIN_ERROR' && event.details?.credential_type === 'webauthn-passwordless');
    assert.ok(denial, 'native Keycloak recorded this refused WebAuthn attempt');
    if (reason) assert.equal(denial.details.web_authn_authentication_error, reason);
    assert.ok(!s.page.url().startsWith(`${origin}/qualification-callback`));
    assert.equal(await s.page.locator('input[type=password]').count(), 0);
  }
  async function signInForEnrollment(s) {
    if (await s.page.locator('#username').count()) {
      await s.page.locator('#username').fill('analyst');
      await s.page.locator('#password').fill(secrets.user_password);
      await s.page.locator('#kc-login').click();
    }
  }
  async function register(s, transaction, label) {
    await signInForEnrollment(s);
    s.page.once('dialog', dialog => dialog.accept(label));
    await s.page.getByRole('button', { name: /register/i }).click();
    await complete(s, transaction);
    const { credentials } = await s.cdp.send('WebAuthn.getCredentials', { authenticatorId: s.authenticatorId });
    assert.equal(credentials.length, 1);
    return credentials[0];
  }
  const enrollment = await session();
  const first = await begin(enrollment);
  if (process.env.LOOKOUT_EXPECT_ES384_REFUSAL === '1') {
    await signInForEnrollment(enrollment);
    await verifyEs384Refusal(enrollment, () => api('GET', `/${realm}/users/${analyst.id}/credentials`),
      run, browser, results);
    return;
  }
  const primary = await register(enrollment, first, 'Primary test key');
  await enrollment.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: enrollment.authenticatorId });
  enrollment.authenticatorId = (await enrollment.cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true } })).authenticatorId;
  const backup = await register(enrollment, await begin(enrollment, 'webauthn-register-passwordless'), 'Backup test key');
  const registered = await api('GET', `/${realm}/users/${analyst.id}/credentials`);
  assert.equal(registered.filter(c => c.type === 'webauthn-passwordless').length, 2);
  passed('native_primary_and_backup_registration');
  async function keyLogin(credential, client = 'webauthn-test', keepSession = false) {
    const s = await session(credential);
    const transaction = await begin(s, undefined, client);
    assert.equal(await s.page.locator('input[type=password]').count(), 0);
    await s.page.getByRole('button', { name: /sign in|authenticate|security key/i }).click();
    await complete(s, transaction);
    const updated = await s.cdp.send('WebAuthn.getCredentials', { authenticatorId: s.authenticatorId });
    Object.assign(credential, updated.credentials[0]);
    if (!keepSession) await s.context.close();
    return s;
  }
  const configuredFlows = await api('GET', `/${realm}/authentication/flows`);
  const strictFlow = configuredFlows.find(f => f.alias === 'lookout-hardware-key-v1');
  await api('POST', `/${realm}/clients`, { clientId: 'key-qualification', enabled: true, publicClient: true,
    standardFlowEnabled: true, redirectUris: [`${origin}/qualification-callback`],
    attributes: { 'pkce.code.challenge.method': 'S256' },
    authenticationFlowBindingOverrides: { browser: strictFlow.id } });
  await keyLogin(primary, 'key-qualification');
  await keyLogin(backup, 'key-qualification');
  passed('both_keys_qualified_under_strict_flow');
  for (const [name, credential, verified] of [
    ['key_without_user_verification_refused', primary, false],
    ['missing_key_refused', undefined, true],
  ]) {
    const rejected = await session(credential, verified);
    await begin(rejected, undefined, 'key-qualification');
    await refused(rejected, 'key-qualification', verified ? undefined : 'webauthn-error-user-not-verified');
    await rejected.context.close();
    passed(name);
  }
  const [qualificationClient] = await api('GET', `/${realm}/clients?clientId=key-qualification`);
  await api('DELETE', `/${realm}/clients/${qualificationClient.id}`);
  const plan = JSON.parse(execFileSync('python3', [`${root}/scripts/keycloak.py`, 'plan', '--issuer', issuer]));
  await writeFile(`${run}/enrollment.json`, JSON.stringify({ issuer, rp_id: 'localhost',
    policy_sha256: plan.policy_sha256, verified_at: Math.floor(Date.now() / 1000),
    users: [{ id: analyst.id, credential_ids: registered.filter(c => c.type === 'webauthn-passwordless').map(c => c.id) }] }), { mode: 0o600 });
  // Keep an old password-authenticated required-action form across the cutover.
  await api('PUT', `/${realm}/users/${analyst.id}`, { requiredActions: ['UPDATE_PROFILE'] });
  const held = await session();
  await begin(held);
  await held.page.locator('#username').fill('analyst');
  await held.page.locator('#password').fill(secrets.user_password);
  await held.page.locator('#kc-login').click();
  await held.page.locator('#firstName').waitFor();
  await api('PUT', `/${realm}/users/${analyst.id}`, { requiredActions: [] });
  await adminTokenRefresh();
  assert.throws(() => deploy('bind', 'refused-enabled'), error => error.stderr.toString().includes('disable the analyst realm'));
  // This fixture has no outstanding action tokens. Its native timeout is shortened
  // before the disabled drain; this is not a production drain-duration recommendation.
  await api('PUT', `/${realm}`, { enabled: false, accessCodeLifespan: 5,
    accessCodeLifespanLogin: 5, accessCodeLifespanUserAction: 5 });
  deploy('bind', 'bind');
  assert.equal((await api('GET', `/${realm}`)).enabled, false);
  passed('binding_keeps_realm_disabled');
  await new Promise(resolve => setTimeout(resolve, 12000));
  await api('PUT', `/${realm}`, { enabled: true });
  await held.page.getByRole('button', { name: /submit/i }).click();
  await held.page.getByText(/expired|restart|sign in/i).first().waitFor();
  assert.ok(!held.page.url().startsWith(`${origin}/qualification-callback`));
  await held.context.close();
  passed('pre_cutover_password_action_cannot_finish');
  await api('PUT', `/${realm}`, { accessCodeLifespan: 60,
    accessCodeLifespanLogin: 1800, accessCodeLifespanUserAction: 300 });
  const grant = await fetch(`${issuer}/protocol/openid-connect/token`, { method: 'POST', body: new URLSearchParams({
    client_id: 'webauthn-test', grant_type: 'password', username: 'analyst', password: secrets.user_password }) });
  assert.equal(grant.status, 401);
  passed('correct_password_direct_grant_refused');
  await keyLogin(primary);
  await keyLogin(backup);
  passed('primary_and_backup_passwordless_login');
  // Establish a fresh post-cutover SSO session; logout-all must not explain this refusal.
  const sso = await keyLogin(backup, 'webauthn-test', true);
  await sso.cdp.send('WebAuthn.clearCredentials', { authenticatorId: sso.authenticatorId });
  await begin(sso);
  assert.equal(await sso.page.locator('input[type=password]').count(), 0);
  await refused(sso, 'webauthn-test');
  passed('fresh_sso_without_key_refused');
  await sso.context.close();
  await enrollment.context.close();
  const primaryRecord = registered.find(c => c.userLabel === 'Primary test key');
  assert.ok(primaryRecord, 'label binds revoked credential');
  await api('DELETE', `/${realm}/users/${analyst.id}/credentials/${primaryRecord.id}`);
  const denied = await session(primary);
  await begin(denied);
  await refused(denied, 'webauthn-test', 'webauthn-error-user-not-found');
  await denied.context.close();
  await keyLogin(backup);
  passed('lost_key_revoked_backup_still_works');
  const beforeReset = await api('GET', `/${realm}/users/${analyst.id}/credentials`);
  const passwords = beforeReset.filter(c => c.type === 'password').map(c => c.id);
  assert.equal(passwords.length, 1);
  await api('PUT', `/${realm}/users/${analyst.id}`, { requiredActions: ['webauthn-register-passwordless'] });
  await api('PUT', `/${realm}`, { enabled: false });
  await adminTokenRefresh();
  deploy('reset-demo', 'reset');
  const resetRealm = await api('GET', `/${realm}`);
  assert.equal(resetRealm.enabled, false);
  assert.equal(resetRealm.browserFlow, 'browser');
  const afterReset = await api('GET', `/${realm}/users/${analyst.id}/credentials`);
  assert.deepEqual(afterReset.filter(c => c.type === 'password').map(c => c.id), passwords);
  assert.equal(afterReset.filter(c => c.type === 'webauthn-passwordless').length, 0);
  const resetUser = await api('GET', `/${realm}/users/${analyst.id}`);
  assert.equal(resetUser.id, analyst.id);
  assert.equal(resetUser.username, 'analyst');
  assert.equal(resetUser.enabled, true);
  assert.ok(!resetUser.requiredActions.includes('webauthn-register-passwordless'));
  // All fixture ceremonies are finished and browser contexts closed; no action links exist.
  await api('PUT', `/${realm}`, { enabled: true });
  const resetGrant = await fetch(`${issuer}/protocol/openid-connect/token`, { method: 'POST',
    body: new URLSearchParams({ client_id: 'webauthn-test', grant_type: 'password',
      username: 'analyst', password: secrets.user_password }) });
  assert.equal(resetGrant.status, 200, 'explicit operator reset restores the demo password flow');
  passed('explicit_demo_reset_preserves_user_and_password_and_forgets_key_enrollment');
  await writeFile(`${run}/browser-report.json`, JSON.stringify({ results, browser: browser.version(),
    physical_yubikey_tested: false, live_realm_changed: false }, null, 2), { mode: 0o600 });
  console.log(JSON.stringify({ passed: results }));
}
