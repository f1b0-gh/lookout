// Confirm a real Keycloak registration attempt is refused by the selected virtual device.
import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';

export async function verifyEs384Refusal(session, readCredentials, run, browser, results) {
  const { page, cdp, authenticatorId } = session;
  let offered;
  await page.exposeFunction('recordWebAuthnAlgorithms', algorithms => { offered = algorithms; });
  await page.evaluate(() => {
    const create = navigator.credentials.create.bind(navigator.credentials);
    navigator.credentials.create = async options => {
      await window.recordWebAuthnAlgorithms(options.publicKey.pubKeyCredParams.map(p => p.alg));
      return create(options);
    };
  });
  const [submitted] = await Promise.all([
    page.waitForRequest(request => request.method() === 'POST'
      && new URL(request.url()).pathname.includes('/login-actions/required-action'), { timeout: 90000 }),
    page.getByRole('button', { name: /register/i }).click(),
  ]);
  assert.deepEqual(offered, [-35]);
  const form = new URLSearchParams(submitted.postData());
  assert.match(form.get('error') ?? '', /NotAllowedError|NotSupportedError/);
  assert.ok(!form.get('attestationObject'));
  await submitted.response();
  assert.equal((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length, 0);
  assert.equal((await readCredentials()).filter(c => c.type === 'webauthn-passwordless').length, 0);
  await writeFile(`${run}/browser-report.json`, JSON.stringify({
    results: [...results, 'es384_only_registration_refused_without_credential'],
    browser: browser.version(), offered_algorithms: offered, es384_enrollment_tested: false,
    physical_yubikey_tested: false, live_realm_changed: false,
  }, null, 2), { mode: 0o600 });
}
