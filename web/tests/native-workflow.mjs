// Native campaign driver. No route interception, cookie injection or API stubs.
// The Rust fixture supplies signed OIDC, GNAP, PostgreSQL and qualified Antalya.
import { launchNativeBrowser, observeNativePage } from './native-browser.mjs';
import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
const [port, now, output] = process.argv.slice(2);
assert.match(port, /^\d+$/);
assert.ok(Number.isFinite(Number(now)));
const transport = await launchNativeBrowser(port);
const browser = transport.browser;
const network = [];
const contexts = [];
const errors = [];
let secureCookie = false;
async function evidenceRows(scope) {
  const table = scope.locator('table');
  assert.equal(await table.count(), 1);
  const headers = (await table.locator('thead th').allTextContents()).map(value => value.trim());
  assert.deepEqual(headers.filter(name => !['Inspect', 'Select'].includes(name)), ['id', 'owner']);
  const indices = ['id', 'owner'].map(name => headers.indexOf(name));
  return table.locator('tbody tr').evaluateAll((rows, positions) =>
    rows.map(row => positions.map(index => row.cells[index].textContent.trim())), indices);
}
async function signin(subject, fragment = '') {
  const context = await browser.newContext({ ignoreHTTPSErrors: true }); // Explicit self-signed laboratory certificate.
  contexts.push(context);
  const page = await context.newPage();
  await observeNativePage(page, network);
  page.setDefaultTimeout(60_000);
  page.on('pageerror', error => errors.push(error.message));
  // Match the fixture's synthetic policy clock. Browser network cookie handling
  // and backend monotonic expiry remain real; no session material is supplied.
  await page.clock.setFixedTime(Number(now) * 1000);
  await page.goto(`https://client.example/${fragment}`);
  await page.getByRole('link', { name: 'Sign in', exact: true }).click();
  await page.getByLabel('Analyst', { exact: true }).selectOption(subject);
  await page.getByRole('button', { name: 'Continue as test analyst' }).click();
  await page.getByRole('button', { name: 'Sign out', exact: true }).waitFor();
  const cookie = (await context.cookies('https://client.example/')).find(c => c.name === '__Host-lookout_session');
  assert.ok(cookie?.secure && cookie.httpOnly && cookie.path === '/' && cookie.sameSite === 'Lax');
  secureCookie = true;
  return page;
}
async function execute(page, caseId) {
  const received = page.waitForResponse(response => response.request().method() === 'POST'
    && response.url().endsWith(`/api/cases/${caseId}/queries`));
  await page.getByRole('button', { name: 'Run query', exact: true }).click();
  const response=await received;
  assert.equal(response.status(), 200, 'The deliberate query did not complete');
  const completed = await response.json();
  const layers = completed.guard?.row_policy_layers;
  assert.ok(Number.isSafeInteger(layers) && layers > 0);
  assert.deepEqual(completed.guard, {version:1,policy_language:'cedar',row_policy_layers:layers,
    field_policy_language:'cedar',field_restrictions:'checked',read_only:true,diagnostics:'protected'});
  await page.getByText('SQL guard and query', {exact:true}).click();
  const guard = page.getByRole('region', {name:'Applied policies',exact:true});
  await guard.getByText(`Cedar · ${layers} row policy ${layers === 1 ? 'layer' : 'layers'}`, {exact:true}).waitFor();
  assert.equal(await guard.getByText('Read-only execution.', {exact:true}).isVisible(), true);
  assert.ok((await guard.innerText()).includes(completed.id));
  const operation=response.request().postDataJSON().operation_id;
  assert.match(operation,/^[0-9a-f-]{36}$/);
  // Replay the exact browser command against the real service. The claim must
  // refuse it before another native enrollment or telemetry execution occurs.
  const replay=await page.evaluate(async ({path,body})=>{
    const session=await fetch('/auth/session',{credentials:'same-origin'}).then(r=>r.json());
    const response=await fetch(path,{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json','x-csrf-token':session.csrf},body});
    return {status:response.status,body:await response.json()};
  },{path:`/api/cases/${caseId}/queries`,body:response.request().postData()});
  assert.equal(replay.status,409);
  assert.equal(replay.body.error,'execution_already_started');
  return operation;
}
try {
  const alice = await signin('alice');
  await alice.locator('.alert-card').first().click();
  assert.equal(await alice.getByTestId('alert-context').innerText(), 'LSASS process access was observed. Approval information was not supplied.');
  await alice.getByRole('button', { name: 'Save investigation', exact: true }).click();
  await alice.getByRole('link', {name:'Share investigation'}).waitFor();
  await alice.getByRole('heading', { name: 'Native investigation', exact: true }).waitFor();
  const caseId = new URL(alice.url()).hash.slice('#case/'.length);
  assert.match(caseId, /^[0-9a-f-]{36}$/);
  await alice.getByLabel('SQL', { exact: true }).fill('SELECT id,owner FROM logs ORDER BY id LIMIT 5');
  await alice.getByLabel('From (UTC)').fill('2026-11-27T10:00');
  await alice.getByLabel('To (UTC)').fill('2026-11-27T10:01');
  const aliceOperation=await execute(alice, caseId);
  await alice.getByRole('checkbox', { name: 'Select result row 1' }).check();
  await alice.getByRole('checkbox', { name: 'Select result row 3' }).check();
  await alice.getByLabel('Evidence label').fill('Browser owner observations');
  await alice.getByLabel('Investigation note').fill('Observed owner rows; review their surrounding activity.');
  const saved = alice.waitForResponse(response => response.request().method() === 'POST' && response.url().endsWith(`/api/cases/${caseId}/evidence`));
  await alice.getByRole('button', { name: 'Save evidence and note' }).click();
  const response = await saved;
  assert.equal(response.status(), 201);
  const evidenceId = (await response.json()).evidence_id;
  await alice.getByText('Evidence and note saved', { exact: true }).waitFor();
  const bob = await signin('bob', `#case/${caseId}`);
  await bob.getByRole('heading', { name: 'Native investigation', exact: true }).waitFor();
  assert.equal(await bob.getByTestId('alert-context').innerText(), 'LSASS process access was observed. Approval information was not supplied.');
  await bob.locator('.investigation-record').evaluate(el=>el.open=true);
  await bob.getByText('Alert details', { exact: true }).click();
  assert.equal(await bob.locator('.conclusion').innerText(), 'Recorded conclusion: unassessed');
  await bob.locator('.evidence-section').evaluate(el=>el.open=true);
  await bob.getByRole('button', { name: 'Open evidence by Alice' }).click();
  await bob.getByRole('heading', { name: 'Browser owner observations', exact: true }).waitFor();
  assert.equal(await bob.getByTestId('evidence-note').innerText(), 'Observed owner rows; review their surrounding activity.');
  const evidence = bob.locator('.evidence');
  assert.deepEqual(await evidenceRows(evidence), [['1','alice'], ['5','alice']]);
  await bob.screenshot({ path: output.replace(/\.json$/, '.png'), fullPage: true });
  // A deliberate new execution belongs to Bob. Reading Alice's evidence above
  // must not create it or turn her historical authority into Bob's authority.
  // Keep a nonconstant ordering key: this pinned extension leaves LIMIT local
  // when ORDER BY id is eliminated by id=4. The validator correctly refuses it.
  await bob.getByLabel('SQL', { exact: true }).fill('SELECT id,owner FROM logs WHERE id=4 ORDER BY ts,id LIMIT 5');
  await bob.getByLabel('From (UTC)').fill('2026-11-27T10:00');
  await bob.getByLabel('To (UTC)').fill('2026-11-27T10:01');
  const bobOperation=await execute(bob, caseId);
  await bob.getByRole('checkbox', { name: 'Select result row 1' }).check();
  await bob.getByLabel('Evidence label').fill('Bob surrounding activity');
  await bob.getByLabel('Investigation note').fill('Reviewed the additional event. Approval remains unknown.');
  const contributed = bob.waitForResponse(response => response.request().method() === 'POST' && response.url().endsWith(`/api/cases/${caseId}/evidence`));
  await bob.getByRole('button', { name: 'Save evidence and note' }).click();
  const contribution = await contributed;
  assert.equal(contribution.status(), 201);
  const contributionResult = await contribution.json();
  assert.equal(contributionResult.revision, 3);
  assert.notEqual(contributionResult.evidence_id, evidenceId);
  await bob.getByText('Evidence and note saved', { exact: true }).waitFor();
  await bob.locator('.investigation-record').evaluate(el=>el.open=true);
  await bob.locator('.evidence-section').evaluate(el=>el.open=true);
  await bob.getByRole('button', { name: 'Open evidence by bob', exact: true }).click();
  await bob.getByRole('heading', { name: 'Bob surrounding activity', exact: true }).waitFor();
  assert.equal(await bob.getByTestId('evidence-note').innerText(), 'Reviewed the additional event. Approval remains unknown.');
  assert.deepEqual(await evidenceRows(bob.locator('.evidence')), [['4','alice']]);
  await bob.locator('.investigation-record').evaluate(el=>el.open=true);
  await bob.locator('.evidence-section').evaluate(el=>el.open=true);
  await bob.getByRole('button', { name: 'Open evidence by Alice', exact: true }).click();
  await bob.getByRole('heading', { name: 'Browser owner observations', exact: true }).waitFor();
  assert.equal(await bob.getByTestId('evidence-note').innerText(), 'Observed owner rows; review their surrounding activity.');
  assert.deepEqual(await evidenceRows(bob.locator('.evidence')), [['1','alice'], ['5','alice']]);
  await bob.screenshot({ path: output.replace(/\.json$/, '-contribution.png'), fullPage: true });
  await bob.locator('.investigation-record').evaluate(el=>el.open=true);
  await bob.getByRole('button',{name:'Add a question',exact:true}).click();
  await bob.getByLabel('Question / objective').fill('Was the observed access approved?');
  await bob.getByLabel('Responsible analyst').selectOption({label:'bob'});
  await bob.getByLabel('Assessment',{exact:true}).selectOption('unknown');
  await bob.locator('.questions input[type="checkbox"]').first().check();
  const questionSaved=bob.waitForResponse(r=>r.request().method()==='POST' && r.url().endsWith('/questions'));
  await bob.getByRole('button',{name:'Save question',exact:true}).click();
  assert.equal((await questionSaved).status(),200);
  await bob.getByText('Was the observed access approved?',{exact:true}).waitFor();
  const charlie = await signin('charlie', `#case/${caseId}`);
  await charlie.getByRole('heading', { name: 'Native investigation', exact: true }).waitFor();
  await charlie.locator('.investigation-record').evaluate(el=>el.open=true);
  await charlie.locator('.evidence-section').evaluate(el=>el.open=true);
  await charlie.getByRole('button', { name: 'Open evidence by Alice' }).click();
  await charlie.getByText('Access refused under your current permissions.').waitFor();
  assert.equal(await charlie.getByTestId('evidence-note').count(), 0);
  await bob.getByRole('button', { name: 'Sign out', exact: true }).click();
  await bob.getByRole('link', { name: 'Sign in', exact: true }).waitFor();
  assert.equal(await bob.getByTestId('evidence-note').count(), 0);
  assert.deepEqual(errors, []);
  await writeFile(output, JSON.stringify({ case_id: caseId, evidence_id: evidenceId,
    bob_evidence_id: contributionResult.evidence_id, bob_contributed: true,
    alice_operation_id:aliceOperation,bob_operation_id:bobOperation,question_saved:true,duplicate_execution_refused:true,
    bob_read: true, charlie_denied: true, guard_visible: true, secure_http_only_cookie: secureCookie }) + '\n');
} catch (error) {
  for (const [index, context] of contexts.entries()) {
    const page = context.pages()[0];
    if (page) { await page.screenshot({ path: output.replace(/\.json$/, `-failure-${index}.png`), fullPage: true }); console.error(await page.locator('body').innerText()); }
  }
  throw error;
} finally {
  const fetchDiagnostics=[];
  for(const context of browser.contexts())for(const page of context.pages()){
    try{fetchDiagnostics.push(await page.evaluate(()=>window.__lookoutFetchDiagnostics??[]));}catch{fetchDiagnostics.push([]);}
  }
  await writeFile(output.replace(/\.json$/, '-transport.json'),JSON.stringify({browser:process.env.LOOKOUT_TEST_BROWSER??'chromium',network,fetch:fetchDiagnostics})+'\n');
  await browser.close(); await transport.close();
}
