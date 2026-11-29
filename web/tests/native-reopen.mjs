// Second application process: genuine new OIDC login, retained current policy,
// and existing PostgreSQL investigation. No routes or cookies are injected.
import { launchNativeBrowser, observeNativePage } from './native-browser.mjs';
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
const [port, now, original, output] = process.argv.slice(2);
assert.match(port, /^\d+$/);
assert.ok(Number.isFinite(Number(now)));
const saved = JSON.parse(await readFile(original, 'utf8'));
assert.match(saved.case_id, /^[0-9a-f-]{36}$/);
const transport = await launchNativeBrowser(port);
const browser = transport.browser;
const network = [];
const pages = [];
const errors = [];
async function evidenceRows(scope) {
  const table = scope.locator('table');
  assert.equal(await table.count(), 1);
  const headers = (await table.locator('thead th').allTextContents()).map(value => value.trim());
  assert.deepEqual(headers.filter(name => !['Inspect', 'Select'].includes(name)), ['id', 'owner']);
  const indices = ['id', 'owner'].map(name => headers.indexOf(name));
  return table.locator('tbody tr').evaluateAll((rows, positions) =>
    rows.map(row => positions.map(index => row.cells[index].textContent.trim())), indices);
}
async function signin(subject) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  await observeNativePage(page, network);
  pages.push(page);
  page.setDefaultTimeout(60_000);
  page.on('pageerror', error => errors.push(error.message));
  await page.clock.setFixedTime(Number(now) * 1000);
  await page.goto(`https://client.example/#case/${saved.case_id}`);
  await page.getByRole('link', { name: 'Sign in', exact: true }).click();
  await page.getByLabel('Analyst', { exact: true }).selectOption(subject);
  const callback = page.waitForResponse(response =>
    new URL(response.url()).pathname === '/auth/callback');
  await page.getByRole('button', { name: 'Continue as test analyst' }).click();
  assert.equal((await callback).status(), 303, 'Fresh OIDC callback was refused');
  await page.getByRole('button', { name: 'Sign out', exact: true }).waitFor();
  const cookie = (await context.cookies('https://client.example/')).find(c => c.name === '__Host-lookout_session');
  assert.ok(cookie?.secure && cookie.httpOnly && cookie.sameSite === 'Lax');
  await page.getByRole('heading', { name: 'Native investigation', exact: true }).waitFor();
  assert.equal(await page.getByTestId('alert-context').innerText(), 'LSASS process access was observed. Approval information was not supplied.');
  await page.getByText('Alert details', {exact:true}).click();
  assert.equal(await page.locator('.conclusion').innerText(), 'Recorded conclusion: unassessed');
  return page;
}
try {
  const bob = await signin('bob');
  const opened = bob.waitForResponse(response => response.url().endsWith(`/evidence/${saved.evidence_id}`));
  await bob.locator('.investigation-record').evaluate(el=>el.open=true);
  await bob.locator('.evidence-section').evaluate(el=>el.open=true);
  await bob.getByRole('button', { name: 'Open evidence by Alice', exact: true }).click();
  assert.equal((await opened).status(), 200);
  await bob.getByRole('heading', { name: 'Browser owner observations', exact: true }).waitFor();
  assert.equal(await bob.getByTestId('evidence-note').innerText(), 'Observed owner rows; review their surrounding activity.');
  assert.deepEqual(await evidenceRows(bob.locator('.evidence')), [['1','alice'], ['5','alice']]);
  await bob.screenshot({ path: output.replace(/\.json$/, '.png'), fullPage: true });
  const contribution = bob.waitForResponse(response => response.url().endsWith(`/evidence/${saved.bob_evidence_id}`));
  await bob.locator('.investigation-record').evaluate(el=>el.open=true);
  await bob.locator('.evidence-section').evaluate(el=>el.open=true);
  await bob.getByRole('button', { name: 'Open evidence by bob', exact: true }).click();
  assert.equal((await contribution).status(), 200);
  await bob.getByRole('heading', { name: 'Bob surrounding activity', exact: true }).waitFor();
  assert.equal(await bob.getByTestId('evidence-note').innerText(), 'Reviewed the additional event. Approval remains unknown.');
  assert.deepEqual(await evidenceRows(bob.locator('.evidence')), [['4','alice']]);
  await bob.locator('.investigation-record').evaluate(el=>el.open=true);
  await bob.getByText('Was the observed access approved?',{exact:true}).waitFor();
  const recovered=bob.waitForResponse(r=>r.request().method()==='GET' && r.url().endsWith(`/queries/${saved.bob_operation_id}`));
  await bob.locator('.query-history').evaluate(el=>el.open=true);
  await bob.getByText('Find an earlier operation',{exact:true}).click();
  await bob.getByLabel('Operation identifier').fill(saved.bob_operation_id);
  await bob.getByRole('button',{name:'Recover by identifier',exact:true}).click();
  const recoveryResponse=await recovered;
  assert.equal(recoveryResponse.status(),200);
  const recovery=await recoveryResponse.json();
  assert.deepEqual(recovery.execution.rows,[{id:4,owner:'alice'}]);
  assert.equal(recovery.delivery,'unknown');
  assert.equal(Object.hasOwn(recovery.execution,'guard'),false,'Historical recovery claimed fresh policy execution');
  await bob.getByText('SQL guard and query',{exact:true}).click();
  assert.equal(await bob.getByRole('region',{name:'Applied policies',exact:true}).count(),0);
  const notOwned=bob.waitForResponse(r=>r.url().endsWith(`/queries/${saved.alice_operation_id}`));
  await bob.getByLabel('Operation identifier').fill(saved.alice_operation_id);
  await bob.getByRole('button',{name:'Recover by identifier',exact:true}).click();
  assert.equal((await notOwned).status(),403);
  const charlie = await signin('charlie');
  const denied = charlie.waitForResponse(response => response.url().endsWith(`/evidence/${saved.evidence_id}`));
  await charlie.locator('.investigation-record').evaluate(el=>el.open=true);
  await charlie.locator('.evidence-section').evaluate(el=>el.open=true);
  await charlie.getByRole('button', { name: 'Open evidence by Alice', exact: true }).click();
  assert.equal((await denied).status(), 403);
  await charlie.getByText('Access refused under your current permissions.').waitFor();
  assert.equal(await charlie.getByTestId('evidence-note').count(), 0);
  assert.deepEqual(errors, []);
  await writeFile(output, JSON.stringify({ case_id: saved.case_id,
    evidence_id: saved.evidence_id, bob_evidence_id: saved.bob_evidence_id,
    bob_read: true, charlie_denied: true, fresh_oidc_login: true, query_recovered:true, other_query_denied:true, question_reopened:true, historical_guard_omitted:true }) + '\n');
} catch (error) {
  for (const [index, page] of pages.entries()) {
    await page.screenshot({ path: output.replace(/\.json$/, `-failure-${index}.png`), fullPage: true });
    console.error(await page.locator('body').innerText());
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
