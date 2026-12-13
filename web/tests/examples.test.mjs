// Browser UI contracts with HTTP fixtures; these do not qualify native execution.
import { before, after, test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { chromium } from 'playwright';

let server, browser, origin;
before(async () => {
  const root = path.resolve('dist');
  server = createServer(async (req, res) => {
    try {
      const file = path.resolve(root, '.' + new URL(req.url, 'http://localhost').pathname, req.url === '/' ? 'index.html' : '');
      if (!file.startsWith(root + path.sep)) throw new Error('outside site');
      const bytes = await readFile(file);
      res.writeHead(200, { 'content-type': ({ '.html': 'text/html', '.js': 'application/javascript', '.css': 'text/css' })[path.extname(file)] ?? 'application/octet-stream' });
      res.end(bytes);
    } catch { res.writeHead(404); res.end(); }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch({ headless: true, ...(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {}) });
});
after(async () => {
  await browser?.close();
  await new Promise(resolve => server ? server.close(resolve) : resolve());
});

const alert = '00000000-0000-4000-8000-000000000001';
const caseId = '00000000-0000-4000-8000-000000000002';
const team = '00000000-0000-4000-8000-000000000003';
const searchId = '00000000-0000-4000-8000-000000000004';
const proposalId = '00000000-0000-4000-8000-000000000005';

test('same-title investigations remain distinct and display their creation times', async () => {
  const context = await browser.newContext();
  const page = await context.newPage();
  const cases = [
    { id: caseId, title: 'Authorization review', status: 'open', revision: 1, created_at: '2026-11-28T07:26:21.315177Z' },
    { id: proposalId, title: 'Authorization review', status: 'open', revision: 2, created_at: '2026-11-28T07:26:45Z' },
  ];
  await page.route('**/auth/session', route => route.fulfill({ json: { issuer: 'https://id.example', subject: 'alice', csrf: 'csrf', expires_at: Math.floor(Date.now()/1000)+3600 } }));
  await page.route('**/api/alerts', route => route.fulfill({ json: [{ id: alert, title: 'Demo alert', source: 'pipelinr', external_id: 'demo-1', revision: '1', observed_at: '2026-11-27T10:30:00Z', context: null, cases }] }));
  try {
    await page.goto(origin);
    await page.getByText('Investigations (2)', { exact: true }).click();
    assert.equal(await page.locator('.case-link').count(), 2);
    assert.match(await page.locator('.case-link').nth(0).innerText(), /2026-11-28 07:26:21\.315 UTC/);
    assert.match(await page.locator('.case-link').nth(1).innerText(), /2026-11-28 07:26:45 UTC/);
  } finally { await context.close(); }
});

for (const previous of ['proposal', 'saved search']) {
  test(`loading an example preserves UTC, does not execute, and clears ${previous} attribution`, async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    const writes = [], requests = [], errors = [];
    const catalogueResponse = Promise.withResolvers();
    const published = { id: alert, team_id: team, source: 'pipelinr', external_id: 'demo-1', revision: '1', title: 'Demo alert', context: null, observed_at: '2026-11-27T10:30:00Z', cases: [] };
    const saved = { id: searchId, team_id: team, title: 'Prior search', sql: 'SELECT count(*) FROM logs', visibility: 'private', revision: 1 };
    page.on('pageerror', error => errors.push(error.message));
    const handle = async route => {
      const request = route.request(), pathname = new URL(request.url()).pathname;
      requests.push(pathname);
      const json = body => route.fulfill({ contentType: 'application/json', body: JSON.stringify(body) });
      if (pathname === '/auth/session') return json({ issuer: 'https://id.example', subject: 'alice', csrf: 'csrf', expires_at: Math.floor(Date.now() / 1000) + 3600 });
      if (pathname === '/api/alerts') return json([published]);
      if (request.method() === 'POST') writes.push({ path: pathname, body: request.postDataJSON() });
      if (pathname.endsWith('/catalogue')) {
        if (previous === 'proposal') await catalogueResponse.promise;
        return json({ relation: 'logs', columns: [], generation: { available: true } });
      }
      if (pathname.endsWith('/sql-proposals')) return json({ id: proposalId, proposal: { kind: 'candidate', sql: saved.sql, assumptions: [] }, reference_time: published.observed_at, expires_in_seconds: 900, catalogue_digest: 'demo' });
      if (pathname.endsWith(`/searches/${searchId}`)) return json(saved);
      if (pathname.endsWith('/searches')) return json({ items: [saved], next_after: null });
      if (pathname === '/api/cases') return json({ id: caseId });
      if (pathname === `/api/cases/${caseId}`) return json({ id: caseId, team_id: team, title: 'Demo alert', revision: 1, status: 'open', conclusion: null, alert: published, recent_evidence: [], recent_activity: [] });
      if (pathname.endsWith('/queries')) return json({ id: proposalId, rows: [], query: request.postDataJSON(), completion: 'complete' });
      errors.push(`Unexpected request: ${pathname}`);
      return json({});
    };
    await page.route('**/auth/**', handle);
    await page.route('**/api/**', handle);
    try {
      await page.goto(origin);
      await page.getByLabel('SQL', { exact: true }).waitFor();
      await page.getByLabel('From (UTC)').fill('2026-11-20T03:04:05.123');
      await page.getByLabel('To (UTC)').fill('2026-11-21T06:07:08.456');
      if (previous === 'proposal') {
        const catalogueRequest = page.waitForRequest(request => new URL(request.url()).pathname.endsWith('/catalogue'));
        await page.getByText("Tell us what you're looking for", { exact: true }).click();
        await catalogueRequest;
        const question = page.getByLabel('What do you want to find?');
        const suggest = page.getByRole('button', { name: 'Suggest SQL', exact: true });
        assert.ok(await question.isEditable(), 'the local draft stays editable while the catalogue loads');
        await question.fill('Count logs');
        assert.ok(await suggest.isDisabled());
        catalogueResponse.resolve();
        await suggest.click();
        assert.equal(writes.at(-1).body.question, 'Count logs');
        await page.getByRole('button', { name: 'Apply to SQL draft', exact: true }).click();
      } else {
        await page.getByText('Saved searches', { exact: true }).click();
        await page.getByRole('button', { name: 'Prior search', exact: true }).click();
      }
      const beforeLoad = requests.length;
      await page.getByText('SQL examples', { exact: true }).click();
      const examples = page.getByRole('region', { name: 'Example queries' });
      const buttons = examples.getByRole('button', { name: /^Load / });
      assert.ok(await buttons.count() > 0);
      let sql;
      for (let index = 0; index < await buttons.count(); index++) {
        sql = await examples.locator('pre').nth(index).innerText();
        assert.match(sql, /^SELECT /);
        await buttons.nth(index).click();
        assert.equal(await page.getByLabel('SQL', { exact: true }).inputValue(), sql);
      }
      assert.equal(await page.getByLabel('From (UTC)').inputValue(), '2026-11-20T03:04:05.123');
      assert.equal(await page.getByLabel('To (UTC)').inputValue(), '2026-11-21T06:07:08.456');
      assert.equal(requests.length, beforeLoad, 'loading a sample contacted the backend');
      assert.equal(writes.filter(value => !value.path.endsWith('/sql-proposals')).length, 0, 'loading saved or ran an investigation');
      assert.equal(await page.getByRole('button', { name: 'Update saved search', exact: true }).count(), 0);
      assert.equal(await page.getByText('Saved SQL loaded into the draft. Review the current time window before running.', { exact: true }).count(), 0);
      assert.equal(await page.getByText('Suggested SQL applied to the draft. Run query remains a separate action.', { exact: true }).count(), 0);
      await page.getByRole('button', { name: 'Run query', exact: true }).click();
      await page.getByRole('heading', { name: 'Query results', exact: true }).waitFor();
      const submission = writes.find(value => value.path.endsWith('/queries')).body;
      assert.equal(submission.sql, sql);
      assert.equal(submission.from, '2026-11-20T03:04:05.123Z');
      assert.equal(submission.to, '2026-11-21T06:07:08.456Z');
      assert.equal(submission.proposal_id, undefined);
      assert.equal(submission.search_id, undefined);
      assert.deepEqual(errors, []);
    } finally { catalogueResponse.resolve(); await context.close(); }
  });
}
