// Opt-in headless checks against the running demo, using its real OIDC provider.
// Prepare an isolated Firefox profile containing the public local CA first.
// No TLS bypass, request interception, injected session or new investigation.
import { firefox } from 'playwright';
import assert from 'node:assert/strict';
import { readFile, realpath, stat, open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { assertExpectedLogin, openArtifact, writeArtifact } from './local-backend-security.ts';
import { observeNativePage } from './native-browser.mjs';

async function screenshot(page, path) {
  const bytes = await page.screenshot({ fullPage: true });
  assert.ok(bytes.length < 8 * 1024 * 1024);
  const picture = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { await picture.writeFile(bytes); } finally { await picture.close(); }
}

async function failureState(page) {
  if (!page) return null;
  let timer;
  try {
    return await Promise.race([
      page.evaluate(() => {
        const url = new URL(location.href);
        const notice = document.querySelector('.notice');
        const known = ['Your session ended. Sign in to continue.',
          'This operation is unavailable.',
          'Could not read this information. Check your connection and try again.',
          'Permissions changed. Reload access before reopening this case.',
          'Access refused under your current permissions.'];
        return { origin: url.origin, path: url.pathname, now_seconds: Date.now() / 1000,
          ready_state: document.readyState, visibility: document.visibilityState,
          signed_in: Array.from(document.querySelectorAll('button')).some(node => node.textContent === 'Sign out'),
          selected_case_count: document.querySelectorAll('.case-link[aria-current="page"]').length,
          result_sections: document.querySelectorAll('.results').length,
          result_heading_count: Array.from(document.querySelectorAll('h1,h2,h3')).filter(node => node.textContent === 'Query results').length,
          query_history_count: document.querySelectorAll('.query-history').length,
          status_working: document.querySelector('[role="status"]')?.textContent === 'Working…',
          notice_present: !!notice, known_notice: known.find(value => notice?.textContent?.includes(value)) ?? null };
      }),
      new Promise(resolve => { timer = setTimeout(() => resolve({ unavailable: true }), 2000); }),
    ]);
  } catch { return { unavailable: true }; }
  finally { clearTimeout(timer); }
}

async function main() {
  const [credentialsPath, profile, output, nativeContract] = process.argv.slice(2);
  const artifact = await openArtifact(output, true);
  assert.equal(await realpath(profile), profile);
  const metadata = await stat(profile);
  assert.ok(metadata.isDirectory() && metadata.uid === process.getuid() && (metadata.mode & 0o077) === 0);
  const credentials = JSON.parse(await readFile(credentialsPath, 'utf8'));
  const native = nativeContract ? JSON.parse(await readFile(nativeContract, 'utf8')) : null;
  if (native) {
    assert.ok(Number.isSafeInteger(native.expires_at) && native.expires_at > Date.now() / 1000);
    for (const actor of ['alice', 'bob']) {
      assert.ok(Array.isArray(native[actor]) && native[actor].length > 0);
      assert.ok(native[actor].some(query => query.status === 200));
    }
  }
  const origin = 'https://localhost:4349';
  let context, page;
  const errors = [], writes = [], checks = [], network = [];
  let nativeExecutions = 0, nativeAttempts = 0, proposalRequests = 0;
  let sessionExpiry = null, retainedPayloadTypes = null;
  const started = Date.now();
  let stage = 'browser startup';
  const progress = value => {
    stage = value;
    console.log(JSON.stringify({ event: 'local_demo_stage', stage, elapsed_ms: Date.now() - started,
      native_attempts: nativeAttempts, native_executions: nativeExecutions, proposal_requests: proposalRequests }));
  };
  try {
    context = await firefox.launchPersistentContext(profile, { headless: true, ignoreHTTPSErrors: false });
    await context.clearCookies();
    page = await context.newPage();
    await observeNativePage(page, network, {fetchDiagnostics:process.env.LOOKOUT_FETCH_DIAGNOSTICS !== '0'});
    page.setDefaultTimeout(60_000);
    page.on('pageerror', error => { if (errors.length < 16) errors.push(error.name); });
    page.on('response', async response => {
      if (new URL(response.url()).pathname === '/auth/session' && response.status() === 200) {
        try {
          const value = await response.json();
          if (Number.isSafeInteger(value.expires_at)) sessionExpiry = value.expires_at;
        } catch { /* Passive diagnostics never alter the browser response. */ }
      }
    });
    page.on('request', request => {
      const path = new URL(request.url()).pathname;
      if (request.method() === 'POST' && path.startsWith('/api/')) {
        writes.push(path);
        if (/\/api\/cases\/[^/]+\/queries$/.test(path)) nativeAttempts++;
        if (path.endsWith('/sql-proposals')) proposalRequests++;
      }
    });
    progress('TLS and anonymous access');
    assert.equal((await page.goto(origin)).status(), 200);
    assert.equal(await page.evaluate(async () => (await fetch('/api/alerts')).status), 401);
    checks.push('browser trusts CA without TLS bypass', 'anonymous alerts refused');
    for (const name of ['alice', 'bob', 'outsider']) {
      progress(`${name}: real OIDC login`);
      await page.getByRole('link', { name: 'Sign in', exact: true }).click();
      await page.locator('#username').waitFor();
      assertExpectedLogin(page.url(), await page.locator('#kc-form-login').evaluate(form => form.action), 'http://127.0.0.1:4350/realms/lookout');
      const user = credentials.find(user => user.name === name);
      assert.ok(user);
      await page.locator('#username').fill(user.name);
      await page.locator('#password').fill(user.password);
      const callback = page.waitForResponse(response => new URL(response.url()).pathname === '/auth/callback');
      await page.locator('#kc-login').click();
      assert.equal((await callback).status(), 303);
      await page.waitForURL(url => url.origin === origin && url.pathname === '/');
      await page.waitForLoadState('domcontentloaded');
      await page.getByRole('button', { name: 'Sign out', exact: true }).waitFor();
      const cookie = (await context.cookies(origin)).find(cookie => cookie.name === '__Host-lookout_session');
      assert.ok(cookie?.secure && cookie.httpOnly && cookie.sameSite === 'Lax');
      const inbox = await page.evaluate(async () => {
        const response = await fetch('/api/alerts');
        return { status: response.status, value: await response.json() };
      });
      if (name === 'outsider') {
        assert.equal(inbox.status, 403);
        await page.getByText('Access refused under your current permissions.', { exact: true }).waitFor();
        assert.equal(await page.locator('.case-link').count(), 0);
        checks.push('outsider denied by actual backend');
      } else {
        progress(`${name}: existing investigations and examples`);
        assert.equal(inbox.status, 200);
        const alertIndex = inbox.value.findIndex(alert => alert.cases.length > 0);
        const alert = inbox.value[alertIndex];
        assert.ok(alert, 'qualification needs an existing investigation');
        assert.equal(new Set(alert.cases.map(item => item.id)).size, alert.cases.length);
        await page.getByLabel('SQL', { exact: true }).waitFor();
        const alertItem = page.locator('.alerts > li').nth(alertIndex);
        await alertItem.locator('.alert-card').click();
        await alertItem.locator('.alert-investigations > summary').click();
        const links = alertItem.locator('.case-link');
        assert.equal(await links.count(), alert.cases.length);
        const before = writes.length;
        for (let index = 0; index < alert.cases.length; index++) {
          assert.ok(Number.isFinite(Date.parse(alert.cases[index].created_at)));
          const expectedTime = new Date(alert.cases[index].created_at).toISOString()
            .replace('T', ' ').replace('.000Z', 'Z').replace('Z', ' UTC');
          assert.equal(await links.nth(index).locator('small').innerText(), `${alert.cases[index].status} · ${expectedTime}`);
          const opened = page.waitForResponse(response => new URL(response.url()).pathname === `/api/cases/${alert.cases[index].id}`);
          await links.nth(index).click();
          assert.equal((await opened).status(), 200);
          await page.getByRole('link', { name: 'Share investigation', exact: true }).waitFor();
        }
        const history = page.locator('.query-history');
        await history.locator(':scope > summary').click();
        const retained = history.getByRole('button', { name: 'Open result', exact: true });
        if (await retained.count()) {
          progress(`${name}: retained result recovery`);
          const recovered = page.waitForResponse(response => response.request().method() === 'GET'
            && /\/api\/cases\/[^/]+\/queries\/[^/]+$/.test(new URL(response.url()).pathname));
          await retained.first().click();
          const response = await recovered;
          assert.equal(response.status(), 200);
          const result = await response.json();
          retainedPayloadTypes = { execution_object: !!result.execution && typeof result.execution === 'object',
            rows_array: Array.isArray(result.execution?.rows),
            query_object: !!result.execution?.query && typeof result.execution.query === 'object',
            query_sql_string: typeof result.execution?.query?.sql === 'string',
            completion_complete: result.execution?.completion === 'complete',
            guard_present: Object.hasOwn(result.execution ?? {}, 'guard') };
          assert.equal(result.execution.completion, 'complete');
          assert.equal(Object.hasOwn(result.execution, 'guard'), false);
          await page.getByRole('heading', { name: 'Query results', exact: true }).waitFor();
          checks.push(`${name}: retained result reopens under current policy without executing SQL`);
        }
        const from = await page.getByLabel('From (UTC)').inputValue();
        const to = await page.getByLabel('To (UTC)').inputValue();
        const listed = page.waitForResponse(response => /\/api\/teams\/[^/]+\/searches$/.test(new URL(response.url()).pathname));
        await page.getByText('Saved searches', { exact: true }).click();
        const searches = await listed;
        assert.equal(searches.status(), 200);
        const savedItems = (await searches.json()).items;
        if (savedItems.length) {
          const loaded = page.waitForResponse(response => new URL(response.url()).pathname.endsWith(`/searches/${savedItems[0].id}`));
          await page.locator('.saved-searches .record-list button').first().click();
          const saved = await loaded;
          assert.equal(saved.status(), 200);
          const value = await saved.json();
          await page.getByText('Saved SQL loaded into the draft. Review the current time window before running.', { exact: true }).waitFor();
          assert.equal(await page.getByLabel('SQL', { exact: true }).inputValue(), value.sql);
          checks.push(`${name}: saved search loads without execution`);
        }
        await page.getByText('SQL examples', { exact: true }).click();
        const examples = page.getByRole('region', { name: 'Example queries' });
        const buttons = examples.getByRole('button', { name: /^Load / });
        assert.equal(await buttons.count(), 3);
        for (let index = 0; index < await buttons.count(); index++) {
          const sql = await examples.locator('pre').nth(index).innerText();
          await buttons.nth(index).click();
          assert.equal(await page.getByLabel('SQL', { exact: true }).inputValue(), sql);
        }
        assert.equal(await page.getByLabel('From (UTC)').inputValue(), from);
        assert.equal(await page.getByLabel('To (UTC)').inputValue(), to);
        assert.equal(writes.length, before, 'opening cases or loading examples wrote to the backend');
        assert.equal(await page.getByRole('button', { name: 'Update saved search', exact: true }).count(), 0);
        assert.equal(await page.getByText('Saved SQL loaded into the draft. Review the current time window before running.', { exact: true }).count(), 0);
        checks.push(`${name}: all existing cases open, dates distinguish same titles, three examples preserve UTC without writes`);
        if (native) {
          progress(`${name}: native catalogue`);
          assert.ok(Date.now() / 1000 < native.expires_at, 'source enrollment expired before native checks');
          const catalogueResponse = page.waitForResponse(response => new URL(response.url()).pathname.endsWith('/catalogue'));
          await page.getByText("Tell us what you're looking for", { exact: true }).click();
          const catalogue = await catalogueResponse;
          assert.equal(catalogue.status(), 200);
          const fields = await catalogue.json();
          assert.equal(fields.columns.some(column => column.name === 'message'), native.message_visible?.includes(name) ?? false,
            'catalogue must reflect this analyst’s actual field rights');
          assert.equal(fields.generation.available, native.generation_available ?? false);
          if (!fields.generation.available) {
            await page.getByText('SQL suggestions are unavailable for this team.', { exact: true }).waitFor();
            await page.getByLabel('What do you want to find?').fill('Show the latest permitted events');
            assert.equal(await page.getByRole('button', { name: 'Suggest SQL', exact: true }).isDisabled(), true);
          }
          if (native.wildcard) assert.deepEqual(fields.functions, ['wc_match']);
          checks.push(`${name}: native catalogue respects field rights and reports model availability`);
          for (const query of native[name]) {
            progress(`${name}: ${query.label}`);
            assert.ok(Date.now() / 1000 < native.expires_at, 'source enrollment expired before query');
            await page.getByLabel('From (UTC)').fill(native.from);
            await page.getByLabel('To (UTC)').fill(native.to);
            if (query.question_title) {
              const draft = await page.getByLabel('SQL', { exact: true }).inputValue();
              const previousExecutions = writes.filter(path => /\/api\/cases\/[^/]+\/queries$/.test(path)).length;
              await page.getByRole('button', { name: `Use ${query.question_title} question`, exact: true }).click();
              const proposed = page.waitForResponse(response => response.request().method() === 'POST'
                && new URL(response.url()).pathname.endsWith('/sql-proposals'));
              progress(`${name}: model proposal requested`);
              await page.getByRole('button', { name: 'Suggest SQL', exact: true }).click();
              const proposalResponse = await proposed;
              assert.equal(proposalResponse.status(), 200);
              const proposal = await proposalResponse.json();
              progress(`${name}: model proposal received`);
              assert.equal(proposal.proposal.kind, 'candidate');
              assert.ok(proposal.id);
              assert.equal(await page.getByLabel('SQL', { exact: true }).inputValue(), draft);
              if (query.wildcard) assert.match(proposal.proposal.sql, /\bwc_match\s*\(/i);
              await page.getByRole('button', { name: 'Apply to SQL draft', exact: true }).click();
              assert.equal(await page.getByLabel('SQL', { exact: true }).inputValue(), proposal.proposal.sql);
              assert.equal(writes.filter(path => /\/api\/cases\/[^/]+\/queries$/.test(path)).length, previousExecutions,
                'suggesting or applying SQL must not execute it');
            } else {
              await page.getByLabel('SQL', { exact: true }).fill(query.sql);
            }
            const executed = page.waitForResponse(response => response.request().method() === 'POST' && /\/api\/cases\/[^/]+\/queries$/.test(new URL(response.url()).pathname));
            progress(`${name}: ${query.label}: explicit execution`);
            await page.getByRole('button', { name: 'Run query', exact: true }).click();
            const response = await executed;
            assert.ok(Date.now() / 1000 < native.expires_at, 'source enrollment expired during query');
            assert.equal(response.status(), query.status);
            nativeExecutions++;
            progress(`${name}: ${query.label}: response status matched`);
            if (query.status === 200) {
              const result = await response.json();
              assert.equal(result.completion, 'complete');
              if (query.expected_counts) {
                assert.equal(result.rows.length, Object.keys(query.expected_counts).length);
                const counts = Object.fromEntries(result.rows.map(row => {
                  const values = Object.entries(row).filter(([key]) => key !== 'owner').map(([,value]) => value);
                  assert.equal(values.length, 1);
                  assert.equal(typeof values[0], 'number');
                  return [row.owner, values[0]];
                }));
                assert.deepEqual(counts, query.expected_counts);
              } else if (query.expected_ids) {
                assert.deepEqual(result.rows.map(row => row.id), query.expected_ids);
                assert.ok(result.rows.every(row => row.owner === query.expected_owner));
                if (query.expected_timestamps) {
                  assert.ok(result.rows.every(row => Object.values(row).some(value => typeof value === 'string'
                    && Date.parse(value) === Date.parse(query.expected_timestamps[row.id]))),
                  'generated result must include each requested event timestamp');
                }
                if (query.wildcard) assert.ok(result.rows.every(row => row.message.includes('token expired')));
              } else {
                assert.deepEqual(result.rows, query.rows);
              }
              assert.deepEqual(result.guard, {version:1,policy_language:'cedar',
                field_policy_language:native.field_policy_language ?? 'cedar',row_policy_layers:1,
                field_restrictions:'checked',read_only:true,diagnostics:'protected'});
              if (query.question_title) assert.deepEqual(result.origin, { kind: 'generation', edited: false });
              await page.getByRole('heading', { name: 'Query results', exact: true }).waitFor();
              const details = page.locator('.results details').filter({has:page.getByText('SQL guard and query',{exact:true})});
              if (!(await details.evaluate(element => element.open))) await details.locator('summary').click();
              await page.getByRole('region',{name:'Applied policies',exact:true}).getByText('Cedar · 1 row policy layer',{exact:true}).waitFor();
              if (native.field_policy_language === 'dogwood') {
                await page.getByRole('region', {name:'Applied policies',exact:true}).getByText('Dogwood · field access', {exact:true}).waitFor();
              }
              if (name === 'alice' && query === native[name][0]) await screenshot(page, output.replace(/\.json$/, '-guard.png'));
            } else {
              assert.deepEqual(await response.json(), { error: query.error });
            }
            checks.push(`${name}: ${query.label}`);
          }
          for (const title of native.clarifications?.[name] ?? []) {
            progress(`${name}: ${title} needs clarification`);
            const draft = await page.getByLabel('SQL', { exact: true }).inputValue();
            const previousExecutions = writes.filter(path => /\/api\/cases\/[^/]+\/queries$/.test(path)).length;
            await page.getByRole('button', { name: `Use ${title} question`, exact: true }).click();
            const proposed = page.waitForResponse(response => response.request().method() === 'POST'
              && new URL(response.url()).pathname.endsWith('/sql-proposals'));
            await page.getByRole('button', { name: 'Suggest SQL', exact: true }).click();
            const response = await proposed;
            assert.equal(response.status(), 200);
            const proposal = await response.json();
            progress(`${name}: model clarification received`);
            assert.equal(proposal.proposal.kind, 'needs_clarification');
            assert.equal(proposal.id, null);
            assert.equal(await page.getByRole('button', { name: 'Apply to SQL draft', exact: true }).count(), 0);
            assert.equal(await page.getByLabel('SQL', { exact: true }).inputValue(), draft);
            assert.equal(writes.filter(path => /\/api\/cases\/[^/]+\/queries$/.test(path)).length, previousExecutions);
            checks.push(`${name}: unavailable field prompts clarification without execution`);
          }
        }
        if (name === 'alice') {
          await screenshot(page, output.replace(/\.json$/, '.png'));
        }
      }
      progress(`${name}: logout`);
      await page.getByRole('button', { name: 'Sign out', exact: true }).click();
      await page.getByRole('link', { name: 'Sign in', exact: true }).waitFor();
      assert.equal(await page.locator('.case-link').count(), 0);
      await context.clearCookies(); // Ensure the next analyst uses a fresh IdP login.
    }
    assert.equal(writes.filter(path => path === '/api/cases').length, 0);
    assert.deepEqual(errors, []);
    await writeArtifact(artifact, JSON.stringify({ headless: true, browser: 'firefox', tls_verified: true, native_execution: nativeExecutions > 0, native_executions: nativeExecutions, created_investigations: 0, native_attempts: nativeAttempts, proposal_requests: proposalRequests, checks }) + '\n');
    console.log(`Local demo: ${checks.length} checks passed; native execution ${native ? 'verified' : 'not selected'}.`);
  } catch (error) {
    // Never print request bodies, credentials, cookies or provider pages.
    let fetchDiagnostics = [];
    if (process.env.LOOKOUT_FETCH_DIAGNOSTICS !== '0' && page && new URL(page.url()).origin === origin) {
      try { fetchDiagnostics = await page.evaluate(() => window.__lookoutFetchDiagnostics ?? []); }
      catch { /* The page may have closed while the request failed. */ }
    }
    const locations = error.stack?.match(/local-demo\.mjs:\d+:\d+/g) ?? [];
    console.error(`Local demo check failed at ${stage}: ${error.name} (${locations.join(', ')})`);
    await writeArtifact(artifact, JSON.stringify({ headless: true, passed: false, stage,
      error: error.name, locations, checks, native_executions: nativeExecutions,
      native_attempts: nativeAttempts, proposal_requests: proposalRequests, session_expires_at: sessionExpiry,
      page_errors: errors, retained_payload_types: retainedPayloadTypes,
      dom: await failureState(page), network, fetchDiagnostics }) + '\n');
    throw new Error('Local demo verification failed');
  } finally {
    await context?.close();
    await artifact.close();
  }
}
await main().catch(() => { process.exitCode = 1; });
