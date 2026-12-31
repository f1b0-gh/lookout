// UI contract tests against explicit HTTP fixtures. These do not qualify OIDC,
// GNAP, policy or native execution; their network tests live in the Rust crates.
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

const alertId = '00000000-0000-4000-8000-000000000001';
const caseId = '00000000-0000-4000-8000-000000000002';
const queryId = '00000000-0000-4000-8000-000000000003';
const evidenceId = '00000000-0000-4000-8000-000000000004';
const recorded = '2026-11-27T10:30:00Z';
const note = '<img src=x onerror="window.injected=true"> Verify the owning team before drawing a conclusion.';
const publishedContext = '<img src=x onerror="window.contextInjected=true"> LSASS process access was observed. Approval information was not supplied.';
const query = { sql: 'SELECT id, owner FROM events', from: '2026-11-01T00:00:00.000Z', to: '2026-11-02T00:00:00.000Z' };
const rows = [{ id: 1, owner: 'alice' }, { id: 5, owner: 'alice' }];

test('the inbox enables Check approval when Retry-After expires without submitting another request', async () => {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await page.clock.install({time:new Date('2026-01-01T10:00:00Z')});
    await page.clock.pauseAt(new Date('2026-01-01T10:01:00Z'));
    let starts = 0, checks = 0;
    await page.route('**/auth/session', route => route.fulfill({json:{issuer:'local',subject:'alice',csrf:'csrf',expires_at:4102444800}}));
    await page.route('**/api/alerts', route => checks === 3
      ? route.fulfill({json:[{id:alertId,title:'A1 finding',source:'Detectr',cases:[],detectr:{site:'A1'}}]})
      : route.fulfill({status:403,json:{error:'site_grant_required'}}));
    await page.route('**/api/site-grant/start', route => {
      starts++;
      return route.fulfill({json:{state:'interaction',redirect:'https://gnap.gnappy.org/gnap/interact/'+'a'.repeat(64)}});
    });
    await page.route('**/api/site-grant/continue', route => {
      checks++;
      if (checks === 2) return route.fulfill({status:429,headers:{'Retry-After':'5'},json:{error:'site_grant_rate_limited'}});
      return route.fulfill({json:{state:checks === 1 ? 'pending' : 'ready'}});
    });
    await page.goto(origin);
    await page.getByRole('button',{name:'Request site alert access'}).evaluate(button => button.click());
    const check = page.getByRole('button',{name:'Check approval',exact:true});
    await check.evaluate(button => button.click());
    await page.getByText(/GNAP reports that approval is pending/).waitFor();
    await page.clock.fastForward(5000);
    await page.getByText(/Wait 5 seconds, then select Check approval/).waitFor();
    assert.equal(await check.isDisabled(), true);
    await page.clock.fastForward(4000);
    await page.getByText(/Wait 1 second, then select Check approval/).waitFor();
    assert.equal(await check.isDisabled(), true);
    await page.clock.fastForward(1000);
    await page.getByText('Select Check approval to resume the same request.',{exact:true}).waitFor();
    assert.equal(await check.isEnabled(), true);
    await page.clock.fastForward(10000);
    assert.deepEqual({starts,checks}, {starts:1,checks:2});
    await check.evaluate(button => button.click());
    await page.getByRole('button',{name:/A1 finding/}).waitFor();
    assert.deepEqual({starts,checks}, {starts:1,checks:3});
  } finally { await context.close(); }
});

test('a linked site alert opens only its approved source and renders the log as text', async () => {
  const context = await browser.newContext();
  const event = 'e'.repeat(64);
  const resource = `/api/alerts/${alertId}/source-events/${event}`;
  const content = '<Event><img src=x onerror="window.injected=true"></Event>';
  let allowed = false;
  try {
    await context.route('**/auth/session', route => route.fulfill({json:{issuer:'local',subject:'alice',csrf:'csrf',expires_at:4102444800}}));
    await context.route('**/api/alerts', route => route.fulfill({json:[{
      id:alertId,title:'A1 finding',source:'Detectr',cases:[],
      detectr:{site:'A1',publication_id:'a'.repeat(64),source_event_id:event,source_event_path:resource},
    }]}));
    await context.route('**'+resource, route => allowed
      ? route.fulfill({json:{alert_id:alertId,source_event_id:event,content}})
      : route.fulfill({status:403,json:{error:'site_grant_required'}}));
    await context.route('**'+resource+'/grant/start', route => route.fulfill({json:{state:'interaction',redirect:'https://gnap.gnappy.org/gnap/interact/'+'b'.repeat(64)}}));
    await context.route('**'+resource+'/grant/continue', route => {
      allowed = true;
      return route.fulfill({json:{state:'ready'}});
    });
    const page = await context.newPage();
    const mounted = origin+'/team-lookout/';
    await context.route(mounted, async route => route.fulfill({contentType:'text/html',body:await readFile(path.resolve('dist/index.html'))}));
    await page.goto(mounted);
    await page.getByRole('button',{name:/A1 finding/}).click();
    assert.equal(page.url(), mounted);
    assert.equal(await page.getByRole('link',{name:'Open source log',exact:true}).evaluate(node=>node.href), mounted+resource.slice(1));
    await page.getByRole('link',{name:'Open source log',exact:true}).click();
    await page.getByRole('button',{name:'Request source log access'}).click();
    const consent = page.getByRole('link',{name:'Open source log access request',exact:true});
    assert.equal(await consent.getAttribute('href'), 'https://home.gnappy.org/gnap/interact/'+'b'.repeat(64));
    await page.getByRole('button',{name:'Check source log approval'}).click();
    assert.equal(await page.locator('pre').innerText(),content);
    assert.equal(await page.locator('pre img').count(),0);
    allowed = false;
    await page.getByRole('link',{name:'Open source log',exact:true}).click();
    await page.getByRole('button',{name:'Request source log access'}).waitFor();
    assert.equal(await page.locator('pre').count(),0);
  } finally { await context.close(); }
});

test('source approval returns to the exact log in one tab and reuses the issued grant', async () => {
  const context = await browser.newContext();
  const occurrence = 'e'.repeat(64);
  const resource = `/api/alerts/${alertId}/source-events/${occurrence}`;
  const interaction = 'https://home.gnappy.org/gnap/interact/'+'b'.repeat(64);
  let starts = 0, approvals = 0, reads = 0, allowed = false;
  try {
    await context.route('**/auth/session', r=>r.fulfill({json:{issuer:'local',subject:'alice',csrf:'csrf',expires_at:4102444800}}));
    await context.route('**/api/alerts', r=>r.fulfill({json:[{id:'cccccccc-1111-4111-8111-999999999999',title:'Another alert',source:'Detectr',cases:[]},{id:alertId,title:'A1 finding',source:'Detectr',cases:[],detectr:{site:'A1',publication_id:'a'.repeat(64),source_event_id:occurrence,source_event_path:resource}}]}));
    await context.route('**'+resource, r=>{
      reads++; return allowed ? r.fulfill({json:{alert_id:alertId,source_event_id:occurrence,content:'source XML'}}) : r.fulfill({status:403,json:{error:'site_grant_required'}});
    });
    await context.route('**'+resource+'/grant/start', r=>{
      assert.equal(r.request().headers()['lookout-interaction-finish'],'redirect');
      starts++; return r.fulfill({json:{state:'interaction',returns_to_app:true,redirect:interaction}});
    });
    await context.route(interaction, r=>{
      approvals++; allowed = true;
      return r.fulfill({status:303,headers:{location:origin+'/#source'+resource}});
    });
    const page=await context.newPage();
    await page.goto(origin);
    await page.getByRole('button',{name:/A1 finding/}).click();
    await page.getByRole('link',{name:'Open source log',exact:true}).click();
    await page.getByRole('button',{name:'Request source log access'}).click();
    await page.getByRole('link',{name:'Open source log access request',exact:true}).click();
    assert.equal(await page.locator('pre').innerText(),'source XML');
    assert.equal(context.pages().length,1);
    await page.getByRole('link',{name:'Open source log',exact:true}).click();
    assert.equal(await page.locator('pre').innerText(),'source XML');
    allowed=false;
    await page.getByRole('link',{name:'Open source log',exact:true}).click();
    await page.getByRole('button',{name:'Request source log access'}).waitFor();
    assert.equal(await page.locator('pre').count(),0);
    assert.equal(starts,1); assert.equal(approvals,1);
    const priorReads=reads;
    await page.goto(origin+'/#source'+resource.replace(occurrence,'0'.repeat(64)));
    await page.getByRole('button',{name:/Another alert/}).waitFor();
    assert.equal(reads,priorReads);
    assert.equal(await page.locator('pre').count(),0);
  } finally { await context.close(); }
});

test('signing out clears alerts already displayed in another tab', async () => {
  const context = await browser.newContext();
  let signedIn = true;
  let csrf = 'first-session';
  try {
    await context.route('**/auth/session', route => signedIn
      ? route.fulfill({json:{issuer:'local',subject:'alice',csrf,expires_at:4102444800}})
      : route.fulfill({status:401,json:{error:'invalid_session'}}));
    await context.route('**/api/alerts', route => signedIn
      ? route.fulfill({json:[{id:alertId,title:'Alert in two tabs',source:'pipelinr',external_id:'event',revision:'1',cases:[]}]})
      : route.fulfill({status:401,json:{error:'invalid_session'}}));
    await context.route('**/auth/logout', route => {
      assert.equal(route.request().method(), 'POST');
      if (route.request().headers()['x-csrf-token'] !== csrf)
        return route.fulfill({status:403,json:{error:'invalid_csrf'}});
      signedIn = false;
      return route.fulfill({status:204});
    });
    const first = await context.newPage();
    const second = await context.newPage();
    for (const page of [first, second]) {
      await page.goto(origin);
      await page.locator('.alert-card').getByText('Alert in two tabs').waitFor();
    }
    csrf = 'renewed-session';
    await second.getByRole('button', {name:'Sign out',exact:true}).click();
    await first.getByRole('link', {name:'Sign in',exact:true}).waitFor({timeout:5000});
    assert.equal(await first.locator('.alert-card').count(), 0);
    const reopened = await context.newPage();
    await reopened.goto(origin);
    await reopened.getByRole('link', {name:'Sign in',exact:true}).waitFor();
    assert.equal(await reopened.evaluate(async () => (await fetch('/api/alerts')).status), 401);
  } finally { await context.close(); }
});

test('an unconfirmed sign-out offers a retry before sign-in', async () => {
  const page = await browser.newPage();
  let available = false;
  try {
    await page.route('**/auth/session', route => route.fulfill({json:{
      issuer:'local',subject:'alice',csrf:'alice-csrf',expires_at:4102444800
    }}));
    await page.route('**/api/alerts', route => route.fulfill({json:[]}));
    await page.route('**/auth/logout', route => available
      ? route.fulfill({status:204})
      : route.fulfill({status:503,json:{error:'unavailable'}}));
    await page.goto(origin);
    await page.getByRole('button', {name:'Sign out',exact:true}).click();
    const retry = page.getByRole('button', {name:'Retry sign out',exact:true});
    await retry.waitFor({timeout:5000});
    assert.equal(await page.getByRole('link', {name:'Sign in',exact:true}).count(), 0);
    available = true;
    await retry.click();
    await page.getByRole('link', {name:'Sign in',exact:true}).waitFor();
  } finally { await page.close(); }
});

test('an analyst traces a Sysmon observation and prepares a nearby event search', async () => {
  const page = await browser.newPage();
  page.setDefaultTimeout(6000);
  const observed = '2026-11-27T10:30:00.123456789Z';
  const available = '2026-11-28T12:00:00Z';
  const finding = {
    tenant: 'acme', rule_id: 'rule.process', publication_id: 'f'.repeat(64), candidate_id: 'c'.repeat(64),
    receipt_sha256: 'a'.repeat(64), source_event_id: 'endpoint-23', observed_at: observed,
    advice: [], advice_has_more: false,
    observation: {
      kind: 'windows.sysmon.10', available_at: available, source_sha256: 'e'.repeat(64),
      caller_image: 'C:\\Tools\\Audit.exe', target_image: 'C:\\Windows\\System32\\lsass.exe',
      granted_access: '0x1010', event_record_id: '18446744073709551615',
      analytic_confidence: { value: '2', scale: '1–5' },
    },
  };
  const alert = { id: alertId, title: 'Process finding', source: 'detectr:acme', external_id: 'ref',
    revision: '1', context: null, observed_at: recorded, detectr: finding, cases: [] };
  const routes = [];
  try {
    await page.route('**/auth/session', route => route.fulfill({json:{issuer:'local',subject:'alice',csrf:'a',expires_at:4102444800}}));
    await page.route('**/api/**', route => {
      routes.push([route.request().method(), new URL(route.request().url()).pathname]);
      return route.fulfill({json:[alert]});
    });
    await page.goto(origin);
    const source = page.getByRole('region', {name:'Source observation'});
    const field = label => source.getByText(label, {exact:true}).locator('+ dd');
    await source.getByText('Windows Sysmon event 10 · Process access').waitFor();
    assert.equal(await field('Caller image').innerText(), finding.observation.caller_image);
    assert.equal(await field('Target image').innerText(), finding.observation.target_image);
    assert.equal(await field('Granted access mask').innerText(), '0x1010');
    assert.equal(await field('Authorization').innerText(), 'Unknown');
    assert.equal(await field('Source analytic confidence').innerText(), '2 on the 1–5 scale');
    assert.equal(await field('Event time').innerText(), observed);
    assert.equal(await field('Matched Detectr rule').innerText(), finding.rule_id);
    await source.getByText('Finding provenance', {exact:true}).click();
    assert.equal(await field('Source occurrence ID').innerText(), finding.source_event_id);
    assert.equal(await field('Windows EventRecordID').innerText(), finding.observation.event_record_id);
    assert.equal(await field('Source file SHA-256').innerText(), finding.observation.source_sha256);
    assert.equal(await field('Receipt SHA-256').innerText(), finding.receipt_sha256);
    assert.equal(await field('Available to Lookout').innerText(), available);
    await source.getByRole('heading', {name:'Next check'}).waitFor();
    await source.getByText(/change record for approval/).waitFor();
    await source.getByRole('button', {name:'Prepare nearby event search'}).click();
    assert.match(await page.getByLabel('SQL', {exact:true}).inputValue(), /SELECT ts, id, message FROM logs/);
    assert.equal(await page.getByLabel('From (UTC)').inputValue(), '2026-11-27T10:25:00.123');
    assert.equal(await page.getByLabel('To (UTC)').inputValue(), '2026-11-27T10:35:00.123');
    assert.deepEqual(routes, [['GET', '/api/alerts']]);

    delete finding.observation.target_image;
    delete finding.observation.event_record_id;
    delete finding.observation.analytic_confidence;
    await page.getByRole('button', {name:'Refresh',exact:true}).click();
    await field('Target image').getByText('Unknown').waitFor();
    assert.equal(await field('Windows EventRecordID').innerText(), 'Unknown');
    assert.equal(await field('Source analytic confidence').innerText(), 'Unknown');

    delete finding.observation;
    delete finding.observed_at;
    await page.getByRole('button', {name:'Refresh',exact:true}).click();
    await source.getByText('Source event details are unavailable.').waitFor();
    await source.getByText(/Look up the source occurrence ID in the native log/).waitFor();
    assert.equal(await field('Event time').innerText(), 'Unknown');
    assert.equal(await field('Matched Detectr rule').innerText(), finding.rule_id);
    assert.equal(await field('Source occurrence ID').innerText(), finding.source_event_id);
    assert.equal(await field('Authorization').innerText(), 'Unknown');
    assert.equal(await source.getByRole('button', {name:'Prepare nearby event search'}).isEnabled(), false);
    assert.equal(await field('Caller image').count(), 0);
  } finally { await page.close(); }
});

test('closing a case leaves the assessment alone and allows reopening', async () => {
  const page = await browser.newPage();
  let status = 'open', revision = 1;
  try {
    await page.route('**/auth/session', route => route.fulfill({json:{issuer:'local',subject:'alice',csrf:'a',expires_at:4102444800}}));
    await page.route('**/api/alerts', route => route.fulfill({json:[]}));
    await page.route(`**/api/cases/${caseId}`, route => route.fulfill({json:{
      id:caseId,title:'Case workflow',team_id:'team',revision,status,conclusion:'unassessed',
      alert:{id:alertId,title:'Alert',source:'pipelinr',external_id:'a',revision:'1',context:null},
      recent_evidence:[],recent_activity:[],evidence_has_more:false,activity_has_more:false,
    }}));
    await page.route(`**/api/cases/${caseId}/status`, route => {
      const command = route.request().postDataJSON();
      assert.equal(command.expected_revision,revision);
      assert.equal(route.request().headers()['x-csrf-token'],'a');
      status = command.status;
      return route.fulfill({json:{id:caseId,status,revision:++revision}});
    });
    await page.goto(origin+'/#case/'+caseId);
    await page.getByRole('heading',{name:'Case workflow'}).waitFor();
    for (const [label, expected] of [['Mark waiting','waiting'],['Close case','closed'],['Reopen case','open']]) {
      await page.getByRole('button',{name:label,exact:true}).click();
      await page.getByText('Case status: '+expected,{exact:true}).waitFor();
      assert.equal(status,expected);
    }
    await page.getByText('Alert details',{exact:true}).click();
    await page.getByText('Recorded conclusion: unassessed').waitFor();
  } finally { await page.close(); }
});

test('an existing investigation displays late uncalibrated class scores as percentages', async () => {
  const page = await browser.newPage();
  let advice = [];
  const finding = () => ({
    tenant: 'acme', rule_id: 'rule.process', publication_id: 'f'.repeat(64), candidate_id: 'c'.repeat(64),
    receipt_sha256: 'a'.repeat(64), source_event_id: 'endpoint-23', observed_at: recorded,
    advice, advice_has_more: false,
  });
  const alert = () => ({ id: alertId, title: 'Process finding', source: 'detectr:acme', external_id: 'c'.repeat(64),
    revision: 'a'.repeat(64), context: null, observed_at: recorded, detectr: finding(), cases: [] });
  try {
    await page.route('**/auth/session', route => route.fulfill({json:{issuer:'local',subject:'alice',csrf:'a',expires_at:4102444800}}));
    await page.route('**/api/alerts', route => route.fulfill({json:[alert()]}));
    await page.route(`**/api/cases/${caseId}`, route => route.fulfill({json:{
      id: caseId, title: 'Endpoint investigation', team_id: 'team', revision: 2, status: 'open',
      conclusion: 'unassessed', alert: alert(), recent_evidence: [], recent_activity: [],
      evidence_has_more: false, activity_has_more: false,
    }}));
    await page.goto(origin + '#case/' + caseId);
    await page.getByRole('heading', {name:'Endpoint investigation'}).waitFor();
    await page.getByRole('region', {name:'Source observation'}).getByText('Source event details are unavailable.').waitFor();
    const panel = page.getByRole('region', {name:'Kumo advice'});
    await panel.getByText('No scores published.').waitFor();
    advice = [{publication_id:'1'.repeat(64),profile_sha256:'d'.repeat(64),result_sha256:'b'.repeat(64),
      model_revision:'model-8',classes:{ordinary:0.2,review:0.8,other:0}}];
    await page.getByRole('button', {name:'Refresh',exact:true}).click();
    await panel.getByRole('table', {name:'Uncalibrated class scores'}).waitFor();
    await panel.getByRole('row', {name:'review 80%'}).waitFor();
    await panel.getByRole('row', {name:'ordinary 20%'}).waitFor();
    await panel.getByRole('row', {name:'other 0%'}).waitFor();
    await panel.getByText('Score provenance').click();
    assert.equal(await panel.getByText('d'.repeat(64)).isVisible(),true);
    await page.getByText('Alert details',{exact:true}).click();
    assert.equal(await page.getByText('Recorded conclusion: unassessed').isVisible(),true);
  } finally { await page.close(); }
});

test('analyst workspace: sign in, create, query, retry save and read as another analyst', { timeout: 90_000 }, async () => {
  let saved = false, created = false, executions = 0, detailStatus = 200, creationDenied = false;
  const saves = [], creations = [];
  const errors = [];
  const pages = [];
  async function analyst(subject, signedIn, fragment = '', alertContext = publishedContext) {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    pages.push(page);
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (/Content Security Policy|Refused to|violates/.test(message.text())) errors.push(message.text()); });
    const handle = async route => {
      const request = route.request(), pathname = new URL(request.url()).pathname;
      const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
      if (pathname === '/auth/login') { signedIn = true; return route.fulfill({ status: 302, headers: { location: '/' } }); }
      if (pathname === '/auth/session') return signedIn
        ? json({ issuer: 'https://id.example', subject, csrf: `csrf-${subject}`, expires_at: Math.floor(Date.now() / 1000) + 3600 })
        : json({ error: 'invalid_session' }, 401);
      if (pathname === '/auth/logout') { signedIn = false; return route.fulfill({ status: 204 }); }
      if (!signedIn) return json({ error: 'invalid_session' }, 401);
      if (request.method() === 'POST') assert.equal(request.headers()['x-csrf-token'], `csrf-${subject}`);
      if (pathname === '/api/alerts') return json([{ id: alertId, title: 'Unexpected privileged activity', source: 'pipelinr', external_id: 'alert-17', revision: 'pub-1',
        context: alertContext, observed_at: recorded, cases: created ? [{ id: caseId, title: 'Unexpected privileged activity', status: 'open', revision: saved ? 2 : 1 }] : [] }]);
      if (pathname === '/api/cases' && request.method() === 'POST') {
        if (creationDenied) return json({error:'authority_changed'},409);
        assert.equal(request.postDataJSON().alert_id, alertId);
        assert.equal(request.postDataJSON().title, 'Unexpected privileged activity');
        assert.equal(Object.hasOwn(request.postDataJSON(), 'context'), false, 'case creation impersonated the alert publisher');
        assert.ok(request.postDataJSON().request_key);
        creations.push(request.postDataJSON());
        created = true;
        if (creations.length === 1) return json({ error: 'outcome_unknown' }, 503);
        assert.deepEqual(creations[1], creations[0]);
        return json({ id: caseId }, 201);
      }
      if (pathname === `/api/cases/${caseId}`) return json({ id: caseId, title: 'Unexpected privileged activity', team_id: 'team', revision: saved ? 2 : 1,
        status: 'open', conclusion: null, alert: { id: alertId, title: 'Unexpected privileged activity', source: 'pipelinr', external_id: 'alert-17', revision: 'pub-1', context: alertContext },
        recent_evidence: saved ? [{ id: evidenceId, actor_id: 'actor-a', actor_name: 'Alice', recorded_at: recorded }] : [],
        recent_activity: [{ id: 'activity', actor_id: 'actor-a', actor_name: 'Alice', kind: 'case_created', recorded_at: recorded }],
        evidence_has_more: false, activity_has_more: false });
      if (pathname === `/api/cases/${caseId}/queries`) {
        executions++; const {operation_id,...submitted}=request.postDataJSON(); assert.match(operation_id,/^[0-9a-f-]{36}$/); assert.deepEqual(submitted, query);
        return json({ id: queryId, rows, query, completion: 'complete', guard: {version:1,policy_language:'cedar',row_policy_layers:2,field_policy_language:'dogwood',field_restrictions:'checked',read_only:true,diagnostics:'protected'} });
      }
      if (pathname === `/api/cases/${caseId}/evidence` && request.method() === 'POST') {
        saves.push(request.postDataJSON()); saved = true;
        if (saves.length === 1) return json({ error: 'outcome_unknown' }, 503);
        assert.deepEqual(saves[1], saves[0]);
        assert.equal(saves[0].query_id, queryId);
        assert.deepEqual(saves[0].row_indices, [1]);
        assert.equal(saves[0].note, note);
        return json({ evidence_id: evidenceId, note_id: 'note', revision: 2 }, 201);
      }
      if (pathname === `/api/cases/${caseId}/evidence/${evidenceId}`) {
        if (detailStatus !== 200) return json({ error: detailStatus === 403 ? 'denied' : 'unavailable' }, detailStatus);
        return json({ id: evidenceId, label: 'Selected owner observation', rows: [rows[1]], actor: { id: 'actor-a', name: 'Alice' }, recorded_at: recorded,
          query: { id: queryId, sql: query.sql, window_availability: 'restricted', truncated: true },
          notes: [{ id: 'note', body: note, recorded_at: recorded, actor: { id: 'actor-a', name: 'Alice' } }],
          notes_has_more: true, availability: 'available' });
      }
      throw new Error(`Unexpected fixture request: ${request.method()} ${pathname}`);
    };
    await page.route('**/auth/**', handle);
    await page.route('**/api/**', handle);
    await page.goto(origin + fragment);
    return page;
  }
  try {
    const alice = await analyst('alice', false);
    await alice.getByRole('link', { name: 'Sign in', exact: true }).click({ timeout: 5000 });
    await alice.getByRole('button', { name: /^Unexpected privileged activity/ }).first().click();
    assert.equal(creations.length,0,'selecting an alert created an investigation');
    assert.equal(await alice.getByLabel('SQL',{exact:true}).isVisible(),true);
    assert.equal(await alice.getByLabel('From (UTC)').inputValue(),'2026-11-27T10:25');
    assert.equal(await alice.getByTestId('alert-context').innerText(), publishedContext);
    assert.equal(await alice.locator('img').count(), 0);
    assert.equal(await alice.evaluate(() => window.contextInjected), undefined);
    await alice.getByLabel('SQL').fill(query.sql);
    await alice.getByLabel('From (UTC)').fill('2026-11-01T00:00');
    await alice.getByLabel('To (UTC)').fill('2026-11-02T00:00');
    await alice.getByRole('button', { name: 'Run query', exact: true }).click();
    await alice.getByRole('button', { name: 'Retry original save' }).click();
    await alice.getByRole('link',{name:'Share investigation'}).waitFor();
    await alice.getByRole('heading', { name: 'Unexpected privileged activity' }).waitFor();
    assert.equal(await alice.getByTestId('alert-context').innerText(), publishedContext);
    assert.equal(await alice.getByLabel('Case title').count(), 0, 'confirmed retry left the case creation form open');
    assert.equal(new URL(alice.url()).hash, `#case/${caseId}`);
    assert.equal(executions, 0);
    assert.equal(await alice.getByRole('navigation', {name:'Case sections'}).count(),0);
    assert.equal(await alice.getByLabel('SQL').inputValue(),query.sql,'saving an investigation lost the draft');
    assert.equal(await alice.getByLabel('Question / objective').isVisible(), false);
    await alice.getByLabel('SQL').fill(query.sql);
    await alice.getByLabel('From (UTC)').fill('2026-11-01T00:00');
    await alice.getByLabel('To (UTC)').fill('2026-11-02T00:00');
    await alice.getByRole('button', { name: 'Run query', exact: true }).click();
    await alice.getByRole('checkbox', { name: 'Select result row 2' }).check();
    await alice.getByText('SQL guard and query', {exact:true}).click();
    const guard = alice.getByRole('region', {name:'Applied policies',exact:true});
    await guard.getByText('Cedar · 2 row policy layers', {exact:true}).waitFor();
    await guard.getByText('Dogwood · field access', {exact:true}).waitFor();
    assert.equal(await guard.getByText('Read-only execution.', {exact:true}).isVisible(), true);
    assert.equal(executions, 1, 'opening policy explanation executed SQL');
    await alice.getByLabel('Evidence label').fill('Selected owner observation');
    await alice.getByLabel('Investigation note').fill(note);
    await alice.getByRole('button', { name: 'Save evidence and note' }).click();
    await alice.getByRole('button', { name: 'Retry original save' }).click();
    await alice.getByText('Evidence and note saved', { exact: true }).waitFor();
    assert.equal(saves.length, 2);
    assert.equal(await alice.getByLabel('Evidence label').count(),0,'saved form remained in the way');
    await alice.getByRole('button',{name:'Explore owner: alice',exact:true}).first().click();
    assert.match(await alice.getByLabel('SQL').inputValue(),/alice/);
    assert.equal(executions,1,'pivot after saving executed SQL');
    const bob = await analyst('bob', false, `/#case/${caseId}`);
    await bob.getByRole('link', { name: 'Sign in', exact: true }).click();
    await bob.getByRole('heading', { name: 'Unexpected privileged activity' }).waitFor();
    assert.equal(await bob.getByTestId('alert-context').innerText(), publishedContext);
    assert.equal(await bob.evaluate(() => window.contextInjected), undefined);
    await bob.locator('.investigation-record > summary').click();
    await bob.locator('.evidence-section > summary').click();
    await bob.getByRole('button', { name: 'Open evidence by Alice' }).click();
    await bob.getByRole('heading', { name: 'Selected owner observation' }).waitFor();
    assert.equal(await bob.getByText(/The original result was truncated/).isVisible(), true);
    assert.equal(await bob.getByTestId('evidence-note').innerText(), note);
    assert.equal(await bob.locator('img').count(), 0);
    assert.equal(await bob.evaluate(() => window.injected), undefined);
    await bob.getByText('Original query and event window',{exact:true}).click();
    await bob.getByText('Event window restricted by your current permissions.').waitFor();
    await bob.getByText('Only the 20 most recent notes are available here.').waitFor();
    assert.equal(executions, 1);
    await bob.setViewportSize({ width: 390, height: 844 });
    assert.ok(await bob.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'mobile document overflows horizontally');
    await bob.screenshot({ path: path.resolve('workspace-mobile.png'), fullPage: true });
    await alice.screenshot({ path: path.resolve('workspace-desktop.png'), fullPage: true });
    detailStatus = 403;
    await bob.getByRole('button', { name: 'Open evidence by Alice' }).click();
    await bob.getByText('Access refused under your current permissions.').waitFor();
    assert.equal(await bob.getByTestId('evidence-note').count(), 0);
    detailStatus = 503;
    await bob.getByRole('button', { name: 'Open evidence by Alice' }).click();
    await bob.getByText('This information is unavailable. Try reading it again later.').waitFor();
    await bob.getByRole('button', { name: 'Sign out', exact: true }).click();
    await bob.getByRole('link', { name: 'Sign in', exact: true }).waitFor();
    assert.equal(await bob.getByRole('heading', { name: 'Unexpected privileged activity' }).count(), 0);
    const legacy = await analyst('legacy-reader', true, '', null);
    await legacy.locator('.alert-card').click();
    assert.equal(await legacy.getByTestId('alert-context').innerText(), 'No alert context was supplied. Missing information remains unknown.');
    await legacy.locator('.alert-investigations > summary').click();
    await legacy.locator('.case-link').click();
    await legacy.getByRole('heading', { name: 'Unexpected privileged activity' }).waitFor();
    assert.equal(await legacy.getByTestId('alert-context').innerText(), 'No alert context was supplied. Missing information remains unknown.');
    assert.equal(executions, 1, 'reading alert context executed telemetry');
    creationDenied = true;
    await legacy.locator('.alert-card').click();
    await legacy.getByLabel('Search alerts').fill('sensitive host copied from evidence');
    await legacy.getByRole('button', { name: 'Save investigation', exact:true }).click();
    await legacy.getByRole('button', { name: 'Reload access', exact:true }).waitFor();
    assert.equal(await legacy.getByLabel('Search alerts').inputValue(),'','authority change retained a search derived from protected data');
    assert.equal(await legacy.getByLabel('Case title').count(),0,'authority change retained a selected alert form');
    assert.equal(await legacy.getByTestId('alert-context').count(),0,'authority change retained selected alert context');
    assert.deepEqual(errors, []);
  } catch (error) {
    for (const [index, page] of pages.entries()) {
      await page.screenshot({ path: path.resolve(`workspace-failure-${index}.png`), fullPage: true });
      console.error({ index, errors, text: await page.locator('body').innerText() });
    }
    throw error;
  } finally { for (const page of pages) await page.context().close(); }
});

test('questions, reviewed pivots and recovery remain in the current case', {timeout:60_000}, async()=>{
  const context=await browser.newContext();const page=await context.newPage();page.setDefaultTimeout(10_000);
  const actor='00000000-0000-4000-8000-000000000010';
  let questions=[],runs=0,operation=null,questionSaves=0,recoveries=0;
  const errors=[];page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url());const reply=(body,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
    if(url.pathname==='/auth/session')return reply({issuer:'id',subject:'alice',csrf:'csrf',expires_at:4102444800});
    if(url.pathname==='/api/alerts')return reply([]);
    if(url.pathname===`/api/cases/${caseId}`)return reply({id:caseId,title:'Investigation loop',team_id:'team',revision:1,status:'open',conclusion:null,alert:{id:alertId,title:'Alert',source:'pipelinr',external_id:'alert',revision:'1',context:'Investigate host lab-a'},recent_evidence:[{id:evidenceId,actor_id:actor,actor_name:'Bob',recorded_at:recorded}],recent_activity:[],questions,members:[{id:actor,name:'Bob'}],recent_queries:[],evidence_has_more:false,activity_has_more:false});
    if(url.pathname.endsWith(`/evidence/${evidenceId}`))return reply({id:evidenceId,label:'Observed host',rows:[{host:'lab-a'}],actor:{id:actor,name:'Bob'},recorded_at:recorded,query:{...query,id:queryId,sql:'SELECT host FROM events'},notes:[],notes_has_more:false,availability:'available'});
    if(url.pathname.endsWith('/questions')) {const q=req.postDataJSON();questionSaves++;questions=[{...q,revision:1,assignee_name:'Bob',updated_by:actor,updated_at:recorded}];if(questionSaves===1)return reply({error:'outcome_unknown'},503);return reply({id:q.id,revision:1});}
    if(url.pathname.endsWith('/queries')) {runs++;operation=req.postDataJSON().operation_id;return reply({error:'outcome_unknown'},503);}
    if(url.pathname.endsWith(`/queries/${operation}`) && ++recoveries>1)return reply({error:recoveries===2?'denied':'authority_changed'},recoveries===2?403:409);
    if(url.pathname.endsWith(`/queries/${operation}`))return reply({id:operation,started_at:recorded,work:'completed',result:'available',delivery:'unknown',execution:{id:queryId,rows:[{host:'lab-a',owner:'alice'}],query:{...query,sql:'SELECT host, owner FROM events',from:'2026-11-01T00:00:00.125Z',to:'2026-11-02T00:00:00.875Z'},completion:'complete'}});
    return route.continue();
  });
  await page.goto(`${origin}/#case/${caseId}`);
  await page.getByLabel('SQL',{exact:true}).waitFor();
  assert.equal(await page.getByLabel('From (UTC)').inputValue(),'','missing alert timestamp invented an event window');
  await page.locator('.investigation-record').evaluate(el=>el.open=true);
  await page.getByRole('button',{name:'Add a question',exact:true}).click();
  await page.getByLabel('Question / objective').fill('Was the access approved?');
  await page.locator('.investigation-record > summary').click();
  await page.locator('.investigation-record > summary').click();
  assert.equal(await page.getByLabel('Question / objective').inputValue(),'Was the access approved?');
  await page.getByLabel('Responsible analyst').selectOption(actor);
  await page.locator('.questions input[type=checkbox]').check();
  await page.getByRole('button',{name:'Save question',exact:true}).click();
  await page.getByRole('button',{name:'Retry original save',exact:true}).click();
  await page.getByText('Was the access approved?',{exact:true}).waitFor();
  assert.equal(await page.getByLabel('Question / objective').count(),0,'confirmed retry left a duplicate create form');
  await page.locator('.investigation-record').evaluate(el=>el.open=true);
  await page.getByRole('button',{name:'Add a question',exact:true}).click();
  await page.getByLabel('Question / objective').fill('Another question in progress');
  const revalidated=page.waitForResponse(r=>r.url().endsWith('/api/alerts'));
  await page.evaluate(()=>window.dispatchEvent(new Event('focus')));
  await revalidated;
  await page.waitForTimeout(50);
  assert.equal(await page.getByLabel('Question / objective').inputValue(),'Another question in progress','background refresh discarded a new question draft');
  await page.getByRole('button',{name:'Cancel editing',exact:true}).click();
  await page.screenshot({path:'case-overview.png',fullPage:true});
  await page.getByRole('button',{name:/Open linked evidence/}).click();
  await page.getByRole('heading',{name:'Observed host',exact:true}).waitFor();
  assert.equal(await page.locator('.evidence-section').getAttribute('open'),'');
  await page.getByRole('button',{name:'Explore host: lab-a',exact:true}).click();
  await page.getByLabel('SQL',{exact:true}).isVisible();
  assert.equal(runs,0,'evidence pivot executed a query');
  await page.getByLabel('SQL',{exact:true}).fill(query.sql);
  await page.getByLabel('From (UTC)').fill('2026-11-01T00:00:00');
  await page.getByLabel('To (UTC)').fill('2026-11-02T00:00:00');
  await page.getByRole('button',{name:'Run query',exact:true}).click();
  await page.getByRole('button',{name:'Check result',exact:true}).click();
  await page.getByRole('heading',{name:'Query results',exact:true}).waitFor();
  assert.equal(await page.getByRole('region',{name:'Applied policies',exact:true}).count(),0,'historical response without a guard acquired a current policy claim');
  await page.locator('.results').getByText('Prepare a contextual pivot',{exact:true}).click();
  await page.locator('.results').getByLabel('Pivot field',{exact:true}).selectOption('host');
  await page.getByRole('button',{name:'Prepare SQL draft',exact:true}).click();
  assert.match(await page.getByLabel('SQL',{exact:true}).inputValue(),/"host" = 'lab-a'/);
  assert.equal(await page.getByLabel('From (UTC)').inputValue(),'2026-11-01T00:00:00.125');
  assert.equal(await page.getByLabel('To (UTC)').inputValue(),'2026-11-02T00:00:00.875');
  assert.equal(runs,1,'preparing a pivot executed SQL');
  assert.match(await page.locator('.pivot-notice').innerText(),/replaces/);
  assert.equal(questions[0].assignee_id,actor);
  assert.deepEqual(errors,[]);
  await page.screenshot({path:'investigation-loop.png',fullPage:true});
  await page.locator('.investigation-record > summary').click();
  assert.equal(await page.getByLabel('SQL',{exact:true}).isVisible(),true);
  await page.locator('.investigation-record > summary').click();
  assert.match(await page.getByLabel('SQL',{exact:true}).inputValue(),/lab-a/,'switching sections lost the draft');
  await page.getByText('Find an earlier operation',{exact:true}).click();
  await page.getByLabel('Operation identifier').fill(operation);
  await page.getByRole('button',{name:'Recover by identifier',exact:true}).click();
  await page.getByText('Access refused under your current permissions.',{exact:true}).waitFor();
  assert.equal(await page.getByLabel('SQL',{exact:true}).inputValue(),'','denied current read retained derived protected data');
  await page.getByRole('button',{name:'Recover by identifier',exact:true}).click();
  await page.getByRole('button',{name:'Reload access',exact:true}).waitFor();
  assert.equal(await page.locator('.evidence').count(),0,'authority change retained evidence in another view');
  assert.equal(await page.locator('.results').count(),0,'authority change retained query results');
  assert.equal(await page.getByRole('navigation',{name:'Case sections'}).count(),0);
  await context.close();
});

test('saved searches load SQL without execution, preserve UTC window and save with a revision', {timeout:60_000}, async()=>{
  const context=await browser.newContext(), page=await context.newPage();
  const team='00000000-0000-4000-8000-000000000020';
  const searchId='00000000-0000-4000-8000-000000000100';
  let recipe={id:searchId,team_id:team,owner_id:alertId,visibility:'team',title:'Process search',sql:'SELECT process FROM events',revision:1,updated_by:alertId,updated_at:recorded};
  const writes=[],unexpected=[],errors=[];
  page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/auth/**',route=>route.fulfill({contentType:'application/json',body:JSON.stringify({issuer:'https://id.example',subject:'alice',csrf:'csrf-alice',expires_at:4102444800})}));
  await page.route('**/api/**',async route=>{
    const request=route.request(),pathname=new URL(request.url()).pathname;
    const json=body=>route.fulfill({contentType:'application/json',body:JSON.stringify(body)});
    if(pathname==='/api/alerts')return json([{id:alertId,team_id:team,title:'Process alert',source:'pipelinr',external_id:'a',revision:'1',observed_at:recorded,context:null,cases:[]}]);
    if(pathname===`/api/teams/${team}/searches` && request.method()==='GET')return json({items:[recipe],next_after:null});
    if(pathname===`/api/teams/${team}/searches/${searchId}`)return json(recipe);
    if(pathname===`/api/teams/${team}/searches` && request.method()==='POST'){
      const body=request.postDataJSON();writes.push(body);
      assert.equal(request.headers()['x-csrf-token'],'csrf-alice');
      recipe={...recipe,title:body.title,sql:body.sql,visibility:body.visibility,revision:recipe.revision+1};
      return json({id:searchId,revision:recipe.revision});
    }
    unexpected.push(pathname);return route.fulfill({status:500,contentType:'application/json',body:'{"error":"unexpected"}'});
  });
  try {
    await page.goto(origin);
    await page.getByRole('heading',{name:'Process alert',exact:true}).waitFor();
    const from=await page.getByLabel('From (UTC)').inputValue(),to=await page.getByLabel('To (UTC)').inputValue();
    await page.getByText('Saved searches',{exact:true}).click();
    await page.getByRole('button',{name:'Process search',exact:true}).click();
    await page.getByText('Saved SQL loaded into the draft.',{exact:false}).waitFor();
    assert.equal(await page.getByLabel('SQL',{exact:true}).inputValue(),'SELECT process FROM events');
    assert.equal(await page.getByLabel('From (UTC)').inputValue(),from);
    assert.equal(await page.getByLabel('To (UTC)').inputValue(),to);
    assert.deepEqual(writes,[]);assert.deepEqual(unexpected,[]);
    await page.getByLabel('SQL',{exact:true}).fill('SELECT process, user FROM events');
    await page.getByRole('button',{name:'Update saved search',exact:true}).click();
    await page.getByText('Search saved at revision 2.',{exact:true}).waitFor();
    assert.equal(writes.length,1);assert.equal(writes[0].expected_revision,1);
    assert.equal(writes[0].sql,'SELECT process, user FROM events');
    assert.equal(writes[0].visibility,'team');
    assert.deepEqual(unexpected,[]);assert.deepEqual(errors,[]);
    await page.setViewportSize({width:390,height:844});
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  } finally { await context.close(); }
});

test('SQL suggestions preview before apply and never run automatically', {timeout:60_000}, async()=>{
  const context=await browser.newContext(),page=await context.newPage();
  const team='00000000-0000-4000-8000-000000000020',proposalId='00000000-0000-4000-8000-000000000101';
  const calls=[],unexpected=[],errors=[];
  page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/auth/**',route=>route.fulfill({contentType:'application/json',body:JSON.stringify({issuer:'https://id.example',subject:'alice',csrf:'csrf-alice',expires_at:4102444800})}));
  await page.route('**/api/**',route=>{
    const request=route.request(),pathname=new URL(request.url()).pathname;
    const json=body=>route.fulfill({contentType:'application/json',body:JSON.stringify(body)});
    if(pathname==='/api/alerts')return json([{id:alertId,team_id:team,title:'Process alert',source:'pipelinr',external_id:'a',revision:'1',observed_at:recorded,context:null,cases:[]}]);
    if(pathname===`/api/teams/${team}/catalogue`)return json({relation:'logs',columns:[{name:'process',data_type:'text'}],digest:'catalogue-1',generation:{available:true,provider:'openai-compatible'}});
    if(pathname===`/api/teams/${team}/sql-proposals`){
      calls.push(request.postDataJSON());return json({id:proposalId,proposal:{kind:'candidate',sql:'SELECT COUNT(*) FROM logs',assumptions:['Counts the admitted process records.']},reference_time:recorded,expires_in_seconds:900,catalogue_digest:'catalogue-1'});
    }
    unexpected.push(pathname);return route.fulfill({status:500,contentType:'application/json',body:'{"error":"unexpected"}'});
  });
  try {
    await page.goto(origin);await page.getByRole('heading',{name:'Process alert',exact:true}).waitFor();
    await page.getByLabel('SQL',{exact:true}).fill('SELECT process FROM logs');
    await page.getByText("Tell us what you're looking for",{exact:true}).click();
    const beforeWindow = [await page.getByLabel('From (UTC)').inputValue(), await page.getByLabel('To (UTC)').inputValue()];
    await page.getByLabel('Refine the current SQL draft').check();
    await page.getByRole('button',{name:'Use Latest events question',exact:true}).click();
    assert.equal(await page.getByLabel('What do you want to find?').inputValue(),'Show the 20 latest events with their timestamp, identifier and owner.');
    assert.equal(await page.getByLabel('Refine the current SQL draft').isChecked(),false);
    assert.equal(calls.length,0);
    assert.equal(await page.getByLabel('SQL',{exact:true}).inputValue(),'SELECT process FROM logs');
    assert.deepEqual([await page.getByLabel('From (UTC)').inputValue(),await page.getByLabel('To (UTC)').inputValue()],beforeWindow);
    await page.getByLabel('What do you want to find?').fill('Count process records');
    await page.getByRole('button',{name:'Suggest SQL',exact:true}).click();
    await page.getByRole('heading',{name:'Suggested SQL',exact:true}).waitFor();
    assert.equal(await page.getByLabel('SQL',{exact:true}).inputValue(),'SELECT process FROM logs');
    assert.equal(calls.length,1);assert.equal(calls[0].question,'Count process records');assert.equal(calls[0].previous_sql,undefined);
    assert.deepEqual(unexpected,[]);
    await page.getByRole('button',{name:'Apply to SQL draft',exact:true}).click();
    await page.getByText('Suggested SQL applied to the draft.',{exact:false}).waitFor();
    assert.equal(await page.getByLabel('SQL',{exact:true}).inputValue(),'SELECT COUNT(*) FROM logs');
    assert.deepEqual(unexpected,[]);assert.deepEqual(errors,[]);
  } finally {await context.close();}
});

test('returned pages preserve evidence indices and byte/timeline exploration is local', {timeout:60_000},async()=>{
  const context=await browser.newContext(),page=await context.newPage();
  page.setDefaultTimeout(8000);
  const malicious='<script>window.byteInjected=true</script>';
  const logFields = Object.fromEntries(['host.name','process.name','source.address','destination.address',
    'event.category','service.name','observer.name','user.name'].map(field => [field, 'lab']));
  const resultRows=Array.from({length:30},(_,index)=>({...logFields,id:index+1,observed_at:`2026-11-01T00:${String(index).padStart(2,'0')}:00Z`,payload:Buffer.from(malicious).toString('hex')}));
  let executions=0;const saves=[],unexpected=[],errors=[];
  page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/auth/**',route=>route.fulfill({contentType:'application/json',body:JSON.stringify({issuer:'https://id.example',subject:'alice',csrf:'csrf-alice',expires_at:4102444800})}));
  await page.route('**/api/**',route=>{
    const request=route.request(),pathname=new URL(request.url()).pathname;
    const json=body=>route.fulfill({contentType:'application/json',body:JSON.stringify(body)});
    if(pathname==='/api/alerts')return json([{id:alertId,title:'Returned events',source:'pipelinr',external_id:'a',revision:'1',observed_at:recorded,context:null,cases:[{id:caseId,title:'Returned events',status:'open',revision:1}]}]);
    if(pathname===`/api/cases/${caseId}`)return json({id:caseId,team_id:'team',title:'Returned events',revision:1,status:'open',conclusion:null,alert:{id:alertId,title:'Returned events',source:'pipelinr',external_id:'a',revision:'1',context:null},recent_evidence:[],recent_activity:[],evidence_has_more:false,activity_has_more:false});
    if(pathname===`/api/cases/${caseId}/queries`){executions++;return json({id:queryId,rows:resultRows,query,completion:'complete',truncated:true,origin:{kind:'generation',edited:true}});}
    if(pathname===`/api/cases/${caseId}/evidence`){saves.push(request.postDataJSON());return json({evidence_id:evidenceId,note_id:'note',revision:2});}
    unexpected.push(pathname);return route.fulfill({status:500,contentType:'application/json',body:'{"error":"unexpected"}'});
  });
  try {
    await page.goto(`${origin}/#case/${caseId}`);
    await page.getByRole('heading',{name:'Returned events',exact:true}).waitFor();
    await page.getByLabel('SQL',{exact:true}).fill(query.sql);
    await page.getByLabel('From (UTC)').fill('2026-11-01T00:00');await page.getByLabel('To (UTC)').fill('2026-11-02T00:00');
    await page.getByRole('button',{name:'Run query',exact:true}).click();
    await page.getByRole('button',{name:'Next rows',exact:true}).waitFor();
    assert.equal(await page.getByText(/Result truncated/).isVisible(),true);
    assert.equal(await page.getByRole('checkbox',{name:'Select result row 26',exact:true}).count(),0);
    await page.getByRole('button',{name:'Next rows',exact:true}).click();
    const grid=page.getByRole('region',{name:'Result rows',exact:true});
    const selectedRow=grid.getByRole('checkbox',{name:'Select result row 26',exact:true});
    await selectedRow.check();
    await page.getByText('Table columns',{exact:true}).click();
    await page.getByRole('combobox',{name:'Pinned column',exact:true}).selectOption({label:'observed_at'});
    await page.getByRole('checkbox',{name:'Show payload',exact:true}).uncheck();
    assert.equal(await grid.getByRole('columnheader',{name:'Sort by payload',exact:true}).count(),0);
    const pinned=grid.getByRole('columnheader',{name:'Sort by observed_at',exact:true});
    await page.setViewportSize({width:390,height:844});
    const left = await grid.evaluate(region => {
      region.scrollLeft = region.scrollWidth;
      const header = region.querySelector('th.pinned-field');
      const value = region.querySelector('td.pinned-field');
      const edge = region.getBoundingClientRect().left + region.clientLeft;
      return {scroll:region.scrollLeft, header:header.getBoundingClientRect().left-edge,
        cell:value.getBoundingClientRect().left-edge};
    });
    assert.ok(left.scroll > 0 && Math.abs(left.header) < 2 && Math.abs(left.cell) < 2,
      'the pinned timestamp header and value stay at the start of the scrolled region');
    assert.equal(await pinned.isVisible(),true);
    await page.setViewportSize({width:1280,height:800});
    const sort=grid.getByRole('button',{name:'Sort by id',exact:true});
    await sort.click();
    await sort.click();
    await grid.getByRole('columnheader',{name:'Sort by id'}).and(page.locator('[aria-sort="descending"]')).waitFor();
    assert.equal(await grid.locator('tbody tr').count(),25);
    assert.equal(await grid.locator('tbody tr').first().getByRole('button',{name:'Explore id: 30',exact:true}).isVisible(),true);
    assert.equal(await selectedRow.isChecked(),true);
    await page.getByRole('button',{name:'Next rows',exact:true}).click();
    assert.equal(await selectedRow.count(),0);
    await page.getByRole('button',{name:'Previous rows',exact:true}).click();
    assert.equal(await selectedRow.isChecked(),true);
    await page.getByRole('button',{name:'Inspect result row 26',exact:true}).click();
    const detail=page.getByRole('region',{name:'Event detail',exact:true});
    await detail.getByText('Decode a byte field',{exact:true}).click();
    await detail.getByRole('combobox',{name:'Field',exact:true}).selectOption('payload');
    await detail.getByRole('button',{name:'Decode as UTF-8',exact:true}).click();
    await detail.getByText(malicious,{exact:true}).waitFor();
    assert.equal(await page.evaluate(()=>window.byteInjected),undefined);
    await page.getByText('Explore time in returned rows',{exact:true}).click();
    await page.getByRole('combobox',{name:'Timestamp field',exact:true}).selectOption('observed_at');
    await page.getByRole('button',{name:/^Prepare window /}).first().click();
    assert.equal(executions,1,'paging, byte details or time zoom executed SQL');
    await page.getByText('SQL guard and query',{exact:true}).click();
    await page.getByText('Suggested SQL, edited before execution.',{exact:true}).waitFor();
    await page.getByLabel('Evidence label').fill('Row 26');
    await page.getByLabel('Investigation note').fill('The original row remains selected after paging.');
    await page.getByRole('button',{name:'Save evidence and note',exact:true}).click();
    await page.getByText('Evidence and note saved',{exact:false}).waitFor();
    assert.equal(saves.length,1);assert.deepEqual(saves[0].row_indices,[25]);
    assert.equal(executions,1);assert.deepEqual(unexpected,[]);assert.deepEqual(errors,[]);
  } finally {await context.close();}
});

test('an either-endpoint hunt keeps the inspected log open as the remaining match arrives', {timeout:90000}, async()=>{
  const context=await browser.newContext(),page=await context.newPage();
  page.setDefaultTimeout(20000);
  const actor={issuer:'https://id.example',subject:'alice'};
  let submitted, reads=0, released=false, submits=0;
  await page.route('**/auth/**',r=>r.fulfill({json:{...actor,csrf:'csrf-alice',expires_at:4102444800}}));
  await page.route('**/api/**',route=>{
    const req=route.request(),path=new URL(req.url()).pathname;
    const reply=json=>route.fulfill({json});
    if(path==='/api/alerts')return reply([{id:alertId,title:'Indicator investigation',source:'sensor',external_id:'a',revision:'1',observed_at:recorded,cases:[]}]);
    if(path==='/api/cases/'+caseId)return reply({id:caseId,team_id:'team',title:'Indicator investigation',revision:1,status:'open',conclusion:null,alert:{id:alertId,title:'Indicator investigation',source:'sensor',external_id:'a',revision:'1',context:null},recent_evidence:[],recent_activity:[],evidence_has_more:false,activity_has_more:false});
    if(path==='/api/cases/'+caseId+'/queries')return reply({id:queryId,rows:[],query:req.postDataJSON(),completion:'complete'});
    const empty={requests:[],rows:[],has_more:false,next_cursor:null};
    if(!path.startsWith('/api/cases/'+caseId+'/hunts'))return route.abort();
    assert.equal(req.headers()['x-csrf-token'],'csrf-alice');
    if(path.endsWith('/view')){if(!submitted)return reply(empty);reads++;}
    else if(path.endsWith('/release')){assert.equal(req.postDataJSON().request_id,submitted.request_id);released=true;}
    else {submits++;submitted=req.postDataJSON();assert.equal(submitted.lookups[0].predicates[0].value,'x.org');
      assert.deepEqual(submitted.event_filters,[{field:'owner',value:'Blue Team'},{field:'either_ip',value:'2001:0DB8::7'},{field:'host.id',value:'endpoint-42'},{field:'host.name',value:'Relay.Example'}]);}
    const state={...empty,requests:[{...submitted,hunt_id:'hunt',actor,status:released?'released':reads?'ready':'publishing',matched_count:2,available_count:released?0:reads?2:1,expires_us:null,gaps:[]}]};
    const event=(id,hotId,field)=>({tenant:'t',producer:'p',occurrence_id:id,event_time_us:Date.UTC(2026,10,2)*1000,status:'available',hot_id:hotId,
      payload:{message:id+' content',[field]:'2001:db8::7'},provenance:[{request_id:submitted.request_id,iocs:['domain']}]});
    if(!released)state.rows=reads?[event('a','41','src_ip'),event('b','42','dst_ip')]:[event('b','42','dst_ip')];
    return reply(state);
  });
  try{
    await page.goto(origin+'/#case/'+caseId);
    await page.getByText('Indicator hunts',{exact:true}).click();
    await page.getByLabel('Hunt start (UTC)').fill('2026-11-01T00:00');
    await page.getByLabel('Hunt end (UTC)').fill('2026-11-03T00:00');
    await page.getByLabel('Hunt reason').fill('Investigate DNS observation');
    await page.getByLabel('Original event owner').fill('Blue Team');
    const endpoint=page.getByRole('combobox',{name:'IP endpoint',exact:true});
    assert.equal(await endpoint.inputValue(),'src_ip');
    assert.deepEqual(await endpoint.selectOption({label:'Destination'}),['dst_ip']);
    await page.getByLabel('Original IP address').fill('2001:0DB8::7');
    await endpoint.selectOption({label:'Either endpoint'});
    await page.getByLabel('Original host ID').fill('endpoint-42');
    await page.getByLabel('Original host name').fill('Relay.Example');
    await page.getByLabel('Indicator label').fill('domain');
    await page.getByLabel('Indicator definition').fill('dns');
    await page.getByLabel('Member',{exact:true}).fill('domain');
    await page.getByLabel('Value',{exact:true}).fill('x.org');
    await page.getByRole('button',{name:'Run hunt',exact:true}).click();
    await page.getByText('1 of 2 logs available · 1 in preparation',{exact:true}).waitFor();
    await page.getByRole('button',{name:'Inspect result row 1'}).click();
    const detail=page.getByRole('region',{name:'Event detail'});
    await detail.getByText('b content',{exact:true}).waitFor();
    await page.getByText('2 of 2 logs available',{exact:true}).waitFor();
    assert.equal(await detail.getByText('b content',{exact:true}).isVisible(),true);
    assert.equal(await detail.getByText('a content',{exact:true}).count(),0);
    assert.equal(submits,1);
    const evidenceQuery=page.waitForRequest(req=>new URL(req.url()).pathname==='/api/cases/'+caseId+'/queries');
    await detail.getByRole('button',{name:'Open for case evidence'}).click();
    assert.equal((await evidenceQuery).postDataJSON().sql,'SELECT id, ts, message, dst_ip FROM logs WHERE id = 42 LIMIT 2');
    await page.getByRole('button',{name:'Release request',exact:true}).click();
    await page.getByText('Released',{exact:true}).waitFor();
    assert.equal(await detail.count(),0);
  }finally{await context.close();}
});

test('hunt history and per-log attribution page independently', {timeout:60000}, async()=>{
  const context=await browser.newContext(),page=await context.newPage();
  const actor={issuer:'https://id.example',subject:'alice'};
  const history=(id,reason,who=actor)=>({request_id:id,hunt_id:id,hunt_reason:reason,actor:who,status:'ready',
    start_us:1,end_us:2,expires_us:null,ended_us:null,matched_count:1,available_count:1,gaps:[]});
  const recent={...history('recent','Current investigation'),status:'searching',problem:'search_timed_out',retry_scheduled:true};
  const old={...history('old','Historical investigation'),status:'incomplete',problem:'coverage_incomplete',
    gaps:[{start_us:1,end_us:2}],diagnostics:[{tier:'lake',stage:'qualification',reason:'server_refusal',code:164,start_us:1,end_us:2}],
    retry_scheduled:false};
  const bob=history('bob','Shared investigation',{...actor,subject:'bob'});
  await page.route('**/auth/**',r=>r.fulfill({json:{...actor,csrf:'alice-csrf',expires_at:4102444800}}));
  await page.route('**/api/**',route=>{
    const path=new URL(route.request().url()).pathname;
    const reply=json=>route.fulfill({json});
    if(path==='/api/alerts')return reply([]);
    if(path==='/api/cases/'+caseId)return reply({id:caseId,team_id:'team',title:'History',revision:1,status:'open',
      conclusion:null,alert:{id:alertId,title:'History',source:'sensor',external_id:'history',context:null},
      recent_evidence:[],recent_activity:[],evidence_has_more:false,activity_has_more:false});
    if(path!=='/api/cases/'+caseId+'/hunts/view')return route.abort();
    const request=route.request().postDataJSON();
    const older=request.history_cursor==='older',more=request.provenance_cursor==='more';
    const owner=more?bob:recent;
    return reply({requests:[older?old:recent],linked_requests:older||more?[owner]:[],
      next_history_cursor:older?null:'older',has_more:false,next_cursor:null,
      rows:[{tenant:'t',producer:'p',occurrence_id:'log-a',event_time_us:1700000000000000,status:'available',
        payload:{message:'A log'},provenance:[{request_id:owner.request_id,iocs:['dns']}],
        next_provenance_cursor:more?null:'more'}]});
  });
  try{
    await page.goto(origin+'/#case/'+caseId);
    await page.getByText('Indicator hunts',{exact:true}).click();
    await page.getByText('Automatic retry scheduled.',{exact:true}).waitFor();
    await page.getByRole('button',{name:'Older requests',exact:true}).click();
    await page.locator('strong').filter({hasText:'Historical investigation'}).waitFor();
    await page.getByText(/Unverified period.*\.000001Z to .*\.000002Z/).waitFor();
    await page.getByText('A read-only storage policy blocked the search.',{exact:true}).waitFor();
    await page.getByText('No automatic retry scheduled.',{exact:true}).waitFor();
    const cause=page.getByText(/Lake storage.*read-only policy rejected the request.*Antalya 164/);
    assert.equal(await cause.isVisible(),false);
    await page.getByText('Technical details',{exact:true}).click();
    await cause.waitFor();
    await page.getByRole('button',{name:'Inspect result row 1'}).click();
    const detail=page.getByRole('region',{name:'Event detail'});
    await detail.getByText(/Current investigation · alice · dns/).waitFor();
    await detail.getByRole('button',{name:'More matching requests'}).click();
    await detail.getByText(/Shared investigation · bob · dns/).waitFor();
    await page.getByRole('button',{name:'Back to hunt logs'}).click();
    await detail.getByText(/Current investigation · alice · dns/).waitFor();
    await page.getByRole('button',{name:'Newer requests',exact:true}).click();
    await page.locator('strong').filter({hasText:'Current investigation'}).waitFor();
  }finally{await context.close();}
});

test('case revision shows ordered Ursus occurrences and clears them on denial', async () => {
  const page = await browser.newPage();
  const viewPath = '/api/cases/'+caseId+'/hunts/view';
  const empty = {requests:[],rows:[],has_more:false,next_cursor:null,valid_until_us:null};
  await page.route('**/auth/**', route => route.fulfill({json:{
    issuer:'https://id.example',subject:'alice',csrf:'alice-csrf',expires_at:4102444800
  }}));
  await page.route('**/api/**', route => {
    const request = route.request(), path = new URL(request.url()).pathname;
    if(path==='/api/alerts')return route.fulfill({json:[]});
    if(path==='/api/cases/'+caseId)return route.fulfill({json:{id:caseId,team_id:'team',title:'Ursus',revision:1,status:'open',
      conclusion:null,alert:{id:alertId,title:'Ursus',source:'sensor',external_id:'ursus',context:null},
      recent_evidence:[],recent_activity:[],evidence_has_more:false,activity_has_more:false}});
    if(path!==viewPath)return route.abort();
    assert.equal(request.headers()['x-csrf-token'],'alice-csrf');
    const body = request.postDataJSON();
    if(body.ursus_revision===undefined)return route.fulfill({json:empty});
    if(body.ursus_revision!=='case/r1')return route.fulfill({status:403,json:{error:'denied'}});
    assert.deepEqual(body,{page_size:25,ursus_revision:'case/r1'});
    return route.fulfill({json:{...empty,ursus_page:{revision:'case/r1',rows:[
      {ordinal:0,occurrence_id:'occ-C',event_time_us:-1},
      {ordinal:1,occurrence_id:'occ-A',event_time_us:1740000000000011},
      {ordinal:2,occurrence_id:'occ-C',event_time_us:-1}
    ]}}});
  });
  try {
    await page.goto(origin+'/#case/'+caseId);
    await page.getByText('Indicator hunts',{exact:true}).click();
    const revision = page.getByLabel('Ursus case revision');
    await revision.fill('case/r1',{timeout:5000});
    const read = page.getByRole('button',{name:'View case revision',exact:true});
    await read.click();
    const table = page.getByRole('table',{name:'Ursus case revision case/r1'});
    await table.waitFor({timeout:4000});
    assert.deepEqual(await table.locator('tbody tr').evaluateAll(rows => rows.map(row =>
      Array.from(row.cells, cell => cell.textContent))), [
      ['0','occ-C','1969-12-31T23:59:59.999999Z'],
      ['1','occ-A','2025-02-19T21:20:00.000011Z'],
      ['2','occ-C','1969-12-31T23:59:59.999999Z']
    ]);
    await revision.fill('denied');
    await read.click();
    await page.getByText('Hunt access is unavailable.',{exact:true}).waitFor({timeout:4000});
    assert.equal(await table.count(),0);
  } finally { await page.close(); }
});

test('after a lost start the same consent can open in either tab before approval loads A1', async () => {
  const context = await browser.newContext();
  const consentURL = 'https://home.gnappy.org/gnap/interact/' + 'c'.repeat(64);
  let starts = 0, checks = 0, approved = false, ready = false;
  const consentMethods = [];
  try {
    await context.route('**/auth/session', route => route.fulfill({json:{
      issuer:'local', subject:'alice', csrf:'session-csrf', expires_at:4102444800
    }}));
    await context.route('**/api/alerts', route => ready
      ? route.fulfill({json:[{id:alertId,title:'Site A1 alert',source:'site-a1',cases:[]}]})
      : route.fulfill({status:403,json:{error:starts ? 'site_grant_pending' : 'site_grant_required'}}));
    await context.route('**/api/site-grant/start', route => {
      starts++;
      return route.fulfill({status:503,body:'Service unavailable'});
    });
    await context.route('**/api/site-grant/continue', route => {
      checks++;
      ready = approved;
      return route.fulfill({json:ready ? {state:'ready'} : {state:'interaction',redirect:consentURL}});
    });
    await context.route(consentURL, route => {
      const method = route.request().method();
      consentMethods.push(method);
      if (method === 'POST') approved = true;
      return route.fulfill({contentType:'text/html', body:approved
        ? 'Decision recorded' : '<form method="post"><button>Approve A1</button></form>'});
    });

    const inbox = await context.newPage();
    await inbox.goto(origin);
    await inbox.getByRole('button', {name:'Request site alert access'}).click();
    await inbox.getByText('Lookout could not confirm the access request.', {exact:false}).waitFor();
    assert.equal(await inbox.getByRole('button', {name:'Show access request'}).count(), 0);
    await inbox.getByRole('button', {name:'Check approval'}).click();
    const [popup] = await Promise.all([
      inbox.waitForEvent('popup'),
      inbox.getByRole('link', {name:'Open access request',exact:true}).click()
    ]);
    await popup.getByRole('button', {name:'Approve A1'}).waitFor();
    assert.equal(await inbox.locator('.alert-card').count(), 0);
    await popup.close();

    await inbox.getByText('Consent window missing?').click();
    await inbox.getByRole('link', {name:'Open access request in this tab'}).click();
    const approve = inbox.getByRole('button', {name:'Approve A1'});
    await approve.waitFor();
    assert.deepEqual(consentMethods, ['GET','GET']);
    await approve.click();
    await inbox.getByText('Decision recorded').waitFor();
    await inbox.goBack();
    await inbox.goBack();
    await inbox.getByRole('button', {name:'Check approval'}).click();
    await inbox.getByRole('button', {name:/Site A1 alert/}).waitFor();
    assert.equal(starts, 1);
    assert.ok(checks >= 2);
    assert.deepEqual(consentMethods.filter(method => method !== 'GET'), ['POST']);
  } finally { await context.close(); }
});

test('Refresh opens the approved card after a cold read fails and removes it on refusal', async () => {
  const page = await browser.newPage();
  let approved = false, status = 503;
  let checks = 0;
  try {
    await page.route('**/auth/session', route => route.fulfill({json:{issuer:'local',subject:'alice',csrf:'csrf',expires_at:4102444800}}));
    await page.route('**/api/alerts', route => {
      if (!approved) return route.fulfill({status:403,json:{error:'site_grant_pending'}});
      if (status !== 200) return route.fulfill({status,body:''});
      return route.fulfill({json:[{id:alertId,title:'Approved A1 finding',source:'Detectr',cases:[],detectr:{site:'A1'}}]});
    });
    await page.route('**/api/site-grant/continue', route => {
      checks++;
      approved = true;
      return route.fulfill({json:{state:'ready'}});
    });
    await page.goto(origin);
    await page.getByRole('button',{name:'Check approval'}).click();
    await page.getByText('Lookout could not load the alerts.',{exact:false}).waitFor();
    status = 200;
    const refresh = page.getByRole('button',{name:'Refresh'});
    await refresh.click();
    const card = page.getByRole('heading',{name:'Approved A1 finding'});
    await card.waitFor({timeout:5000});
    assert.equal(checks,1);
    status = 403;
    await refresh.click();
    await page.getByText('Access refused under your current permissions.').waitFor();
    assert.equal(await card.count(),0);
    assert.equal(await page.getByRole('button',{name:/Approved A1 finding/}).count(),0);
  } finally { await page.close(); }
});
