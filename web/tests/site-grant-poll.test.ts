import test from 'node:test';
import assert from 'node:assert/strict';
import {setImmediate} from 'node:timers/promises';
import {Workspace} from '../src/workspace.ts';

const session = {issuer:'https://login.example/realm/A',subject:'alice',csrf:'csrf-a',expires_at:4102444800};

test('a late approval opens the scoped inbox without another click', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let checks = 0, starts = 0, reads = 0;
  const redirect = 'https://home.gnappy.org/gnap/interact/'+'a'.repeat(64);
  const app = new Workspace(async (path, init) => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') {
      reads++;
      return checks === 3 ? Response.json([{id:'site-a1'}]) : Response.json({error:'site_grant_required'},{status:403});
    }
    assert.equal(new Headers(init?.headers).get('x-csrf-token'), 'csrf-a');
    if (path === '/api/site-grant/start') {
      starts++;
      return Response.json({state:'interaction', redirect});
    }
    assert.equal(path, '/api/site-grant/continue');
    return Response.json({state:++checks === 3 ? 'ready' : 'pending'});
  });
  t.after(() => app.dispose());
  await app.connect();
  await app.requestSiteGrant();
  for (let i=1;i<=3;i++) {
    t.mock.timers.tick(5000);
    await setImmediate();
    assert.equal(checks,i);
    if (i<3) {
      assert.deepEqual(app.state.siteGrant, {state:'interaction', redirect});
      assert.equal(app.state.busy,false);
    }
  }
  assert.equal(app.state.alerts[0]?.id,'site-a1');
  t.mock.timers.tick(10000);
  await setImmediate();
  assert.deepEqual({starts,checks,reads},{starts:1,checks:3,reads:2});
});

test('page reload resumes a pending grant and signing out cancels the next check', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let checks = 0;
  let finish: ((response: Response) => void) | undefined;
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return Response.json({error:'site_grant_pending'},{status:403});
    assert.equal(path,'/api/site-grant/continue');
    checks++;
    return new Promise<Response>(resolve => { finish = resolve; });
  });
  t.after(() => app.dispose());
  await app.connect();
  t.mock.timers.tick(5000);
  await setImmediate();
  assert.equal(checks,1);
  t.mock.timers.tick(15000);
  await app.continueSiteGrant();
  assert.equal(checks,1);
  app.expire();
  finish!(Response.json({state:'ready'}));
  await setImmediate();
  t.mock.timers.tick(15000);
  await setImmediate();
  assert.equal(checks,1);
  assert.equal(app.state.session,null);
  assert.deepEqual(app.state.alerts,[]);
});

test('a temporary approval-check failure resumes the same request until the alerts load', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  const redirect = 'https://home.gnappy.org/gnap/interact/' + 'a'.repeat(64);
  let starts = 0, checks = 0;
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return checks === 3 ? Response.json([{id:'A1'}])
      : Response.json({error:'site_grant_required'}, {status:403});
    if (path === '/api/site-grant/start') {
      starts++;
      return Response.json({state:'interaction', redirect});
    }
    assert.equal(path, '/api/site-grant/continue');
    checks++;
    if (checks === 1) return Response.json({error:'unavailable'}, {status:503});
    return Response.json({state:checks === 2 ? 'pending' : 'ready'});
  });
  t.after(() => app.dispose());
  await app.connect();
  await app.requestSiteGrant();
  await app.continueSiteGrant();
  assert.equal(app.state.notice?.kind, 'unavailable');
  assert.match(app.state.notice?.message ?? '', /Lookout could not check approval\./);
  assert.deepEqual(app.state.siteGrant, {state:'interaction', redirect});
  t.mock.timers.tick(5000);
  await setImmediate();
  assert.equal(checks, 2);
  assert.doesNotMatch(app.state.notice?.message ?? '', /open the access request and approve/i);
  t.mock.timers.tick(5000);
  await setImmediate();
  assert.deepEqual(app.state.alerts.map(alert => alert.id), ['A1']);
  assert.equal(starts, 1);
});

test('a refusal ends automatic checks after an unavailable approval check', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let checks = 0;
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return Response.json({error:'site_grant_pending'}, {status:403});
    assert.equal(path, '/api/site-grant/continue');
    checks++;
    return checks === 1 ? new Response('Bad Gateway', {status:502})
      : Response.json({error:'denied'}, {status:403});
  });
  t.after(() => app.dispose());
  await app.connect();
  await app.continueSiteGrant();
  t.mock.timers.tick(5000);
  await setImmediate();
  assert.equal(app.state.notice?.kind, 'denied');
  t.mock.timers.tick(15000);
  await setImmediate();
  assert.equal(checks, 2);
  assert.deepEqual(app.state.alerts, []);
});

test('a 503 starting access checks the retained grant without starting another', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let starts = 0, checks = 0;
  const redirect = 'https://home.gnappy.org/gnap/interact/' + 'b'.repeat(64);
  const app = new Workspace(async (path, init) => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return Response.json({error:'site_grant_required'}, {status:403});
    assert.equal(init?.method, 'POST');
    assert.equal(new Headers(init?.headers).get('x-csrf-token'), 'csrf-a');
    if (path === '/api/site-grant/start') {
      starts++;
      return new Response('Service unavailable', {status:503});
    }
    assert.equal(path, '/api/site-grant/continue');
    checks++;
    return Response.json({state:'interaction', redirect});
  });
  t.after(() => app.dispose());
  await app.connect();
  await app.requestSiteGrant();
  assert.deepEqual(app.state.siteGrant, {state:'checking'});
  assert.deepEqual(app.state.alerts, []);
  t.mock.timers.tick(5000);
  await setImmediate();
  assert.deepEqual(app.state.siteGrant, {state:'interaction', redirect});
  assert.deepEqual({starts,checks}, {starts:1,checks:1});
});

test('a lost start followed by an absent holder request requires another user action', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  const operations: string[] = [];
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return Response.json({error:'site_grant_required'}, {status:403});
    operations.push(String(path));
    if (path === '/api/site-grant/start') throw new TypeError('fetch failed');
    return Response.json({error:'site_grant_required'}, {status:403});
  });
  t.after(() => app.dispose());
  await app.connect();
  await app.requestSiteGrant();
  t.mock.timers.tick(5000);
  await setImmediate();
  assert.deepEqual(app.state.siteGrant, {state:'required'});
  assert.match(app.state.notice?.message ?? '', /no current access request/);
  t.mock.timers.tick(10000);
  await setImmediate();
  assert.deepEqual(operations, ['/api/site-grant/start', '/api/site-grant/continue']);
});

test('persistent approval failures stop until an explicit check resumes the same grant', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let checks = 0, starts = 0, restored = false;
  const redirect = 'https://home.gnappy.org/gnap/interact/' + 'a'.repeat(64);
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return restored ? Response.json([{id:'A1'}])
      : Response.json({error:'site_grant_required'}, {status:403});
    if (path === '/api/site-grant/start') {
      starts++;
      return Response.json({state:'interaction', redirect});
    }
    assert.equal(path, '/api/site-grant/continue');
    checks++;
    return restored ? Response.json({state:'ready'}) : new Response('', {status:503});
  });
  t.after(() => app.dispose());
  await app.connect();
  await app.requestSiteGrant();
  await app.continueSiteGrant();
  for (let i=0; i<10; i++) {
    t.mock.timers.tick(5000);
    await setImmediate();
  }
  assert.equal(checks, 2);
  assert.deepEqual(app.state.siteGrant, {state:'interaction', redirect});
  assert.equal(app.state.alerts.length, 0);
  assert.match(app.state.notice?.message ?? '', /Select Check approval/);
  restored = true;
  await app.continueSiteGrant();
  assert.deepEqual(app.state.alerts.map(alert => alert.id), ['A1']);
  assert.deepEqual({starts,checks}, {starts:1,checks:3});
});

test('a throttled grant waits across Refresh and shows the interaction confirmed by the holder', async t => {
  t.mock.timers.enable({apis:['Date','setTimeout'], now:Date.UTC(2026,0,1)});
  const redirect = 'https://home.gnappy.org/gnap/interact/' + 'a'.repeat(64);
  const calls: string[] = [];
  let approved = false, resumed = false;
  const replacement = 'https://home.gnappy.org/gnap/interact/' + 'b'.repeat(64);
  const app = new Workspace(async target => {
    const route = String(target);
    if (route === '/auth/session') return Response.json(session);
    if (route === '/api/alerts') return approved ? Response.json([{id:'A1'}])
      : Response.json({error:'site_grant_pending'}, {status:403});
    calls.push(route);
    if (route.endsWith('/start')) return Response.json({state:'interaction',redirect});
    if (resumed && !approved) return Response.json({state:'interaction', redirect:replacement});
    return approved ? Response.json({state:'ready'})
      : Response.json({error:'site_grant_rate_limited'}, {status:429,headers:{'Retry-After':'12'}});
  });
  t.after(() => app.dispose());
  await app.connect();
  await app.requestSiteGrant();
  await app.continueSiteGrant();
  assert.match(app.state.notice?.message ?? '', /12 seconds/);
  await app.connect();
  await app.continueSiteGrant();
  t.mock.timers.tick(11999);
  await setImmediate();
  await app.continueSiteGrant();
  assert.deepEqual(calls, ['/api/site-grant/start','/api/site-grant/continue']);
  assert.ok(app.state.siteGrant && !('redirect' in app.state.siteGrant));
  t.mock.timers.tick(60001);
  await setImmediate();
  assert.equal(calls.length, 2);
  resumed = true; await app.continueSiteGrant();
  assert.deepEqual(app.state.siteGrant, {state:'interaction', redirect:replacement});
  approved = true;
  await app.continueSiteGrant();
  assert.deepEqual(app.state.alerts.map(alert=>alert.id), ['A1']);
  assert.deepEqual(calls, ['/api/site-grant/start','/api/site-grant/continue','/api/site-grant/continue','/api/site-grant/continue']);
});

test('a permission refusal or session change clears the throttled interaction', async t => {
  t.mock.timers.enable({apis:['Date','setTimeout'], now:Date.UTC(2026,0,1)});
  let denied = false, subject = 'alice', starts = 0;
  const app = new Workspace(async target => {
    if (target === '/auth/session') return Response.json({...session, subject});
    if (target === '/api/alerts') return Response.json({error:denied ? 'denied' : 'site_grant_required'}, {status:403});
    assert.equal(target, '/api/site-grant/start');
    starts++;
    return new Response(null, {status:429});
  });
  t.after(() => app.dispose());
  await app.connect(); await app.requestSiteGrant();
  assert.match(app.state.notice?.message ?? '', /5 seconds/);
  denied = true; await app.connect();
  assert.equal(app.state.siteGrant, null);
  assert.equal(app.state.notice?.kind, 'denied');
  denied = false; await app.connect(); await app.requestSiteGrant();
  subject = 'second-subject'; await app.connect();
  assert.deepEqual(app.state.siteGrant, {state:'required'});
  assert.equal(starts, 2);
});

test('a continuation conflict stops polling until Check resumes the same approval', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let checks = 0, starts = 0;
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return checks === 2 ? Response.json([{id:'A1'}])
      : Response.json({error:'site_grant_required'}, {status:403});
    if (path === '/api/site-grant/start') {
      starts++;
      return Response.json({state:'interaction', redirect:'https://home.gnappy.org/gnap/interact/'+'a'.repeat(64)});
    }
    assert.equal(path, '/api/site-grant/continue');
    return ++checks === 1 ? Response.json({error:'site_grant_conflict'}, {status:409}) : Response.json({state:'ready'});
  });
  t.after(() => app.dispose());
  await app.connect();
  await app.requestSiteGrant();
  await app.continueSiteGrant();
  assert.deepEqual(app.state.siteGrant, {state:'checking'});
  assert.match(app.state.notice?.message ?? '', /Select Check approval/);
  t.mock.timers.tick(30000);
  await setImmediate();
  assert.deepEqual({starts,checks}, {starts:1,checks:1});
  await app.continueSiteGrant();
  assert.deepEqual(app.state.alerts.map(alert => alert.id), ['A1']);
  assert.deepEqual({starts,checks}, {starts:1,checks:2});
});

test('a negotiated browser return waits for its callback without polling', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  const redirect = 'https://home.gnappy.org/gnap/interact/' + 'a'.repeat(64);
  let polls = 0;
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return Response.json({error:'site_grant_required'}, {status:403});
    if (path === '/api/site-grant/start') return Response.json({state:'interaction', redirect, returns_to_app:true});
    polls++;
    return Response.json({state:'pending'});
  });
  try {
    await app.connect();
    await app.requestSiteGrant();
    t.mock.timers.tick(15000);
    await setImmediate();
    assert.equal(polls, 0);
    assert.deepEqual(app.state.siteGrant, {state:'interaction', redirect, returns_to_app:true});
  } finally { app.dispose(); }
});

test('a shared signing key refusal offers a delay without starting a site grant or replaying', async t => {
  let reads = 0;
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    assert.equal(path, '/api/alerts');
    reads++;
    return Response.json({error:'grant_rate_limited'}, {status:429,headers:{'Retry-After':'3'}});
  });
  t.after(() => app.dispose());
  await app.connect();
  assert.equal(app.state.notice?.kind, 'info');
  assert.match(app.state.notice?.message ?? '', /3 seconds/);
  assert.equal(app.state.siteGrant, null);
  assert.equal(reads, 1);
});
