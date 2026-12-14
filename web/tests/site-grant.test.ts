import test from 'node:test';
import assert from 'node:assert/strict';
import {setImmediate} from 'node:timers/promises';
import { Workspace } from '../src/workspace.ts';

const alice = {issuer:'https://login.example/realms/A',subject:'alice',csrf:'csrf-a',expires_at:4102444800};
test('a missing site grant starts one same-origin CSRF protected request, then rechecks the inbox', async () => {
  const calls: string[] = [];
  let issued = false;
  const app = new Workspace(async (path,init) => {
    calls.push(String(path));
    if (path === '/auth/session') return Response.json(alice);
    if (path === '/api/alerts') return issued ? Response.json([{id:'alert',title:'Site publication',cases:[]}]) :
      Response.json({error:'site_grant_required'},{status:403});
    assert.equal(init?.method,'POST');
    assert.equal(new Headers(init?.headers).get('x-csrf-token'),'csrf-a');
    if (path === '/api/site-grant/start') return Response.json({state:'interaction',redirect:'https://gnap.gnappy.org/gnap/interact/'+'a'.repeat(64)});
    assert.equal(path,'/api/site-grant/continue');
    issued = true;
    return Response.json({state:'ready'});
  });
  await app.connect();
  assert.equal(app.state.siteGrant?.state,'required');
  await app.requestSiteGrant();
  assert.equal(app.state.siteGrant?.state,'interaction');
  await app.continueSiteGrant();
  assert.equal(app.state.alerts[0]?.id,'alert');
  assert.equal(app.state.siteGrant,null);
  assert.deepEqual(calls,['/auth/session','/api/alerts','/api/site-grant/start','/api/site-grant/continue','/auth/session','/api/alerts']);
});

test('a later denied inbox read clears the displayed rows',async ()=>{
  let available = true;
  const app = new Workspace(async path => path==='/auth/session' ? Response.json(alice) :
    available ? Response.json([{id:'private',title:'Site publication',cases:[]}]) : Response.json({error:'denied'},{status:403}));
  await app.connect();
  assert.equal(app.state.alerts.length,1);
  available=false;
  await app.connect();
  assert.deepEqual(app.state.alerts,[]);
});

test('a failed alert read after approval can be retried with Refresh', async t => {
  let reads = 0, checks = 0;
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(alice);
    if (path === '/api/site-grant/continue') {
      checks++;
      return Response.json({state:'ready'});
    }
    assert.equal(path, '/api/alerts');
    reads++;
    if (reads === 1) return Response.json({error:'site_grant_pending'}, {status:403});
    if (reads === 2) return Response.json({error:'unavailable'}, {status:503});
    return Response.json([{id:'A1'}]);
  });
  t.after(() => app.dispose());
  await app.connect();
  await app.continueSiteGrant();
  assert.equal(app.state.siteGrant, null);
  assert.match(app.state.notice?.message ?? '', /alerts.*Refresh/i);
  await app.connect();
  assert.deepEqual(app.state.alerts.map(alert => alert.id), ['A1']);
  assert.equal(app.state.notice, null);
  assert.equal(checks, 1);
});

test('checking early and refreshing keep the consent link for the same request', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let checks = 0;
  let started = false;
  const redirect = 'https://home.gnappy.org/gnap/interact/' + 'a'.repeat(64);
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(alice);
    if (path === '/api/alerts') return Response.json({error:started ? 'site_grant_pending' : 'site_grant_required'},{status:403});
    if (path === '/api/site-grant/start') {
      started = true;
      return Response.json({state:'interaction', redirect});
    }
    assert.equal(path, '/api/site-grant/continue');
    checks++;
    return Response.json({state:'pending'});
  });
  await app.connect();
  await app.requestSiteGrant();
  await app.continueSiteGrant();
  t.mock.timers.tick(5000);
  await setImmediate();
  assert.equal(checks, 2);
  assert.deepEqual(app.state.siteGrant, {state:'interaction', redirect});
  assert.match(app.state.notice?.message ?? '', /checks again automatically/);
  await app.connect();
  assert.deepEqual(app.state.siteGrant, {state:'interaction', redirect});
});

test('one check reads alerts after the holder wait and recovers an expired request', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let polls = 0;
  let expired = false;
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(alice);
    if (path === '/api/alerts') return polls === 2 ? Response.json([{id:'A1'}]) :
      Response.json({error:'site_grant_pending'}, {status:403});
    assert.equal(path, '/api/site-grant/continue');
    if (expired) return Response.json({error:'site_grant_required'},{status:403});
    return Response.json({state:++polls === 1 ? 'pending' : 'ready'});
  });
  await app.connect();
  await app.continueSiteGrant();
  t.mock.timers.tick(5000);
  await setImmediate();
  assert.equal(app.state.alerts[0]?.id, 'A1');
  assert.equal(app.state.siteGrant, null);
  expired = true;
  await app.continueSiteGrant();
  assert.deepEqual(app.state.siteGrant, {state:'required'});
  assert.deepEqual(app.state.alerts, []);
});

test('focus during Check approval shares the cold inbox read and Refresh clears its error', async t => {
  const calls: string[] = [];
  let approved = false, cold = true;
  let finishCheck!: (reply: Response) => void;
  const check = new Promise<Response>(resolve => { finishCheck = resolve; });
  const app = new Workspace(async path => {
    calls.push(String(path));
    if (path === '/auth/session') return Response.json(alice);
    if (path === '/api/site-grant/continue') return check;
    assert.equal(path, '/api/alerts');
    if (!approved) return Response.json({error:'site_grant_pending'}, {status:403});
    if (cold) return new Response('Try again later', {status:503});
    return Response.json([{id:'A1'}]);
  });
  t.after(() => app.dispose());
  await app.connect();
  const pending = app.continueSiteGrant();
  await app.connect(); // The consent window returns focus while Check is in flight.
  approved = true;
  finishCheck(Response.json({state:'ready'}));
  await pending;
  assert.deepEqual(calls, ['/auth/session','/api/alerts','/api/site-grant/continue','/auth/session','/api/alerts']);
  assert.equal(app.state.notice?.kind, 'unavailable');
  assert.equal(app.state.alerts.length, 0);
  cold = false;
  await app.connect();
  assert.deepEqual(app.state.alerts.map(a => a.id), ['A1']);
  assert.equal(app.state.notice, null);
  assert.equal(calls.filter(p => p === '/api/site-grant/continue').length, 1);
});

test('a failed live inbox recheck removes old rows and recognizes an empty 403', async t => {
  let response: () => Response = () => Response.json([{id:'A1'}]);
  let sessionAvailable = true;
  const app = new Workspace(async path => path === '/auth/session'
    ? sessionAvailable ? Response.json(alice) : new Response(null, {status:503})
    : response());
  t.after(() => app.dispose());
  await app.connect();
  assert.equal(app.state.alerts[0]?.id, 'A1');
  sessionAvailable = false;
  await app.connect();
  assert.equal(app.state.alerts.length, 0);
  sessionAvailable = true;
  await app.connect();
  assert.equal(app.state.alerts[0]?.id, 'A1');
  response = () => new Response(null, {status:503});
  await app.connect();
  assert.equal(app.state.notice?.kind, 'unavailable');
  assert.equal(app.state.alerts.length, 0);
  response = () => Response.json([{id:'A1'}]);
  await app.connect();
  response = () => new Response(null, {status:403});
  await app.connect();
  assert.equal(app.state.notice?.kind, 'denied');
  assert.equal(app.state.alerts.length, 0);
  assert.equal(app.state.siteGrant, null);
});
