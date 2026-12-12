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
