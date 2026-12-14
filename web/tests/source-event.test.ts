import test from 'node:test';
import assert from 'node:assert/strict';
import { Workspace, sourcePath, type Alert } from '../src/workspace.ts';

const id = '00000000-0000-0000-0000-000000000001';
const event = 'a'.repeat(64);
const path = `/api/alerts/${id}/source-events/${event}`;
test('opening a source requires its own approval and binds the returned log to the selected alert', async () => {
  const calls: string[] = [];
  let approved = false;
  const fetcher = async (target: RequestInfo | URL, init?: RequestInit) => {
    const route = String(target);
    calls.push(route);
    if (route === '/auth/session') return Response.json({issuer:'realm',subject:'alice',csrf:'csrf',expires_at:Date.now()/1000+300});
    if (route === '/api/alerts') return Response.json([{id,detectr:{site:'A1',source_event_id:event,source_event_path:path}}]);
    if (route === path) return approved
      ? Response.json({alert_id:id,source_event_id:event,content:'<Event>test data</Event>'})
      : Response.json({error:'site_grant_required'}, {status:403});
    assert.equal(init?.method, 'POST');
    if (route === path + '/grant/start') return Response.json({state:'interaction', redirect:'https://gnap.gnappy.org/gnap/interact/'+'b'.repeat(64)});
    assert.equal(route, path + '/grant/continue');
    approved = true;
    return Response.json({state:'ready'});
  };
  const app = new Workspace(fetcher);
  try {
    await app.connect(); app.selectAlert(id);
    await app.openSourceEvent();
    assert.equal(app.state.sourceGrant?.state, 'required');
    await app.sourceGrantCommand('start');
    assert.equal(app.state.sourceGrant?.state, 'interaction');
    await app.sourceGrantCommand('continue');
    assert.equal(app.state.sourceContent, '<Event>test data</Event>');
    assert.deepEqual(calls, ['/auth/session','/api/alerts',path,path+'/grant/start',path+'/grant/continue',path]);
    app.expire();
    assert.equal(app.state.sourceContent, null);
  } finally {app.dispose();}
});

test('the card accepts only its exact server-provided relative path', () => {
  const alert = {id,detectr:{site:'A1',source_event_id:event,source_event_path:path}} as Alert;
  assert.equal(sourcePath(alert),path);
  for (const candidate of [undefined, 'https://other.invalid/'+path, path+'?site=A2',
        path+'/grant/start', path.replace(id,'00000000-0000-0000-0000-000000000002'), path.replace(event,'f'.repeat(64))]) {
    assert.equal(sourcePath({...alert,detectr:{...alert.detectr!,source_event_path:candidate}}),null);
  }
});

test('a lost source request can be checked without repeating start', async () => {
  const grantCalls: string[] = [];
  let published = event, available = true;
  const app = new Workspace(async target => {
    const route = String(target);
    if (route === '/auth/session') return Response.json({issuer:'realm',subject:'alice',csrf:'csrf',expires_at:4102444800});
    if (route === '/api/alerts') return available
      ? Response.json([{id,detectr:{site:'A1',source_event_id:published,source_event_path:path.replace(event,published)}}])
      : new Response(null,{status:503});
    if (route === path) return Response.json({error:'site_grant_required'}, {status:403});
    grantCalls.push(route);
    if (route.endsWith('/start')) return new Response('Service unavailable',{status:503});
    return Response.json({state:'interaction',redirect:'https://gnap.gnappy.org/gnap/interact/'+'b'.repeat(64)});
  });
  try {
    await app.connect(); app.selectAlert(id); await app.openSourceEvent();
    await app.sourceGrantCommand('start');
    assert.equal(app.state.sourceGrant?.state,'checking');
    await app.sourceGrantCommand('continue');
    assert.equal(app.state.sourceGrant?.state,'interaction');
    const interaction = app.state.sourceGrant;
    available = false;
    await app.connect();
    assert.deepEqual(app.state.alerts,[]);
    available = true;
    await app.connect();
    assert.deepEqual(app.state.sourceGrant,interaction);
    published = 'e'.repeat(64);
    await app.connect();
    assert.equal(app.state.sourceGrant,null);
    assert.deepEqual(grantCalls,[path+'/grant/start',path+'/grant/continue']);
  } finally {app.dispose();}
});

test('a throttled source start checks the same occurrence after its delay', async t => {
  t.mock.timers.enable({apis:['Date','setTimeout'], now:Date.UTC(2026,0,1)});
  const grants: string[] = [];
  let approved = false;
  const app = new Workspace(async target => {
    const route = String(target);
    if (route === '/auth/session') return Response.json({issuer:'realm',subject:'alice',csrf:'csrf',expires_at:4102444800});
    if (route === '/api/alerts') return Response.json([{id,detectr:{site:'A1',source_event_id:event,source_event_path:path}}]);
    if (route === path) return approved
      ? Response.json({alert_id:id,source_event_id:event,content:'<Event/>'})
      : Response.json({error:'site_grant_required'}, {status:403});
    grants.push(route);
    if (!approved) return Response.json({error:'site_grant_rate_limited'}, {status:429,headers:{'Retry-After':'8'}});
    return Response.json({state:'ready'});
  });
  t.after(() => app.dispose());
  await app.connect(); app.selectAlert(id); await app.openSourceEvent();
  await app.sourceGrantCommand('start');
  assert.match(app.state.notice?.message ?? '', /8 seconds/);
  await app.connect(); await app.openSourceEvent(); await app.sourceGrantCommand('continue');
  assert.equal(app.state.sourceContent, null);
  assert.deepEqual(grants, [path+'/grant/start']);
  t.mock.timers.tick(8000);
  assert.equal(app.state.siteGrant, null);
  approved = true;
  await app.sourceGrantCommand('continue');
  assert.deepEqual(grants, [path+'/grant/start', path+'/grant/continue']);
  assert.equal(app.state.sourceContent, '<Event/>');
});

test('a source conflict withholds the log and resumes from its own Check', async t => {
  const calls: string[] = [];
  let checks = 0;
  const app = new Workspace(async target => {
    const route = String(target);
    calls.push(route);
    if (route === '/auth/session') return Response.json({issuer:'realm',subject:'alice',csrf:'csrf',expires_at:4102444800});
    if (route === '/api/alerts') return Response.json([{id,detectr:{site:'A1',source_event_id:event,source_event_path:path}}]);
    if (route === path + '/grant/continue') return ++checks === 1
      ? Response.json({error:'site_grant_conflict'}, {status:409}) : Response.json({state:'ready'});
    if (route === path && checks === 2) return Response.json({alert_id:id,source_event_id:event,content:'source'});
    assert.fail('unexpected route');
  });
  t.after(() => app.dispose());
  await app.connect();
  app.selectAlert(id);
  await app.sourceGrantCommand('continue');
  assert.deepEqual(app.state.sourceGrant, {state:'checking',path});
  assert.equal(app.state.sourceContent, null);
  assert.match(app.state.notice?.message ?? '', /Select Check source log approval/);
  assert.equal(app.state.alerts[0]?.id, id);
  await app.sourceGrantCommand('continue');
  assert.equal(app.state.sourceContent, 'source');
  assert.deepEqual(calls, ['/auth/session','/api/alerts',path+'/grant/continue',path+'/grant/continue',path]);
});
