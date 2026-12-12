import test from 'node:test';
import assert from 'node:assert/strict';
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
