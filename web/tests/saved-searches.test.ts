import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Workspace } from '../src/workspace.ts';
const team = '00000000-0000-4000-8000-000000000020';
const id = '00000000-0000-4000-8000-000000000100';
const alertId = '00000000-0000-4000-8000-000000000001';
const session = {issuer:'https://id.example',subject:'alice',csrf:'token-a',expires_at:4102444800};
const search = {id,team_id:team,owner_id:alertId,visibility:'private' as const,title:'Processes',sql:'SELECT process FROM events',revision:1,updated_by:alertId,updated_at:'2026-11-28T10:00:00Z'};
async function prepared(handler: typeof fetch) {
  const app = new Workspace(async (path, init) => path === '/auth/session' ? Response.json(session)
    : path === '/api/alerts' ? Response.json([{id:alertId,team_id:team,title:'Alert',cases:[]}]) : handler(path, init));
  await app.connect(); app.selectAlert(alertId); return app;
}

test('loading a recipe reads fresh protected SQL and never creates an investigation or executes', async()=>{
  const calls:string[]=[];
  const app=await prepared(async(path,init)=>{calls.push(`${init?.method} ${path}`);return Response.json(search);});
  const loaded=await app.loadSavedSearch(id);
  assert.equal(loaded?.sql,search.sql);
  assert.equal(app.state.loadedSearch?.revision,1);
  assert.deepEqual(calls,[`GET /api/teams/${team}/searches/${id}`]);
  assert.equal(app.state.case,null);assert.equal(app.state.execution,null);
});

test('lost save retries exactly the original SQL, revision and key before refreshing metadata',async()=>{
  const requests:any[]=[];
  const app=await prepared(async(path,init)=>{
    if(init?.method==='POST'){
      requests.push(JSON.parse(String(init.body)));
      if(requests.length===1)throw Error('lost');
      return Response.json({id,revision:2});
    }
    if(String(path).endsWith(`/${id}`))return Response.json({...search,sql:'SELECT changed FROM events',revision:requests.length ? 2 : 1});
    return Response.json({items:[],next_after:null});
  });
  await app.loadSavedSearch(id);
  await app.saveSearch({title:'Processes',sql:'SELECT changed FROM events',visibility:'private',update:true});
  assert.equal(app.state.pending?.kind,'search');
  await app.saveSearch({title:'Other',sql:'SELECT other FROM events',visibility:'team',update:true});
  assert.equal(requests.length,1);
  await app.retry();
  assert.deepEqual(requests[0],requests[1]);
  assert.equal(requests[0].expected_revision,1);
  assert.equal(app.state.loadedSearch?.revision,2);
  assert.equal(app.state.pending,null);
});

test('a conflicting shared edit preserves loaded revision and SQL for explicit reconciliation',async()=>{
  const app=await prepared(async(_path,init)=>init?.method==='POST'
    ? Response.json({error:'conflict'},{status:409}) : Response.json(search));
  await app.loadSavedSearch(id);
  await app.saveSearch({title:'Edited',sql:'SELECT changed FROM events',visibility:'team',update:true});
  assert.equal(app.state.loadedSearch?.revision,1);
  assert.equal(app.state.loadedSearch?.sql,search.sql);
  assert.equal(app.state.pending,null);
  assert.match(app.state.notice?.message ?? '',/changed|revision|reload/i);
});

test('logout discards a late saved-search read and all retained recipes',async()=>{
  let release!:(response:Response)=>void;
  const app=await prepared(async(path)=>path==='/auth/logout' ? new Response(null,{status:204}) : new Promise(resolve=>{release=resolve;}));
  const loading=app.loadSavedSearch(id);
  await app.logout();release(Response.json(search));
  assert.equal(await loading,null);
  assert.equal(app.state.loadedSearch,null);assert.deepEqual(app.state.savedSearches,[]);
});

test('delete uses loaded revision and clears loaded content after confirmation',async()=>{
  const posts:any[]=[];
  const app=await prepared(async(path,init)=>{
    if(init?.method==='POST'){posts.push({path,body:JSON.parse(String(init.body))});return Response.json({id,revision:1});}
    return Response.json(String(path).endsWith(`/${id}`) ? search : {items:[],next_after:null});
  });
  await app.loadSavedSearch(id);await app.deleteSearch();
  assert.equal(posts[0].path,`/api/teams/${team}/searches/${id}/delete`);
  assert.equal(posts[0].body.expected_revision,1);
  assert.equal(app.state.loadedSearch,null);
  assert.equal(app.state.searchReceipt?.deleted,true);
});

test('failed refreshed list removes older protected recipes and loaded SQL',async()=>{
  let deny=false;
  const app=await prepared(async()=>deny ? Response.json({error:'denied'},{status:403}) : Response.json({items:[search],next_after:id}));
  await app.listSavedSearches();assert.equal(app.state.savedSearches.length,1);
  deny=true;await app.listSavedSearches();
  assert.deepEqual(app.state.savedSearches,[]);assert.equal(app.state.loadedSearch,null);
});

test('switching alert scope clears the saved recipe and cannot reuse its revision across teams',async()=>{
  const app=await prepared(async()=>Response.json(search));
  await app.loadSavedSearch(id);
  const other='00000000-0000-4000-8000-000000000002';
  app.state.alerts.push({id:other,team_id:'00000000-0000-4000-8000-000000000021',title:'Other',source:'test',external_id:'2',revision:'1',observed_at:'2026-11-28T10:00:00Z',context:null,cases:[]});
  app.selectAlert(other);
  assert.equal(app.state.loadedSearch,null);
  assert.deepEqual(app.state.savedSearches,[]);
});

test('confirmed save never silently adopts a newer concurrently edited revision',async()=>{
  let reads=0;
  const app=await prepared(async(_path,init)=>init?.method==='POST' ? Response.json({id,revision:2})
    : Response.json(++reads===1 ? search : {...search,sql:'SELECT teammate FROM events',revision:3}));
  await app.loadSavedSearch(id);
  await app.saveSearch({title:'Processes',sql:'SELECT edited FROM events',visibility:'private',update:true});
  assert.equal(app.state.loadedSearch?.revision,1);
  assert.equal(app.state.searchReceipt?.revision,2);
  assert.equal(app.state.pending,null);
  assert.match(app.state.notice?.message ?? '',/confirmed.*changed/i);
});

test('query only names a saved-search origin when its exact loaded SQL is submitted',async()=>{
  const bodies:any[]=[];
  const app=await prepared(async(path,init)=>{
    if(init?.method==='POST'){bodies.push(JSON.parse(String(init.body)));return Response.json({id,rows:[],query:{},completion:'complete'});}
    if(String(path).includes('/searches/'))return Response.json(search);
    return Response.json({id,team_id:team,alert:{id:alertId},recent_queries:[]});
  });
  await app.openCase(id);await app.loadSavedSearch(id);
  const window={from:'2026-11-01T00:00:00Z',to:'2026-11-02T00:00:00Z'};
  await app.runQuery({...window,sql:search.sql});
  assert.equal(bodies[0].search_id,id);assert.equal(bodies[0].search_revision,1);
  await app.runQuery({...window,sql:'SELECT edited FROM events'});
  assert.equal(bodies[1].search_id,undefined);assert.equal(bodies[1].search_revision,undefined);
});

test('authority reset during publication prevents the load callback from restoring private SQL',async()=>{
  const app=await prepared(async()=>Response.json(search));
  app.subscribe(state=>{if(state.loadedSearch)app.expire();});
  const loaded=await app.loadSavedSearch(id);
  assert.equal(app.state.session,null);assert.equal(app.state.loadedSearch,null);
  assert.equal(loaded,null,'component callback must not receive cleared private SQL');
});

test('pagination uses canonical path targets without unsupported query strings',async()=>{
  const paths:string[]=[];
  const app=await prepared(async(path)=>{
    paths.push(String(path));
    return Response.json(paths.length===1 ? {items:[search],next_after:id} : {items:[],next_after:null});
  });
  await app.listSavedSearches();
  await app.listSavedSearches(true);
  assert.deepEqual(paths,[`/api/teams/${team}/searches`,`/api/teams/${team}/searches/after/${id}`]);
  assert.deepEqual(app.state.savedSearches,[]);
});
