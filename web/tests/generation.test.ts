import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Workspace } from '../src/workspace.ts';
const team='00000000-0000-4000-8000-000000000020',id='00000000-0000-4000-8000-000000000100',alert='00000000-0000-4000-8000-000000000001';
const window={from:'2026-11-01T00:00:00Z',to:'2026-11-02T00:00:00Z'};
const input={question:'Count processes',...window};
const candidate={id,proposal:{kind:'candidate',sql:'SELECT COUNT(*) FROM logs',assumptions:['Process records only']},reference_time:'2026-11-01T12:00:00Z',expires_in_seconds:900,catalogue_digest:'catalogue-1'};
async function appWith(handler:typeof fetch){
  const app=new Workspace(async(path,init)=>path==='/auth/session' ? Response.json({issuer:'https://id.example',subject:'alice',csrf:'csrf',expires_at:4102444800})
    : path==='/api/alerts' ? Response.json([{id:alert,team_id:team,title:'Alert',cases:[]}]) : handler(path,init));
  await app.connect();app.selectAlert(alert);return app;
}

test('generation sends only question, period and explicit previous SQL, and apply never executes',async()=>{
  const requests:any[]=[];
  const app=await appWith(async(path,init)=>{requests.push({path,body:JSON.parse(String(init?.body))});return Response.json(candidate);});
  await app.generateSql({...input,previous_sql:'SELECT process FROM logs'});
  assert.equal(app.state.sqlProposal?.proposal.kind,'candidate');
  assert.equal(Boolean(app.state.appliedProposal),false);
  assert.equal(app.applySqlProposal(),candidate.proposal.sql);
  assert.equal(app.state.appliedProposal?.id,id);
  assert.equal(requests.length,1);
  assert.deepEqual(requests[0],{path:`/api/teams/${team}/sql-proposals`,body:{...input,from:'2026-11-01T00:00:00.000Z',to:'2026-11-02T00:00:00.000Z',previous_sql:'SELECT process FROM logs'}});
  assert.equal(app.state.case,null);assert.equal(app.state.execution,null);
});

test('editing a draft while generation is pending discards the late proposal',async()=>{
  let release!:(response:Response)=>void;
  const app=await appWith(async()=>new Promise(resolve=>{release=resolve;}));
  const pending=app.generateSql(input);app.invalidateSqlProposal();release(Response.json(candidate));await pending;
  assert.equal(app.state.sqlProposal,null);assert.equal(app.applySqlProposal(),null);
});

test('clarification cannot be applied and selected previous SQL stays explicitly bounded',async()=>{
  let calls=0;
  const app=await appWith(async()=>{calls++;return Response.json({...candidate,id:null,proposal:{kind:'needs_clarification',message:'Which process field?'}});});
  await app.generateSql(input);assert.equal(app.state.sqlProposal?.proposal.kind,'needs_clarification');
  assert.equal(app.applySqlProposal(),null);
  await app.generateSql({...input,previous_sql:'x'.repeat(2401)});assert.equal(calls,1);
  assert.equal(app.state.notice?.kind,'invalid');
});

test('expiry and authority invalidation clear generation data and discard late replies',async()=>{
  let release!:(response:Response)=>void;
  const app=await appWith(async()=>new Promise(resolve=>{release=resolve;}));
  const pending=app.generateSql(input);app.expire();release(Response.json(candidate));await pending;
  assert.equal(app.state.sqlProposal,null);assert.equal(Boolean(app.state.appliedProposal),false);
  assert.equal(app.state.session,null);
});

test('unavailable generation remains optional and never starts a case or query',async()=>{
  const calls:string[]=[];
  const app=await appWith(async path=>{calls.push(String(path));return Response.json({error:'generation_unavailable'},{status:503});});
  await app.generateSql(input);
  assert.equal(app.state.sqlProposal,null);assert.equal(app.state.notice?.kind,'unavailable');
  assert.deepEqual(calls,[`/api/teams/${team}/sql-proposals`]);
  assert.equal(app.state.pending,null,'generation cannot use the mutation retry that might regenerate');
});

test('explicit run attaches applied proposal origin, while a changed period drops it',async()=>{
  const bodies:any[]=[];
  const app=await appWith(async(path,init)=>{
    if(String(path).endsWith('/sql-proposals'))return Response.json(candidate);
    if(init?.method==='POST'){bodies.push(JSON.parse(String(init.body)));return Response.json({id,rows:[],query:window,completion:'complete'});}
    return Response.json({id,team_id:team,alert:{id:alert},recent_queries:[]});
  });
  await app.openCase(id);await app.generateSql(input);app.applySqlProposal();
  await app.runQuery({...window,sql:'SELECT COUNT(*) FROM logs WHERE process IS NOT NULL'});
  assert.equal(bodies[0].proposal_id,id);
  await app.runQuery({...window,to:'2026-11-03T00:00:00Z',sql:candidate.proposal.sql});
  assert.equal(bodies[1].proposal_id,undefined);
});

test('expired suggestion remains a manual draft with its reference checked only by the backend',async()=>{
  let body:any;
  const app=await appWith(async(path,init)=>{
    if(String(path).endsWith('/sql-proposals'))return Response.json(candidate);
    if(init?.method==='POST'){body=JSON.parse(String(init.body));return Response.json({id,rows:[],query:window,completion:'complete'});}
    return Response.json({id,team_id:team,alert:{id:alert},recent_queries:[]});
  });
  await app.openCase(id);await app.generateSql(input);
  app.state.sqlProposal!.expiresAt=Date.now()-1;
  assert.equal(app.applySqlProposal(),candidate.proposal.sql);
  assert.match(app.state.notice!.message,/manual SQL/);
  await app.runQuery({...window,sql:candidate.proposal.sql});
  assert.equal(body.proposal_id,id);
});

test('arbitrary input origin IDs are never forwarded',async()=>{
  let body:any;
  const app=await appWith(async(path,init)=>{
    if(init?.method==='POST'){body=JSON.parse(String(init.body));return Response.json({id,rows:[],query:window,completion:'complete'});}
    return Response.json({id,team_id:team,alert:{id:alert},recent_queries:[]});
  });
  await app.openCase(id);
  await app.runQuery({...window,sql:candidate.proposal.sql,proposal_id:id,search_id:id,search_revision:1});
  assert.equal(body.proposal_id,undefined);assert.equal(body.search_id,undefined);
});

test('authority reset during apply publication prevents the component restoring a suggestion',async()=>{
  const app=await appWith(async()=>Response.json(candidate));
  await app.generateSql(input);
  app.subscribe(state=>{if(state.appliedProposal)app.expire();});
  assert.equal(app.applySqlProposal(),null);
  assert.equal(app.state.session,null);assert.equal(app.state.appliedProposal,null);
});
