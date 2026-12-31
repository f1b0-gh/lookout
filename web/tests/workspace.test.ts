import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Workspace, type Case } from '../src/workspace.ts';

test('sign-in follows completion of the anonymous challenge', async () => {
  let producer!: ReadableStreamDefaultController<Uint8Array>;
  const challenge = new Response(new ReadableStream<Uint8Array>({
    start(controller) { producer = controller; },
  }), { status: 401 });
  const app = new Workspace(async () => challenge);
  const connect = app.connect();
  try {
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.equal(app.state.ready, false);
    producer.enqueue(new Uint8Array([0]));
    producer.close();
    await connect;
    assert.equal(app.state.ready, true);
    assert.equal(app.state.notice, null);
  } finally { app.dispose(); }
});

test('a stalled anonymous challenge still allows sign-in', {timeout: 2000}, async () => {
  let cancelled = false;
  const challenge = new Response(new ReadableStream({ cancel() { cancelled = true; } }), {status: 401});
  const app = new Workspace(async () => challenge);
  const keepLoop = setTimeout(() => {}, 1500);
  try {
    await app.connect();
    assert.equal(app.state.ready, true);
    assert.equal(app.state.notice, null);
    assert.equal(cancelled, true);
  } finally { clearTimeout(keepLoop); app.dispose(); }
});

test('an anonymous first visit has no expired-session notice', async () => {
  const calls: string[] = [];
  const app = new Workspace(async path => {
    calls.push(String(path));
    return Response.json({ error: 'invalid_session' }, { status: 401 });
  });
  await app.connect();
  assert.equal(app.state.ready, true);
  assert.equal(app.state.session, null);
  assert.equal(Boolean(app.state.notice), false);
  assert.deepEqual(calls, ['/auth/session']);
  app.expire();
  await app.connect();
  assert.equal(app.state.notice?.kind, 'session');
});

test('session discovery supplies the signed-in subject and loads the inbox', async () => {
  const calls: string[] = [];
  const app = new Workspace(async (path) => {
    calls.push(String(path));
    return Response.json(path === '/auth/session'
      ? { issuer: 'https://id.example', subject: 'alice', csrf: 'token-a', expires_at: 4102444800 }
      : [{ id: '00000000-0000-4000-8000-000000000001', title: 'Alert', cases: [] }]);
  });
  await app.connect();
  assert.equal(app.state.session?.subject, 'alice');
  assert.equal(app.state.alerts[0]?.title, 'Alert');
  assert.deepEqual(calls, ['/auth/session', '/api/alerts']);
});

const caseId = '00000000-0000-4000-8000-000000000002';
const queryId = '00000000-0000-4000-8000-000000000003';
const evidenceId = '00000000-0000-4000-8000-000000000004';
const session = { issuer: 'https://id.example', subject: 'alice', csrf: 'token-a', expires_at: 4102444800 };
const overview: Case = { id: caseId, title: 'Investigation', revision: 1, status: 'open', conclusion: null,
  team_id: 'team', alert: { id: caseId, title: 'Alert', source: 'pipelinr', external_id: 'ref', revision: 'pub-1', context: null },
  recent_evidence: [], recent_activity: [], evidence_has_more: false, activity_has_more: false };
const query = { sql: 'SELECT id, owner FROM events', from: '2026-11-01T00:00:00Z', to: '2026-11-02T00:00:00Z' };
const execution = { id: queryId, rows: [{ id: 1, owner: 'alice' }, { id: 5, owner: 'alice' }], query, completion: 'complete' };

async function prepared(handler: typeof fetch) {
  const app = new Workspace(async (path, init) => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return Response.json([]);
    if (path === `/api/cases/${caseId}`) return Response.json(overview);
    return handler(path, init);
  });
  await app.connect();
  await app.openCase(caseId);
  return app;
}

test('a status retry keeps the original revision, status and request key', async () => {
  const bodies:string[] = [];
  const app = new Workspace(async (path, init) => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return Response.json([]);
    if (path === `/api/cases/${caseId}`) {
      return Response.json(bodies.length ? {...overview,status:'closed',revision:2} : overview);
    }
    assert.equal(path, `/api/cases/${caseId}/status`);
    bodies.push(String(init?.body));
    if (bodies.length === 1) return Response.json({error:'outcome_unknown'}, {status:503});
    return Response.json({id:caseId,status:'closed',revision:2});
  });
  await app.connect();
  await app.openCase(caseId);
  await app.changeStatus('closed');
  assert.equal(app.state.pending?.kind,'status');
  const command = JSON.parse(bodies[0]!);
  assert.equal(command.expected_revision,1);
  assert.equal(command.status,'closed');
  assert.ok(command.request_key);
  await app.changeStatus('waiting');
  assert.equal(bodies.length,1);
  await app.retry();
  assert.equal(bodies.length,2);
  assert.equal(bodies[1],bodies[0]);
  assert.equal(app.state.case?.status,'closed');
  assert.equal(app.state.case?.revision,2);
  assert.equal(app.state.pending,null);
});

test('a lost evidence acknowledgement retries exactly the frozen command, never the query', async () => {
  const calls: { path: string; body: any; csrf: string | null }[] = [];
  const app = await prepared(async (path, init) => {
    calls.push({ path: String(path), body: JSON.parse(String(init?.body)), csrf: new Headers(init?.headers).get('x-csrf-token') });
    if (String(path).endsWith('/queries')) return Response.json(execution);
    if (calls.length === 2) throw new TypeError('connection lost after commit');
    return Response.json({ evidence_id: evidenceId, note_id: 'note', revision: 2 }, { status: 201 });
  });
  await app.runQuery(query);
  const indices = [1];
  await app.saveEvidence({ label: 'Observed row', note: 'Check the owner', row_indices: indices });
  indices.push(0);
  assert.equal(app.state.notice?.kind, 'unknown');
  assert.equal(app.state.pending?.kind, 'evidence');
  assert.equal(calls.length, 2);
  await app.retry();
  assert.equal(calls.length, 3);
  assert.deepEqual(calls[2], calls[1]);
  assert.equal(calls[1].csrf, 'token-a');
  assert.deepEqual(calls[1].body.row_indices, [1]);
  assert.equal(calls[1].body.query_id, queryId);
  assert.ok(calls[1].body.request_key);
  assert.equal(app.state.saved?.evidence_id, evidenceId);
  assert.equal(app.state.pending, null);
});

test('case creation preserves its original operation across outcome_unknown', async () => {
  const bodies: string[] = [];
  const app = await prepared(async (_path, init) => {
    bodies.push(String(init?.body));
    return bodies.length === 1
      ? Response.json({ error: 'outcome_unknown' }, { status: 503 })
      : Response.json({ id: caseId }, { status: 201 });
  });
  await app.createCase(caseId, 'New investigation');
  assert.equal(app.state.pending?.kind, 'case');
  await app.retry();
  assert.equal(bodies[0], bodies[1]);
  assert.equal(app.state.case?.id, caseId);
});

test('query uncertainty does not silently retry or offer an idempotent retry', async () => {
  let calls = 0;
  const app = await prepared(async () => { calls++; throw new TypeError('socket closed'); });
  await app.runQuery(query);
  assert.equal(app.state.notice?.kind, 'unknown');
  assert.equal(app.state.execution, null);
  assert.equal(app.state.pending, null);
  await app.retry();
  assert.equal(calls, 1);
});

test('denied and unavailable archived reads clear old content and never execute a query', async () => {
  let status = 200;
  const calls: string[] = [];
  const app = await prepared(async path => {
    calls.push(String(path));
    return status === 200 ? Response.json({ id: evidenceId, label: 'Retained observation', rows: [{ secret: 'old' }] })
      : Response.json({ error: status === 403 ? 'denied' : 'unavailable' }, { status });
  });
  await app.openEvidence(evidenceId);
  assert.equal(app.state.evidence?.label, 'Retained observation');
  status = 403;
  await app.openEvidence(evidenceId);
  assert.equal(app.state.evidence, null);
  assert.equal(app.state.notice?.kind, 'denied');
  status = 503;
  await app.openEvidence(evidenceId);
  assert.equal(app.state.notice?.kind, 'unavailable');
  assert.ok(calls.every(path => path === `/api/cases/${caseId}/evidence/${evidenceId}`));
});

test('logout clears protected state and discards a late in-flight query response', async () => {
  let release!: (response: Response) => void;
  const app = await prepared(async path => String(path).endsWith('/queries')
    ? new Promise<Response>(resolve => { release = resolve; })
    : new Response(null, { status: 204 }));
  const running = app.runQuery(query);
  await app.logout();
  release(Response.json(execution));
  await running;
  assert.equal(app.state.session, null);
  assert.equal(app.state.case, null);
  assert.equal(app.state.execution, null);
  assert.deepEqual(app.state.alerts, []);
});

test('invalid session clears existing case data rather than leaving the old analyst visible', async () => {
  const app = await prepared(async () => Response.json({ error: 'invalid_session' }, { status: 401 }));
  await app.openEvidence(evidenceId);
  assert.equal(app.state.session, null);
  assert.equal(app.state.case, null);
  assert.equal(app.state.notice?.kind, 'session');
});

test('a session change discards the preceding analyst’s protected state', async () => {
  let current = session;
  const app = new Workspace(async path => Response.json(path === '/auth/session' ? current
    : path === '/api/alerts' ? [] : overview));
  await app.connect();
  await app.openCase(caseId);
  current = { ...session, subject: 'bob', csrf: 'token-b' };
  await app.connect();
  assert.equal(app.state.session?.subject, 'bob');
  assert.equal(app.state.case, null);
});

test('an HTTP 401 clears protected state even when its body is incomplete', async () => {
  const app = await prepared(async () => new Response('{', { status: 401 }));
  await app.openEvidence(evidenceId);
  assert.equal(app.state.session, null);
  assert.equal(app.state.case, null);
});

test('a confirmed case identifier survives a failed follow-up metadata read', async () => {
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return Response.json([]);
    if (path === '/api/cases') return Response.json({ id: caseId }, { status: 201 });
    return Response.json({ error: 'unavailable' }, { status: 503 });
  });
  await app.connect();
  await app.createCase(caseId, 'Created but temporarily unreadable');
  assert.equal(app.state.createdCaseId, caseId);
  assert.equal(app.state.pending, null);
  assert.equal(app.state.notice?.kind, 'unavailable');
});

test('a session check requested during a query runs once afterward without replaying the query', async () => {
  let current = session, sessionReads = 0, queries = 0;
  let release!: (value: Response) => void;
  const app = new Workspace(async path => {
    if (path === '/auth/session') { sessionReads++; return Response.json(current); }
    if (path === '/api/alerts') return Response.json([]);
    if (path === `/api/cases/${caseId}`) return Response.json(overview);
    queries++;
    return new Promise<Response>(resolve => { release = resolve; });
  });
  await app.connect();
  await app.openCase(caseId);
  const running = app.runQuery(query);
  current = { ...session, subject: 'bob', csrf: 'token-b' };
  await app.connect();
  await app.connect();
  release(Response.json(execution));
  await running;
  assert.equal(app.state.session?.subject, 'bob');
  assert.equal(app.state.case, null);
  assert.equal(app.state.execution, null);
  assert.equal(sessionReads, 2);
  assert.equal(queries, 1);
});

test('background session revalidation does not erase an uncertain query outcome', async () => {
  let release!: (value: Response) => void;
  const app = await prepared(async () => new Promise<Response>(resolve => { release = resolve; }));
  const running = app.runQuery(query);
  await app.connect();
  release(Response.json({ error: 'outcome_unknown' }, { status: 503 }));
  await running;
  assert.equal(app.state.notice?.kind, 'unknown');
  assert.equal(app.state.execution, null);
});

test('lost execution is recovered with GET using the preallocated id, never replayed', async () => {
  const calls: {method:string; path:string; body:any}[]=[];
  const app=await prepared(async (path,init) => {
    calls.push({method:init?.method ?? 'GET',path:String(path),body:init?.body ? JSON.parse(String(init.body)) : null});
    if(init?.method==='POST') throw new TypeError('lost reply');
    return Response.json({id:calls[0].body.operation_id,work:'completed',result:'available',delivery:'unknown',execution});
  });
  await app.runQuery(query);
  assert.match(calls[0].body.operation_id,/^[0-9a-f-]{36}$/);
  assert.equal(app.state.pendingQueryId,calls[0].body.operation_id);
  await app.recoverQuery(app.state.pendingQueryId!);
  assert.equal(calls.length,2);
  assert.equal(calls[1].method,'GET');
  assert.ok(calls[1].path.endsWith(`/queries/${calls[0].body.operation_id}`));
  assert.equal(app.state.execution?.id,queryId);
});

test('question acknowledgement retry preserves optimistic revision and references', async()=>{
  const calls:any[]=[];
  const app=await prepared(async (_path,init)=>{
    calls.push(JSON.parse(String(init?.body)));
    if(calls.length===1)throw new TypeError('lost question acknowledgement');
    return Response.json({id:queryId,revision:3});
  });
  await app.putQuestion({id:queryId,expected_revision:2,objective:'Was access approved?',assignee_id:caseId,status:'unknown',evidence_ids:[evidenceId]});
  assert.equal(app.state.pending?.kind,'question');
  await app.retry();
  assert.deepEqual(calls[0],calls[1]);
  assert.equal(calls[1].expected_revision,2);
  assert.equal(app.state.case?.id,caseId);
});
test('denied recovery clears the previous result instead of retaining stale authorized rows', async()=>{
  const app=await prepared(async (_path,init)=>init?.method==='POST' ? Response.json(execution) : Response.json({error:'denied'},{status:403}));
  await app.runQuery(query);
  assert.ok(app.state.execution);
  await app.recoverQuery(queryId);
  assert.equal(app.state.execution,null);
  assert.equal(app.state.notice?.kind,'denied');
});

test('a refused submission is never listed as a started server execution',async()=>{
  const app=await prepared(async()=>Response.json({error:'denied'},{status:403}));
  await app.runQuery(query);
  assert.equal(app.state.case?.recent_queries?.length ?? 0,0);
});
test('recovery reconciles existing history and a new case clears old operation context',async()=>{
  const app=await prepared(async(path,init)=>{
    if(path==='/api/cases')return Response.json({id:caseId});
    if(init?.method==='POST')throw new TypeError('lost');
    return Response.json({id:queryId,started_at:'2026-11-01T00:00:00Z',work:'completed',result:'available',delivery:'unknown',execution});
  });
  await app.runQuery(query);
  app.state.case={...app.state.case!,recent_queries:[{id:queryId,started_at:'2026-11-01T00:00:00Z',work:'started',result:'unconfirmed',delivery:'unknown'}]};
  await app.recoverQuery(queryId);
  assert.equal(app.state.case?.recent_queries?.[0].work,'completed');
  await app.runQuery(query);
  assert.ok(app.state.pendingQueryId);
  await app.createCase(caseId,'Next case');
  assert.equal(app.state.pendingQueryId,null);
  assert.equal(app.state.recoveredAttempt,null);
});
test('a completed response adds confirmed history without inventing its server timestamp',async()=>{
  const app=await prepared(async()=>Response.json(execution));
  await app.runQuery(query);
  assert.equal(app.state.case?.recent_queries?.[0].work,'completed');
  assert.equal(app.state.case?.recent_queries?.[0].started_at,null);
});

test('authority_changed invalidates the whole investigation in both read directions', async () => {
  for (const operation of ['evidence', 'recovery']) {
    let changed = false;
    const app = await prepared(async path => {
      if (changed) return Response.json({error:'authority_changed'}, {status:409});
      if (String(path).endsWith('/queries')) return Response.json(execution);
      return Response.json({id:evidenceId,label:'Private evidence',rows:[{secret:'retained'}]});
    });
    await app.runQuery(query);
    await app.openEvidence(evidenceId);
    assert.ok(app.state.execution && app.state.evidence);
    changed = true;
    if (operation === 'evidence') await app.openEvidence(evidenceId);
    else await app.recoverQuery(queryId);
    assert.equal(app.state.execution,null);
    assert.equal(app.state.evidence,null);
    assert.equal(app.state.case,null);
    assert.equal(app.state.pending,null);
    assert.equal(app.state.notice?.kind,'denied');
    assert.equal(app.state.session?.subject,'alice');
  }
});

test('uncertain evidence save cannot be reassociated with a recovered query', async () => {
  let recoveries=0, saves=0;
  const app=await prepared(async (path,init)=>{
    if(String(path).endsWith('/queries'))return Response.json(execution);
    if(init?.method==='GET') {recoveries++;return Response.json({id:evidenceId,work:'completed',result:'available',delivery:'unknown',execution:{...execution,id:evidenceId}});}
    if(++saves===1) return Response.json({error:'outcome_unknown'},{status:503});
    return Response.json({evidence_id:evidenceId,note_id:'note',revision:2});
  });
  await app.runQuery(query);
  await app.saveEvidence({label:'From query A',note:'Observed in A',row_indices:[0]});
  await app.recoverQuery(evidenceId);
  assert.equal(recoveries,0);
  assert.equal(app.state.execution?.id,queryId);
  await app.retry();
  assert.equal(app.state.execution?.id,queryId);
  assert.equal(app.state.saved?.evidence_id,evidenceId);
});

test('confirmed question refresh preserves global authority invalidation', async () => {
  let confirmed=false;
  const app=new Workspace(async path=>{
    if(path==='/auth/session')return Response.json(session);
    if(path==='/api/alerts')return Response.json([]);
    if(String(path).endsWith('/questions')){confirmed=true;return Response.json({id:evidenceId,revision:1});}
    return confirmed ? Response.json({error:'authority_changed'},{status:409}) : Response.json(overview);
  });
  await app.connect();await app.openCase(caseId);
  await app.putQuestion({objective:'Check approval',assignee_id:evidenceId,status:'unknown',evidence_ids:[]});
  assert.equal(app.state.case,null);
  assert.equal(app.state.notice?.authorityChanged,true);
  assert.match(app.state.notice?.message ?? '',/Question saved/);
  assert.equal(app.state.pending,null);
});

test('selecting an alert is read-only and an explicit query starts one investigation', async()=>{
  const alertId='00000000-0000-4000-8000-000000000001';
  const calls:string[]=[];
  const app=new Workspace(async(path,init)=>{
    calls.push(`${init?.method ?? 'GET'} ${path}`);
    if(path==='/auth/session')return Response.json(session);
    if(path==='/api/alerts')return Response.json([{id:alertId,title:'Observed activity',cases:[]}]);
    if(path==='/api/cases') {assert.equal(JSON.parse(String(init?.body)).title,'Observed activity');return Response.json({id:caseId});}
    if(path===`/api/cases/${caseId}`)return Response.json({...overview,alert:{...overview.alert,id:alertId}});
    if(String(path).endsWith('/queries'))return Response.json(execution);
    throw Error('unexpected request');
  });
  await app.connect();const before=calls.length;
  app.selectAlert(alertId);
  assert.equal(calls.length,before);
  assert.equal(app.state.case,null);
  await app.runAlertQuery(query);
  assert.equal(calls.filter(c=>c==='POST /api/cases').length,1);
  assert.equal(calls.filter(c=>c.endsWith('/queries')).length,1);
  assert.equal(app.state.selectedAlertId,alertId);
  await app.runAlertQuery(query);
  assert.equal(calls.filter(c=>c==='POST /api/cases').length,1);
});

test('invalid query or uncertain investigation creation cannot start an execution',async()=>{
  const alertId='00000000-0000-4000-8000-000000000001';
  let creates=0,runs=0;
  const commands:string[]=[];
  const app=new Workspace(async(path,init)=>{
    if(path==='/auth/session')return Response.json(session);
    if(path==='/api/alerts')return Response.json([{id:alertId,title:'Alert',cases:[]}]);
    if(path==='/api/cases') {commands.push(String(init?.body));creates++;if(creates===1)throw Error('lost');return Response.json({id:caseId});}
    if(path===`/api/cases/${caseId}`)return Response.json({...overview,alert:{...overview.alert,id:alertId}});
    if(String(path).endsWith('/queries')) {runs++;return Response.json(execution);}
    throw Error('unexpected');
  });
  await app.connect();app.selectAlert(alertId);
  await app.runAlertQuery({...query,sql:''});assert.equal(creates,0);
  await app.runAlertQuery(query);assert.equal(creates,1);assert.equal(runs,0);
  app.selectAlert('00000000-0000-4000-8000-000000000005');
  assert.equal(app.state.selectedAlertId,alertId,'pending command was retargeted');
  await app.runAlertQuery(query);assert.equal(creates,1);
  await app.retry();assert.deepEqual(commands[0],commands[1]);assert.equal(runs,0);
  await app.runAlertQuery(query);assert.equal(runs,1);
  app.selectAlert(alertId);assert.equal(app.state.execution,null);assert.equal(app.state.case,null);
});

test('confirmed creation survives failed reads and run/save never create a replacement',async()=>{
  const alertId='00000000-0000-4000-8000-000000000001';let creates=0,reads=0,runs=0;
  const app=new Workspace(async(path)=>{
    if(path==='/auth/session')return Response.json(session);
    if(path==='/api/alerts')return Response.json([{id:alertId,title:'Alert',cases:[]}]);
    if(path==='/api/cases'){creates++;return Response.json({id:caseId});}
    if(path===`/api/cases/${caseId}`){if(++reads<=2)return Response.json({error:'unavailable'},{status:503});return Response.json({...overview,alert:{...overview.alert,id:alertId}});}
    if(String(path).endsWith('/queries')){runs++;return Response.json(execution);}
    throw Error('unexpected');
  });
  await app.connect();app.selectAlert(alertId);
  await app.runAlertQuery(query);
  assert.equal(app.state.createdCaseId,caseId);assert.equal(creates,1);assert.equal(runs,0);
  await app.openCase(caseId);
  assert.equal(app.state.createdCaseId,caseId,'retry read erased confirmed operation');
  assert.equal(app.state.selectedAlertId,alertId);
  await app.saveInvestigation();assert.equal(creates,1);assert.equal(app.state.case?.id,caseId);
  await app.runAlertQuery(query);assert.equal(creates,1);assert.equal(runs,1);
});

test('reselecting the active unsaved alert preserves its editor scope',async()=>{
  const app=await prepared(async()=>Response.json({}));
  const alert={id:caseId,title:'Alert',source:'pipelinr',external_id:'1',revision:'1',observed_at:'2026-11-28T10:00:00Z',context:null,cases:[]};
  app.state={...app.state,alerts:[alert]};
  app.selectAlert(caseId);const version=app.state.selectionVersion;
  app.selectAlert(caseId);
  assert.equal(app.state.selectionVersion,version);
});

test('refresh reads late advice for the open investigation', async () => {
  const finding = {
    tenant: 'acme', publication_id: 'f'.repeat(64), candidate_id: 'c'.repeat(64),
    receipt_sha256: 'a'.repeat(64), source_event_id: 'endpoint-23',
    rule_id: 'rule.process', observed_at: '2026-11-29T00:00:00Z',
  };
  const score = {
    publication_id: 'a'.repeat(64), result_sha256: 'b'.repeat(64),
    profile_sha256: 'd'.repeat(64), model_revision: 'model-8', classes: { review: 0.625, ordinary: 0.375 },
  };
  let published = false;
  const app = new Workspace(async path => {
    if (path === '/auth/session') return Response.json(session);
    if (path === '/api/alerts') return Response.json([]);
    assert.equal(path, `/api/cases/${caseId}`);
    return Response.json({ ...overview, alert: { ...overview.alert, detectr: {
      ...finding, advice: published ? [score] : [], advice_has_more: false,
    } } });
  });
  await app.connect();
  await app.openCase(caseId);
  assert.deepEqual(app.state.case?.alert.detectr?.advice, []);
  published = true;
  await app.connect();
  assert.deepEqual(app.state.case?.alert.detectr?.advice, [score]);
  assert.equal(app.state.case?.conclusion, overview.conclusion);
  assert.equal(app.state.case?.revision, overview.revision);
});
