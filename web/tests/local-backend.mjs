// Opt-in deployment check against a real local OIDC provider and running Rust API.
// No route interception, injected cookies, or browser storage fixtures.
import { firefox } from 'playwright';
import assert from 'node:assert/strict';
import { readFile, mkdtemp, realpath, stat, rm } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { join } from 'node:path';
import { assertBrowserConfig, assertExpectedLogin, requestApp, openArtifact, readArtifact, writeArtifact } from './local-backend-security.ts';
async function main() {
// node local-backend.mjs browser.json credentials.json result.json [create|prepare|reopen]
// browser.json: app_origin, issuer, ca_certificate, run_dir, optional certutil
// and expected_alert_title. JSON inputs and result parent must be private/owned.
const [runtimePath, credentialsPath, output, phase='create'] = process.argv.slice(2);
assert.ok(phase==='create' || phase==='prepare' || phase==='reopen');
async function privateJson(path) {
  const file=await openArtifact(path,false);
  try {return JSON.parse(await readArtifact(file));} finally {await file.close();}
}
const runtime=assertBrowserConfig(await privateJson(runtimePath));
const credentials=await privateJson(credentialsPath);
assert.ok(Array.isArray(credentials));
for(const name of ['alice','bob','outsider']) {
  const matches=credentials.filter(user=>user.name===name);
  assert.equal(matches.length,1);
  assert.ok(typeof matches[0].password==='string' && matches[0].password.length>0);
}
assert.ok(runtime.run_dir.startsWith('/tmp/lookout/'));
assert.equal(await realpath(runtime.run_dir),runtime.run_dir);
const directory=await stat(runtime.run_dir);
assert.ok(directory.isDirectory() && directory.uid===process.getuid() && (directory.mode&0o077)===0);
assert.equal(await realpath(runtime.ca_certificate),runtime.ca_certificate);
assert.ok((await stat(runtime.ca_certificate)).isFile());
const ca=await readFile(runtime.ca_certificate);
const origin=runtime.app_origin;
const execute=promisify(execFile);
const contexts=[],profiles=[];
const artifact=await openArtifact(output,phase==='create');
async function newContext() {
  const profile=await mkdtemp(join(runtime.run_dir,'firefox-qualification-'));
  profiles.push(profile);
  await execute(runtime.certutil,['-N','--empty-password','-d',`sql:${profile}`],{timeout:10000});
  await execute(runtime.certutil,['-A','-d',`sql:${profile}`,'-n','Lookout demo CA','-t','C,,','-i',runtime.ca_certificate],{timeout:10000});
  const context=await firefox.launchPersistentContext(profile,{
    headless:true,ignoreHTTPSErrors:false,
    firefoxUserPrefs:{'security.enterprise_roots.enabled':false,'network.proxy.type':0},
  });
  contexts.push(context);
  return context;
}
async function api(context,path,options={}) {
  const cookies=context ? await context.cookies(origin) : [];
  const headers={...options.headers};
  if(cookies.length) headers.Cookie=cookies.map(cookie=>`${cookie.name}=${cookie.value}`).join('; ');
  if(options.body!==undefined) headers['Content-Type']='application/json';
  return requestApp(origin,ca,path,{...options,headers});
}
const errors=[];
let queryRequests=0;
let stage='startup';
const started=Date.now();
function progress(value) {
  stage=value;
  console.log(JSON.stringify({event:'qualification_stage',phase,stage,elapsed_ms:Date.now()-started}));
}
// Lazy creation makes four sequential API calls. Each response retains its
// own deadline, so successful earlier calls do not consume the query budget.
async function createAndQuery(page) {
  const steps=[
    {method:'POST',path:/^\/api\/cases$/,status:201},
    {method:'GET',path:/^\/api\/cases\/[^/]+$/,status:200},
    {method:'GET',path:/^\/api\/alerts$/,status:200},
    {method:'POST',path:/^\/api\/cases\/[^/]+\/queries$/,status:503},
  ];
  const responses=[];
  let timer;
  let receive;
  const completed=new Promise((resolve,reject)=>{
    const arm=()=>{
      clearTimeout(timer);
      timer=setTimeout(()=>reject(new Error(`Lazy query response ${responses.length+1} timed out`)),60_000);
    };
    receive=response=>{
      const expected=steps[responses.length];
      const url=new URL(response.url());
      if(!expected || url.origin!==origin || response.request().method()!==expected.method || !expected.path.test(url.pathname))return;
      try {assert.equal(response.status(),expected.status);} catch(error) {reject(error);return;}
      responses.push(response);
      if(responses.length===steps.length)resolve(responses);
      else arm();
    };
    arm();
  });
  page.on('response',receive);
  try {
    const [result]=await Promise.all([completed,page.getByRole('button',{name:'Run query',exact:true}).click()]);
    return [result[0],result[3]];
  } finally {clearTimeout(timer);page.off('response',receive);}
}
async function signin(name,caseId) {
  const context=await newContext();
  progress(`${name}: signing in`);
  const page=await context.newPage();
  page.setDefaultTimeout(60_000);
  page.on('pageerror',e=>errors.push(e.name));
  page.on('response',response=>{
    const url=new URL(response.url());
    if(url.origin===origin && (url.pathname.startsWith('/api/') || ['/auth/session','/auth/callback'].includes(url.pathname))) {
      console.log(JSON.stringify({event:'qualification_response',actor:name,path:url.pathname.replace(/[0-9a-f]{8}-[0-9a-f-]{27}/g,':id'),method:response.request().method(),status:response.status(),elapsed_ms:Date.now()-started}));
    }
  });
  page.on('request',request=>{
    if(request.method()==='POST' && /\/api\/cases\/[^/]+\/queries$/.test(new URL(request.url()).pathname))queryRequests++;
  });
  await page.goto(origin+(caseId ? `/#case/${caseId}` : '/'));
  await page.getByRole('link',{name:'Sign in',exact:true}).click();
  const user=credentials.find(u=>u.name===name);
  await page.locator('#username').waitFor();
  assertExpectedLogin(page.url(),await page.locator('#kc-form-login').evaluate(form=>form.action),runtime.issuer);
  await page.locator('#username').fill(user.name);
  assertExpectedLogin(page.url(),await page.locator('#kc-form-login').evaluate(form=>form.action),runtime.issuer);
  await page.locator('#password').fill(user.password);
  const [callback]=await Promise.all([
    page.waitForResponse(r=>{const url=new URL(r.url());return url.origin===origin && url.pathname==='/auth/callback';}),
    page.locator('#kc-login').click(),
  ]);
  assert.equal(callback.status(),303);
  await page.getByRole('button',{name:'Sign out',exact:true}).waitFor();
  const cookie=(await context.cookies(origin)).find(c=>c.name==='__Host-lookout_session');
  assert.ok(cookie?.secure && cookie.httpOnly && cookie.sameSite==='Lax');
  progress(`${name}: signed in`);
  return {page,context,cookie};
}
try {
  if (phase==='create') {
    assert.equal((await api(null,'/api/alerts')).status,401);
    const {page,context,cookie}=await signin('alice');
    const firstAlert=page.locator('.alert-card').first();
    const alertTitle=runtime.expected_alert_title??await firstAlert.locator('strong').innerText();
    assert.ok(alertTitle.trim().length>0);
    await firstAlert.click();
    assert.equal(await page.getByLabel('SQL',{exact:true}).isVisible(),true);
    assert.equal(await page.getByLabel('Case title').count(),0);
    await page.getByLabel('SQL',{exact:true}).fill('SELECT id FROM logs LIMIT 5');
    progress('Alice: create investigation and attempt query');
    const [response,firstQuery]=await createAndQuery(page);
    await page.getByRole('link',{name:'Share investigation'}).waitFor();
    assert.equal(firstQuery.status(),503,'unconfigured source must refuse after lazy creation');
    assert.equal(response.status(),201);
    await page.getByRole('heading',{name:alertTitle,exact:true}).waitFor();
    const caseId=new URL(page.url()).hash.split('/')[1];
    assert.match(caseId,/^[0-9a-f-]{36}$/);
    const searchTitle=`Shared query review ${caseId}`;
    await page.getByText('Saved searches',{exact:true}).click();
    await page.getByLabel('Search title',{exact:true}).fill(searchTitle);
    await page.getByLabel('Who can read the SQL?',{exact:true}).selectOption('team');
    progress('Alice: save shared SQL');
    const [searchResponse]=await Promise.all([
      page.waitForResponse(r=>/\/api\/teams\/[^/]+\/searches$/.test(new URL(r.url()).pathname) && r.request().method()==='POST'),
      page.getByRole('button',{name:'Save current SQL',exact:true}).click(),
    ]);
    assert.equal(searchResponse.status(),200);
    const search=await searchResponse.json();
    assert.equal(search.revision,1);
    await page.getByText('Search saved at revision 1.',{exact:true}).waitFor();
    progress('Alice: assign shared question');
    await page.locator('.investigation-record > summary').click();
    await page.getByRole('button',{name:'Add a question',exact:true}).click();
    await page.getByLabel('Question / objective').fill('Was this activity authorized?');
    await page.getByLabel('Responsible analyst').selectOption({label:'Bob'});
    await page.getByLabel('Assessment',{exact:true}).selectOption('unknown');
    await page.getByRole('button',{name:'Save question',exact:true}).click();
    await page.locator('.investigation-record').evaluate(el=>el.open=true);
    await page.getByText('Was this activity authorized?',{exact:true}).waitFor();
    await page.reload();
    await page.locator('.investigation-record').evaluate(el=>el.open=true);
    await page.getByText('Was this activity authorized?',{exact:true}).waitFor();
    const mutation=await api(context,'/api/cases',{method:'POST',headers:{Origin:'https://unrelated.example'},body:'{}'});
    assert.equal(mutation.status,403);
    const bob=await signin('bob',caseId);
    const beforeLoad=queryRequests;
    const bobFrom=await bob.page.getByLabel('From (UTC)').inputValue();
    const bobTo=await bob.page.getByLabel('To (UTC)').inputValue();
    await bob.page.getByText('Saved searches',{exact:true}).click();
    await bob.page.getByRole('button',{name:searchTitle,exact:true}).click();
    await bob.page.getByText('Saved SQL loaded into the draft.',{exact:false}).waitFor();
    assert.equal(await bob.page.getByLabel('SQL',{exact:true}).inputValue(),'SELECT id FROM logs LIMIT 5');
    assert.equal(await bob.page.getByLabel('From (UTC)').inputValue(),bobFrom);
    assert.equal(await bob.page.getByLabel('To (UTC)').inputValue(),bobTo);
    assert.equal(queryRequests,beforeLoad,'loading shared SQL must not execute it');
    await bob.page.locator('.investigation-record').evaluate(el=>el.open=true);
    await bob.page.getByText('Was this activity authorized?',{exact:true}).waitFor();
    await bob.page.getByLabel('SQL',{exact:true}).fill('SELECT id FROM logs LIMIT 5');
    progress('Bob: attempt query');
    const [query]=await Promise.all([
      bob.page.waitForResponse(r=>r.request().method()==='POST' && r.url().includes('/queries')),
      bob.page.getByRole('button',{name:'Run query',exact:true}).click(),
    ]);
    assert.equal(query.status(),503,'unconfigured native source must refuse');
    const outsider=await signin('outsider');
    assert.equal((await api(outsider.context,'/api/alerts')).status,403);
    await writeArtifact(artifact,JSON.stringify({case_id:caseId,search_id:search.id,search_title:searchTitle,old_cookie:cookie.value,app_origin:origin,issuer:runtime.issuer,alert_title:alertTitle,tls_verified:true,oidc:true,gnap:true,shared_question:true,shared_search:true,query_unconfigured:true})+'\n');
  } else if(phase==='prepare') {
    const prior=JSON.parse(await readArtifact(artifact));
    assert.equal(prior.app_origin,origin);assert.equal(prior.issuer,runtime.issuer);
    const {page,context,cookie}=await signin('alice',prior.case_id);
    await page.locator('.investigation-record').evaluate(el=>el.open=true);
    await page.getByText('Was this activity authorized?',{exact:true}).waitFor();
    const response=await api(context,'/auth/session');
    assert.equal(response.status,200);
    const session=JSON.parse(response.body);
    assert.ok(session.expires_at>Date.now()/1000+60,'need a live session across restart');
    await writeArtifact(artifact,JSON.stringify({...prior,old_cookie:cookie.value,session_expires_at:session.expires_at})+'\n');
  } else {
    const prior=JSON.parse(await readArtifact(artifact));
    assert.equal(prior.app_origin,origin);assert.equal(prior.issuer,runtime.issuer);
    assert.equal(typeof prior.old_cookie,'string');
    assert.ok(prior.old_cookie.length>0);
    assert.ok(prior.session_expires_at>Date.now()/1000,'prepare a fresh session before restarting');
    // Only this negative restart check reuses a retained, now invalid session.
    assert.equal((await api(null,'/auth/session',{headers:{Cookie:`__Host-lookout_session=${prior.old_cookie}`}})).status,401);
    const {page}=await signin('bob',prior.case_id);
    await page.locator('.investigation-record').evaluate(el=>el.open=true);
    await page.getByText('Was this activity authorized?',{exact:true}).waitFor();
    await page.getByText('Saved searches',{exact:true}).click();
    await page.getByRole('button',{name:prior.search_title,exact:true}).click();
    await page.getByText('Saved SQL loaded into the draft.',{exact:false}).waitFor();
    assert.equal(await page.getByLabel('SQL',{exact:true}).inputValue(),'SELECT id FROM logs LIMIT 5');
    assert.equal(queryRequests,0,'restart recovery must not execute SQL');
    delete prior.old_cookie;
    await writeArtifact(artifact,JSON.stringify({...prior,reopened_after_restart:true,old_session_refused:true})+'\n');
  }
  assert.deepEqual(errors,[]);
  console.log(`Local backend ${phase}: passed`);
} catch(error) {
  console.error(JSON.stringify({event:'qualification_failed',phase,stage,error_type:error.name,elapsed_ms:Date.now()-started}));
  throw error;
} finally {
  await Promise.allSettled(contexts.map(context=>context.close()));
  await Promise.allSettled(profiles.map(profile=>rm(profile,{recursive:true,force:true})));
  await artifact.close();
}
}
await main().catch(()=>{
  console.error("Local backend verification failed; inspect the local service status and test phase.");
  process.exitCode=1;
});
