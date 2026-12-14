import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, mkdir, chmod, readFile, writeFile, symlink, rm, stat} from 'node:fs/promises';
import {join} from 'node:path';
import {createServer} from 'node:https';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {assertExpectedLogin, openArtifact, writeArtifact, readArtifact, assertBrowserConfig, requestApp} from './local-backend-security.ts';

test('deployment login pins both the provider page and form submission origin',()=>{
  const issuer='http://localhost:19450/realms/lookout';
  assert.doesNotThrow(()=>assertExpectedLogin(issuer+'/login',issuer+'/submit',issuer));
  assert.throws(()=>assertExpectedLogin('https://example.com/login',issuer+'/submit',issuer));
  assert.throws(()=>assertExpectedLogin(issuer+'/login','https://example.com/submit',issuer));
});
test('deployment login rejects another local issuer and realm lookalikes',()=>{
  const issuer='https://localhost:19450/realms/lookout';
  for(const target of [
    'https://localhost:19451/realms/lookout/login',
    'http://localhost:19450/realms/lookout/login',
    'https://127.0.0.1:19450/realms/lookout/login',
    'https://localhost:19450/realms/lookout-other/login',
    'https://localhost:19450/realms/lookout',
    'https://user:password@localhost:19450/realms/lookout/login',
    'https://localhost:19450/realms/lookout/%2e%2e/other/login',
    'https://localhost:19450/realms/lookout/%2f../other/login',
  ]) {
    assert.throws(()=>assertExpectedLogin(target,issuer+'/submit',issuer));
    assert.throws(()=>assertExpectedLogin(issuer+'/login',target,issuer));
  }
});
test('deployment login rejects configured remote and ambiguous issuers',()=>{
  for(const issuer of [
    'https://example.com/realms/lookout',
    'https://localhost.example.com/realms/lookout',
    'file:///realms/lookout',
    'https://localhost:19450/realms/lookout?other=realm',
    'https://localhost:19450/realms/lookout#other',
    'https://localhost:19450/',
    'https://user:password@localhost:19450/realms/lookout',
  ]) assert.throws(()=>assertExpectedLogin(issuer+'/login',issuer+'/submit',issuer));
});
test('live session artifact cannot overwrite or follow an existing file',async()=>{
  const root=await mkdtemp(join(process.env.LOOKOUT_RUN!,'local-artifact-'));
  try {
    const path=join(root,'result.json');
    const file=await openArtifact(path,true);
    try {await writeArtifact(file,'{"cookie":"temporary"}');} finally {await file.close();}
    assert.equal((await stat(path)).mode&0o777,0o600);
    await assert.rejects(openArtifact(path,true));
    await symlink(path,join(root,'link.json'));
    await assert.rejects(openArtifact(join(root,'link.json'),false));
    await chmod(path,0o644);
    await assert.rejects(openArtifact(path,false));
    assert.equal(await readFile(path,'utf8'),'{"cookie":"temporary"}');
    await chmod(path,0o600);
    const reopened=await openArtifact(path,false);
    try {
      assert.equal(await readArtifact(reopened),'{"cookie":"temporary"}');
      await writeArtifact(reopened,'{}');
    } finally {await reopened.close();}
    assert.equal(await readFile(path,'utf8'),'{}');
    await assert.rejects(openArtifact(join(root,'wrong.png'),true));
    const publicDir=join(root,'public');await mkdir(publicDir);await chmod(publicDir,0o755);
    await assert.rejects(openArtifact(join(publicDir,'result.json'),true));
    await writeFile(path,'x'.repeat(65537));
    await assert.rejects(openArtifact(path,false));
  } finally {await rm(root,{recursive:true,force:true});}
});

test('browser config requires HTTPS app and explicit loopback issuer and CA',()=>{
  const config={app_origin:'https://localhost:19449',issuer:'http://localhost:19450/realms/lookout',ca_certificate:'/tmp/lookout/test/ca.pem',run_dir:'/tmp/lookout/test'};
  assert.deepEqual(assertBrowserConfig(config),{...config,certutil:'/usr/bin/certutil'});
  for(const app_origin of ['https://example.com','http://localhost:19449','https://localhost:19449/path','https://localhost:19449?next=remote','https://user:secret@localhost:19449']) {
    assert.throws(()=>assertBrowserConfig({...config,app_origin}));
  }
  for(const issuer of ['https://example.com/realms/lookout','http://localhost:19450/realms/other?realm=lookout']) {
    assert.throws(()=>assertBrowserConfig({...config,issuer}));
  }
  for(const field of ['ca_certificate','run_dir','certutil']) {
    assert.throws(()=>assertBrowserConfig({...config,[field]:'relative/file'}));
  }
  assert.throws(()=>assertBrowserConfig({...config,ca_certificate:undefined}));
});

test('API requests trust the selected CA and never follow another origin',async()=>{
  const root=await mkdtemp(join(process.env.LOOKOUT_RUN!,'api-ca-'));
  const execute=promisify(execFile);
  const key=join(root,'key.pem'),cert=join(root,'cert.pem');
  let server;
  try {
    await execute('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost']);
    const ca=await readFile(cert);
    server=createServer({key:await readFile(key),cert:ca},(request,response)=>{
      if(request.url==='/redirect') {
        response.writeHead(302,{location:'https://example.com/stolen'});response.end();
      } else {
        response.writeHead(200);response.end(JSON.stringify({cookie:request.headers.cookie??null}));
      }
    });
    await new Promise<void>(resolve=>server!.listen(0,'127.0.0.1',resolve));
    const address=server.address();assert.ok(address && typeof address!=='string');
    const origin=`https://localhost:${address.port}`;
    const response=await requestApp(origin,ca,'/auth/session',{headers:{Cookie:'actual-browser-session'}});
    assert.equal(response.status,200);
    assert.equal(JSON.parse(response.body).cookie,'actual-browser-session');
    await assert.rejects(requestApp(origin,Buffer.from(''),'/auth/session'),/self-signed|certificate/i);
    await assert.rejects(requestApp(`https://127.0.0.1:${address.port}`,ca,'/auth/session'),/IP|altname|certificate/i);
    for(const path of ['https://example.com/stolen','//example.com/stolen']) {
      await assert.rejects(requestApp(origin,ca,path));
    }
    assert.equal((await requestApp(origin,ca,'/redirect')).status,302);
    await assert.rejects(requestApp('https://example.com',ca,'/auth/session'));
  } finally {
    server?.closeAllConnections();
    if(server) await new Promise<void>(resolve=>server!.close(()=>resolve()));
    await rm(root,{recursive:true,force:true});
  }
});
