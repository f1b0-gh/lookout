// Deployment-test safeguards: never send credentials to an unexpected provider
// or write the retained session token into a shared or pre-existing artifact.
import assert from 'node:assert/strict';
import {constants} from 'node:fs';
import {request} from 'node:https';
import {open, realpath, stat, type FileHandle} from 'node:fs/promises';
import {dirname, isAbsolute, extname} from 'node:path';
const maxArtifact=65536;
export function assertLoopbackUrl(value:string):URL {
  const url=new URL(value);
  assert.ok(url.protocol==='https:' || url.protocol==='http:');
  assert.ok(['localhost','127.0.0.1','[::1]'].includes(url.hostname));
  assert.equal(url.username,'');assert.equal(url.password,'');
  assert.equal(url.hash,'');
  return url;
}
export function assertExpectedLogin(page:string,action:string,issuer:string):void {
  const expected=assertLoopbackUrl(issuer);
  assert.equal(expected.search,'');
  assert.match(expected.pathname,/^\/realms\/[A-Za-z0-9_-]+$/);
  for(const target of [page,action]) {
    const url=assertLoopbackUrl(target);
    assert.equal(url.origin,expected.origin);
    assert.ok(url.pathname.startsWith(expected.pathname+'/'));
    // Encoded separators must not acquire a different meaning at the provider.
    assert.ok(!/%(?:2f|5c|25)/i.test(url.pathname));
  }
}
export async function openArtifact(path:string,fresh:boolean):Promise<FileHandle> {
  assert.ok(isAbsolute(path) && extname(path)==='.json');
  const directory=dirname(path);
  assert.equal(await realpath(directory),directory);
  const parent=await stat(directory);
  assert.ok(parent.isDirectory() && parent.uid===process.getuid?.() && (parent.mode&0o077)===0);
  const file=await open(path,constants.O_RDWR|constants.O_NOFOLLOW|(fresh ? constants.O_CREAT|constants.O_EXCL : 0),0o600);
  try {
    const metadata=await file.stat();
    assert.ok(metadata.isFile() && metadata.uid===process.getuid?.() && (metadata.mode&0o077)===0 && metadata.size<=maxArtifact);
    return file;
  } catch(error) {await file.close();throw error;}
}
export async function writeArtifact(file:FileHandle,value:string):Promise<void> {
  const bytes=Buffer.from(value);
  assert.ok(bytes.length<=maxArtifact);
  let offset=0;
  while(offset<bytes.length) {
    const {bytesWritten}=await file.write(bytes,offset,bytes.length-offset,offset);
    assert.ok(bytesWritten>0);offset+=bytesWritten;
  }
  await file.truncate(bytes.length);await file.sync();
}
export async function readArtifact(file:FileHandle):Promise<string> {
  const bytes=Buffer.alloc(maxArtifact+1);
  const {bytesRead}=await file.read(bytes,0,bytes.length,0);
  assert.ok(bytesRead<=maxArtifact);
  return bytes.subarray(0,bytesRead).toString('utf8');
}
export interface BrowserConfig {
  app_origin:string;
  issuer:string;
  ca_certificate:string;
  run_dir:string;
  certutil:string;
  expected_alert_title?:string;
}
export function assertBrowserConfig(value:unknown):BrowserConfig {
  assert.ok(value && typeof value==='object');
  const config=value as BrowserConfig;
  const app=assertLoopbackUrl(config.app_origin);
  assert.equal(app.protocol,'https:');
  assert.equal(app.origin,config.app_origin);
  assertExpectedLogin(config.issuer+'/login',config.issuer+'/submit',config.issuer);
  const certutil=config.certutil??'/usr/bin/certutil';
  for(const path of [config.ca_certificate,config.run_dir,certutil]) {
    assert.ok(typeof path==='string' && isAbsolute(path));
  }
  if(config.expected_alert_title!==undefined) {
    assert.ok(typeof config.expected_alert_title==='string' && config.expected_alert_title.trim().length>0);
  }
  return {...config,certutil};
}
export async function requestApp(origin:string,ca:Buffer,path:string,options:{method?:string,headers?:Record<string,string>,body?:string}={}):Promise<{status:number,body:string}> {
  const app=assertLoopbackUrl(origin);
  assert.equal(app.protocol,'https:');assert.equal(app.origin,origin);
  assert.ok(path.startsWith('/') && !path.startsWith('//'));
  const target=new URL(path,app);
  assert.equal(target.origin,origin);
  return new Promise((resolve,reject)=>{
    const outgoing=request(target,{method:options.method??'GET',headers:options.headers,ca,rejectUnauthorized:true,agent:false},response=>{
      const chunks:Buffer[]=[];
      let size=0;
      response.on('data',(chunk:Buffer)=>{
        size+=chunk.length;
        if(size>4*1024*1024) {response.destroy(new Error('API response exceeds qualification limit'));return;}
        chunks.push(chunk);
      });
      response.on('error',reject);
      response.on('end',()=>resolve({status:response.statusCode??0,body:Buffer.concat(chunks).toString('utf8')}));
    });
    outgoing.on('error',reject);
    outgoing.setTimeout(60_000,()=>outgoing.destroy(new Error('API request timed out')));
    outgoing.end(options.body);
  });
}
