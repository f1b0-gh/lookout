// Test-only destination mapping and bounded network diagnostics. No HTTP bodies,
// headers, credentials or session material are intercepted or recorded.
import { chromium, firefox } from 'playwright';
import { createServer } from 'node:http';
import { connect } from 'node:net';
import assert from 'node:assert/strict';

export async function launchNativeBrowser(port) {
  const name = process.env.LOOKOUT_TEST_BROWSER ?? 'chromium';
  assert.ok(['chromium','firefox'].includes(name));
  if (name === 'chromium') return {browser:await chromium.launch({headless:true,
    ...(process.env.CHROME_PATH ? {executablePath:process.env.CHROME_PATH} : {}),
    args:[`--host-resolver-rules=MAP client.example 127.0.0.1:${port}`,'--no-proxy-server']}), close:async()=>{}};
  // Firefox lacks Chromium's host:port DNS override. This explicit CONNECT-only
  // proxy maps the laboratory origin to its owned loopback TLS listener; TLS and
  // all application bytes pass unchanged. Local fixture OIDC uses proxy bypass.
  const sockets=new Set();
  const proxy=createServer((_request,response)=>{response.writeHead(403);response.end();});
  proxy.on('connect',(request,client,head)=>{
    if(request.url !== 'client.example:443'){client.destroy();return;}
    const upstream=connect({host:'127.0.0.1',port:Number(port)});
    for(const socket of [client,upstream]){sockets.add(socket);socket.on('close',()=>sockets.delete(socket));socket.on('error',()=>{client.destroy();upstream.destroy();});}
    upstream.once('connect',()=>{client.write('HTTP/1.1 200 Connection Established\r\n\r\n');if(head.length)upstream.write(head);client.pipe(upstream);upstream.pipe(client);});
  });
  await new Promise((resolve,reject)=>{proxy.once('error',reject);proxy.listen(0,'127.0.0.1',resolve);});
  const close=async()=>{for(const socket of sockets)socket.destroy();await new Promise(resolve=>proxy.close(resolve));};
  try{return {browser:await firefox.launch({headless:true,proxy:{server:`http://127.0.0.1:${proxy.address().port}`,bypass:'127.0.0.1,localhost'}}),close};}
  catch(error){await close();throw error;}
}

export async function observeNativePage(page, network, {fetchDiagnostics = true} = {}) {
  const started=new WeakMap();
  page.on('request',request=>{if(new URL(request.url()).pathname.startsWith('/api/'))started.set(request,Date.now());});
  page.on('response',response=>{const request=response.request(),start=started.get(request);if(start&&network.length<256)network.push({path:new URL(response.url()).pathname,method:request.method(),status:response.status(),elapsed_ms:Date.now()-start});});
  page.on('requestfailed',request=>{const start=started.get(request),reason=request.failure()?.errorText??'';if(start&&network.length<256)network.push({path:new URL(request.url()).pathname,method:request.method(),failure:/^(?:net::)?[A-Z_0-9]+$/.test(reason)?reason:'network_failure',elapsed_ms:Date.now()-start});});
  // Acceptance can retain passive network evidence without replacing fetch or
  // extending the lifetime of the application's abort signals.
  if (!fetchDiagnostics) return;
  await page.addInitScript(()=>{
    const records=[];Object.defineProperty(window,'__lookoutFetchDiagnostics',{value:records});
    const original=window.fetch;
    window.fetch=async function(input,options){
      const path=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url,location.href).pathname;
      if(!path.startsWith('/api/'))return original.call(this,input,options);
      const start=performance.now(), signal=options?.signal;
      const save=extra=>{if(records.length<128)records.push({path,elapsed_ms:Math.round(performance.now()-start),aborted:signal?.aborted??false,reason:signal?.reason?.name??null,...extra});};
      try{const response=await original.call(this,input,options);save({phase:'headers',status:response.status});return response;}
      catch(error){save({phase:'error',error:error?.name??'Error'});throw error;}
    };
  });
}
