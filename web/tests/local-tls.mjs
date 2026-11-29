// Real browser certificate validation in temporary profiles, without TLS bypass.
import { firefox } from 'playwright';
import { createServer } from 'node:https';
import { readFile, mkdtemp, chmod, realpath, stat } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { openArtifact, writeArtifact } from './local-backend-security.ts';

async function main() {
  const [root, certificate, key, run, certutil, output] = process.argv.slice(2);
  assert.equal(await realpath(run), run);
  const metadata = await stat(run);
  assert.ok(metadata.isDirectory() && metadata.uid === process.getuid() && (metadata.mode & 0o077) === 0);
  const artifact = await openArtifact(output, true);
  const profile = await mkdtemp(join(run, 'firefox-trusted-'));
  const untrusted = await mkdtemp(join(run, 'firefox-untrusted-'));
  await chmod(profile, 0o700);
  await chmod(untrusted, 0o700);
  const server = createServer({ cert: await readFile(certificate), key: await readFile(key) }, (_, response) => {
    response.writeHead(200, { 'content-type': 'text/plain' });
    response.end('Lookout CA browser verification');
  });
  let context;
  try {
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const origin = `https://localhost:${server.address().port}`;
    context = await firefox.launchPersistentContext(untrusted, { headless: true, ignoreHTTPSErrors: false });
    const rejected = await context.newPage();
    await assert.rejects(rejected.goto(origin), /SEC_ERROR_UNKNOWN_ISSUER|SEC_ERROR_UNTRUSTED_ISSUER/);
    await context.close(); context = null;
    const execute = promisify(execFile);
    await execute(certutil, ['-N', '--empty-password', '-d', `sql:${profile}`], { timeout: 10000 });
    await execute(certutil, ['-A', '-d', `sql:${profile}`, '-n', 'Lookout local TLS test CA', '-t', 'C,,', '-i', root], { timeout: 10000 });
    context = await firefox.launchPersistentContext(profile, { headless: true, ignoreHTTPSErrors: false });
    const accepted = await context.newPage();
    assert.equal((await accepted.goto(origin)).status(), 200);
    assert.equal(await accepted.locator('body').innerText(), 'Lookout CA browser verification');
    await writeArtifact(artifact, JSON.stringify({ headless: true, ignore_tls_errors: false, without_ca: 'refused', with_ca: 'accepted', profile, root }) + '\n');
    console.log('Headless Firefox: certificate refused without CA, accepted with CA in isolated profile.');
  } finally {
    await context?.close();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    await artifact.close();
  }
}
await main().catch(error => { console.error(`Local TLS verification failed: ${error.name}`); process.exitCode = 1; });
