#!/usr/bin/env python3
"""Run native WebAuthn qualification in an owned disposable Keycloak container."""
import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

IMAGE = 'quay.io/keycloak/keycloak@sha256:3879c623248408de29a5303178b5816c77e8dfef3890c361f8c0bbeaa979ba3b'
ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--node', required=True, help='Node 24 executable')
    parser.add_argument('--nickel', default='nickel')
    parser.add_argument('--playwright-module', required=True, help='absolute maintained Playwright index.mjs')
    parser.add_argument('--chrome', required=True, help='sandbox-capable Chromium executable')
    parser.add_argument('--broker', action='store_true', help='qualify the localhost identity broker')
    parser.add_argument('--expect-es384-refusal', action='store_true',
                        help='verify ES384-only registration is refused by an incompatible virtual device')
    args = parser.parse_args()
    temporary = Path('/tmp/lookout')
    if (temporary.resolve() != temporary or not temporary.is_dir()
            or temporary.stat().st_uid != os.getuid()):
        parser.error('/tmp/lookout must be an owned non-symlink directory')
    run = Path(tempfile.mkdtemp(prefix='webauthn.', dir=temporary))
    (run / 'keycloak-data').mkdir(mode=0o700)
    print(f'Qualification artifacts: {run}', flush=True)
    name = 'lookout-webauthn-' + run.name.split('.')[1]

    def private(name, content):
        with open(run / name, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
            out.write(content)

    credentials = {'admin_password': secrets.token_urlsafe(32), 'user_password': secrets.token_urlsafe(32)}
    private('fixture-secrets.json', json.dumps(credentials))
    private('container.env', 'KC_BOOTSTRAP_ADMIN_USERNAME=qualification-admin\n'
            + 'KC_BOOTSTRAP_ADMIN_PASSWORD=' + credentials['admin_password'] + '\n'
            + 'JAVA_OPTS_APPEND=-XX:ActiveProcessorCount=2 -Xms64m -Xmx384m\n')
    policy = subprocess.check_output([args.nickel, 'export', '--format', 'json',
                                      str(ROOT / 'config/keycloak-webauthn.example.ncl')], text=True)
    private('policy.json', policy)
    # Broker backchannel URLs resolve within the same native server process.
    # Use the same port inside and outside the container; bind only host loopback.
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    started = False
    try:
        subprocess.run(['docker', 'run', '-d', '--name', name, '--memory', '768m', '--cpus', '2',
                        '--user', f'{os.getuid()}:0',
                        '--mount', f'type=bind,src={run}/keycloak-data,dst=/opt/keycloak/data',
                        '--pids-limit', '180', '--env-file', str(run / 'container.env'),
                        '-p', f'127.0.0.1:{port}:{port}', IMAGE, 'start-dev', '--hostname-strict=false', f'--http-port={port}'],
                       check=True, stdout=subprocess.DEVNULL)
        started = True
        origin = 'http://localhost:' + str(int(port))
        private('fixture.json', json.dumps({'container': name, 'origin': origin,
                                           'issuer': origin + '/realms/lookout-webauthn-test'}))
        deadline = time.monotonic() + 360
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while True:
            try:
                with opener.open(origin + '/realms/master/.well-known/openid-configuration', timeout=3):
                    break
            except (OSError, urllib.error.URLError):
                if time.monotonic() >= deadline:
                    raise RuntimeError('disposable Keycloak did not become ready') from None
                time.sleep(2)
        environment = dict(os.environ, LOOKOUT_PLAYWRIGHT_MODULE=args.playwright_module,
                           CHROME_PATH=args.chrome, TMPDIR=str(run), PYTHONDONTWRITEBYTECODE='1',
                           LOOKOUT_EXPECT_ES384_REFUSAL='1' if args.expect_es384_refusal else '0')
        with (run / 'browser.log').open('w') as log:
            subprocess.run([args.node, str(ROOT / ('web/tests/keycloak-broker.mjs' if args.broker else 'web/tests/keycloak-passwordless.mjs')), str(run), str(ROOT)],
                           env=environment, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=600)
        print((run / 'browser-report.json').read_text())
    finally:
        if started:
            with (run / 'keycloak.log').open('w') as log:
                subprocess.run(['docker', 'logs', name], stdout=log, stderr=subprocess.STDOUT, check=False)
            subprocess.run(['docker', 'rm', '-f', name], check=True, stdout=subprocess.DEVNULL)


if __name__ == '__main__':
    main()
