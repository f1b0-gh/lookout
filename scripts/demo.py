#!/usr/bin/env python3
"""Create and operate an isolated real OIDC/GNAP Lookout demonstration."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
PG_IMAGE = 'postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e'
KC_IMAGE = 'quay.io/keycloak/keycloak@sha256:3879c623248408de29a5303178b5816c77e8dfef3890c361f8c0bbeaa979ba3b'
OPTIONAL = {'source_file', 'generation_file', 'security_events_file', 'hunts_file'}
ACTIONS = ['alerts.read', 'case.create', 'case.read', 'case.status', 'query.execute', 'query.read',
           'case.append', 'catalogue.read', 'sql.generate', 'search.read',
           'search.write', 'hunt.create', 'hunt.read', 'hunt.release']
MAX_FILE = 262144


class Refused(Exception):
    pass


def private(path, directory=False):
    path = Path(path)
    metadata = path.lstat()
    if (not path.is_absolute() or path.resolve() != path
            or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077
            or not (stat.S_ISDIR(metadata.st_mode) if directory else stat.S_ISREG(metadata.st_mode))
            or (not directory and metadata.st_size > MAX_FILE)):
        raise Refused('Requires a canonical private owned path')
    return path


def run_path(path, exists=True):
    path = Path(path)
    if (not path.is_absolute() or len(path.parts) != 4 or path.parts[1:3] != ('tmp', 'lookout')
            or path.resolve() != path or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}', path.name)):
        raise Refused('Run must be /tmp/lookout/<unique-name> without symlinks')
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid():
        raise Refused('The /tmp/lookout parent must be an owned directory')
    if exists:
        private(path, True)
    elif os.path.lexists(path):
        private(path, True)
    return path


def write_new(path, value):
    data = value if isinstance(value, bytes) else (json.dumps(value, indent=2) + '\n').encode()
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def read(path):
    return json.loads(private(path).read_bytes())


def save(path, value):
    private(path)
    temporary = path.with_name(path.name + '.' + secrets.token_hex(8))
    write_new(temporary, value)
    os.replace(temporary, path)


def validate_settings(value):
    required = {'app_port', 'oidc_port', 'database_port', 'accounts'}
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - OPTIONAL:
        raise Refused('Unknown or missing demo settings')
    ports = [value[k] for k in ('app_port', 'oidc_port', 'database_port')]
    if any(type(p) is not int or not 1024 <= p <= 65535 for p in ports) or len(set(ports)) != 3:
        raise Refused('Choose three different unprivileged loopback ports')
    users = value['accounts']
    if not isinstance(users, list) or not 1 <= len(users) <= 20:
        raise Refused('Configure between one and twenty accounts')
    names = set()
    for user in users:
        if (not isinstance(user, dict) or set(user) != {'name', 'display_name', 'member'}
                or not isinstance(user['name'], str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,31}', user['name'])
                or user['name'] in names or type(user['member']) is not bool
                or not isinstance(user['display_name'], str) or not 1 <= len(user['display_name']) <= 80
                or any(ord(c) < 32 for c in user['display_name'])):
            raise Refused('Invalid or duplicate demo account')
        names.add(user['name'])
    if not any(u['member'] for u in users):
        raise Refused('At least one account must belong to the demonstration team')
    for key in OPTIONAL & value.keys():
        if (not isinstance(value[key], str) or '%{' in value[key]
                or any(ord(c) < 32 for c in value[key])):
            raise Refused('Optional integration references must be private absolute paths')
        private(Path(value[key]))
    if 'hunts_file' in value and 'source_file' not in value:
        raise Refused('Hunts require an explicitly configured native source')
    return value


def settings(source, nickel):
    private(source)
    spec = importlib.util.spec_from_file_location('lookout_config', ROOT / 'scripts/config.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.CONTRACT = ROOT / 'config/demo-contract.ncl'
    try:
        return validate_settings(json.loads(module.evaluate(source, nickel, 10)))
    except module.InvalidConfiguration as error:
        raise Refused('Nickel demo settings evaluation refused') from error


def command(args, data=None, timeout=120):
    result = subprocess.run([str(a) for a in args], input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, check=False)
    if result.returncode:
        raise Refused('An operator command failed; inspect this run with status and its private logs')
    return result.stdout


def docker(*args, data=None, timeout=120):
    return command(['docker', *args], data=data, timeout=timeout)


def debug_realm(origin, users):
    return {'realm': 'lookout', 'enabled': True, 'sslRequired': 'none',
             'browserFlow': 'lookout-debug-password-v1',
             'authenticationFlows': [{
                 'alias': 'lookout-debug-password-v1', 'providerId': 'basic-flow',
                 'topLevel': True, 'builtIn': False,
                 'authenticationExecutions': [{'authenticator': 'auth-username-password-form',
                     'requirement': 'REQUIRED', 'priority': 10, 'authenticatorFlow': False}]}],
             'registrationAllowed': False, 'resetPasswordAllowed': False,
             'clients': [{'clientId': 'lookout', 'enabled': True, 'publicClient': True,
                          'standardFlowEnabled': True, 'directAccessGrantsEnabled': False,
                          'redirectUris': [origin + '/auth/callback'], 'webOrigins': [origin],
                          'attributes': {'pkce.code.challenge.method': 'S256'}}],
             'users': [{'id': u['id'], 'username': u['name'], 'firstName': u['display_name'],
                        'lastName': 'Demonstration', 'email': u['name'] + '@lookout.invalid',
                        'emailVerified': True, 'enabled': True, 'requiredActions': [],
                        'credentials': [{'type': 'password', 'value': u['password'], 'temporary': False}]}
                       for u in users]}


def resource_policy(issuer, users, now, actions=ACTIONS):
    subjects = ' || '.join('principal.subject == ' + json.dumps(u['id']) for u in users if u['member'])
    return {'version': 1, 'generation': 1, 'expires_at': now + 7 * 86400,
            'source': 'permit(principal, action, resource) when { principal.issuer == '
                      + json.dumps(issuer) + ' && (' + subjects + ') };',
            'actions': actions, 'catalogue': [{'access': a, 'checks': [
                {'action': a, 'resource': 'lookout:demo'}]} for a in actions]}


def validate_container(manifest, kind, metadata):
    expected = manifest['containers'][kind]
    labels = metadata.get('Config', {}).get('Labels') or {}
    if (metadata.get('Name') != '/' + expected['name']
            or labels.get('org.lookout.demo.run') != manifest['run']
            or labels.get('org.lookout.demo.token') != manifest['token']
            or (expected.get('id') and metadata.get('Id') != expected['id'])):
        raise Refused('Refusing a foreign or replaced container')
    return metadata


def container(manifest, kind):
    # A successful inventory distinguishes absence from Docker permission/daemon errors.
    names = docker('container', 'ls', '-a', '--format', '{{.Names}}').decode().splitlines()
    name = manifest['containers'][kind]['name']
    if name not in names:
        return None
    metadata = json.loads(docker('container', 'inspect', name))[0]
    return validate_container(manifest, kind, metadata)


def manifest_at(run):
    manifest = read(run / 'demo.json')
    if (manifest.get('version') != 1 or manifest.get('run') != str(run)
            or not re.fullmatch(r'[0-9a-f]{32}', manifest.get('token', ''))
            or set(manifest.get('containers', {})) != {'database', 'identity'}):
        raise Refused('Invalid run ownership record')
    return manifest


@contextmanager
def locked(run):
    path = run / 'operator.lock'
    private(path)
    with path.open('r+') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused('Another operator command is active for this run') from error
        yield


def create_container(run, manifest, kind, arguments):
    name = manifest['containers'][kind]['name']
    if container(manifest, kind) is not None:
        raise Refused('A planned container already exists; refusing adoption')
    identifier = docker('create', '--name', name,
                        '--label', 'org.lookout.demo.run=' + str(run),
                        '--label', 'org.lookout.demo.token=' + manifest['token'],
                        '--user', f'{os.getuid()}:{os.getgid()}',
                        *(['--group-add', '0'] if kind == 'identity' else []), *arguments).decode().strip()
    manifest['containers'][kind]['id'] = identifier
    save(run / 'demo.json', manifest)
    docker('start', identifier)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Refused('Identity HTTP redirect refused')


def request(url, data=None, token=None):
    headers = {'Authorization': 'Bearer ' + token} if token else {}
    if data is not None:
        data = urllib.parse.urlencode(data).encode()
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(urllib.request.Request(url, data=data, headers=headers), timeout=5) as response:
        body = response.read(MAX_FILE + 1)
        if len(body) > MAX_FILE:
            raise Refused('Oversized identity response')
        return json.loads(body)


def wait_services(manifest):
    deadline = time.monotonic() + 240
    pg = manifest['containers']['database']['id']
    issuer = manifest['issuer']
    while time.monotonic() < deadline:
        try:
            docker('exec', pg, 'pg_isready', '-U', 'lookout_migration', '-d', 'lookout_demo', timeout=8)
            discovery = request(issuer + '/.well-known/openid-configuration')
            if discovery.get('issuer') != issuer:
                raise Refused('Identity discovery issuer mismatch')
            return
        except (Refused, OSError, ValueError, subprocess.SubprocessError):
            time.sleep(0.5)
    raise Refused('Owned PostgreSQL/Keycloak readiness timed out')


def verify_user(expected, found):
    if (not isinstance(found, list) or len(found) != 1
            or found[0].get('id') != expected['id']
            or found[0].get('username') != expected['name'] or found[0].get('enabled') is not True):
        raise Refused('Native imported identity differs from the requested identity')


def verify_users(manifest, users, admin_password):
    base = manifest['issuer'].split('/realms/')[0]
    token = request(base + '/realms/master/protocol/openid-connect/token', {
        'client_id': 'admin-cli', 'grant_type': 'password', 'username': 'lookout-bootstrap',
        'password': admin_password})['access_token']
    for user in users:
        query = urllib.parse.urlencode({'username': user['name'], 'exact': 'true'})
        verify_user(user, request(base + '/admin/realms/lookout/users?' + query, token=token))


def sql_literal(value):
    return "'" + value.replace("'", "''") + "'"


def pg(manifest, sql):
    return docker('exec', '-i', manifest['containers']['database']['id'], 'psql', '-XqAt',
                  '-U', 'lookout_migration', '-d', 'lookout_demo', '-v', 'ON_ERROR_STOP=1',
                  data=sql.encode())


def seed(manifest, users):
    members = [u for u in users if u['member']]
    statements = ['BEGIN;', '''
GRANT USAGE ON SCHEMA lookout TO lookout_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA lookout TO lookout_runtime;
GRANT INSERT, UPDATE, DELETE ON lookout.investigation, lookout.query_execution,
 lookout.evidence, lookout.note, lookout.activity, lookout.operation, lookout.question,
 lookout.question_evidence, lookout.question_revision, lookout.query_attempt,
 lookout.saved_search TO lookout_runtime;
GRANT UPDATE(display_name) ON lookout.actor TO lookout_runtime;
GRANT UPDATE(active) ON lookout.membership TO lookout_runtime;
GRANT UPDATE(context) ON lookout.alert_reference TO lookout_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA lookout TO lookout_runtime;
''']
    team = str(uuid.uuid4())
    statements.append('INSERT INTO lookout.team(id,name) VALUES (' + sql_literal(team)
                      + ",'Synthetic demonstration team');")
    for user in members:
        actor = str(uuid.uuid4())
        values = ','.join(map(sql_literal, [actor, manifest['issuer'], user['id'], user['display_name']]))
        statements.append('INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES (' + values + ');')
        statements.append('INSERT INTO lookout.membership(team_id,actor_id) VALUES ('
                          + sql_literal(team) + ',' + sql_literal(actor) + ');')
    statements.append('INSERT INTO lookout.alert_reference(team_id,source,external_id,revision,title,context) VALUES ('
                      + sql_literal(team) + ",'Synthetic demonstration','synthetic-auth-001','1',"
                      "'Synthetic: administrative sign-in activity',"
                      "'Synthetic demonstration only: unsuccessful sign-ins preceded an administrative session. "
                      "Authorization and intent are unknown.'); COMMIT;")
    pg(manifest, '\n'.join(statements))


def native(run, manifest, operation):
    environment = dict(os.environ, CARGO_TARGET_DIR=str(run / 'target'), TMPDIR=str(run / 'tmp'))
    args = [sys.executable, str(ROOT / 'scripts/native.py'), manifest['server'], operation,
            str(run / ('migration.json' if operation == 'migrate' else 'config.json'))]
    return args, environment


def native_once(run, manifest, operation):
    args, environment = native(run, manifest, operation)
    suffix = '-' + secrets.token_hex(6) if operation == 'provision-users' else ''
    log = run / (operation + suffix + '.log')
    with os.fdopen(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as output:
        process = subprocess.Popen(args, stdout=output, stderr=output, env=environment, start_new_session=True)
        try:
            code = process.wait(timeout=300)
        finally:
            if group_alive(process.pid):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
    if code:
        raise Refused('Server ' + operation + ' failed; inspect its private run log')


def pin_file(path):
    metadata = path.lstat()
    if (not path.is_absolute() or path.resolve() != path or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid() or metadata.st_mode & 0o022):
        raise Refused('Server must be a canonical owned executable without shared write permissions')
    if not os.access(path, os.X_OK):
        raise Refused('Server is not executable')
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def init(args):
    value = settings(args.settings, args.nickel)
    run = run_path(args.run, exists=False)
    server_pin = pin_file(args.server)
    if '%{' in str(args.site) or any(ord(c) < 32 for c in str(args.site)):
        raise Refused('Unsupported site path characters')
    if (not args.site.is_absolute() or args.site.resolve() != args.site or not args.site.is_dir()
            or args.site.stat().st_uid != os.getuid() or not (args.site / 'index.html').is_file()):
        raise Refused('Site must be an owned canonical built directory containing index.html')
    for port in (value['app_port'], value['oidc_port'], value['database_port']):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', port))
    token = secrets.token_hex(16)
    reserved = ('demo.json', 'operator.lock', 'database', 'identity', 'realm', 'ca', 'tls',
                'root.pem', 'credentials.json', 'admin.json', 'postgres.env', 'keycloak.env',
                'database.txt', 'migration-database.txt', 'policy.json', 'deployment.ncl',
                'migration-deployment.ncl', 'config.json', 'migration.json', 'state',
                'migrate.log', 'init.log', 'browser.json', 'server-process.json')
    if any(os.path.lexists(run / name) for name in reserved):
        raise Refused('Demo initialization destinations must be new; no state is adopted')
    for name in ('tmp', 'target'):
        if os.path.lexists(run / name):
            private(run / name, True)
    run.mkdir(mode=0o700, exist_ok=True)
    origin = f'https://localhost:{value["app_port"]}'
    issuer = f'http://localhost:{value["oidc_port"]}/realms/lookout'
    manifest = {'version': 1, 'run': str(run), 'token': token, 'state': 'initializing',
                'origin': origin, 'issuer': issuer, 'settings': value, 'server': str(args.server),
                'server_sha256': server_pin, 'created_at': int(time.time()),
                'containers': {kind: {'name': 'lookout-demo-' + token[:16] + '-' + kind, 'id': None}
                               for kind in ('database', 'identity')}}
    write_new(run / 'demo.json', manifest)
    write_new(run / 'operator.lock', b'')
    with locked(run):
        for name in ('tmp', 'database', 'identity', 'realm', 'target'):
            (run / name).mkdir(mode=0o700, exist_ok=name in ('tmp', 'target'))
        users = [dict(u, id=str(uuid.uuid4()), password=secrets.token_urlsafe(24)) for u in value['accounts']]
        migration_password, runtime_password, admin_password = [secrets.token_urlsafe(32) for _ in range(3)]
        write_new(run / 'credentials.json', users)
        write_new(run / 'admin.json', {'name': 'lookout-bootstrap', 'password': admin_password})
        write_new(run / 'postgres.env', ('POSTGRES_USER=lookout_migration\nPOSTGRES_DB=lookout_demo\n'
                  'POSTGRES_PASSWORD=' + migration_password + '\n').encode())
        write_new(run / 'keycloak.env', ('KC_BOOTSTRAP_ADMIN_USERNAME=lookout-bootstrap\n'
                  'KC_BOOTSTRAP_ADMIN_PASSWORD=' + admin_password + '\n'
                  'JAVA_OPTS_APPEND=-XX:ActiveProcessorCount=2 -Xms64m -Xmx384m\n').encode())
        write_new(run / 'realm/lookout.json', debug_realm(origin, users))
        command([sys.executable, ROOT / 'scripts/tls.py', 'init-ca', run / 'ca'])
        command([sys.executable, ROOT / 'scripts/tls.py', 'issue', run / 'ca', run / 'tls'])
        command([sys.executable, ROOT / 'scripts/tls.py', 'export-ca', run / 'ca', run / 'root.pem'])
        write_new(run / 'browser.json', {'app_origin': origin, 'issuer': issuer,
                  'ca_certificate': str(run / 'root.pem'), 'run_dir': str(run)})
        create_container(run, manifest, 'database', [
            '--memory', '512m', '--cpus', '1', '--pids-limit', '100', '--env-file', str(run / 'postgres.env'), '-p', f'127.0.0.1:{value["database_port"]}:5432',
            '-v', f'{run}/database:/var/lib/postgresql', PG_IMAGE])
        create_container(run, manifest, 'identity', [
            '--memory', '768m', '--cpus', '2', '--pids-limit', '180', '--env-file', str(run / 'keycloak.env'), '-p', f'127.0.0.1:{value["oidc_port"]}:{value["oidc_port"]}',
            '-v', f'{run}/realm:/opt/keycloak/data/import:ro', '-v', f'{run}/identity:/opt/keycloak/data',
            KC_IMAGE, 'start-dev', '--http-port=' + str(value['oidc_port']),
            '--hostname=http://localhost:' + str(value['oidc_port']), '--import-realm'])
        wait_services(manifest)
        verify_users(manifest, users, admin_password)
        if pg(manifest, 'SHOW server_version_num;').strip() != b'190000':
            raise Refused('Expected PostgreSQL 19.0 from the pinned image')
        pg(manifest, 'CREATE ROLE lookout_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '
           + sql_literal(runtime_password) + '; REVOKE ALL ON DATABASE lookout_demo FROM PUBLIC; '
           'GRANT CONNECT ON DATABASE lookout_demo TO lookout_runtime;')
        database = f'postgresql://{{role}}:{{password}}@127.0.0.1:{value["database_port"]}/lookout_demo?sslmode=disable'
        for name, role, password in [('database.txt', 'lookout_runtime', runtime_password),
                                     ('migration-database.txt', 'lookout_migration', migration_password)]:
            write_new(run / name, database.format(role=role, password=password).encode())
        write_new(run / 'policy.json', resource_policy(issuer, users, int(time.time())))
        deployment = {'origin': origin, 'listen': '127.0.0.1:' + str(value['app_port']),
                      'issuer': issuer, 'client_id': 'lookout', 'state': str(run / 'state'),
                      'site': str(args.site), 'certificate': str(run / 'tls/server.pem'),
                      'private_key': str(run / 'tls/server-key.pem'), 'database_file': str(run / 'database.txt'),
                      'resource': 'lookout:demo', 'policy': str(run / 'policy.json')}
        deployment.update({k: value[k] for k in OPTIONAL & value.keys()})
        # JSON string literals are also Nickel string literals for these validated paths.
        for name, config in [('deployment', deployment), ('migration-deployment', dict(
                deployment, database_file=str(run / 'migration-database.txt')))]:
            output = 'config.json' if name == 'deployment' else 'migration.json'
            document = '{\n' + ''.join('  ' + k + ' = ' + json.dumps(v) + ',\n' for k, v in config.items()) + '}\n'
            write_new(run / (name + '.ncl'), document.encode())
            command([sys.executable, ROOT / 'scripts/config.py', run / (name + '.ncl'), run / output,
                     '--nickel', args.nickel])
        native_once(run, manifest, 'migrate')
        seed(manifest, users)
        native_once(run, manifest, 'init')
        manifest['state'] = 'ready'
        save(run / 'demo.json', manifest)
    print(json.dumps({'run': str(run), 'origin': origin, 'issuer': issuer,
                      'public_ca': str(run / 'root.pem'), 'state': 'ready',
                      'native_source': 'source_file' in value, 'generation': 'generation_file' in value}))


def process_identity(pid):
    try:
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        if fields[0] == 'Z':
            return None
        return fields[19]
    except FileNotFoundError:
        return None


def group_alive(group):
    for item in Path('/proc').iterdir():
        if not item.name.isdigit():
            continue
        try:
            fields = (item / 'stat').read_text().rsplit(')', 1)[1].split()
            if fields[0] != 'Z' and int(fields[2]) == group:
                return True
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return False


def running_server(run, manifest):
    path = run / 'server-process.json'
    if not path.exists():
        return None
    record = read(path)
    pid = record['pid']
    if type(pid) is not int or pid <= 1:
        raise Refused('Invalid server process identity')
    if process_identity(pid) != record['start']:
        if group_alive(pid):
            raise Refused('Recorded server leader changed while its process group remains; containers preserved')
        return None
    argv = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
    if (manifest['server'].encode() not in argv or str(run / 'config.json').encode() not in argv
            or os.getpgid(pid) != pid):
        raise Refused('Refusing a foreign server process')
    return pid


def upgrade_status(run, server):
    """Explicitly update a stopped, unmodified demo without renewing its trust."""
    with locked(run):
        manifest = manifest_at(run)
        if manifest['state'] != 'ready' or running_server(run, manifest):
            raise Refused('Stop the initialized demo before updating its policy')
        binary_pin = pin_file(server)
        policy_path = run / 'policy.json'
        config = read(run / 'config.json')
        if (config['policy'] != str(policy_path) or config['issuer'] != manifest['issuer']
                or config['resource'] != 'lookout:demo' or config['origin'] != manifest['origin']):
            raise Refused('Only the original local demo policy can be upgraded')
        users = read(run / 'credentials.json')
        if [{k: user[k] for k in ('name', 'display_name', 'member')} for user in users] != manifest['settings']['accounts']:
            raise Refused('Demo accounts changed')
        current = read(policy_path)
        expiry = current['expires_at']
        if type(expiry) is not int or expiry <= time.time():
            raise Refused('An expired demo policy requires new operator provisioning')
        issued = expiry - 7 * 86400
        old = resource_policy(manifest['issuer'], users, issued, [a for a in ACTIONS if a != 'case.status'])
        updated = resource_policy(manifest['issuer'], users, issued)
        updated['generation'] = old['generation'] + 1
        if current == old:
            save(policy_path, updated)
        elif current != updated:
            raise Refused('Custom policies require an operator-reviewed update')
        # A retry after interruption between the two atomic publications is safe.
        manifest.update(server=str(server), server_sha256=binary_pin)
        save(run / 'demo.json', manifest)
    print(json.dumps({'generation': updated['generation'], 'expires_at': expiry, 'action': 'case.status'}))


def provision_users(run, server):
    """Add missing browser signers under the same exclusive operator lock as serve."""
    with locked(run):
        manifest = manifest_at(run)
        if manifest['state'] != 'ready' or running_server(run, manifest):
            raise Refused('Stop the initialized demo before provisioning users')
        config = read(run / 'config.json')
        if (config['state'] != str(run / 'state') or config['issuer'] != manifest['issuer']
                or config['origin'] != manifest['origin'] or config['resource'] != 'lookout:demo'
                or config['database_file'] != str(run / 'database.txt')):
            raise Refused('Expected the original demo database and authority')
        binary_pin = pin_file(server)
        database = container(manifest, 'database')
        if database is None or not manifest['containers']['database']['id']:
            raise Refused('Original owned database is missing')
        started = not database['State']['Running']
        if started:
            docker('start', database['Id'])
        try:
            deadline = time.monotonic() + 90
            while True:
                try:
                    docker('exec', database['Id'], 'pg_isready', '-U', 'lookout_runtime',
                           '-d', 'lookout_demo', timeout=8)
                    break
                except (Refused, subprocess.SubprocessError):
                    if time.monotonic() >= deadline:
                        raise Refused('Owned PostgreSQL readiness timed out')
                    time.sleep(0.5)
            manifest.update(server=str(server), server_sha256=binary_pin)
            native_once(run, manifest, 'provision-users')
            save(run / 'demo.json', manifest)
        finally:
            if started:
                docker('stop', database['Id'])


def serve(run):
    with locked(run):
        manifest = manifest_at(run)
        if manifest['state'] != 'ready' or pin_file(Path(manifest['server'])) != manifest['server_sha256']:
            raise Refused('Run is incomplete, retired or its server binary changed')
        if running_server(run, manifest):
            raise Refused('This run already has a server')
        for kind in ('database', 'identity'):
            metadata = container(manifest, kind)
            if metadata is None or not manifest['containers'][kind]['id']:
                raise Refused('Original owned container is missing; it will not be recreated')
            if not metadata['State']['Running']:
                docker('start', metadata['Id'])
        wait_services(manifest)
        args, environment = native(run, manifest, 'serve')
        process = subprocess.Popen(args, env=environment, start_new_session=True)
        record = {'pid': process.pid, 'start': process_identity(process.pid)}
        if record['start'] is None:
            process.wait()
            raise Refused('Server launcher exited before process ownership could be retained')
        path = run / 'server-process.json'
        try:
            if path.exists():
                save(path, record)
            else:
                write_new(path, record)
        except BaseException:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=55)
            raise
    def terminate(signum, frame):
        if process.poll() is None:
            try:
                os.killpg(process.pid, signum)
            except ProcessLookupError:
                pass
    previous = {sig: signal.signal(sig, terminate) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        code = process.wait()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if code:
        raise Refused('Foreground server exited unsuccessfully')


def stop(run, destroy=False, confirmation=None):
    if destroy and confirmation != str(run):
        raise Refused('Destruction requires --confirm-run with the exact canonical run path')
    with locked(run):
        manifest = manifest_at(run)
        # Validate every target before stopping anything.
        containers = [container(manifest, k) for k in ('identity', 'database')]
        pid = running_server(run, manifest)
        if pid:
            os.killpg(pid, signal.SIGTERM)
            deadline = time.monotonic() + 55
            while group_alive(pid) and time.monotonic() < deadline:
                time.sleep(0.1)
            if group_alive(pid):
                raise Refused('Server process group has not stopped; containers were preserved')
        for metadata in containers:
            if metadata is not None:
                if metadata['State']['Running']:
                    docker('stop', '--time', '30', metadata['Id'], timeout=40)
                if destroy:
                    docker('rm', metadata['Id'])
        if destroy:
            manifest['state'] = 'retired'
            save(run / 'demo.json', manifest)
    print(json.dumps({'run': str(run), 'containers': 'removed' if destroy else 'stopped',
                      'run_data': 'preserved'}))


def status(run):
    manifest = manifest_at(run)
    containers = {}
    for kind in manifest['containers']:
        value = container(manifest, kind)
        containers[kind] = 'missing' if value is None else ('running' if value['State']['Running'] else 'stopped')
    print(json.dumps({'run': str(run), 'state': manifest['state'], 'origin': manifest['origin'],
                      'issuer': manifest['issuer'], 'containers': containers,
                      'server_running': running_server(run, manifest) is not None,
                      'public_ca': str(run / 'root.pem')}))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    initialize = commands.add_parser('init', help='Create a new private run and real services')
    for option in ('run', 'settings', 'server', 'site'):
        initialize.add_argument('--' + option, type=Path, required=True)
    initialize.add_argument('--nickel', default='nickel')
    upgrade = commands.add_parser('upgrade-status', help='Authorize case status edits for existing demo members')
    upgrade.add_argument('--run', type=Path, required=True)
    upgrade.add_argument('--server', type=Path, required=True)
    provision = commands.add_parser('provision-users', help='Provision individual LO application keys on a stopped demo')
    provision.add_argument('--run', type=Path, required=True)
    provision.add_argument('--server', type=Path, required=True)
    for name in ('serve', 'status', 'credentials', 'stop', 'destroy'):
        item = commands.add_parser(name)
        item.add_argument('--run', type=Path, required=True)
        if name == 'destroy':
            item.add_argument('--confirm-run', required=True)
    args = parser.parse_args()
    try:
        if args.command == 'init':
            init(args)
        else:
            run = run_path(args.run)
            if args.command == 'serve':
                serve(run)
            elif args.command == 'provision-users':
                provision_users(run, args.server)
            elif args.command == 'upgrade-status':
                upgrade_status(run, args.server)
            elif args.command == 'status':
                status(run)
            elif args.command == 'credentials':
                manifest_at(run)
                print(json.dumps({'accounts': read(run / 'credentials.json'),
                                  'admin': read(run / 'admin.json')}, indent=2))
            else:
                stop(run, args.command == 'destroy', getattr(args, 'confirm_run', None))
    except (Refused, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, Refused) else 'Operation refused; inspect private run state and prerequisites'
        print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
