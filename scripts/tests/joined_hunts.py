#!/usr/bin/env python3
"""Run the signed case acceptance with the independent disposable native fixture."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from urllib.parse import urlparse

HERE = Path(__file__).resolve()
PARTICIPANT = 'native_participant_binds_original_signed_command'
CASE = 'native_api_query_retains_and_delivers_for_the_signed_in_analyst'


def owned_run(text, parent):
    path = Path(text)
    if (path.resolve(strict=True) != path or path.parent != Path(parent)
            or path.stat().st_uid != os.getuid() or not path.is_dir()
            or path.stat().st_mode & 0o077):
        raise ValueError(f'expected an owned private directory under {parent}')
    return path


def check_host_templates(huntr):
    team_config = json.loads((HERE.parents[2]/'config/hunts.example.json').read_bytes())
    worker = json.loads((huntr/'config/huntr.example.json').read_bytes())
    source = json.loads((huntr/'config/source-profile.example.json').read_bytes())
    team, = team_config['teams'].values()
    profile = worker['profile']
    if (team_config['worker_socket'] != worker['socket']
            or team_config['authority_socket'] != worker['authority_socket']):
        raise ValueError('Lookout and Huntr example socket paths disagree')
    for key in ('tenant', 'producer', 'host_group', 'event_metadata_projection'):
        if team[key] != profile[key] or team[key] != source[key]:
            raise ValueError(f'Lookout and Huntr example profiles disagree on {key}')
    fields = set(team['payload_fields'])
    if (team['event_metadata_projection'] != 'ecs-host-v1'
            or not {'host_id', 'host_name'} <= fields or fields != set(profile['payload_fields'])
            or set(team['definitions']) != set(source['definitions'])):
        raise ValueError('example profiles must enroll the same host fields and search definitions')


def install_case_scope(run):
    # Accept only the PostgreSQL container on this fixture's private network
    # whose published port exactly matches the independently supplied case URL.
    url = urlparse(os.environ['LOOKOUT_NATIVE_TEST_ADMIN_URL'])
    if url.hostname != '127.0.0.1' or url.path != '/lookout_native_test' or not url.port:
        raise ValueError('invalid native fixture database URL')
    ch = os.environ['ANTALYA_TEST_CONTAINER']
    if not re.fullmatch('antalya-rs-[0-9a-f]{12}', ch):
        raise ValueError('invalid Antalya fixture name')
    def inspect(*args):
        return json.loads(subprocess.check_output(['docker', 'inspect', *args]))[0]
    networks = inspect(ch)['NetworkSettings']['Networks']
    candidates = set()
    for network in networks:
        members = inspect('--type', 'network', network)['Containers']
        for member in members.values():
            name = member['Name']
            if re.fullmatch('lookout-native-[0-9a-f]{12}', name):
                info = inspect(name)
                if (info['Config']['Image'].startswith('ghcr.io/clickhouse/pg_clickhouse@sha256:')
                        and info['NetworkSettings']['Ports'].get('5432/tcp') ==
                        [{'HostIp': '127.0.0.1', 'HostPort': str(url.port)}]):
                    candidates.add(name)
    if len(candidates) != 1:
        raise RuntimeError('could not identify the disposable native fixture database')
    pg = candidates.pop()
    owned = {}
    for name in (pg, ch):
        info = inspect(name)
        owned[name] = {'id': info['Id'],
                       'volumes': [m['Name'] for m in info['Mounts'] if m['Type'] == 'volume'],
                       'networks': list(info['NetworkSettings']['Networks']),
                       'cgroup': Path(f"/proc/{info['State']['Pid']}/cgroup").read_text()}
    (run/'container-owners.json').write_text(json.dumps(owned))
    sql = """CREATE OR REPLACE FUNCTION policy.allowed(reader text,action text,host_group text,tier text)
             RETURNS boolean LANGUAGE sql IMMUTABLE AS
             $$SELECT reader='team_dmz' AND action='ReadLogs' AND host_group='dmz' AND tier IN ('hot','cold')$$;
             CREATE DATABASE lookout_slice_test;"""
    if os.environ.get('LOOKOUT_HUNT_HOST') == '1':
        subprocess.run(['docker', 'exec', '-i', ch, 'clickhouse-client'], check=True, text=True,
                       input='ALTER TABLE logs.events_ice_v ADD COLUMN host_id Nullable(String), '
                             'ADD COLUMN host_name Nullable(String)')
        sql += 'ALTER FOREIGN TABLE logs.events_ice_v ADD COLUMN host_id text COLLATE "C", ADD COLUMN host_name text COLLATE "C";'
    if os.environ.get('LOOKOUT_HUNT_RANK_DESTINATION_IP') == '1':
        subprocess.run(['docker', 'exec', '-i', ch, 'clickhouse-client'], check=True, text=True,
                       input='ALTER TABLE logs.events_ice_v ADD COLUMN dst_ip Nullable(String)')
        sql += 'ALTER FOREIGN TABLE logs.events_ice_v ADD COLUMN dst_ip text COLLATE "C";'
    subprocess.run(['docker', 'exec', '-i', pg, 'psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1',
                    '-U', 'postgres', '-d', 'lookout_native_test'], input=sql, text=True, check=True)
    os.environ['LOOKOUT_TEST_DATABASE_URL'] = url._replace(path='/lookout_slice_test').geturl()


def worker_command(phase, run):
    root = Path(os.environ['HUNT_TEST_HUNTR'])
    return [sys.executable, '-B', str(root/'tests/lookout_fixture_worker.py'), phase,
            '--root', os.environ['HUNT_TEST_WORKER_RUN'], '--handoff', str(run/'session.json'),
            '--search', os.environ['HUNT_TEST_SEARCH'], '--pipelinr', os.environ['HUNT_TEST_PIPELINR']]


def failure_evidence(run, name):
    # Keep the owner journals. Observe only terminal facts tied to the issued native command
    # while the fixture still exists. This receipt cannot settle a controller journal.
    campaign = Path(os.environ['LOOKOUT_NATIVE_CAMPAIGN_ROOT'])
    if campaign.resolve() != campaign or campaign.parent != run:
        raise ValueError('invalid native qualification campaign')
    observations = []
    container = os.environ['ANTALYA_TEST_CONTAINER']
    for path in sorted(campaign.glob('native-adoption-*/journal.json')):
        state = json.loads(path.read_bytes())
        if state[:3] != [1, 'native-remote', 'external'] or not state[4]:
            continue
        operation = state[4][0][2]
        if not re.fullmatch('[0-9a-f]{64}', operation):
            raise ValueError('unexpected original native operation id')
        evidence = {'journal':str(path.relative_to(run)), 'operation':operation,
                    'controller_terminal':state[4][-1][0] == 3}
        if not evidence['controller_terminal']:
            sql = """SELECT toString(type) AS terminal, exception_code, query={original:String} AS exact_command
                     FROM system.query_log WHERE query_id={op:String} AND user='default'
                     AND type IN ('QueryFinish','ExceptionBeforeStart','ExceptionWhileProcessing') FORMAT JSONEachRow"""
            original = "ALTER ROW POLICY cap ON logs.events_ice_v USING host_group='dmz' AND tier='hot'"
            command = ['docker','exec',container,'clickhouse-client','--param_op',operation,
                       '--param_original',original,'--query',sql]
            until = time.monotonic() + 25
            while time.monotonic() < until:
                try:
                    observed = subprocess.run(command, capture_output=True, text=True, timeout=5)
                    rows = [json.loads(v) for v in observed.stdout.splitlines()] if not observed.returncode else []
                except (subprocess.TimeoutExpired, ValueError):
                    rows = []
                if rows:
                    evidence['engine_terminal'] = rows
                    break
                time.sleep(.5)
        observations.append(evidence)
    destination = run/(name+'-failure.json')
    destination.write_text(json.dumps({'test':name,'observations':observations},indent=2)+'\n')
    return observations


def unadmitted_transient(run, observations):
    campaign = Path(os.environ['LOOKOUT_NATIVE_CAMPAIGN_ROOT'])
    with (campaign/(CASE+'.log')).open('rb') as report:
        report.seek(0, os.SEEK_END)
        report.seek(max(0, report.tell()-4096))
        last = report.read()
    if (b'left: 503' not in last or b'signed hunt fixture retry after HTTP 503' not in last
            or not observations or not all(row['controller_terminal'] for row in observations)
            or (run/'authority.sock').exists()):
        return False
    for journal in (run/'tmp').rglob('journal.json'):
        state = json.loads(journal.read_bytes())
        if state[:3] != [1, 'release-fixture', 'external'] or not state[4] or state[4][-1][0] != 3:
            return False
    ledger = Path(os.environ['HUNT_TEST_WORKER_RUN'])/'state/hunts.db'
    with sqlite3.connect(ledger.as_uri()+'?mode=ro', uri=True) as db:
        return db.execute('SELECT (SELECT count(*) FROM hunts), (SELECT count(*) FROM effects)').fetchone() == (0, 0)


@contextlib.contextmanager
def serving(run, log, phase):
    worker = subprocess.Popen(worker_command(phase, run), cwd=os.environ['HUNT_TEST_HUNTR'],
                              stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 120
        while not (run/'worker.sock').is_socket():
            if worker.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError('worker did not start; see joined-worker.log')
            time.sleep(.1)
        yield worker
    finally:
        if worker.poll() is None:
            worker.terminate()
            worker.wait(timeout=60)


def run_with_restart(run, log, args, stack, original):
    with subprocess.Popen(args) as case:
        try:
            while case.poll() is None and not (run/'restart-worker.request').exists():
                time.sleep(.1)
            if case.poll() is not None:
                return case
            stack.close()
            if original.returncode != 0 or (run/'worker.sock').exists():
                raise RuntimeError('original worker did not exit cleanly')
            resumed = stack.enter_context(serving(run, log, 'resume'))
            if resumed.pid == original.pid:
                raise RuntimeError('worker process was not replaced')
            receipt = {'original_pid': original.pid, 'exit_status': original.returncode,
                       'resumed_pid': resumed.pid}
            temporary = run/'restart-worker.tmp'
            temporary.write_text(json.dumps(receipt))
            temporary.rename(run/'restart-worker.json')
            case.wait()
            return case
        finally:
            if case.poll() is None:
                case.terminate()
                case.wait(timeout=30)


def signed_test(run, name):
    args = [str(run/'case-grants'), name, '--exact', '--ignored', '--nocapture']
    if name == PARTICIPANT:
        result = subprocess.run(args)
        if result.returncode:
            failure_evidence(run, name)
        return result.returncode
    if name != CASE:
        raise ValueError('unexpected native test name')
    retention = os.environ.get('LOOKOUT_HUNT_RETENTION') == '1'
    with (run/'joined-worker.log').open('x') as log, contextlib.ExitStack() as stack:
        worker = stack.enter_context(serving(run, log, 'serve'))
        case = run_with_restart(run, log, args, stack, worker) if retention else subprocess.run(args)
        if case.returncode and os.environ.get('HUNT_SCALE_ROWS'):
            http = run/'hunt-http-receipt.json'
            if http.is_file() and json.loads(http.read_bytes()).get('benchmark_error') is True:
                # The signed test released first and then returned the oracle error.
                # Preserve the physical purge receipt and the test's failure status.
                with (run/'hunt-purge-receipt.json').open('x') as receipt:
                    verified = subprocess.run(worker_command('verify', run), cwd=os.environ['HUNT_TEST_HUNTR'],
                                              stdout=receipt)
                return verified.returncode or case.returncode
        if case.returncode:
            observations = failure_evidence(run, name)
            if retention or not unadmitted_transient(run, observations):
                return case.returncode
            # Both original journals are settled and the coordinator has taken no work.
            # Keep the qualified container, worker and independent pin for one fresh login.
            (run/(name+'-failure.json')).rename(run/(name+'-first-failure.json'))
            print('Retrying one unadmitted transient case under the existing native pin', flush=True)
            case = subprocess.run(args)
            if case.returncode:
                failure_evidence(run, name)
                return case.returncode
        with (run/'hunt-purge-receipt.json').open('x') as receipt:
            verified = subprocess.run(worker_command('verify', run), cwd=os.environ['HUNT_TEST_HUNTR'], stdout=receipt)
        if verified.returncode == 0 and os.environ.get('HUNT_SCALE_ROWS'):
            from signed_scale_receipt import correlate
            correlate(run)
        return verified.returncode


def configured_fixture(run):
    install_case_scope(run)
    descriptor = run/'session.json'
    with descriptor.open('x') as f:
        keys = ('ANTALYA_TEST_URL', 'ANTALYA_TEST_CONTAINER', 'ANTALYA_TEST_TOKEN',
                'ANTALYA_TEST_SIGNING_KEY', 'ANTALYA_TEST_READONLY1_TOKEN',
                'ANTALYA_TEST_READONLY2_TOKEN', 'ANTALYA_TEST_VERSION')
        json.dump({k: os.environ[k] for k in keys}, f)
    try:
        subprocess.run(worker_command('prepare', run), cwd=os.environ['HUNT_TEST_HUNTR'], check=True)
        os.environ.update(LOOKOUT_NATIVE_DIRECT_BINARY='1', LOOKOUT_HUNT_JOIN='1',
                          LOOKOUT_NATIVE_QUERY_CASE='api', LOOKOUT_TRANSPORT_TIMINGS='1',
                          LOOKOUT_QUERY_TIMINGS='1')
        fixture = Path(os.environ['HUNT_TEST_FIXTURES'])/'native-query-fixture.py'
        return subprocess.run([sys.executable, str(fixture), sys.executable, str(HERE), 'test']).returncode
    finally:
        descriptor.unlink(missing_ok=True)


def main():
    os.umask(0o077)
    run = owned_run(os.environ['LOOKOUT_RUN'], '/tmp/lookout')
    temporary = run/'tmp'
    temporary.mkdir(mode=0o700, exist_ok=True)
    if temporary.resolve() != temporary or temporary.stat().st_uid != os.getuid() or not temporary.is_dir():
        raise ValueError('invalid campaign temporary directory')
    os.environ['TMPDIR'] = str(temporary)
    if sys.argv[1:2] == ['setup']:
        return configured_fixture(run)
    if sys.argv[1:2] == ['test']:
        return signed_test(run, sys.argv[2])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures', type=Path, default=HERE.parent/'fixtures')
    for key in ('huntr', 'grants', 'search', 'pipelinr', 'worker-run'):
        parser.add_argument('--'+key, type=Path, required=True)
    parser.add_argument('--scenario', choices=('host', 'shared', 'retention', 'checkpoint', 'scale'), default='host',
                        help='signed host, shared holds, retention, 501-match checkpoint or ranked scale measurement')
    parser.add_argument('--indexed', action='store_true',
                        help='use the verified source index for the retention scenario')
    parser.add_argument('--destination-ip', action='store_true',
                        help='enroll and mutate the nullable destination in the 501-match checkpoint case')
    parser.add_argument('--matches', type=int, choices=(501, 100000, 1000000), default=501)
    parser.add_argument('--background-rows', type=int, choices=(0, 1000001), default=0,
                        help='additional physical rows outside the enrolled case')
    parser.add_argument('--message-padding', type=int, choices=(0, 1024, 8192), default=0)
    parser.add_argument('--encoding', choices=('identity', 'gzip', 'paired-identity-first', 'paired-gzip-first'), default='identity')
    parser.add_argument('--batch-arm', choices=('fixed', 'adaptive'))
    args = parser.parse_args()
    if args.destination_ip and args.scenario != 'checkpoint':
        parser.error('--destination-ip requires --scenario checkpoint')
    os.environ['LOOKOUT_HUNT_RANK_DESTINATION_IP'] = '1' if args.destination_ip else '0'
    if args.scenario != 'scale' and (args.matches != 501 or args.background_rows or args.message_padding
                                     or args.encoding != 'identity' or args.batch_arm):
        parser.error('scale fixture options require --scenario scale')
    if args.scenario == 'scale':
        os.environ.update(HUNT_SCALE_ROWS=str(args.matches), HUNT_SCALE_BACKGROUND=str(args.background_rows),
                          HUNT_SCALE_PADDING=str(args.message_padding), HUNT_SCALE_ENCODING=args.encoding,
                          HUNT_TEST_BATCH_ARM=args.batch_arm or 'adaptive')
    else:
        for key in ('HUNT_SCALE_ROWS', 'HUNT_SCALE_BACKGROUND', 'HUNT_SCALE_PADDING', 'HUNT_SCALE_ENCODING'):
            os.environ.pop(key, None)
    if args.indexed and args.scenario != 'retention':
        parser.error('--indexed requires --scenario retention')
    if args.scenario == 'host':
        check_host_templates(args.huntr)
    os.environ['LOOKOUT_HUNT_HOST'] = '1' if args.scenario == 'host' else '0'
    os.environ['LOOKOUT_HUNT_INDEXED'] = '1' if args.indexed else '0'
    os.environ['LOOKOUT_HUNT_RETENTION'] = '1' if args.scenario == 'retention' else '0'
    os.environ['LOOKOUT_HUNT_RANK_CHECKPOINT'] = '1' if args.scenario in ('checkpoint', 'scale') else '0'
    os.environ['HUNT_TEST_PYTHON'] = sys.executable
    worker_run = owned_run(args.worker_run, '/tmp/huntr')
    if not worker_run.name.startswith('joined.') or any(worker_run.iterdir()):
        raise ValueError('worker-run must be an empty joined.* directory')
    for binary in (args.grants, args.search, args.pipelinr):
        if not stat.S_ISREG(binary.stat().st_mode) or not os.access(binary, os.X_OK):
            raise ValueError(f'{binary} must be an executable')
    if any((run/f).exists() for f in ('worker.sock', 'authority.sock', 'session.json', 'joined-worker.log', 'case-grants')):
        raise ValueError('Lookout run already contains a joined campaign')
    # The qualifier and the API check must execute identical bytes even if a concurrent build relinks.
    with args.grants.open('rb') as source, (run/'case-grants').open('xb') as destination:
        shutil.copyfileobj(source, destination, length=1024*1024)
    (run/'case-grants').chmod(0o500)
    os.environ['LOOKOUT_HUNT_JOIN'] = '1'
    for key,value in vars(args).items():
        if key not in ('huntr', 'fixtures', 'grants', 'search', 'pipelinr', 'worker_run'):
            continue
        os.environ['HUNT_TEST_'+key.upper()] = str(value.resolve(strict=True))
    if args.scenario == 'scale' and args.matches > 501:
        subprocess.run(worker_command('stage-scale', run), cwd=args.huntr, check=True)
    # Container UIDs read the launchers' bind-mounted XML inside a private campaign directory.
    return subprocess.run([sys.executable, str(args.fixtures/'antalya-fixture.py'), '--framed',
                           sys.executable, str(args.fixtures/'native-extension-fixture.py'),
                           sys.executable, str(HERE), 'setup'], umask=0o022).returncode


if __name__ == '__main__':
    sys.exit(main())
