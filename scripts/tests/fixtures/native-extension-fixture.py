#!/usr/bin/env python3
"""Owned native component fixture; no deployment or authenticated-user claims."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
from urllib.parse import urlparse

run = Path(os.environ['LOOKOUT_RUN'])
assert run.resolve() == run and run.stat().st_uid == os.getuid()
ch = os.environ['ANTALYA_TEST_CONTAINER']
assert ch.startswith('antalya-rs-')
pg = 'lookout-native-' + secrets.token_hex(6)
client_network = pg + '-client'
image = 'ghcr.io/clickhouse/pg_clickhouse@sha256:cf501efa85484798da26b9d330d6e2f38e2462165cd338ddf89a64fb9adff743'
watch_stop = threading.Event()
watch_thread = None
resource_thread = None

def watch_owned_resources(groups):
    # Cgroup counters for the two exact containers owned by this invocation.
    # Read-only; no database queries, process control or resource-limit changes.
    fields = ('cpu.max','cpu.stat','cpu.stat.local','cpu.pressure','memory.max','memory.current',
              'memory.events','memory.stat','memory.pressure','io.pressure')
    with (run/(pg+'-resources.jsonl')).open('x') as log:
        while not watch_stop.is_set():
            sample = {'time':time.time(), 'groups':{},
                      'host_pressure':{key:Path('/proc/pressure',key).read_text()
                                       for key in ('cpu','memory','io')}}
            for label, directory in groups.items():
                values = {}
                for field in fields:
                    try:
                        values[field] = (directory/field).read_text()
                    except OSError as error:
                        values[field] = {'unavailable':type(error).__name__}
                sample['groups'][label] = values
            log.write(json.dumps(sample)+'\n')
            log.flush()
            watch_stop.wait(2)

def watch_owned_postgres():
    # Diagnostic only: observe this wrapper's disposable database and host load.
    # Never record SQL text, row data, credentials or authority documents.
    sql = """SELECT jsonb_build_object('at',clock_timestamp(),'pid',pid,
      'state',state,'wait_type',wait_event_type,'wait',wait_event,
      'query_started',query_start,'transaction_started',xact_start,
      'phase',CASE
        WHEN query LIKE 'EXPLAIN %' THEN 'analyst-explain'
        WHEN query LIKE 'SELECT row_to_json(result)%' THEN 'analyst-result'
        WHEN query LIKE '%clickhouse_query%' THEN 'native-metadata'
        WHEN query LIKE '%pg_catalog%' THEN 'postgres-metadata'
        WHEN query LIKE 'SET TRANSACTION%' THEN 'transaction-setup'
        WHEN query IN ('BEGIN','ROLLBACK','COMMIT') THEN 'transaction-boundary'
        ELSE 'other-fixed-or-unclassified' END)
      FROM pg_stat_activity WHERE datname='lookout_native_test'
      AND backend_type='client backend' AND pid<>pg_backend_pid() ORDER BY pid"""
    with (run/(pg+'-activity.jsonl')).open('x') as log:
        while not watch_stop.is_set():
            sample = {'time':time.time(), 'load':os.getloadavg(),
                      'pressure':{name:Path('/proc/pressure',name).read_text()
                                  for name in ('cpu','memory','io')}}
            try:
                result = subprocess.run(['docker','exec','-i',pg,'psql','-X','-qAt',
                    '-U','postgres','-d','lookout_native_test','-v','ON_ERROR_STOP=1'],
                    input=sql, capture_output=True, text=True, timeout=8)
                sample['observer_status'] = result.returncode
                sample['sessions'] = [json.loads(line) for line in result.stdout.splitlines()
                                      if line.startswith('{')]
            except (subprocess.TimeoutExpired, ValueError, OSError) as error:
                sample['observer_error'] = type(error).__name__
            log.write(json.dumps(sample)+'\n')
            log.flush()
            watch_stop.wait(2)

def command(args, sql=None, check=True):
    result = subprocess.run(args, input=sql, capture_output=True, text=True, timeout=60)
    if check and result.returncode:
        raise RuntimeError(f'{args[:3]}: {result.stderr}')
    return result

def clickhouse(sql):
    return command(['docker','exec','-i',ch,'clickhouse-client','--max_threads','1','--multiquery'],sql)

def postgres(sql):
    return command(['docker','exec','-i',pg,'psql','-X','-qAt','-U','postgres','-d','lookout_native_test','-v','ON_ERROR_STOP=1'],sql)

networks = json.loads(command(['docker','inspect',ch]).stdout)[0]['NetworkSettings']['Networks']
assert len(networks) == 1
network = next(iter(networks))
address = networks[network]['IPAddress']
assert urlparse(os.environ['ANTALYA_TEST_URL']).hostname == address
assert network.startswith(ch)
try:
    command(['docker','network','create',client_network])
    command(['docker','run','-d','--name',pg,'--network',client_network,'--memory','256m','--cpus','1',
        '-p','127.0.0.1::5432','-e','POSTGRES_PASSWORD=fixture-only','-e','POSTGRES_DB=lookout_native_test',image,
        '-c','shared_buffers=16MB','-c','max_connections=12'])
    command(['docker','network','connect',network,pg])
    for _ in range(60):
        # The image's temporary initialization server accepts Unix-socket
        # connections before stopping. Only its final server listens on TCP.
        if command(['docker','exec',pg,'pg_isready','-h','127.0.0.1','-U','postgres'],check=False).returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('Native PostgreSQL fixture unavailable')
    port = int(json.loads(command(['docker','inspect',pg]).stdout)[0]['NetworkSettings']['Ports']['5432/tcp'][0]['HostPort'])
    clickhouse("""CREATE DATABASE logs;
CREATE TABLE logs.events_ice_v(id Int64, ts DateTime64(6,'UTC'), host_group String, tier String, owner String, src_ip String, message String) ENGINE=MergeTree ORDER BY id;
INSERT INTO logs.events_ice_v VALUES
(1,'2026-11-27 10:00:00','dmz','hot','alice','approved','powershell.exe'),
(2,'2026-11-27 10:00:01','dmz','hot','reviewer','approved','cmd.exe'),
(3,'2026-11-27 10:00:02','data','hot','alice','approved','other team'),
(4,'2026-11-27 10:00:03','dmz','hot','alice','blocked','blocked source'),
(5,'2026-11-27 10:00:04','dmz','hot','alice','unapproved','unapproved source');
CREATE USER team_dmz IDENTIFIED WITH plaintext_password BY 'fixture-only';
CREATE USER team_core IDENTIFIED WITH plaintext_password BY 'fixture-only';
GRANT SELECT ON logs.events_ice_v TO team_dmz,team_core;
CREATE ROW POLICY dmz ON logs.events_ice_v FOR SELECT USING host_group='dmz' TO team_dmz;
CREATE ROW POLICY core ON logs.events_ice_v FOR SELECT USING host_group='data' TO team_core;""")
    clickhouse(Path(__file__).with_name('native-readonly.sql').read_text())
    postgres(f"""CREATE EXTENSION pg_clickhouse;
CREATE ROLE team_dmz;
CREATE ROLE team_core;
CREATE ROLE soc_api LOGIN NOINHERIT PASSWORD 'fixture-only';
GRANT team_dmz,team_core TO soc_api;
CREATE SCHEMA policy;
CREATE FUNCTION policy.allowed(reader text, action text, host_group text, tier text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$SELECT reader='team_dmz' AND action='ReadLogs' AND host_group='dmz' AND tier='hot'$$;
GRANT USAGE ON SCHEMA policy TO team_dmz,team_core;
GRANT EXECUTE ON FUNCTION policy.allowed(text,text,text,text) TO team_dmz,team_core;
CREATE SCHEMA logs;
GRANT USAGE ON SCHEMA logs TO team_dmz,team_core;
CREATE SERVER antalya FOREIGN DATA WRAPPER clickhouse_fdw OPTIONS(driver 'http',host '{address}',port '8123',dbname 'logs');
CREATE USER MAPPING FOR team_dmz SERVER antalya OPTIONS(user 'team_dmz',password 'fixture-only');
CREATE USER MAPPING FOR team_core SERVER antalya OPTIONS(user 'team_core',password 'fixture-only');
GRANT USAGE ON FOREIGN SERVER antalya TO team_dmz,team_core;
CREATE FOREIGN TABLE logs.events_ice_v(id bigint,ts timestamptz,host_group text COLLATE "C",tier text COLLATE "C",owner text COLLATE "C",src_ip text COLLATE "C",message text COLLATE "C") SERVER antalya OPTIONS(database 'logs',table_name 'events_ice_v',engine 'MergeTree');
GRANT SELECT ON logs.events_ice_v TO team_dmz,team_core;
GRANT EXECUTE ON FUNCTION public.clickhouse_query(text,text) TO team_dmz,team_core;""")
    versions = postgres("SELECT version(); SELECT pgch_version(); SELECT extversion FROM pg_extension WHERE extname='pg_clickhouse'").stdout.strip().splitlines()
    (run/'native-extension-fixture.json').write_text(json.dumps({'postgres':versions,'antalya':os.environ['ANTALYA_TEST_VERSION'],
        'postgres_image':image,'profile':'quiescent MergeTree, restricted team role, readonly=1, compiled-policy type guard; no caller/enrollment qualification'},indent=2))
    env = dict(os.environ, LOOKOUT_NATIVE_TEST_DATABASE_URL=f'postgresql://soc_api:fixture-only@127.0.0.1:{port}/lookout_native_test?sslmode=disable',
        LOOKOUT_NATIVE_TEST_ADDRESS=address, LOOKOUT_NATIVE_TEST_PG_CONTAINER=pg,
        LOOKOUT_NATIVE_TEST_ADMIN_URL=f'postgresql://postgres:fixture-only@127.0.0.1:{port}/lookout_native_test?sslmode=disable',
        LOOKOUT_NATIVE_TEST_RECEIPT=str(run/'native-extension-receipt.json'))
    if os.environ.get('LOOKOUT_NATIVE_ACTIVITY') == '1':
        watch_thread = threading.Thread(target=watch_owned_postgres, daemon=True)
        watch_thread.start()
    if os.environ.get('LOOKOUT_NATIVE_RESOURCES') == '1':
        groups = {}
        for label, container in [('postgres',pg),('antalya',ch)]:
            info = json.loads(command(['docker','inspect',container]).stdout)[0]
            membership = Path('/proc',str(info['State']['Pid']),'cgroup').read_text().splitlines()
            group = next(line[3:] for line in membership if line.startswith('0::'))
            assert info['Id'] in group, 'refusing to sample an unrelated cgroup'
            directory = Path('/sys/fs/cgroup')/group.lstrip('/')
            assert directory.resolve().is_relative_to('/sys/fs/cgroup')
            groups[label] = directory
        resource_thread = threading.Thread(target=watch_owned_resources,args=(groups,),daemon=True)
        resource_thread.start()
    result = subprocess.run(sys.argv[1:],env=env,timeout=2250 if env.get('LOOKOUT_HUNT_JOIN')=='1' else 900)
    if result.returncode:
        raise SystemExit(result.returncode)
finally:
    watch_stop.set()
    if watch_thread is not None:
        watch_thread.join(timeout=10)
    if resource_thread is not None:
        resource_thread.join(timeout=10)
    logs = command(['docker','logs',pg],check=False)
    (run/(pg+'.log')).write_text(logs.stdout+logs.stderr)
    command(['docker','rm','-fv',pg])
    command(['docker','network','rm',client_network])
