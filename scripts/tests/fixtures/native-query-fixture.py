#!/usr/bin/env python3
"""Run qualification then enrolled query in one owned live native fixture.
The host runner checks completed campaign evidence and supplies the exact local
contract pin separately. This is not native-engine or deployment qualification.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

run = Path(os.environ['LOOKOUT_RUN'])
assert run.resolve() == run and run.stat().st_uid == os.getuid()
root = Path(tempfile.mkdtemp(prefix='native-query-', dir=run))
env = dict(os.environ, LOOKOUT_NATIVE_CAMPAIGN_ROOT=str(root))
base = sys.argv[1:]
assert base, 'pass scripts/native.py cargo test --locked --workspace --all-features --test grants'

def execute(name):
    timeout = 1500 if name == 'native_api_query_retains_and_delivers_for_the_signed_in_analyst' and env.get('LOOKOUT_HUNT_JOIN') == '1' else 600
    with (root / (name + '.log')).open('w') as log:
        arguments = [name, '--ignored', '--nocapture'] if env.get('LOOKOUT_NATIVE_DIRECT_BINARY') == '1' else [name, '--', '--ignored', '--nocapture']
        result = subprocess.run(base + arguments, env=env,
                                stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
    if result.returncode:
        print((root / (name + '.log')).read_text()[-10000:], flush=True)
        raise SystemExit(result.returncode)
    log_text = (root / (name + '.log')).read_text()
    assert 'test result: ok. 1 passed; 0 failed; 0 ignored;' in log_text

print('Owned native query campaign: ' + str(root), flush=True)
execute('native_participant_binds_original_signed_command')
paths = list(root.glob('native-adoption-*/native-participant-evidence.json'))
assert len(paths) == 1
record = json.loads(paths[0].read_text())
checks = ['unknown_original_refused', 'unqualified_release_refused',
          'writer_excluded_while_fenced', 'schema_drift_refused', 'policy_drift_refused',
          'table_replacement_refused', 'metadata_privilege_loss_refused',
          'writable_reader_refused', 'unqualified_cohort_release_refused',
          'restoration_did_not_revive_owner']
if env.get('LOOKOUT_NATIVE_PROFILE') == 'pg_wildcard':
    checks.extend(['shadow_collation_refused', 'matcher_drift_refused'])
cold = env.get('LOOKOUT_NATIVE_PROFILE') == 'pg_clickhouse_iceberg'
if cold:
    checks = ['unknown_original_refused','unqualified_release_refused','writer_excluded_while_fenced',
              'policy_drift_refused','restoration_did_not_revive_owner']
assert all(record[name] is True for name in checks)
required, observed = record['requirement'], record['observed']
assert required['target'] == observed['target']
assert observed['adoption']['kind'] == 'applied'
assert required['adoption'] == observed['adoption']['binding']
assert observed['adoption']['evidence_digest'] == record['terminal_digest']
assert observed['active_revision'] == required['adoption']['revision']
assert observed['active_digest'] == required['adoption']['state_digest']
assert observed['work'] == 'settled'
report = record['candidate']
assert report['qualification'] == 'contract'
assert report['adapter'] == 'sqlcoord-clickhouse-participant-v1'
# Bind the exported report to the exact observed evidence, not only booleans.
reference = {'path': str(paths[0]), 'sha256': hashlib.sha256(paths[0].read_bytes()).hexdigest()}
observations = {
    'target_generation': {name: record[name] for name in checks if name in {
        'schema_drift_refused','policy_drift_refused','table_replacement_refused',
        'metadata_privilege_loss_refused','writable_reader_refused','restoration_did_not_revive_owner'}},
    'local_exclusion': {'writer_excluded_while_fenced': record['writer_excluded_while_fenced']},
    'correlated_adoption': {'observed': observed, 'terminal_digest': record['terminal_digest'],
        'unknown_original_refused': record['unknown_original_refused'],
        'unqualified_release_refused': record['unqualified_release_refused' if cold else 'unqualified_cohort_release_refused']},
}
report['results'] = []
for capability in ['conditional_write','exact_recovery','target_generation','local_exclusion',
                   'correlated_adoption','cancellation_request','cancellation_acknowledgement','cancellation_terminal']:
    if capability in observations:
        evidence = dict(observations[capability], campaign=reference)
        result = {'status':'passed', 'checks':[{'name':'owned_native_' + capability, 'evidence':evidence}]}
    else:
        result = {'status':'unsupported', 'reason':'not provided by this observation contract'}
    report['results'].append({'capability':capability, 'result':result})
path = root / 'qualification-report.json'
path.write_text(json.dumps(report, separators=(',', ':')) + '\n')
pin = hashlib.sha256(path.read_bytes()).hexdigest()
(root / 'host-pin.json').write_text(json.dumps({'path':str(path),'sha256':pin,
    'scope':'owned live fixture contract only','campaign':reference}, indent=2)+'\n')
env.update(LOOKOUT_NATIVE_QUALIFICATION_FILE=str(path), LOOKOUT_NATIVE_QUALIFICATION_SHA256=pin)
if cold or env.get('LOOKOUT_NATIVE_PROFILE') == 'pg_wildcard':
    original = record['original_configuration']
    assert hashlib.sha256(Path(original['path']).read_bytes()).hexdigest() == original['sha256']
    env.update(LOOKOUT_NATIVE_ORIGINAL_FILE=original['path'], LOOKOUT_NATIVE_ORIGINAL_SHA256=original['sha256'], LOOKOUT_NATIVE_ORIGINAL_JOURNAL=record['original_journal'])
if cold:
    trust = Path(record['original_journal'])
    env.update(LOOKOUT_TEST_TRUST_DIRECTORY=str(trust),
               LOOKOUT_TEST_APPLICATION_SHA256=hashlib.sha256((trust / 'application.json').read_bytes()).hexdigest(),
               LOOKOUT_TEST_CHECKPOINT_SHA256=hashlib.sha256((trust / 'trusted-checkpoint.json').read_bytes()).hexdigest())
case = env.get('LOOKOUT_NATIVE_QUERY_CASE', 'both')
assert case in {'both', 'core', 'api', 'browser', 'browser-core', 'api-browser', 'all', 'restart'}
if case in {'both', 'api', 'api-browser', 'all'}:
    execute('native_api_query_retains_and_delivers_for_the_signed_in_analyst')
if case in {'browser', 'browser-core', 'api-browser', 'all'}:
    execute('native_browser_investigation_handoff')
if case in {'both', 'core', 'browser-core', 'all'}:
    execute('native_enrolled_query_uses_the_signed_in_analyst')
if case == 'restart':
    execute('native_process_restart_preserves_investigation')
print('Native qualification and selected query tests passed; evidence: ' + str(root), flush=True)
