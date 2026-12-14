"""Join native-loopback observations to the worker serving that signed HTTP request."""
import json


def winner_reads(phase, batches):
    windows = [r for r in phase['http'] if r['winner_positions'] > 0]
    selected = 0
    keys = 0
    snapshot_keys = 0
    duration = 0.0
    groups = []
    for request in windows:
        matching = [b for b in batches if b['request'] == request['request']
                    and request['started_us'] <= b['at_us'] <= request['observed_us']]
        if not matching:
            raise ValueError('winner request lacks a corresponding scoped worker read')
        selected += request['winner_positions']
        for batch in matching:
            reads = batch['read_groups']
            if not reads or reads != batch['verified_groups'] or len(reads) != len(batch['snapshot_groups']):
                raise ValueError('worker did not verify every physical key')
            groups.extend(reads)
            keys += sum(reads)
            snapshot_keys += sum(count for count, snapshot in zip(reads, batch['snapshot_groups'], strict=True) if snapshot)
            duration += batch['physical_original_read_ms']
    if (selected < phase['oracle_rows'] or keys < selected or duration <= 0
            or (phase['fresh_checkpoint'] and snapshot_keys < phase['oracle_rows'])):
        raise ValueError('incomplete physical winner-read measurement')
    return {'selected_positions': selected, 'physical_keys_verified': keys, 'snapshot_keys_verified': snapshot_keys,
            'physical_original_read_ms': duration, 'group_sizes': groups}


def authorities(phase, queries):
    result = {}
    for authority in ('hunt_fixture_publisher', 'team_dmz'):
        snapshots = [q for q in queries if q['user'] == authority and any(
            r['started_us'] <= int(q['started_us']) <= r['observed_us'] for r in phase['http'])]
        result[authority] = {
            'observed_queries': len(snapshots),
            **{name: sum(int(q[name]) for q in snapshots) for name in
               ('query_duration_ms', 'read_rows', 'read_bytes', 'result_bytes')}}
    return result


def correlate(run):
    path = run/'hunt-http-receipt.json'
    receipt = json.loads(path.read_bytes())
    report = receipt.get('ranked') or receipt.get('measurement_refusal')
    if not report:
        return
    with (run/'joined-worker.log').open() as log:
        batches = [json.loads(line.removeprefix('fixture-batch ')) for line in log if line.startswith('fixture-batch ')]
    queries = json.loads((run/'hunt-purge-receipt.json').read_bytes())['authority_queries']
    submission = json.loads((run/'submission.json').read_bytes())
    ready = submission['ready_at_us']
    submitted = ready - 1000 * submission['submission_to_ready_ms']
    arms = report['arms'].values() if 'arms' in report else [report]
    for arm in arms:
        if 'first_encoded_original' in arm:
            original = arm['first_encoded_original']
            original['from_submission_ms'] = (original['verified_us'] - submitted) / 1000
            original['from_arm_start_ms'] = (original['verified_us'] - arm['arm_started_us']) / 1000
        for name in ('cold_first', 'warm_first', 'warm_next'):
            if name in arm:
                phase = arm[name]
                phase['ready_to_verified_ms'] = (phase['finished_us'] - ready) / 1000
                phase['authority_checkpoint_queries'] = authorities(phase,queries)
                phase['winner_source_reads'] = winner_reads(phase, batches)
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(receipt, allow_nan=False))
    temporary.replace(path)
