import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import joined_hunts
from signed_scale_receipt import winner_reads


class SignedMeter(unittest.TestCase):
    def test_require_the_actual_snapshot_paths_inside_winner_request(self):
        post = {'winner_positions': 10, 'request': 'scope', 'started_us': 10, 'observed_us': 30}
        phase = {'http': [post], 'fresh_checkpoint': True, 'oracle_rows': 10}
        batch = {'request': 'scope', 'at_us': 25, 'read_groups': [8, 8],
                 'verified_groups': [8, 8], 'snapshot_groups': [True, True], 'physical_original_read_ms': 4.5}
        stats = winner_reads(phase, [{**batch, 'request': 'other'}, {**batch, 'at_us': 32}, batch])
        self.assertEqual((stats['selected_positions'], stats['snapshot_keys_verified'], stats['physical_original_read_ms']),
                         (10, 16, 4.5))
        with self.assertRaisesRegex(ValueError, 'incomplete physical'):
            winner_reads(phase, [{**batch, 'snapshot_groups': [False, False]}])
        with self.assertRaisesRegex(ValueError, 'corresponding scoped worker'):
            winner_reads(phase, [{**batch, 'at_us': 35}])
        self.assertEqual(winner_reads({**phase, 'fresh_checkpoint': False},
                                    [{**batch, 'snapshot_groups': [False,False]}])['snapshot_keys_verified'], 0)

    def test_wrong_winner_preserves_failure_after_release_and_purge(self):
        with tempfile.TemporaryDirectory() as work:
            run = Path(work)
            grants = run/'case-grants'
            grants.write_text("""#!/usr/bin/env python3
import json
from pathlib import Path
root = Path(__file__).parent
try:
    if 'wrong-winner' != 'expected-winner':
        raise ValueError('winner differs from exhaustive oracle')
finally:
    (root/'released').touch()
    (root/'hunt-http-receipt.json').write_text(json.dumps({'benchmark_error':True,'release_http_status':200}))
""")
            grants.chmod(0o700)
            verifier = run/'verifier'
            verifier.write_text("""#!/usr/bin/env python3
from pathlib import Path
import json
assert Path('released').exists()
print(json.dumps({'unsettled_effects':0}))
""")
            verifier.chmod(0o700)
            with patch.dict(os.environ, HUNT_SCALE_ROWS='501', HUNT_TEST_HUNTR=work, LOOKOUT_HUNT_RETENTION='0'), \
                 patch.object(joined_hunts, 'serving', return_value=contextlib.nullcontext()), \
                 patch.object(joined_hunts, 'worker_command', return_value=[verifier]) as verify:
                self.assertNotEqual(joined_hunts.signed_test(run, joined_hunts.CASE), 0)
            verify.assert_called_once_with('verify', run)
            self.assertEqual(json.loads((run/'hunt-purge-receipt.json').read_bytes())['unsettled_effects'], 0)


if __name__ == '__main__':
    unittest.main()
