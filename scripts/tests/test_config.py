"""Exercise real Nickel deployment contracts and the bounded private exporter."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
NICKEL = os.environ.get('NICKEL', shutil.which('nickel'))


@unittest.skipUnless(NICKEL, 'Set NICKEL to the actual Nickel executable')
class ConfigExport(unittest.TestCase):
    def setUp(self):
        parent = Path(os.environ['LOOKOUT_RUN'])
        self.assertEqual(parent.resolve(), parent)
        self.assertEqual(parent.stat().st_uid, os.getuid())
        self.temporary = tempfile.TemporaryDirectory(prefix='config-test.', dir=parent)
        self.addCleanup(self.temporary.cleanup)
        self.run = Path(self.temporary.name)
        self.source = self.run / 'deployment.ncl'
        self.output = self.run / 'deployment.json'
        self.values = dict(origin='https://localhost:4349', listen='127.0.0.1:4349',
                           issuer='http://127.0.0.1:4350/realms/lookout', client_id='lookout',
                           state=str(self.run / 'state'), site=str(self.run / 'site'),
                           certificate=str(self.run / 'cert'), private_key=str(self.run / 'key'),
                           database_file=str(self.run / 'database'), resource='lookout:local',
                           policy=str(self.run / 'policy'))

    def write_source(self, values=None):
        values = self.values if values is None else values
        self.source.write_text('{\n' + ''.join(f'{key} = {json.dumps(value)},\n' for key, value in values.items()) + '}')
        self.source.chmod(0o600)

    def export(self, *options):
        return subprocess.run(['python3', str(ROOT / 'scripts/config.py'), str(self.source),
                               str(self.output), '--nickel', NICKEL, *options],
                              capture_output=True, text=True, timeout=15)

    def test_real_contract_exports_private_reference_without_reading_secret(self):
        self.write_source()
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.output.read_text()), self.values)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertNotIn('database', json.loads(self.output.read_text()))

    def test_capacity_is_an_optional_absolute_private_reference(self):
        path = str(self.run / 'capacity.json')
        self.write_source(self.values | {'capacity_file': path})
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.output.read_text())['capacity_file'], path)

    def test_relative_capacity_file_is_rejected(self):
        self.write_source(self.values | {'capacity_file': 'capacity.json'})
        self.assertNotEqual(self.export().returncode, 0)
        self.assertFalse(self.output.exists())

    def test_generation_reference_remains_private_and_optional(self):
        self.write_source(self.values | {'generation_file': str(self.run / 'generation.json'), 'source_file': str(self.run / 'source.json'), 'security_events_file': str(self.run / 'events.json')})
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.output.read_text())['generation_file'], str(self.run / 'generation.json'))
        self.assertEqual(json.loads(self.output.read_text())['source_file'], str(self.run / 'source.json'))
        self.assertEqual(json.loads(self.output.read_text())['security_events_file'], str(self.run / 'events.json'))

    def test_network_access_is_explicit_and_issuer_ca_stays_a_reference(self):
        private = self.values | dict(access='private_network', origin='https://lookout.team.example:4349',
                                     listen='10.40.1.5:4349', issuer='https://identity.team.example/realm',
                                     issuer_ca_file=str(self.run / 'issuer.pem'))
        self.write_source(private | {'access': 'public'})
        self.assertNotEqual(self.export().returncode, 0)
        self.assertFalse(self.output.exists())
        self.write_source(private)
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.output.read_text()), private)

    def test_existing_material_and_source_are_never_overwritten(self):
        self.write_source()
        original = self.source.read_bytes()
        self.output.write_bytes(b'original private material')
        self.output.chmod(0o600)
        self.assertNotEqual(self.export().returncode, 0)
        self.assertEqual(self.output.read_bytes(), b'original private material')
        self.output = self.source
        self.assertNotEqual(self.export().returncode, 0)
        self.assertEqual(self.source.read_bytes(), original)

    def test_unknown_wrong_type_and_ambiguous_secret_are_rejected_without_diagnostics(self):
        for changes in ({'disable_auth': True}, {'listen': 42}, {'database': 'secret-marker'},
                        {'database_file': ''}, {'resource': ''}, {'security_events_file': 'relative.json'}):
            with self.subTest(changes=changes):
                self.write_source(self.values | changes)
                result = self.export()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists())
                self.assertNotIn('secret-marker', result.stdout + result.stderr)
        self.write_source({k: v for k, v in self.values.items() if k != 'database_file'})
        self.assertNotEqual(self.export().returncode, 0)
        self.assertFalse(self.output.exists())

    def test_symlink_and_public_output_parent_are_rejected(self):
        self.write_source()
        link = self.run / 'linked'
        link.symlink_to(self.run, target_is_directory=True)
        self.output = link / 'deployment.json'
        self.assertNotEqual(self.export().returncode, 0)
        self.assertFalse(self.output.exists())
        public = self.run / 'public'
        public.mkdir(mode=0o755)
        public.chmod(0o755)  # Keep the fixture public under a private operator umask.
        self.output = public / 'deployment.json'
        self.assertNotEqual(self.export().returncode, 0)
        self.assertFalse(self.output.exists())

    def test_oversized_output_and_timeout_do_not_publish_or_leak_input(self):
        self.write_source(self.values | {'client_id': 'x' * 200000})
        # A small input may evaluate into an oversized JSON document.
        self.source.write_text(self.source.read_text().replace('"' + 'x' * 200000 + '"',
            'std.string.join "" (std.array.generate (fun _ => "x") 300000)'))
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())
        self.write_source()
        executable = self.run / 'slow-nickel'
        executable.write_text('#!/usr/bin/env python3\nimport time\ntime.sleep(10)\n')
        executable.chmod(0o700)
        result = self.export('--nickel', str(executable), '--timeout', '0.05')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_private_source_is_required_and_inline_database_remains_supported(self):
        inline = {k: v for k, v in self.values.items() if k != 'database_file'}
        inline['database'] = 'postgresql://app@127.0.0.1/lookout'
        self.write_source(inline)
        self.source.chmod(0o644)
        self.assertNotEqual(self.export().returncode, 0)
        self.assertFalse(self.output.exists())
        self.source.chmod(0o600)
        self.assertEqual(self.export().returncode, 0)
        self.assertEqual(json.loads(self.output.read_text()), inline)

    def test_untrusted_executable_output_is_bounded_and_validated(self):
        self.write_source()
        executable = self.run / 'bad-nickel'
        for program in ("import os\nos.write(1, b'x' * 300000)",
                        "print('[]')", "print('{broken')"):
            with self.subTest(program=program):
                executable.write_text('#!/usr/bin/env python3\n' + program + '\n')
                executable.chmod(0o700)
                result = self.export('--nickel', str(executable))
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists())

    def test_contract_itself_rejects_unknown_fields(self):
        self.write_source(self.values | {'disable_auth': True})
        result = subprocess.run([NICKEL, 'export', '--format', 'json', '--apply-contract',
                                 str(ROOT / 'config/deployment-contract.ncl'), str(self.source)],
                                capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
