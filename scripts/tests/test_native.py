"""Use the build scripts matching the pinned GNAP registry package."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NativeSetup(unittest.TestCase):
    def test_setup_delegates_only_to_the_locked_clean_checkout(self):
        with tempfile.TemporaryDirectory(prefix='native-setup.', dir='/tmp/lookout') as directory:
            run = Path(directory)
            upstream = run / 'gnap'
            scripts = upstream / 'scripts'
            scripts.mkdir(parents=True)
            for name, result in [('setup-dev', 'setup-selected'), ('with-native-openssl', 'guard-selected')]:
                path = scripts / name
                path.write_text('#!/bin/sh\nprintf "%s\\n" ' + result + '\n')
                path.chmod(0o700)
            subprocess.run(['git', 'init', '-q'], cwd=upstream, check=True)
            subprocess.run(['git', 'add', 'scripts'], cwd=upstream, check=True)
            subprocess.run(['git', '-c', 'user.name=Lookout', '-c', 'user.email=test@example.test',
                            'commit', '-qm', 'Fixture', '--no-gpg-sign'], cwd=upstream, check=True)
            revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=upstream, text=True).strip()
            (run / 'Cargo.toml').write_text(f'[workspace.metadata.native]\ngnap = "{revision}"\n')
            lock = run / 'Cargo.lock'
            lock.write_text(f'[[package]]\nname="lo-gnap-host"\nversion="0.1.0+lo.g{revision[:12]}"\n')
            (run / 'scripts').mkdir()
            wrapper = shutil.copy(ROOT / 'scripts/native.py', run / 'scripts')
            environment = dict(os.environ, CARGO_TARGET_DIR=str(run / 'target'), PYTHONDONTWRITEBYTECODE='1')

            def invoke(*args):
                return subprocess.run(['python3', wrapper, *args], env=environment,
                                      capture_output=True, text=True)

            self.assertEqual(invoke('setup').stdout.strip(), 'setup-selected')
            self.assertEqual(invoke('cargo', 'build').stdout.strip(), 'guard-selected')
            self.assertNotEqual(invoke('setup', 'extra').returncode, 0)
            (scripts / 'setup-dev').write_text('#!/bin/sh\nexit 0\n')
            self.assertIn('Unexpected gnap checkout', invoke('setup').stderr)
            lock.write_text('package = []\n')
            self.assertIn('locked lo-gnap-host', invoke('setup').stderr)


if __name__ == '__main__':
    unittest.main()
