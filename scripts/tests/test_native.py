"""Use the build scripts matching the pinned GNAP registry package."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NativeSetup(unittest.TestCase):
    def test_setup_delegates_only_to_the_locked_clean_checkout(self):
        with tempfile.TemporaryDirectory(prefix='native-setup.', dir='/tmp/lookout') as directory:
            run = Path(directory)
            upstream = run / 'gnap'
            scripts = upstream / 'scripts'
            scripts.mkdir(parents=True)
            (scripts / 'setup-dev').write_text('#!/bin/sh\necho setup-selected\n')
            (scripts / 'with-native-openssl').write_text('#!/bin/sh\nexec "$@"\n')
            for script in scripts.iterdir():
                script.chmod(0o700)
            subprocess.run(['git', 'init', '-q'], cwd=upstream, check=True)
            subprocess.run(['git', 'add', 'scripts'], cwd=upstream, check=True)
            subprocess.run(['git', '-c', 'user.name=Lookout', '-c', 'user.email=test@example.test',
                            'commit', '-qm', 'Fixture', '--no-gpg-sign'], cwd=upstream, check=True)
            revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=upstream, text=True).strip()
            version = f'0.1.1+lo.g{revision[:12]}'
            checksum = 'a' * 64
            (run / 'Cargo.toml').write_text(
                f'[workspace.metadata.native.gnap]\nrevision = "{revision}"\n'
                f'version = "{version}"\nsha256 = "{checksum}"\n'
            )
            shutil.copy(ROOT / 'rust-toolchain.toml', run)
            lock = run / 'Cargo.lock'
            entry = (
                f'[[package]]\nname="lo-gnap-host"\nversion="{version}"\n'
                f'checksum="{checksum}"\n'
                'source="sparse+https://git.logusoperandi.org/api/packages/ops/cargo/"\n'
            )
            lock.write_text(entry)
            (run / 'scripts').mkdir()
            wrapper = shutil.copy(ROOT / 'scripts/native.py', run / 'scripts')
            environment = dict(os.environ, CARGO_TARGET_DIR=str(run / 'target'), PYTHONDONTWRITEBYTECODE='1')

            def invoke(*args):
                return subprocess.run(['python3', wrapper, *args], env=environment,
                                      capture_output=True, text=True)

            self.assertEqual(invoke('setup').stdout.strip(), 'setup-selected')
            toolchain = (run / 'rust-toolchain.toml').read_text()
            channel = tomllib.loads(toolchain)['toolchain']['channel']
            self.assertTrue(invoke('rustc', '--version').stdout.startswith(f'rustc {channel} '))
            for mismatch in (entry.replace('ops/cargo/', 'other/cargo/'),
                             entry.replace(checksum, 'b' * 64),
                             entry.replace(revision[:12], '000000000000'),
                             entry.replace('0.1.1+', '0.1.2+'), entry + entry):
                lock.write_text(mismatch)
                self.assertIn('locked lo-gnap-host', invoke('setup').stderr)
            lock.write_text(entry)
            self.assertNotEqual(invoke('setup', 'extra').returncode, 0)
            (scripts / 'setup-dev').write_text('#!/bin/sh\nexit 0\n')
            self.assertIn('Unexpected gnap checkout', invoke('setup').stderr)
            lock.write_text('package = []\n')
            self.assertIn('locked lo-gnap-host', invoke('setup').stderr)


if __name__ == '__main__':
    unittest.main()
