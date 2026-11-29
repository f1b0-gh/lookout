"""The explicit native setup command must run before native-package guards."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]

class NativeSetup(unittest.TestCase):
    def test_setup_delegates_to_exact_dependency_without_running_ordinary_guard(self):
        with tempfile.TemporaryDirectory(prefix='native-setup.', dir='/tmp/lookout') as directory:
            run = Path(directory)
            upstream = run / 'gnap'
            scripts = upstream / 'scripts'
            scripts.mkdir(parents=True)
            binary = run / 'bin'
            binary.mkdir()
            manifest = upstream / 'crates' / 'host' / 'lo-gnap-host' / 'Cargo.toml'
            metadata = {'packages': [{'name': 'lo-gnap-host', 'manifest_path': str(manifest)}]}
            cargo = binary / 'cargo'
            cargo.write_text('#!/usr/bin/env python3\nprint(' + repr(json.dumps(metadata)) + ')\n')
            cargo.chmod(0o700)
            for name, result in [('setup-dev', 'setup-selected'), ('with-native-openssl', 'guard-selected')]:
                path = scripts / name
                path.write_text('#!/bin/sh\nprintf "%s\\n" ' + result + '\n')
                path.chmod(0o700)
            environment = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ['PATH'],
                               CARGO_TARGET_DIR=str(run / 'target'), PYTHONDONTWRITEBYTECODE='1')
            setup = subprocess.run(['python3', str(ROOT / 'scripts/native.py'), 'setup'],
                                   env=environment, capture_output=True, text=True)
            self.assertEqual(setup.returncode, 0)
            self.assertEqual(setup.stdout.strip(), 'setup-selected')
            ordinary = subprocess.run(['python3', str(ROOT / 'scripts/native.py'), 'cargo', 'build'],
                                      env=environment, capture_output=True, text=True)
            self.assertEqual(ordinary.returncode, 0)
            self.assertEqual(ordinary.stdout.strip(), 'guard-selected')
            invalid = subprocess.run(['python3', str(ROOT / 'scripts/native.py'), 'setup', 'extra'],
                                     env=environment, capture_output=True, text=True)
            self.assertNotEqual(invalid.returncode, 0)

if __name__ == '__main__':
    unittest.main()
