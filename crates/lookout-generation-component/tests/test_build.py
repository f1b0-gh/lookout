"""Filesystem regression tests for the maintained artifact builder."""
import importlib.util
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest

spec = importlib.util.spec_from_file_location('generation_build', Path(__file__).parents[1] / 'build.py')
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


class OwnedBuildPaths(unittest.TestCase):
    def test_rejects_outside_run(self):
        for path in ['/tmp', '/tmp/lookout', '/home/forbidden']:
            with self.assertRaises(ValueError):
                build.owned_directory(path)

    def test_owned_creation_and_symlink_ancestor_refusal(self):
        with tempfile.TemporaryDirectory(prefix='generation-builder-', dir='/tmp/lookout') as name:
            root = Path(name)
            created = build.owned_directory(root / 'new' / 'target')
            self.assertEqual(created.stat().st_uid, os.getuid())
            link = root / 'linked'
            link.symlink_to(root / 'new', target_is_directory=True)
            with self.assertRaises(ValueError):
                build.owned_directory(link / 'other')
            dangling = root / 'dangling'
            dangling.symlink_to(root / 'missing', target_is_directory=True)
            with self.assertRaises(ValueError):
                build.owned_directory(dangling / 'target')

    def test_prebuilt_binaries_must_be_owned_regular_unlinked_paths(self):
        with tempfile.TemporaryDirectory(prefix='generation-builder-', dir='/tmp/lookout') as name:
            root = Path(name)
            binary = root / 'worker'
            binary.write_bytes(b'owned test binary')
            self.assertEqual(build.owned_file(binary), binary)
            with self.assertRaises(ValueError):
                build.owned_file(root)
            link = root / 'worker-link'
            link.symlink_to(binary)
            with self.assertRaises(ValueError):
                build.owned_file(link)
            with self.assertRaises(ValueError):
                build.owned_file(Path('relative-worker'))

    def test_prebuilt_options_must_be_paired_before_creating_outputs(self):
        with tempfile.TemporaryDirectory(prefix='generation-builder-', dir='/tmp/lookout') as name:
            output = Path(name) / 'not-created'
            command = [sys.executable, str(Path(__file__).parents[1] / 'build.py'), str(output)]
            for flag in ['--worker', '--binding-checker']:
                result = subprocess.run(command + [flag, str(Path(name) / 'missing')], capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
