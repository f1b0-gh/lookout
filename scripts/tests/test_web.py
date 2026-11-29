"""Exercise staging against a disposable source tree, without installing packages."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class WebStaging(unittest.TestCase):
    def test_deleted_sources_do_not_survive_a_second_staging(self):
        parent = Path('/tmp/lookout')
        self.assertFalse(parent.is_symlink())
        self.assertEqual(parent.stat().st_uid, os.getuid())
        with tempfile.TemporaryDirectory(prefix='web-staging-test.', dir=parent) as directory:
            run = Path(directory)
            repository = run / 'repository'
            scripts = repository / 'scripts'
            scripts.mkdir(parents=True)
            shutil.copyfile(Path(__file__).parents[1] / 'web.py', scripts / 'web.py')
            source = repository / 'web' / 'src' / 'pages'
            source.mkdir(parents=True)
            (source / 'index.astro').write_text('Index')
            retired = source / 'retired.astro'
            retired.write_text('Retired page')
            command = ['python3', str(scripts / 'web.py'), '--version']
            environment = dict(os.environ, LOOKOUT_RUN=str(run))
            subprocess.run(command, check=True, env=environment, capture_output=True)
            self.assertTrue((run / 'web/src/pages/retired.astro').exists())
            dependency = run / 'web/node_modules/keep.txt'
            dependency.parent.mkdir()
            dependency.write_text('Installed dependency')
            retired.unlink()
            subprocess.run(command, check=True, env=environment, capture_output=True)
            self.assertFalse((run / 'web/src/pages/retired.astro').exists())
            self.assertEqual(dependency.read_text(), 'Installed dependency')
            self.assertEqual((run / 'web/src/pages/index.astro').read_text(), 'Index')


if __name__ == '__main__':
    unittest.main()
