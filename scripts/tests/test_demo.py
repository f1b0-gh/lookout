"""Boundary tests for the disposable operator demo launcher."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import shutil
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def demo_settings():
    return {'app_port': 4449, 'oidc_port': 4450, 'database_port': 4451,
            'accounts': [{'name': 'alice', 'display_name': 'Alice', 'member': True},
                         {'name': 'bob', 'display_name': 'Bob', 'member': True},
                         {'name': 'outsider', 'display_name': 'Unassigned analyst', 'member': False}]}


class DemoTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('lookout_demo', ROOT / 'scripts/demo.py')
        self.assertTrue(spec and spec.loader and (ROOT / 'scripts/demo.py').exists(),
                        'maintained demo launcher must exist')
        self.demo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.demo)
        base = Path(os.environ['LOOKOUT_RUN'])
        self.temp = tempfile.TemporaryDirectory(prefix='demo-test-', dir=base)
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)

    def test_rejects_reused_ports_and_unknown_settings(self):
        value = demo_settings()
        value['oidc_port'] = value['app_port']
        with self.assertRaises(self.demo.Refused):
            self.demo.validate_settings(value)
        value = demo_settings()
        value['password'] = 'must-not-be-a-setting'
        with self.assertRaises(self.demo.Refused):
            self.demo.validate_settings(value)

    def test_rejects_duplicate_accounts_and_missing_members(self):
        value = demo_settings()
        value['accounts'][1]['name'] = value['accounts'][0]['name']
        with self.assertRaises(self.demo.Refused):
            self.demo.validate_settings(value)
        value = demo_settings()
        for account in value['accounts']:
            account['member'] = False
        with self.assertRaises(self.demo.Refused):
            self.demo.validate_settings(value)

    def test_rejects_public_and_symlink_private_inputs(self):
        path = self.path / 'input'
        path.write_text('{}')
        path.chmod(0o644)
        with self.assertRaises(self.demo.Refused):
            self.demo.private(path)
        path.chmod(0o600)
        self.demo.private(path)
        link = self.path / 'link'
        link.symlink_to(path)
        with self.assertRaises(self.demo.Refused):
            self.demo.private(link)

    def test_foreign_container_is_refused_even_with_expected_name(self):
        manifest = {'run': str(self.path), 'token': 'abc', 'containers': {
            'database': {'name': 'owned-name', 'id': 'correct-id'}}}
        metadata = {'Id': 'correct-id', 'Name': '/owned-name',
                    'Config': {'Labels': {'org.lookout.demo.run': str(self.path),
                                          'org.lookout.demo.token': 'foreign'}},
                    'State': {'Running': False}}
        with self.assertRaises(self.demo.Refused):
            self.demo.validate_container(manifest, 'database', metadata)
        metadata['Config']['Labels']['org.lookout.demo.token'] = 'abc'
        self.demo.validate_container(manifest, 'database', metadata)
        metadata['Id'] = 'replacement-id'
        with self.assertRaises(self.demo.Refused):
            self.demo.validate_container(manifest, 'database', metadata)

    def test_debug_realm_binds_password_login_to_each_user(self):
        accounts = [dict(account, id=f'user-{i}', password=f'private-{i}')
                    for i, account in enumerate(demo_settings()['accounts'])]
        realm = self.demo.debug_realm('https://localhost:4449', accounts)
        flow, = realm['authenticationFlows']
        self.assertEqual(flow['alias'], realm['browserFlow'])
        step, = flow['authenticationExecutions']
        self.assertEqual((step['authenticator'], step['requirement']),
                         ('auth-username-password-form', 'REQUIRED'))
        for user, account in zip(realm['users'], accounts, strict=True):
            self.assertEqual((user['id'], user['username']), (account['id'], account['name']))
            self.assertEqual(user['requiredActions'], [])
            self.assertEqual(user['credentials'], [
                {'type': 'password', 'value': account['password'], 'temporary': False}])
        client, = realm['clients']
        self.assertFalse(client['directAccessGrantsEnabled'])
        self.assertEqual(client['attributes']['pkce.code.challenge.method'], 'S256')

    def test_policy_excludes_unassigned_identity(self):
        users = [{'id': 'alice-id', 'member': True}, {'id': 'outsider-id', 'member': False}]
        policy = self.demo.resource_policy('http://localhost:1/realms/lookout', users, 100)
        self.assertIn('alice-id', policy['source'])
        self.assertNotIn('outsider-id', policy['source'])
        self.assertIn('case.status', policy['actions'])
        self.assertEqual(14, len(policy['actions']))
        self.assertIn('query.read', policy['actions'])
        self.assertIn('hunt.release', policy['actions'])
        self.assertEqual(14, len(policy['catalogue']))

    def test_imported_identity_mismatch_refuses_membership_seed(self):
        expected = {'name': 'alice', 'id': 'original-id'}
        with self.assertRaises(self.demo.Refused):
            self.demo.verify_user(expected, [{'username': 'alice', 'id': 'replacement-id',
                                             'enabled': True}])
        self.demo.verify_user(expected, [{'username': 'alice', 'id': 'original-id',
                                         'enabled': True}])

    def test_status_upgrade_honors_existing_approvals_and_server_ownership(self):
        run = self.path
        server = run / 'lookout-server'
        server.write_bytes(b'local test binary identity')
        server.chmod(0o700)
        settings = demo_settings()
        accounts = [dict(user, id=user['name'] + '-id') for user in settings['accounts']]
        issuer = 'http://localhost:4450/realms/lookout'
        origin = 'https://localhost:4449'
        policy = run / 'policy.json'
        self.demo.write_new(run / 'operator.lock', b'')
        self.demo.write_new(run / 'demo.json', dict(
            version=1, run=str(run), state='ready', issuer=issuer, origin=origin, token='a' * 32,
            containers={'database': {}, 'identity': {}}, settings=settings))
        self.demo.write_new(run / 'config.json', dict(
            policy=str(policy), issuer=issuer, origin=origin, resource='lookout:demo'))
        self.demo.write_new(run / 'credentials.json', accounts)
        actions = [a for a in self.demo.ACTIONS if a != 'case.status']
        original = self.demo.resource_policy(issuer, accounts, int(time.time()), actions)
        self.demo.write_new(policy, original)
        for change in ({'source': 'forbid(principal, action, resource);'}, {'expires_at': 1}):
            self.demo.save(policy, original | change)
            with self.assertRaises(self.demo.Refused):
                self.demo.upgrade_status(run, server)
            self.assertEqual(self.demo.read(policy), original | change)
        self.demo.save(policy, original)
        self.demo.upgrade_status(run, server)
        self.demo.upgrade_status(run, server)
        updated = self.demo.read(policy)
        self.assertEqual(updated['generation'], 2)
        self.assertEqual(updated['expires_at'], original['expires_at'])
        self.assertEqual(updated['source'], original['source'])
        self.assertIn('case.status', updated['actions'])
        self.assertEqual(self.demo.manifest_at(run)['server_sha256'], self.demo.pin_file(server))

    def test_provision_users_restores_database_and_pins_server_only_on_success(self):
        run = self.path
        server = run / 'host'
        server.write_bytes(b'local test binary identity')
        server.chmod(0o700)
        self.demo.write_new(run / 'operator.lock', b'')
        manifest = dict(version=1, run=str(run), state='ready', issuer='issuer', origin='origin',
                        token='b' * 32, server='old', containers={'database': {'id': 'db'}, 'identity': {}})
        self.demo.write_new(run / 'demo.json', manifest)
        self.demo.write_new(run / 'config.json', dict(
            state=str(run / 'state'), database_file=str(run / 'database.txt'),
            origin='origin', issuer='issuer', resource='lookout:demo'))
        database = {'Id': 'db', 'State': {'Running': False}}
        with (mock.patch.object(self.demo, 'container', return_value=database),
              mock.patch.object(self.demo, 'docker') as docker,
              mock.patch.object(self.demo, 'native_once') as native):
            native.side_effect = self.demo.Refused('missing signing state')
            with self.assertRaises(self.demo.Refused):
                self.demo.provision_users(run, server)
            self.assertEqual(self.demo.manifest_at(run), manifest)
            docker.assert_called_with('stop', 'db')
            native.side_effect = None
            database['State']['Running'] = True
            docker.reset_mock()
            self.demo.provision_users(run, server)
            self.assertEqual(native.call_args.args[2], 'provision-users')
            self.assertEqual(docker.call_count, 1)
            self.assertEqual(docker.call_args.args[0], 'exec')
            self.assertEqual(self.demo.manifest_at(run)['server_sha256'], self.demo.pin_file(server))

    def test_actual_nickel_contract_rejects_unknown_and_noninteger_ports(self):
        nickel = os.environ.get('NICKEL', shutil.which('nickel'))
        if not nickel:
            self.skipTest('Set NICKEL to qualify the actual demo contract')
        source = self.path / 'settings.ncl'
        original = (ROOT / 'config/demo.example.ncl').read_text()
        source.write_text(original)
        source.chmod(0o600)
        self.assertEqual(self.demo.settings(source, nickel), demo_settings())
        for changed in (original.replace('app_port = 4449', 'app_port = 4449.5'),
                        original.replace('app_port = 4449,', 'app_port = 4449, extra = true,')):
            source.write_text(changed)
            with self.assertRaises(self.demo.Refused):
                self.demo.settings(source, nickel)

    def test_destroy_requires_exact_confirmation_before_container_access(self):
        with self.assertRaisesRegex(self.demo.Refused, 'exact canonical run path'):
            self.demo.stop(self.path, destroy=True, confirmation='/tmp/lookout/another-run')

    def test_server_process_record_refuses_foreign_command(self):
        record = {'pid': os.getpid(), 'start': self.demo.process_identity(os.getpid())}
        self.demo.write_new(self.path / 'server-process.json', record)
        with self.assertRaisesRegex(self.demo.Refused, 'foreign server process'):
            self.demo.running_server(self.path, {'server': '/not/this/process'})
        record['start'] = 'old-process-start'
        record['pid'] = os.getpgrp()
        self.demo.save(self.path / 'server-process.json', record)
        with self.assertRaisesRegex(self.demo.Refused, 'process group remains'):
            self.demo.running_server(self.path, {'server': '/not/this/process'})
        record['pid'] = 2147483647
        self.demo.save(self.path / 'server-process.json', record)
        self.assertIsNone(self.demo.running_server(self.path, {'server': '/not/this/process'}))

    def test_write_new_never_overwrites(self):
        path = self.path / 'record.json'
        self.demo.write_new(path, {'original': True})
        with self.assertRaises(FileExistsError):
            self.demo.write_new(path, {'replacement': True})
        self.assertEqual({'original': True}, json.loads(path.read_text()))
        self.assertEqual(0o600, path.stat().st_mode & 0o777)


if __name__ == '__main__':
    unittest.main()
