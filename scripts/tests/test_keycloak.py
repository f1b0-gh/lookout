"""Strict hardware-key deployment contracts; network qualification is separate."""
import copy
import importlib.util
import os
import tempfile
import time
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('keycloak', Path(__file__).parents[1] / 'keycloak.py')
kc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kc)


class Passwordless(unittest.TestCase):
    def test_only_key_flow_has_no_password_cookie_or_recovery_alternative(self):
        profile = kc.profile('https://identity.example/realms/lookout')
        self.assertEqual(profile['webAuthnPolicyPasswordlessUserVerificationRequirement'], 'required')
        self.assertEqual(profile['webAuthnPolicyPasswordlessResidentKey'], 'required')
        self.assertEqual(profile['webAuthnPolicyPasswordlessAuthenticatorAttachment'], 'cross-platform')
        flows = kc.flows()
        self.assertEqual(flows[0]['authenticationExecutions'], [{
            'authenticator': 'webauthn-authenticator-passwordless',
            'requirement': 'REQUIRED', 'priority': 10, 'authenticatorFlow': False,
        }])
        self.assertFalse(profile['registrationAllowed'])
        self.assertFalse(profile['resetPasswordAllowed'])

    def test_issuer_must_be_exact_domain_origin_with_no_implicit_migration(self):
        for issuer in ['http://identity.example/realms/lookout',
                       'https://127.0.0.1/realms/lookout',
                       'https://user:secret@identity.example/realms/lookout',
                       'https://identity.example/realms/lookout?x=1',
                       'https://identity.example/realms/lookout/',
                       'https://identity.example/realms/../lookout',
                       'https://a..example/realms/lookout',
                       'https://identity.example:bad/realms/lookout',
                       'https://identity.example/realms/master']:
            with self.subTest(issuer=issuer), self.assertRaises(kc.Refused):
                kc.profile(issuer)
        self.assertEqual(kc.profile('http://localhost:4350/realms/lookout')[
            'webAuthnPolicyPasswordlessRpId'], 'localhost')

    def test_flow_drift_is_refused_instead_of_silently_replaced(self):
        kc.check_execution([{'providerId':'webauthn-authenticator-passwordless',
                            'requirement':'REQUIRED', 'authenticationFlow':False}],
                           'webauthn-authenticator-passwordless')
        for rows in [[], [{'providerId':'auth-cookie', 'requirement':'ALTERNATIVE'}],
                     [{'providerId':'webauthn-authenticator-passwordless',
                       'requirement':'ALTERNATIVE'}]]:
            with self.assertRaises(kc.Refused):
                kc.check_execution(rows, 'webauthn-authenticator-passwordless')

    def test_no_key_and_second_factor_only_cannot_bind(self):
        self.assertEqual(kc.key_count([{'type':'webauthn-passwordless'}]), 1)
        self.assertEqual(kc.key_count([{'type':'webauthn'}, {'type':'password'}]), 0)
        with self.assertRaises(kc.Refused):
            kc.check_readiness([{'enabled':True, 'key_count':0}])
        kc.check_readiness([{'enabled':True, 'key_count':2}])



    def test_private_files_refuse_public_permissions_and_symlinks(self):
        with tempfile.TemporaryDirectory(dir=os.environ['LOOKOUT_RUN']) as directory:
            path = Path(directory) / 'token'
            path.write_text('test-token')
            path.chmod(0o644)
            with self.assertRaises(kc.Refused):
                kc.private_read(path)
            path.chmod(0o600)
            self.assertEqual(kc.private_read(path), b'test-token')
            alias = Path(directory) / 'alias'
            alias.symlink_to(path)
            with self.assertRaises(kc.Refused):
                kc.private_read(alias)
            receipt = Path(directory) / 'receipt'
            kc.write_receipt(receipt, {'operation': 'test'})
            with self.assertRaises(FileExistsError):
                kc.write_receipt(receipt, {})

    def test_redirects_never_forward_admin_authority(self):
        with self.assertRaises(kc.Refused):
            kc.NoRedirect().redirect_request(None, None, 307, '', {}, 'https://elsewhere.example/')


class Binding(unittest.TestCase):
    def setUp(self):
        self.issuer = 'https://identity.example/realms/lookout'
        self.policy = kc.profile(self.issuer)
        self.users = [{'id': 'analyst', 'enabled': True, 'key_count': 1, 'credential_ids': ['key-1']}]
        self.record = {'issuer': self.issuer, 'rp_id': 'identity.example',
                       'policy_sha256': kc.policy_digest(self.policy), 'verified_at': int(time.time()),
                       'users': [{'id': 'analyst', 'credential_ids': ['key-1']}]}
        self.admin = kc.Admin(self.issuer, 'private-test-authority')
        self.calls = []
        self.realm = self.policy | {'enabled': False, 'browserFlow': 'browser'}
        self.clients = []
        self.providers = []
        self.fail_logout = False

    def api(self, method, suffix='', body=None):
        self.calls.append((method, suffix, body))
        if method == 'GET':
            return {'': self.realm, '/identity-provider/instances': self.providers,
                    '/clients?max=10001': self.clients}[suffix]
        if method == 'PUT':
            self.realm.update(body)
        if suffix == '/logout-all' and self.fail_logout:
            raise kc.Refused('simulated native failure')

    def bind(self):
        with patch.object(self.admin, 'preflight', return_value=self.realm.copy()), \
             patch.object(self.admin, 'inspect_flows', return_value={kc.BROWSER: {}, kc.DENY: {}}), \
             patch.object(self.admin, 'users', return_value=self.users), \
             patch.object(self.admin, 'realm_request', side_effect=self.api), \
             patch.object(kc, 'write_receipt'):
            self.admin.bind(self.policy, Path('/unused-receipt'), self.record)

    def test_binding_never_enables_realm_even_if_logout_fails(self):
        self.bind()
        self.assertFalse(self.realm['enabled'])
        self.assertEqual(self.realm['browserFlow'], kc.BROWSER)
        self.assertEqual(self.realm['directGrantFlow'], kc.DENY)
        self.assertEqual(self.realm['resetCredentialsFlow'], kc.DENY)
        self.assertEqual([c[:2] for c in self.calls][-3:], [('PUT', ''), ('POST', '/logout-all'), ('GET', '')])
        self.fail_logout = True
        with self.assertRaises(kc.Refused):
            self.bind()
        self.assertFalse(self.realm['enabled'])
        self.assertEqual(self.realm['browserFlow'], kc.BROWSER)

    def test_enabled_realm_client_override_provider_and_policy_drift_refuse_before_mutations(self):
        cases = [('enabled', True), ('webAuthnPolicyPasswordlessUserVerificationRequirement', 'preferred')]
        for key, value in cases:
            previous = self.realm.get(key)
            self.realm[key] = value
            with self.assertRaises(kc.Refused):
                self.bind()
            self.realm[key] = previous
        self.clients = [{'enabled': True, 'authenticationFlowBindingOverrides': {'browser': 'password-flow'}}]
        with self.assertRaises(kc.Refused):
            self.bind()
        self.clients = []
        self.providers = [{'enabled': True}]
        with self.assertRaises(kc.Refused):
            self.bind()
        self.assertFalse(any(c[0] != 'GET' for c in self.calls))

    def test_enrollment_inventory_policy_origin_and_freshness_are_bound(self):
        kc.check_enrollment(self.record, self.issuer, self.policy, self.users)
        for key, value in [('issuer', 'https://other.example/realms/lookout'),
                           ('rp_id', 'other.example'), ('policy_sha256', 'wrong'),
                           ('verified_at', 0), ('verified_at', int(time.time()) + 300),
                           ('users', []), ('users', self.record['users'] * 2)]:
            changed = self.record | {key: value}
            with self.assertRaises(kc.Refused):
                kc.check_enrollment(changed, self.issuer, self.policy, self.users)
        changed = copy.deepcopy(self.users)
        changed[0]['credential_ids'].append('untested-key')
        with self.assertRaises(kc.Refused):
            kc.check_enrollment(self.record, self.issuer, self.policy, changed)
        with self.assertRaises(kc.Refused):
            kc.check_enrollment(self.record, self.issuer, self.policy, self.users + [
                {'id': 'new-analyst', 'enabled': True, 'credential_ids': ['new-key']}])



class DemoReset(unittest.TestCase):
    def test_reset_refuses_remote_issuer_before_network(self):
        admin = kc.Admin('https://identity.example/realms/lookout', 'test-authority')
        with patch.object(admin, 'preflight') as check:
            with self.assertRaises(kc.Refused):
                admin.reset_demo({}, Path('/unused'), {})
            check.assert_not_called()

    def test_partial_credential_deletion_failure_leaves_realm_closed(self):
        admin = kc.Admin('http://localhost:4350/realms/lookout', 'test-authority')
        policy = kc.profile(admin.issuer)
        realm = {'id': 'realm-1', 'enabled': False}
        original = {'browserFlow': 'browser', 'directGrantFlow': 'direct grant',
                    'resetCredentialsFlow': 'reset credentials'}
        baseline = {'operation': 'prepare', 'issuer': admin.issuer, 'realm_id': 'realm-1',
                    'previous': policy, 'previous_flows': original,
                    'previous_registration': {'enabled': True, 'defaultAction': False}}
        removed = []
        def native(method, suffix='', body=None):
            if suffix == '/authentication/flows':
                return [{'alias': name, 'topLevel': True} for name in original.values()]
            if suffix == '/authentication/required-actions':
                return [{'alias': kc.ACTION}]
            if method == 'PUT' and not suffix:
                realm.update(body)
            if method == 'DELETE':
                if removed:
                    raise kc.Refused('native credential deletion failed')
                removed.append(suffix)
        with patch.object(admin, 'preflight', return_value=realm.copy()), \
             patch.object(admin, 'users', return_value=[{'id': 'analyst', 'credential_ids': ['key-a', 'key-b']}]), \
             patch.object(admin, 'realm_request', side_effect=native), patch.object(kc, 'write_receipt'):
            with self.assertRaisesRegex(kc.Refused, 'native credential deletion failed'):
                admin.reset_demo(policy, Path('/unused'), baseline)
        self.assertEqual(removed, ['/users/analyst/credentials/key-a'])
        self.assertFalse(realm['enabled'])

    def test_reset_requires_disabled_matching_realm_and_scoped_receipt(self):
        admin = kc.Admin('http://localhost:4350/realms/lookout', 'test-authority')
        policy = kc.profile(admin.issuer)
        baseline = {'operation': 'prepare', 'issuer': admin.issuer, 'realm_id': 'realm-1',
                    'previous': policy, 'previous_flows': {'browserFlow': 'browser',
                    'directGrantFlow': 'direct grant', 'resetCredentialsFlow': 'reset credentials'},
                    'previous_registration': {'enabled': True, 'defaultAction': False}}
        for realm, changed in [({'id': 'realm-1', 'enabled': True}, baseline),
                               ({'id': 'other-realm', 'enabled': False}, baseline),
                               ({'id': 'realm-1', 'enabled': False}, baseline | {'issuer': 'http://localhost:1/realms/lookout'}),
                               ({'id': 'realm-1', 'enabled': False}, baseline | {'previous': policy | {'users': []}})]:
            with patch.object(admin, 'preflight', return_value=realm), \
                 patch.object(admin, 'realm_request') as request:
                with self.assertRaises(kc.Refused):
                    admin.reset_demo(policy, Path('/unused'), changed)
                self.assertFalse(any(c.args[0] != 'GET' for c in request.call_args_list))

if __name__ == '__main__':
    unittest.main()
