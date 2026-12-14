"""Local broker refusal boundaries; actual federation is qualified by Chromium."""
import sys
from pathlib import Path
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).parents[1]))
import keycloak_broker as broker
from keycloak import Admin, Refused

class Broker(unittest.TestCase):
    def test_suspension_keeps_the_original_pair_and_requires_matching_status(self):
        link = {'parent_id': 'p', 'child_id': 'c', 'username': 'bob'}
        parent = {'username': 'bob', 'enabled': False}
        child = {'username': 'bob', 'enabled': False}
        broker.check_linked_users([link], {'p': parent}, {'c': child})
        for parents, children in [
            ({'p': parent | {'enabled': True}}, {'c': child}),
            ({'p': parent}, {'c': child | {'enabled': True}}),
            ({'p': parent | {'username': 'other'}}, {'c': child}),
            ({}, {'c': child}), ({'p': parent}, {}),
        ]:
            with self.subTest(parents=parents, children=children), self.assertRaises(Refused):
                broker.check_linked_users([link], parents, children)

    def test_recreated_child_realm_invalidates_original_binding_record(self):
        parent = Admin('http://localhost:4350/realms/lookout', 'test')
        child = Admin('http://localhost:4350/realms/keys', 'test')
        record = {'operation': 'stage-demo-broker', 'parent': parent.issuer,
                  'child': child.issuer, 'application_issuer': 'http://127.0.0.1:4350/realms/lookout',
                  'parent_id': 'original-parent', 'child_id': 'original-child'}
        with patch.object(parent, 'realm_request', side_effect=lambda method, suffix='': {'id': 'original-parent'} if not suffix else []), \
             patch.object(child, 'realm_request', return_value={'id': 'recreated-child'}):
            with self.assertRaisesRegex(Refused, 'original deployment'):
                broker.check(parent, child, record['application_issuer'], record)

    def test_reset_refuses_open_realm_before_mutation(self):
        parent = Admin('http://localhost:4350/realms/lookout', 'test')
        child = Admin('http://localhost:4350/realms/keys', 'test')
        with patch.object(parent, 'realm_request', return_value={'id': 'p', 'enabled': True}), \
             patch.object(child, 'realm_request', return_value={'id': 'c', 'enabled': False}), \
             patch.object(parent, 'reset_demo') as reset:
            with self.assertRaisesRegex(Refused, 'disabled'):
                broker.reset_demo(parent, child, 'http://127.0.0.1:4350/realms/lookout',
                                  {}, Path('/unused'), {}, {})
            reset.assert_not_called()

    def test_legacy_child_credential_blocks_broker_binding(self):
        parent = Admin('http://localhost:4350/realms/lookout', 'test')
        child = Admin('http://localhost:4350/realms/keys', 'test')
        realm = broker.profile(child.issuer) | {'enabled': False, 'browserFlow': broker.BROWSER,
               'directGrantFlow': broker.DENY, 'resetCredentialsFlow': broker.DENY}
        inventory = [{'id': 'user', 'enabled': True}]
        credentials = [{'id': 'old', 'type': 'webauthn-passwordless'}]
        with patch.object(broker, 'check', return_value={}), \
             patch.object(parent, 'realm_request', return_value={'enabled': False}) as parent_api, \
             patch.object(child, 'realm_request', side_effect=[realm, inventory, credentials]), \
             patch.object(child, 'inspect_flows'), patch.object(broker, 'write_receipt') as receipt:
            with self.assertRaisesRegex(Refused, 'verifiable ES384'):
                broker.bind(parent, child, parent.issuer, {}, Path('/unused'), {})
            parent_api.assert_called_once_with('GET')
            receipt.assert_not_called()

    def test_parent_registration_cannot_bypass_broker_flow(self):
        parent = Admin('http://localhost:4350/realms/lookout', 'test')
        child = Admin('http://localhost:4350/realms/keys', 'test')
        record = {'operation': 'stage-demo-broker', 'parent': parent.issuer, 'child': child.issuer,
                  'application_issuer': 'http://127.0.0.1:4350/realms/lookout',
                  'parent_id': 'p', 'child_id': 'c'}
        realm = {'id': 'p', 'registrationAllowed': True, 'resetPasswordAllowed': False, 'rememberMe': False}
        with patch.object(parent, 'realm_request', side_effect=lambda method, suffix='': realm if not suffix else []), \
             patch.object(child, 'realm_request', return_value={'id': 'c'}):
            with self.assertRaisesRegex(Refused, 'registration'):
                broker.check(parent, child, record['application_issuer'], record)

    def test_provider_uses_native_visibility_and_subject_fields(self):
        child = Admin('http://localhost:4350/realms/keys', 'test')
        provider = broker.provider(child, 'test-secret')
        self.assertIs(provider.get('hideOnLogin'), True)
        self.assertNotIn('hideOnLoginPage', provider['config'])
        self.assertEqual(provider['config'].get('userIDClaim'), 'sub')

    def test_wrong_origin_and_same_realm_are_refused(self):
        parent = Admin('http://localhost:4350/realms/lookout', 'test')
        for child_url, application in [
            (parent.issuer, 'http://127.0.0.1:4350/realms/lookout'),
            ('http://localhost:4351/realms/keys', 'http://127.0.0.1:4350/realms/lookout'),
            ('http://localhost:4350/realms/keys', 'http://elsewhere:4350/realms/lookout'),
            ('http://localhost:4350/realms/keys', 'http://127.0.0.1:4350/realms/lookout?x=1'),
        ]:
            with self.subTest(child=child_url, application=application), self.assertRaises(Refused):
                broker.endpoints(parent, Admin(child_url, 'test'), application)

if __name__ == '__main__':
    unittest.main()
