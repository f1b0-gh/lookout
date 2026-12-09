#!/usr/bin/env python3
"""Stage and bind a strict Keycloak WebAuthn flow during an operator-managed cutover."""
import argparse
import base64
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_FILE = 1024 * 1024
BROWSER = 'lookout-hardware-key-v1'
DENY = 'lookout-no-password-v1'
ACTION = 'webauthn-register-passwordless'
FLOW_FIELDS = ('browserFlow', 'directGrantFlow', 'resetCredentialsFlow')


class Refused(Exception):
    pass


def location(issuer):
    u = urllib.parse.urlsplit(issuer)
    try:
        port = u.port
    except ValueError:
        raise Refused('invalid issuer port') from None
    if (u.username or u.password or u.query or u.fragment or not u.hostname
            or not re.fullmatch(r'/realms/[A-Za-z0-9_-]+', u.path)
            or u.scheme not in ('http', 'https')
            or (u.scheme == 'http' and u.hostname != 'localhost')
            or u.netloc != u.netloc.lower()
            or port == 0
            or len(u.hostname) > 253
            or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                   for label in u.hostname.split('.'))):
        raise Refused('issuer must be an exact HTTPS DNS realm URL (HTTP localhost for local qualification)')
    try:
        ipaddress.ip_address(u.hostname)
    except ValueError:
        pass
    else:
        raise Refused('WebAuthn RP IDs cannot be IP literals')
    realm = u.path.rsplit('/', 1)[1]
    if realm == 'master':
        raise Refused('this analyst deployment tool cannot configure the administration realm')
    return u, realm


def profile(issuer):
    u, _ = location(issuer)
    return {
        'webAuthnPolicyPasswordlessRpEntityName': 'Lookout analysts',
        'webAuthnPolicyPasswordlessRpId': u.hostname,
        'webAuthnPolicyPasswordlessSignatureAlgorithms': ['ES384'],
        'webAuthnPolicyPasswordlessAttestationConveyancePreference': 'none',
        'webAuthnPolicyPasswordlessAuthenticatorAttachment': 'cross-platform',
        'webAuthnPolicyPasswordlessResidentKey': 'required',
        'webAuthnPolicyPasswordlessUserVerificationRequirement': 'required',
        'webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister': True,
        'webAuthnPolicyPasswordlessAcceptableAaguids': [],
        'webAuthnPolicyPasswordlessExtraOrigins': [],
        'registrationAllowed': False,
        'resetPasswordAllowed': False,
        'rememberMe': False,
    }


def flows():
    return [dict(alias=alias, providerId='basic-flow', topLevel=True, builtIn=False,
                 authenticationExecutions=[dict(authenticator=provider, requirement='REQUIRED',
                                                priority=10, authenticatorFlow=False)])
            for alias, provider in [(BROWSER, 'webauthn-authenticator-passwordless'),
                                    (DENY, 'deny-access-authenticator')]]


def check_execution(rows, provider):
    if (len(rows) != 1 or rows[0].get('providerId') != provider
            or rows[0].get('requirement') != 'REQUIRED'
            or rows[0].get('authenticationFlow', False)):
        raise Refused('named flow differs from the reviewed key-only contract')


def key_count(credentials):
    return sum(c.get('type') == 'webauthn-passwordless' for c in credentials)


def check_credential_key(credential):
    # Keycloak 26.8 stores the WebAuthn4J COSE_Key in credentialData as base64url CBOR.
    try:
        import cbor2
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        raise Refused('hardware credential inspection requires cbor2 and cryptography') from None
    try:
        encoded = json.loads(credential['credentialData'])['credentialPublicKey']
        if not isinstance(encoded, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,2048}', encoded):
            raise ValueError()
        stream = io.BytesIO(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
        key = cbor2.load(stream, allow_duplicate_keys=False, max_depth=4)
        # COSE EC2 (1: 2), ES384 (3: -35), P-384 (-1: 2), affine coordinates.
        if (stream.read(1) or not isinstance(key, dict) or any(type(label) is not int for label in key)
                or any(type(key.get(label)) is not int for label in (1, 3, -1))
                or key.get(1) != 2 or key.get(3) != -35 or key.get(-1) != 2 or -4 in key
                or any(not isinstance(key.get(label), bytes) or len(key[label]) != 48
                       for label in (-2, -3))):
            raise ValueError()
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), b'\x04' + key[-2] + key[-3])
    except (ValueError, KeyError, TypeError, cbor2.CBORDecodeError):
        raise Refused('every passwordless credential must have a verifiable ES384 P-384 public key') from None


def check_readiness(users):
    if any(u.get('enabled') and not u.get('serviceAccountClientId')
           and u.get('key_count', 0) < 1 for u in users):
        raise Refused('enroll an external passwordless key for every enabled human before binding')


def policy_digest(policy):
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def check_enrollment(record, issuer, policy, users):
    if not isinstance(record, dict):
        raise Refused('enrollment attestation must be an object')
    expected = {u['id']: sorted(u['credential_ids']) for u in users
                if u.get('enabled') and not u.get('serviceAccountClientId')}
    stamp = record.get('verified_at')
    rows = record.get('users', [])
    if (record.get('issuer') != issuer
            or record.get('rp_id') != policy['webAuthnPolicyPasswordlessRpId']
            or record.get('policy_sha256') != policy_digest(policy)
            or type(stamp) is not int or not 0 <= time.time() - stamp <= 86400
            or not isinstance(rows, list)):
        raise Refused('enrollment attestation must match issuer, policy and a test within the last day')
    actual = {}
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get('id'), str)
                or row['id'] in actual or not isinstance(row.get('credential_ids'), list)
                or not all(isinstance(c, str) for c in row['credential_ids'])
                or len(set(row['credential_ids'])) != len(row['credential_ids'])):
            raise Refused('invalid or duplicate enrollment inventory')
        actual[row['id']] = sorted(row['credential_ids'])
    if actual != expected:
        raise Refused('enabled humans or passwordless credentials differ from the tested enrollment inventory')


def private_read(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path:
        raise Refused('private input must be an absolute non-symlink file')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid()
                or s.st_mode & 0o077 or s.st_size > MAX_FILE):
            raise Refused('private input must be owned, regular, bounded and mode 0600')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            result = stream.read(MAX_FILE + 1)
        if len(result) > MAX_FILE:
            raise Refused('private input exceeds limit')
        return result
    finally:
        os.close(fd)


def write_receipt(path, value):
    path = Path(path)
    parent = path.parent
    if (not path.is_absolute() or parent.resolve() != parent
            or parent.stat().st_uid != os.getuid() or parent.stat().st_mode & 0o077):
        raise Refused('receipt needs an owned private non-symlink directory')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(value, out, indent=2)
        out.write('\n')
        out.flush()
        os.fsync(out.fileno())


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Refused('admin HTTP redirects are refused')


class Admin:
    def __init__(self, issuer, token, ca=None):
        u, self.realm = location(issuer)
        self.issuer = issuer
        self.origin = f'{u.scheme}://{u.netloc}'
        if not token or len(token) > 32768 or any(c.isspace() for c in token):
            raise Refused('invalid private admin token')
        self.token = token
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)))

    def request(self, method, path, body=None, public=False):
        if not path.startswith('/') or path.startswith('//'):
            raise Refused('invalid admin path')
        headers = {'Accept': 'application/json'}
        if not public:
            headers['Authorization'] = f'Bearer {self.token}'
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers['Content-Type'] = 'application/json'
        try:
            with self.opener.open(urllib.request.Request(
                    self.origin + path, data=data, headers=headers, method=method), timeout=15) as response:
                result = response.read(MAX_FILE + 1)
        except urllib.error.HTTPError as error:
            raise Refused(f'Keycloak refused administrative operation (HTTP {error.code})') from None
        if len(result) > MAX_FILE:
            raise Refused('Keycloak response exceeds limit')
        return json.loads(result) if result else None

    def realm_request(self, method, suffix='', body=None):
        return self.request(method, f'/admin/realms/{self.realm}{suffix}', body)

    def preflight(self, policy):
        if policy != profile(self.issuer):
            raise Refused('policy differs from the reviewed strict hardware-key profile')
        discovery = self.request('GET', urllib.parse.urlsplit(self.issuer).path
                                 + '/.well-known/openid-configuration', public=True)
        if discovery.get('issuer') != self.issuer:
            raise Refused('issuer migration must be completed explicitly before WebAuthn deployment')
        version = self.request('GET', '/admin/serverinfo')['systemInfo']['version']
        if not version.startswith('26.8.'):
            raise Refused('this tool supports Keycloak 26.8.x; qualification uses 26.8.2')
        return self.realm_request('GET')

    def inspect_flows(self):
        existing = {f['alias']: f for f in self.realm_request('GET', '/authentication/flows')}
        for flow in flows():
            name = flow['alias']
            if name in existing:
                if (existing[name].get('builtIn') or not existing[name].get('topLevel')
                        or existing[name].get('providerId') != 'basic-flow'):
                    raise Refused('named flow is not an owned top-level flow')
                check_execution(self.realm_request('GET', f'/authentication/flows/{name}/executions'),
                                flow['authenticationExecutions'][0]['authenticator'])
        return existing

    def users(self, *, require_es384=False):
        result = []
        for first in range(0, 10001, 100):
            page = self.realm_request('GET', f'/users?first={first}&max=100&briefRepresentation=false')
            for user in page:
                credentials = self.realm_request('GET', f"/users/{user['id']}/credentials")
                if require_es384:
                    for credential in credentials:
                        if credential.get('type') == 'webauthn-passwordless':
                            check_credential_key(credential)
                result.append({k: user[k] for k in ('id', 'username', 'enabled', 'serviceAccountClientId')
                               if k in user} | {'key_count': key_count(credentials),
                                              'credential_ids': sorted(c['id'] for c in credentials
                                                                       if c.get('type') == 'webauthn-passwordless')})
                if len(result) > 10000:
                    raise Refused('realm exceeds this bounded deployment tool user limit')
            if len(page) < 100:
                return result
        raise Refused('realm exceeds this bounded deployment tool user limit')

    def prepare(self, policy, receipt):
        before = self.preflight(policy)
        existing = self.inspect_flows()
        actions = self.realm_request('GET', '/authentication/required-actions')
        action = next((a for a in actions if a['alias'] == ACTION), None)
        if action is None:
            raise Refused('native passwordless registration action is unavailable')
        users = self.users(require_es384=True)
        if (before.get('webAuthnPolicyPasswordlessRpId') not in (None, '', policy[
                'webAuthnPolicyPasswordlessRpId']) and any(u['key_count'] for u in users)):
            raise Refused('existing credentials require an explicit RP migration')
        write_receipt(receipt, {'operation': 'prepare', 'issuer': self.issuer,
                               'realm_id': before['id'],
                               'previous': {k: before.get(k) for k in policy},
                               'previous_browser_flow': before.get('browserFlow'),
                               'previous_flows': {k: before[k] for k in FLOW_FIELDS},
                               'previous_registration': {k: action[k] for k in ('enabled', 'defaultAction')}})
        for flow in flows():
            if flow['alias'] not in existing:
                self.realm_request('POST', '/authentication/flows', {
                    k: v for k, v in flow.items() if k != 'authenticationExecutions'})
                step = flow['authenticationExecutions'][0]
                self.realm_request('POST', f"/authentication/flows/{flow['alias']}/executions/execution",
                                   {'provider': step['authenticator']})
                rows = self.realm_request('GET', f"/authentication/flows/{flow['alias']}/executions")
                self.realm_request('PUT', f"/authentication/flows/{flow['alias']}/executions",
                                   {'id': rows[0]['id'], 'requirement': 'REQUIRED'})
        self.realm_request('PUT', f'/authentication/required-actions/{ACTION}',
                           action | {'enabled': True, 'defaultAction': False})
        self.realm_request('PUT', body=policy)
        self.inspect_flows()

    def bind(self, policy, receipt, enrollment):
        before = self.preflight(policy)
        if before.get('enabled') is not False:
            raise Refused('disable the analyst realm before binding; reopening is a separate qualified operation')
        existing = self.inspect_flows()
        if not all(f['alias'] in existing for f in flows()):
            raise Refused('prepare the named flows before binding')
        if any(before.get(k) != v for k, v in policy.items()):
            raise Refused('prepare the strict policy before binding')
        if any(p.get('enabled') for p in self.realm_request('GET', '/identity-provider/instances')):
            raise Refused('external identity providers require separate assurance qualification')
        clients = self.realm_request('GET', '/clients?max=10001')
        if len(clients) > 10000:
            raise Refused('realm exceeds this bounded deployment tool client limit')
        for client in clients:
            overrides = client.get('authenticationFlowBindingOverrides', {})
            if client.get('enabled') and any(overrides.values()):
                raise Refused('remove separately reviewed client flow overrides before realm binding')
        users = self.users(require_es384=True)
        check_readiness(users)
        check_enrollment(enrollment, self.issuer, policy, users)
        write_receipt(receipt, {'operation': 'bind', 'issuer': self.issuer, 'users': users,
                               'enrollment': enrollment,
                               'previous': {k: before.get(k) for k in (
                                   'browserFlow', 'directGrantFlow', 'resetCredentialsFlow')}})
        # Bind first: a partial later failure still cannot restore password login.
        self.realm_request('PUT', body={'enabled': False, 'browserFlow': BROWSER, 'directGrantFlow': DENY,
                                       'resetCredentialsFlow': DENY, 'eventsEnabled': True,
                                       'adminEventsEnabled': True, 'adminEventsDetailsEnabled': False})
        self.realm_request('POST', '/logout-all')
        after = self.realm_request('GET')
        if any(after.get(k) != v for k, v in [('enabled', False), ('browserFlow', BROWSER),
                                             ('directGrantFlow', DENY), ('resetCredentialsFlow', DENY)]):
            raise Refused('binding readback differs; review the retained receipt')

    def reset_demo(self, policy, receipt, baseline):
        if urllib.parse.urlsplit(self.issuer).hostname != 'localhost':
            raise Refused('reset-demo is restricted to an explicitly selected localhost demo')
        before = self.preflight(policy)
        if before.get('enabled') is not False:
            raise Refused('disable the demo realm and retire Lookout sessions before reset')
        if (not isinstance(baseline, dict) or baseline.get('operation') != 'prepare'
                or baseline.get('issuer') != self.issuer or baseline.get('realm_id') != before.get('id')
                or not isinstance(baseline.get('previous'), dict)
                or set(baseline['previous']) != set(profile(self.issuer))
                or not isinstance(baseline.get('previous_flows'), dict)
                or set(baseline['previous_flows']) != set(FLOW_FIELDS)
                or not isinstance(baseline.get('previous_registration'), dict)
                or set(baseline['previous_registration']) != {'enabled', 'defaultAction'}
                or not all(type(v) is bool for v in baseline['previous_registration'].values())):
            raise Refused('reset needs this exact realm original preparation receipt')
        existing = {f['alias'] for f in self.realm_request('GET', '/authentication/flows')
                    if f.get('topLevel')}
        if any(not isinstance(v, str) or v not in existing for v in baseline['previous_flows'].values()):
            raise Refused('an original authentication flow is unavailable')
        users = self.users()
        actions = self.realm_request('GET', '/authentication/required-actions')
        action = next((a for a in actions if a['alias'] == ACTION), None)
        if action is None:
            raise Refused('native passwordless registration action is unavailable')
        write_receipt(receipt, {'operation': 'reset-demo', 'issuer': self.issuer, 'realm_id': before['id'],
                               'removed_credential_inventory': users,
                               'baseline_sha256': policy_digest(baseline)})
        restored = baseline['previous'] | baseline['previous_flows'] | {'enabled': False}
        self.realm_request('PUT', body=restored)
        self.realm_request('POST', '/logout-all')
        for user in users:
            for credential in user['credential_ids']:
                self.realm_request('DELETE', f"/users/{user['id']}/credentials/{credential}")
            current = self.realm_request('GET', f"/users/{user['id']}")
            required = current.get('requiredActions', [])
            if ACTION in required:
                self.realm_request('PUT', f"/users/{user['id']}",
                                   {'requiredActions': [a for a in required if a != ACTION]})
        self.realm_request('PUT', f'/authentication/required-actions/{ACTION}',
                           action | baseline['previous_registration'])
        after = self.realm_request('GET')
        if any(after.get(k) != v for k, v in restored.items()) or any(u['key_count'] for u in self.users()):
            raise Refused('reset readback differs; keep the demo closed and inspect its receipt')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['plan', 'prepare', 'check', 'bind', 'reset-demo'])
    parser.add_argument('--issuer', required=True)
    parser.add_argument('--policy-file', type=Path)
    parser.add_argument('--token-file', type=Path, help='existing private admin bearer token; never printed')
    parser.add_argument('--ca-file', type=Path)
    parser.add_argument('--receipt', type=Path, help='new private receipt path for mutations')
    parser.add_argument('--enrollment-file', type=Path, help='private operator attestation of tested credentials')
    parser.add_argument('--baseline-file', type=Path, help='original preparation receipt for explicit demo reset')
    args = parser.parse_args()
    try:
        if args.command == 'plan':
            policy = profile(args.issuer)
            print(json.dumps({'policy': policy, 'policy_sha256': policy_digest(policy), 'flows': flows()}, indent=2))
            return 0
        if not args.token_file or not args.policy_file:
            raise Refused('a private admin token and exported policy file are required')
        admin = Admin(args.issuer, private_read(args.token_file).decode().strip(), args.ca_file)
        policy = json.loads(private_read(args.policy_file))
        if args.command in ('prepare', 'bind', 'reset-demo'):
            if not args.receipt:
                raise Refused('a new private receipt path is required')
            if args.command == 'bind':
                if not args.enrollment_file:
                    raise Refused('a private tested-enrollment attestation is required')
                admin.bind(policy, args.receipt, json.loads(private_read(args.enrollment_file)))
            elif args.command == 'reset-demo':
                if not args.baseline_file:
                    raise Refused('the original preparation receipt is required for reset-demo')
                admin.reset_demo(policy, args.receipt, json.loads(private_read(args.baseline_file)))
            else:
                admin.prepare(policy, args.receipt)
            print(json.dumps({'operation': args.command, 'keycloak_configuration_applied': True,
                              'realm_left_disabled': args.command != 'prepare', 'reopening_qualified': False,
                              'gnap_sessions_revoked': False, 'physical_keys_qualified': False}))
        else:
            realm = admin.preflight(policy)
            admin.inspect_flows()
            print(json.dumps({'browser_flow': realm.get('browserFlow'), 'users': admin.users()}, indent=2))
        return 0
    except (Refused, OSError, ValueError, KeyError, TypeError) as error:
        print(str(error) if isinstance(error, Refused) else 'Keycloak operation failed; private inputs suppressed',
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
