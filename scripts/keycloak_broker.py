#!/usr/bin/env python3
"""Local demo federation: preserve the application issuer and require keys in a separate realm."""
import argparse
import json
import secrets
from pathlib import Path
from urllib.parse import urlsplit, urlencode
from keycloak import Admin, Refused, BROWSER, DENY, ACTION, profile, private_read, write_receipt, check_execution, check_enrollment, check_readiness

ALIAS = 'lookout-keys'
FLOW = 'lookout-key-broker-v1'
CLIENT = 'lookout-parent-broker'
LINK_ROLES = {'manage-account', 'manage-account-links'}


def provider(child, secret):
    return {'alias': ALIAS, 'providerId': 'oidc', 'enabled': False, 'trustEmail': False,
            'storeToken': False, 'addReadTokenRoleOnCreate': False, 'linkOnly': False,
            'hideOnLogin': True, 'firstBrokerLoginFlowAlias': DENY, 'config': {
                'issuer': child.issuer, 'authorizationUrl': child.issuer + '/protocol/openid-connect/auth',
                'tokenUrl': child.issuer + '/protocol/openid-connect/token',
                'jwksUrl': child.issuer + '/protocol/openid-connect/certs',
                'userInfoUrl': child.issuer + '/protocol/openid-connect/userinfo',
                'clientId': CLIENT, 'clientSecret': secret, 'clientAuthMethod': 'client_secret_post',
                'validateSignature': 'true', 'useJwksUrl': 'true', 'disableNonce': 'false',
                'disableTypeClaimCheck': 'false', 'pkceEnabled': 'true', 'pkceMethod': 'S256',
                'defaultScope': 'openid profile email', 'syncMode': 'IMPORT', 'prompt': 'login',
                'jwtAuthorizationGrantEnabled': 'false', 'supportsClientAssertions': 'false',
                'supportsClientAssertionReuse': 'false', 'allowClientIdAsAudience': 'false',
                'userIDClaim': 'sub', 'disableUserInfo': 'true'}}


def endpoints(parent, child, application_issuer):
    p, c, a = map(urlsplit, (parent.issuer, child.issuer, application_issuer))
    if (p.hostname != 'localhost' or c.hostname != 'localhost' or p.scheme != 'http'
            or c.scheme != 'http' or p.netloc != c.netloc or p.path == c.path
            or a.scheme != 'http' or a.hostname not in ('127.0.0.1', 'localhost')
            or a.port != p.port or a.path != p.path or a.query or a.fragment or a.username):
        raise Refused('the demo broker requires distinct localhost realms and the exact local application issuer')


def one_client(admin, name):
    rows = admin.realm_request('GET', '/clients?clientId=' + name)
    if len(rows) != 1 or rows[0]['clientId'] != name:
        raise Refused('expected one exact native client')
    return rows[0]


def linking_state(parent):
    account = one_client(parent, 'account')['id']
    roles = parent.realm_request('GET', f'/clients/{account}/roles')
    guarded = [r for r in roles if r['name'] in LINK_ROLES]
    default = parent.realm_request('GET')['defaultRole']['id']
    composites = parent.realm_request('GET', f'/roles-by-id/{default}/composites')
    inherited = [r for r in composites if r['id'] in {x['id'] for x in guarded}]
    direct = []
    for u in parent.users():
        rows = parent.realm_request('GET', f"/users/{u['id']}/role-mappings/clients/{account}")
        direct.append({'user': u['id'], 'roles': [r for r in rows if r['name'] in LINK_ROLES]})
    action = next(a for a in parent.realm_request('GET', '/authentication/required-actions') if a['alias'] == 'idp_link')
    return {'account': account, 'default': default, 'inherited': inherited, 'direct': direct, 'action': action}


def forbid_linking(parent, state):
    if state['inherited']:
        parent.realm_request('DELETE', f"/roles-by-id/{state['default']}/composites", state['inherited'])
    for item in state['direct']:
        if item['roles']:
            parent.realm_request('DELETE', f"/users/{item['user']}/role-mappings/clients/{state['account']}", item['roles'])
    parent.realm_request('PUT', '/authentication/required-actions/idp_link',
                         state['action'] | {'enabled': False, 'defaultAction': False})
    check_linking(parent, state['account'])


def check_linking(parent, account):
    for u in parent.users():
        roles = parent.realm_request('GET', f"/users/{u['id']}/role-mappings/clients/{account}/composite")
        if any(r['name'] in LINK_ROLES for r in roles):
            raise Refused('parent account linking authority remains through a custom role or group')
    action = next(a for a in parent.realm_request('GET', '/authentication/required-actions') if a['alias'] == 'idp_link')
    if action['enabled'] or action['defaultAction']:
        raise Refused('parent account-link action must remain disabled')


def stage(parent, child, application_issuer, users, receipt):
    endpoints(parent, child, application_issuer)
    original = parent.preflight(profile(parent.issuer))
    if parent.realm_request('GET', '/identity-provider/instances'):
        raise Refused('a demo broker cannot adopt existing identity providers')
    existing = parent.request('GET', '/admin/realms')
    if any(r['realm'] == child.realm for r in existing):
        raise Refused('the child realm must be fresh; partial staging requires operator inspection')
    known = {u['id']: u for u in parent.users()}
    if not users or len(users) > 32 or len({u['id'] for u in users}) != len(users):
        raise Refused('provide one to 32 unique explicitly selected demo users')
    for u in users:
        if (u['id'] not in known or known[u['id']]['username'] != u['name'] or not known[u['id']]['enabled']
                or not isinstance(u['password'], str) or len(u['password']) < 12):
            raise Refused('demo provisioning identities must match the existing parent users')
    linking = linking_state(parent)
    record = {'operation': 'stage-demo-broker', 'parent': parent.issuer, 'child': child.issuer,
              'application_issuer': application_issuer, 'parent_id': original['id'], 'linking': linking,
              'parent_flows': {k: original[k] for k in ('browserFlow', 'directGrantFlow', 'resetCredentialsFlow')},
              'links': [{'parent_id': u['id'], 'child_id': None, 'username': u['name']} for u in users]}
    write_receipt(receipt.parent / "broker-intent.json", record)
    # The provider stays disabled throughout staging; no password-authenticated
    # child identity can enter the parent through this new path.
    parent.request('POST', '/admin/realms', {'realm': child.realm, 'enabled': True, 'sslRequired': 'none',
        'registrationAllowed': False, 'resetPasswordAllowed': False, 'eventsEnabled': True,
        'accessCodeLifespan': 60, 'accessCodeLifespanLogin': 300, 'accessCodeLifespanUserAction': 300})
    record['child_id'] = child.realm_request('GET')['id']
    write_receipt(receipt.parent / 'broker-created.json', record)
    child.prepare(profile(child.issuer), receipt.parent / 'child-prepare.json')
    for u in users:
        p = parent.realm_request('GET', '/users/' + u['id'])
        child.realm_request('POST', '/users', {k: p[k] for k in ('username', 'firstName', 'lastName', 'email', 'emailVerified') if k in p}
            | {'enabled': True, 'requiredActions': [ACTION],
               'credentials': [{'type': 'password', 'value': u['password'], 'temporary': False}]})
    for link in record['links']:
        rows = child.realm_request('GET', '/users?' + urlencode({'username': link['username'], 'exact': 'true', 'max': 2}))
        if len(rows) != 1 or rows[0]['username'] != link['username'] or not rows[0]['enabled']:
            raise Refused('native child identity creation could not be verified')
        link['child_id'] = rows[0]['id']
    secret = secrets.token_urlsafe(48)
    child.realm_request('POST', '/clients', {'clientId': CLIENT, 'enabled': True, 'publicClient': False,
        'clientAuthenticatorType': 'client-secret', 'secret': secret, 'standardFlowEnabled': True,
        'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': False, 'fullScopeAllowed': False,
        'redirectUris': [application_issuer + '/broker/' + ALIAS + '/endpoint'],
        'defaultClientScopes': ['profile', 'email'], 'optionalClientScopes': [],
        'attributes': {'pkce.code.challenge.method': 'S256', 'standard.token.exchange.enabled': 'false',
                       'oauth2.device.authorization.grant.enabled': 'false', 'oidc.ciba.grant.enabled': 'false'}})
    parent.realm_request('POST', '/identity-provider/instances', provider(child, secret))
    for link in record['links']:
        parent.realm_request('POST', f"/users/{link['parent_id']}/federated-identity/{ALIAS}",
                            {'identityProvider': ALIAS, 'userId': link['child_id'], 'userName': link['username']})
    if any(f['alias'] == FLOW for f in parent.realm_request('GET', '/authentication/flows')):
        raise Refused('broker flow name already exists')
    parent.realm_request('POST', '/authentication/flows', {'alias': FLOW, 'providerId': 'basic-flow', 'topLevel': True, 'builtIn': False})
    parent.realm_request('POST', f'/authentication/flows/{FLOW}/executions/execution', {'provider': 'identity-provider-redirector'})
    rows = parent.realm_request('GET', f'/authentication/flows/{FLOW}/executions')
    parent.realm_request('PUT', f'/authentication/flows/{FLOW}/executions', {'id': rows[0]['id'], 'requirement': 'REQUIRED'})
    parent.realm_request('POST', f"/authentication/executions/{rows[0]['id']}/config",
                        {'alias': FLOW, 'config': {'defaultProvider': ALIAS}})
    forbid_linking(parent, linking)
    write_receipt(receipt, record)


def check_linked_users(links, parents, children):
    for link in links:
        parent = parents.get(link['parent_id'])
        child = children.get(link['child_id'])
        if (not parent or not child or parent['username'] != link['username']
                or child['username'] != link['username'] or type(parent['enabled']) is not bool
                or child['enabled'] is not parent['enabled']):
            raise Refused('original linked identity or enabled status drifted')


def check(parent, child, application_issuer, record):
    endpoints(parent, child, application_issuer)
    if (record.get('operation') != 'stage-demo-broker' or record.get('parent') != parent.issuer
            or record.get('child') != child.issuer or record.get('application_issuer') != application_issuer
            or record.get('parent_id') != parent.realm_request('GET')['id']
            or record.get('child_id') != child.realm_request('GET')['id']):
        raise Refused('broker record does not describe this original deployment')
    realm = parent.realm_request('GET')
    if any(realm.get(k) is not False for k in ('registrationAllowed', 'resetPasswordAllowed', 'rememberMe')):
        raise Refused('parent registration, password reset and remember-me must be disabled')
    actual = parent.realm_request('GET', '/identity-provider/instances')
    if len(actual) != 1 or actual[0]['alias'] != ALIAS:
        raise Refused('only the reviewed identity provider is allowed')
    expected = provider(child, '')
    for k in ('providerId', 'trustEmail', 'storeToken', 'addReadTokenRoleOnCreate', 'linkOnly', 'hideOnLogin', 'firstBrokerLoginFlowAlias'):
        if actual[0].get(k) != expected[k]:
            raise Refused('identity provider assurance settings drifted')
    for k, v in expected['config'].items():
        if k != 'clientSecret' and actual[0]['config'].get(k) != v:
            raise Refused('identity provider OIDC verification setting drifted: ' + k)
    if actual[0].get('postBrokerLoginFlowAlias'):
        raise Refused('post-broker authentication overrides are not supported')
    if child.realm_request('GET', '/identity-provider/instances'):
        raise Refused('the child must authenticate its own keys')
    parent.inspect_flows()
    if parent.realm_request('GET', f'/identity-provider/instances/{ALIAS}/mappers'):
        raise Refused('identity or role import mappers are not allowed')
    rows = parent.realm_request('GET', f'/authentication/flows/{FLOW}/executions')
    check_execution(rows, 'identity-provider-redirector')
    conf = parent.realm_request('GET', '/authentication/config/' + rows[0]['authenticationConfig'])
    if conf['config'] != {'defaultProvider': ALIAS}:
        raise Refused('broker redirect configuration drifted')
    check_linking(parent, record['linking']['account'])
    expected_links = {u['parent_id']: u['child_id'] for u in record['links']}
    if not expected_links or len(expected_links) != len(record['links']):
        raise Refused('operator link inventory is empty or duplicated')
    children = {u['id']: u for u in child.users()}
    parents = {u['id']: u for u in parent.users()}
    check_linked_users(record['links'], parents, children)
    for u in parents.values():
        links = parent.realm_request('GET', f"/users/{u['id']}/federated-identity")
        matches = [x['userId'] for x in links if x['identityProvider'] == ALIAS]
        if matches != ([expected_links[u['id']]] if u['id'] in expected_links else []):
            raise Refused('operator-owned identity link inventory drifted')
    features = parent.request('GET', '/admin/serverinfo')['profileInfo']['disabledFeatures']
    if not {'TOKEN_EXCHANGE', 'STATELESS'}.issubset(features):
        raise Refused('legacy token exchange and stateless sessions must be disabled')
    for admin in (parent, child):
        clients = admin.realm_request('GET', '/clients?max=10001')
        if len(clients) > 10000:
            raise Refused('client inventory exceeds limit')
        for client in clients:
            attrs = client.get('attributes', {})
            if client.get('enabled') and (any(client.get('authenticationFlowBindingOverrides', {}).values())
                    or any(attrs.get(k) == 'true' for k in ('standard.token.exchange.enabled',
                        'oauth2.device.authorization.grant.enabled', 'oidc.ciba.grant.enabled'))):
                raise Refused('client override or token exchange would create another admission route')
    broker = one_client(child, CLIENT)
    if (not broker.get('enabled') or not broker.get('standardFlowEnabled')
            or broker.get('fullScopeAllowed') or broker.get('clientAuthenticatorType') != 'client-secret'
            or broker.get('optionalClientScopes') or broker.get('publicClient') or broker.get('directAccessGrantsEnabled') or broker.get('serviceAccountsEnabled')
            or broker.get('redirectUris') != [application_issuer + '/broker/' + ALIAS + '/endpoint']
            or broker.get('attributes', {}).get('pkce.code.challenge.method') != 'S256'):
        raise Refused('child confidential client binding drifted')
    return actual[0]


def bind(parent, child, application_issuer, record, receipt, enrollment):
    idp = check(parent, child, application_issuer, record)
    p, c = parent.realm_request('GET'), child.realm_request('GET')
    if p['enabled'] or c['enabled']:
        raise Refused('both realms must be disabled during broker binding')
    if any(c.get(k) != v for k, v in [('browserFlow', BROWSER), ('directGrantFlow', DENY), ('resetCredentialsFlow', DENY)]):
        raise Refused('bind and qualify the strict child realm first')
    child.inspect_flows()
    if any(c.get(k) != v for k, v in profile(child.issuer).items()):
        raise Refused('child passwordless policy drifted')
    users = child.users(require_es384=True)
    check_readiness(users)
    check_enrollment(enrollment, child.issuer, profile(child.issuer), users)
    write_receipt(receipt, {'operation': 'bind-demo-broker', 'parent_id': p['id'], 'child_id': c['id'],
                           'application_issuer': application_issuer, 'realm_enabled': False})
    parent.realm_request('PUT', f'/identity-provider/instances/{ALIAS}', idp | {'enabled': True})
    parent.realm_request('PUT', body={'enabled': False, 'browserFlow': FLOW, 'directGrantFlow': DENY,
                                    'resetCredentialsFlow': DENY, 'eventsEnabled': True,
                                    'registrationAllowed': False, 'resetPasswordAllowed': False, 'rememberMe': False})
    for admin in (parent, child):
        admin.realm_request('POST', '/logout-all')
    after = parent.realm_request('GET')
    if after['enabled'] or after['browserFlow'] != FLOW or after['directGrantFlow'] != DENY or after['resetCredentialsFlow'] != DENY:
        raise Refused('parent binding readback failed')



def reset_demo(parent, child, application_issuer, record, receipt, parent_baseline, child_baseline):
    endpoints(parent, child, application_issuer)
    p, c = parent.realm_request('GET'), child.realm_request('GET')
    if p['enabled'] or c['enabled']:
        raise Refused('both realms must be disabled before a demo reset')
    if (record.get('operation') != 'stage-demo-broker' or record.get('parent') != parent.issuer
            or record.get('child') != child.issuer or record.get('application_issuer') != application_issuer
            or record.get('parent_id') != p['id'] or record.get('child_id') != c['id']):
        raise Refused('reset requires this original deployment record')
    for admin, realm, baseline in [(parent, p, parent_baseline), (child, c, child_baseline)]:
        if (baseline.get('operation') != 'prepare' or baseline.get('issuer') != admin.issuer
                or baseline.get('realm_id') != realm['id']):
            raise Refused('reset requires both original preparation receipts')
    providers = parent.realm_request('GET', '/identity-provider/instances')
    if len(providers) != 1 or providers[0]['alias'] != ALIAS:
        raise Refused('unexpected parent providers require operator inspection')
    state = record['linking']
    if state['account'] != one_client(parent, 'account')['id'] or state['default'] != p['defaultRole']['id']:
        raise Refused('original account roles no longer match')
    roles = {r['id']: r for r in parent.realm_request('GET', f"/clients/{state['account']}/roles")}
    for role in state['inherited'] + [r for item in state['direct'] for r in item['roles']]:
        if role['name'] not in LINK_ROLES or roles.get(role['id'], {}).get('name') != role['name']:
            raise Refused('reset can restore only original account-link roles')
    write_receipt(receipt, {'operation': 'reset-demo-broker', 'parent_id': p['id'], 'child_id': c['id'],
                           'application_issuer': application_issuer, 'realm_enabled': False})
    parent.realm_request('PUT', f'/identity-provider/instances/{ALIAS}', providers[0] | {'enabled': False})
    parent.reset_demo(profile(parent.issuer), receipt.with_name(receipt.stem + '-parent.json'), parent_baseline)
    child.reset_demo(profile(child.issuer), receipt.with_name(receipt.stem + '-child.json'), child_baseline)
    if state['inherited']:
        parent.realm_request('POST', f"/roles-by-id/{state['default']}/composites", state['inherited'])
    for item in state['direct']:
        if item['roles']:
            parent.realm_request('POST', f"/users/{item['user']}/role-mappings/clients/{state['account']}", item['roles'])
    action = next(a for a in parent.realm_request('GET', '/authentication/required-actions') if a['alias'] == 'idp_link')
    parent.realm_request('PUT', '/authentication/required-actions/idp_link', action | {
        k: state['action'][k] for k in ('enabled', 'defaultAction')})
    if (parent.realm_request('GET')['enabled'] or child.realm_request('GET')['enabled']
            or parent.realm_request('GET', f'/identity-provider/instances/{ALIAS}')['enabled']):
        raise Refused('reset readback failed; keep the deployment closed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['stage', 'check', 'bind', 'reset-demo'])
    parser.add_argument('--parent', required=True)
    parser.add_argument('--child', required=True)
    parser.add_argument('--application-issuer', required=True)
    parser.add_argument('--token-file', type=Path, required=True)
    parser.add_argument('--record', type=Path, required=True)
    parser.add_argument('--users-file', type=Path)
    parser.add_argument('--receipt', type=Path)
    parser.add_argument('--enrollment-file', type=Path)
    parser.add_argument('--parent-baseline', type=Path)
    parser.add_argument('--child-baseline', type=Path)
    args = parser.parse_args()
    try:
        token = private_read(args.token_file).decode().strip()
        parent, child = Admin(args.parent, token), Admin(args.child, token)
        if args.command == 'stage':
            if not args.users_file:
                raise Refused('explicit private demo user provisioning is required')
            stage(parent, child, args.application_issuer, json.loads(private_read(args.users_file)), args.record)
        else:
            record = json.loads(private_read(args.record))
            if args.command == 'reset-demo':
                if not args.receipt or not args.parent_baseline or not args.child_baseline:
                    raise Refused('reset requires a new receipt and both original preparation receipts')
                reset_demo(parent, child, args.application_issuer, record, args.receipt,
                           json.loads(private_read(args.parent_baseline)), json.loads(private_read(args.child_baseline)))
            elif args.command == 'bind':
                if not args.receipt or not args.enrollment_file:
                    raise Refused('a new receipt and tested child enrollment are required')
                bind(parent, child, args.application_issuer, record, args.receipt,
                     json.loads(private_read(args.enrollment_file)))
            else:
                check(parent, child, args.application_issuer, record)
        print(json.dumps({'operation': args.command, 'application_issuer_unchanged': True,
                          'reopening_qualified': False, 'gnap_sessions_revoked': False}))
        return 0
    except (Refused, OSError, ValueError, KeyError, TypeError) as error:
        print(str(error) if isinstance(error, Refused) else 'Broker operation failed; private inputs suppressed')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
