"""Real OpenSSL and NSS provisioning checks; all artifacts stay in LOOKOUT_RUN."""
import hashlib
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(shutil.which('openssl'), 'OpenSSL is required')
class LocalTls(unittest.TestCase):
    def setUp(self):
        parent = Path(os.environ['LOOKOUT_RUN'])
        self.assertEqual(parent.resolve(), parent)
        self.assertEqual(parent.stat().st_uid, os.getuid())
        self.temp = tempfile.TemporaryDirectory(prefix='tls-test.', dir=parent)
        self.addCleanup(self.temp.cleanup)
        self.run = Path(self.temp.name)
        self.ca = self.run / 'ca'
        self.leaf = self.run / 'leaf'

    def cli(self, *args, ok=True, env=None):
        result = subprocess.run(['python3', str(ROOT / 'scripts/tls.py'), *map(str, args)],
                                capture_output=True, text=True, timeout=20, env=env)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def openssl(self, *args, ok=True):
        result = subprocess.run(['openssl', *map(str, args)], capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result.stdout

    def test_default_chain_names_extensions_and_distinct_private_keys(self):
        self.cli('init-ca', self.ca)
        before = {p.name: p.read_bytes() for p in self.ca.iterdir()}
        self.cli('issue', self.ca, self.leaf)
        for option, name in (('-verify_hostname', 'localhost'), ('-verify_ip', '127.0.0.1'),
                             ('-verify_ip', '::1')):
            self.openssl('verify', '-x509_strict', '-purpose', 'sslserver', '-CAfile',
                         self.ca / 'ca.pem', option, name, self.leaf / 'server.pem')
        self.openssl('verify', '-CAfile', self.ca / 'ca.pem', '-verify_hostname',
                     'wrong.example', self.leaf / 'server.pem', ok=False)
        other = self.run / 'other'
        self.cli('init-ca', other)
        self.openssl('verify', '-CAfile', other / 'ca.pem', self.leaf / 'server.pem', ok=False)
        root_text = self.openssl('x509', '-in', self.ca / 'ca.pem', '-noout', '-text')
        leaf_text = self.openssl('x509', '-in', self.leaf / 'server.pem', '-noout', '-text')
        for certificate in (root_text, leaf_text):
            self.assertIn('ASN1 OID: secp384r1', certificate)
            self.assertIn('Signature Algorithm: ecdsa-with-SHA384', certificate)
        self.assertIn('CA:TRUE, pathlen:0', root_text)
        self.assertIn('Certificate Sign, CRL Sign', root_text)
        self.assertIn('CA:FALSE', leaf_text)
        self.assertIn('TLS Web Server Authentication', leaf_text)
        self.assertIn('X509v3 Authority Key Identifier', leaf_text)
        self.assertIn('X509v3 Subject Key Identifier', leaf_text)
        for certificate in (self.ca / 'ca.pem', self.leaf / 'server.pem'):
            serial = self.openssl('x509', '-in', certificate, '-noout', '-serial').strip().split('=')[1]
            self.assertGreater(int(serial, 16), 0)
            self.assertLessEqual(int(serial, 16).bit_length(), 159)
        self.assertNotEqual((self.ca / 'ca-key.pem').read_bytes(), (self.leaf / 'server-key.pem').read_bytes())
        self.cli('issue', self.ca, self.run / 'renewal')
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.ca.iterdir()})
        for directory in (self.ca, self.leaf):
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            for file in directory.iterdir():
                self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_export_is_only_a_public_certificate_and_never_overwrites(self):
        self.cli('init-ca', self.ca)
        exported = self.run / 'root.pem'
        self.cli('export-ca', self.ca, exported)
        self.assertEqual(exported.read_bytes(), (self.ca / 'ca.pem').read_bytes())
        self.assertNotIn(b'PRIVATE KEY', exported.read_bytes())
        self.assertEqual(exported.stat().st_mode & 0o777, 0o644)
        before = exported.read_bytes()
        self.cli('export-ca', self.ca, exported, ok=False)
        self.cli('init-ca', self.ca, ok=False)
        self.cli('issue', self.ca, self.ca, ok=False)
        self.assertEqual(before, exported.read_bytes())

    @unittest.skipUnless(os.environ.get('NSS_CERTUTIL') or shutil.which('certutil'), 'NSS certutil is required')
    def test_import_ca_sets_chrome_tls_trust_and_repairs_it_on_repeat(self):
        certutil = os.environ.get('NSS_CERTUTIL') or shutil.which('certutil')
        db = self.run / '.pki' / 'nssdb'
        db.mkdir(mode=0o700, parents=True)
        nss = [certutil, '-d', 'sql:' + str(db)]
        subprocess.run([*nss, '-N', '--empty-password'], check=True)
        self.cli('init-ca', self.ca)
        root = self.run / 'public.pem'
        self.cli('export-ca', self.ca, root)
        der = ssl.PEM_cert_to_DER_cert(root.read_text())
        nick = 'Lookout Local TLS CA (' + hashlib.sha256(der).hexdigest()[:12].upper() + ')'
        env = dict(os.environ, HOME=str(self.run))
        cmd = ('import-ca', root, '--certutil', certutil)
        self.cli(*cmd, env=env)
        self.assertEqual(subprocess.check_output([*nss, '-L', '-n', nick, '-r']), der)
        subprocess.run([*nss, '-M', '-n', nick, '-t', ',,'], check=True)
        self.cli(*cmd, '--nss-db', db, env=env)
        self.cli(*cmd, env=env)
        rows = subprocess.check_output([*nss, '-L'], text=True).splitlines()
        self.assertEqual([row.split()[-1] for row in rows if row.startswith(nick)], ['C,,'])

        subprocess.run([*nss, '-D', '-n', nick], check=True)
        manual = 'Previously imported Lookout CA'
        subprocess.run([*nss, '-A', '-n', manual, '-i', root, '-t', ',C,'], check=True)
        self.cli(*cmd, env=env)
        rows = subprocess.check_output([*nss, '-L'], text=True).splitlines()
        self.assertEqual([row.split()[-1] for row in rows if row.startswith(manual)], ['C,C,'])

        self.cli('init-ca', self.run / 'other')
        other = self.run / 'other' / 'ca.pem'
        self.cli('import-ca', other, '--certutil', certutil, env=env, ok=False)
        self.assertEqual(subprocess.check_output([*nss, '-L', '-n', manual, '-r']), der)
        subprocess.run([*nss, '-D', '-n', manual], check=True)
        subprocess.run([*nss, '-A', '-n', nick, '-i', other, '-t', ',,'], check=True)
        self.cli(*cmd, env=env, ok=False)
        self.assertEqual(subprocess.check_output([*nss, '-L', '-n', nick, '-r']),
                         ssl.PEM_cert_to_DER_cert(other.read_text()))

    def test_import_refuses_private_material_before_accessing_the_store(self):
        self.cli('init-ca', self.ca)
        root = self.run / 'bundle.pem'
        root.write_bytes((self.ca / 'ca.pem').read_bytes() + (self.ca / 'ca-key.pem').read_bytes())
        probe = self.run / 'certutil'
        probe.write_text('#!/bin/sh\ntouch "$HOME/certutil-called"\n')
        probe.chmod(0o700)
        for name in ('cert9.db', 'key4.db'):
            (self.run / name).touch(mode=0o600)
        self.cli('import-ca', root, '--certutil', probe, '--nss-db', self.run,
                 env=dict(os.environ, HOME=str(self.run)), ok=False)
        self.assertFalse((self.run / 'certutil-called').exists())

    def test_explicit_sans_replace_loopback_defaults(self):
        self.cli('init-ca', self.ca)
        self.cli('issue', self.ca, self.leaf, '--dns', 'demo.example', '--ip', '192.0.2.7')
        self.openssl('verify', '-CAfile', self.ca / 'ca.pem', '-verify_hostname',
                     'demo.example', self.leaf / 'server.pem')
        self.openssl('verify', '-CAfile', self.ca / 'ca.pem', '-verify_ip',
                     '192.0.2.7', self.leaf / 'server.pem')
        self.openssl('verify', '-CAfile', self.ca / 'ca.pem', '-verify_hostname',
                     'localhost', self.leaf / 'server.pem', ok=False)

    def test_bad_names_and_validity_do_not_create_output(self):
        self.cli('init-ca', self.ca)
        for options in (('--dns', 'x\nCA:TRUE'), ('--dns', '*.example'), ('--dns', '-bad'),
                        ('--ip', '127.0.0.1/8'), ('--ip', 'fe80::1%eth0'),
                        ('--days', '0'), ('--days', '398')):
            with self.subTest(options=options):
                self.cli('issue', self.ca, self.leaf, *options, ok=False)
                self.assertFalse(self.leaf.exists())
        self.cli('init-ca', self.run / 'invalid', '--days', '3651', ok=False)

    def test_symlink_components_files_and_existing_destinations_are_refused(self):
        self.cli('init-ca', self.ca)
        linked = self.run / 'linked'
        linked.symlink_to(self.run, target_is_directory=True)
        self.cli('issue', linked / 'ca', self.leaf, ok=False)
        self.cli('issue', self.ca, linked / 'leaf', ok=False)
        self.cli('export-ca', self.ca, linked / 'root.pem', ok=False)
        original = self.ca / 'original.pem'
        (self.ca / 'ca.pem').rename(original)
        (self.ca / 'ca.pem').symlink_to(original)
        self.cli('issue', self.ca, self.leaf, ok=False)
        self.assertFalse(self.leaf.exists())
        self.assertFalse((self.run / 'root.pem').exists())

    def test_invalid_public_or_mismatched_issuer_is_refused_without_secret_diagnostics(self):
        self.cli('init-ca', self.ca)
        key = self.ca / 'ca-key.pem'
        key.chmod(0o644)
        self.cli('issue', self.ca, self.leaf, ok=False)
        key.chmod(0o600)
        other = self.run / 'other'
        self.cli('init-ca', other)
        key.write_bytes((other / 'ca-key.pem').read_bytes())
        self.cli('issue', self.ca, self.leaf, ok=False)
        (self.ca / 'ca.pem').write_text('private-secret-marker')
        result = self.cli('issue', self.ca, self.leaf, ok=False)
        self.assertNotIn('private-secret-marker', result.stdout + result.stderr)
        self.assertFalse(self.leaf.exists())

    def test_leaf_cannot_outlive_issuer(self):
        self.cli('init-ca', self.ca, '--days', '1')
        self.cli('issue', self.ca, self.leaf, '--days', '1', ok=False)
        self.assertFalse(self.leaf.exists())

    def test_expired_and_non_ca_issuer_are_refused(self):
        self.cli('init-ca', self.ca)
        self.cli('issue', self.ca, self.leaf)
        ca_cert = self.ca / 'ca.pem'
        original = ca_cert.read_bytes()
        # OpenSSL x509 refuses negative validity. Its CA utility can produce a
        # real, historically expired certificate with explicit start/end dates.
        request = self.run / 'expired.csr'
        request.write_text(self.openssl('req', '-new', '-key', self.ca / 'ca-key.pem',
                                       '-subj', '/CN=Lookout Local TLS CA'))
        (self.run / 'index').write_text('')
        (self.run / 'serial').write_text('01\n')
        config = self.run / 'expired.cnf'
        config.write_text(f'''[ca]
default_ca=local
[local]
database={self.run}/index
serial={self.run}/serial
new_certs_dir={self.run}
certificate={ca_cert}
private_key={self.ca}/ca-key.pem
default_md=sha384
policy=names
x509_extensions=extensions
[names]
commonName=supplied
[extensions]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
''')
        expired = self.run / 'expired-cert.pem'
        self.openssl('ca', '-selfsign', '-batch', '-config', config, '-in', request,
                     '-out', expired, '-notext', '-startdate', '20000101000000Z',
                     '-enddate', '20010101000000Z')
        ca_cert.write_bytes(expired.read_bytes())
        self.cli('issue', self.ca, self.run / 'expired', ok=False)
        self.cli('export-ca', self.ca, self.run / 'expired.pem', ok=False)
        self.assertFalse((self.run / 'expired').exists())
        ca_cert.write_bytes(original)
        ca_cert.write_bytes((self.leaf / 'server.pem').read_bytes())
        (self.ca / 'ca-key.pem').write_bytes((self.leaf / 'server-key.pem').read_bytes())
        self.cli('issue', self.ca, self.run / 'not-ca', ok=False)
        self.assertFalse((self.run / 'not-ca').exists())

    def test_export_strips_extra_private_pem_blocks_without_reading_ca_key(self):
        self.cli('init-ca', self.ca)
        root = self.ca / 'ca.pem'
        original = root.read_bytes()
        root.write_bytes(original + (self.ca / 'ca-key.pem').read_bytes())
        (self.ca / 'ca-key.pem').unlink()
        exported = self.run / 'public.pem'
        self.cli('export-ca', self.ca, exported)
        self.assertEqual(exported.read_bytes(), original)

    def test_oversized_issuer_and_command_output_are_refused_and_cleaned_up(self):
        self.cli('init-ca', self.ca)
        (self.ca / 'ca.pem').write_bytes(b'x' * 262145)
        self.cli('issue', self.ca, self.leaf, ok=False)
        self.assertFalse(self.leaf.exists())
        binary = self.run / 'bin'
        binary.mkdir()
        fake = binary / 'openssl'
        fake.write_text('#!/usr/bin/python3\nimport os\nos.write(1, b"x" * 300000)\n')
        fake.chmod(0o700)
        environment = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ['PATH'])
        self.cli('init-ca', self.run / 'oversized', env=environment, ok=False)
        self.assertFalse((self.run / 'oversized').exists())

    def test_stalled_command_is_bounded_and_diagnostics_are_private(self):
        binary = self.run / 'bin'
        binary.mkdir()
        fake = binary / 'openssl'
        fake.write_text('#!/usr/bin/python3\nimport sys,time\n'
                        'print("private-command-marker", file=sys.stderr, flush=True)\ntime.sleep(30)\n')
        fake.chmod(0o700)
        environment = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ['PATH'])
        result = self.cli('init-ca', self.ca, env=environment, ok=False)
        self.assertNotIn('private-command-marker', result.stdout + result.stderr)
        self.assertFalse(self.ca.exists())

    def test_bundled_same_subject_signer_cannot_make_an_exportable_root(self):
        self.cli('init-ca', self.ca)
        signer = self.run / 'signer'
        self.cli('init-ca', signer)
        extensions = self.run / 'root.cnf'
        extensions.write_text('basicConstraints=critical,CA:TRUE,pathlen:1\n'
                              'keyUsage=critical,keyCertSign,cRLSign\n'
                              'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n')
        signer_cert = self.openssl('x509', '-in', signer / 'ca.pem', '-signkey', signer / 'ca-key.pem',
                                   '-days', '3650', '-extfile', extensions)
        (signer / 'ca.pem').write_text(signer_cert)
        extensions.write_text(extensions.read_text().replace('pathlen:1', 'pathlen:0'))
        request = self.run / 'self-issued.csr'
        request.write_text(self.openssl('req', '-new', '-key', self.ca / 'ca-key.pem',
                                       '-subj', '/CN=Lookout Local TLS CA'))
        certificate = self.openssl('x509', '-req', '-in', request, '-CA', signer / 'ca.pem',
                                   '-CAkey', signer / 'ca-key.pem', '-set_serial', '2',
                                   '-days', '365', '-extfile', extensions)
        for bundled in (True, False):
            with self.subTest(bundled=bundled):
                leaf = self.run / f'leaf-{bundled}'
                public = self.run / f'public-{bundled}.pem'
                (self.ca / 'ca.pem').write_text(certificate + (signer_cert if bundled else ''))
                self.cli('issue', self.ca, leaf, ok=False)
                self.cli('export-ca', self.ca, public, ok=False)
                self.assertFalse(leaf.exists())
                self.assertFalse(public.exists())

    def test_issuance_and_export_require_a_p384_sha384_root(self):
        for name, algorithm, params, digest in (
                ('rsa', 'RSA', 'rsa_keygen_bits:2048', '-sha384'),
                ('p256', 'EC', 'ec_paramgen_curve:P-256', '-sha384'),
                ('p521', 'EC', 'ec_paramgen_curve:P-521', '-sha384'),
                ('sha256', 'EC', 'ec_paramgen_curve:P-384', '-sha256')):
            with self.subTest(name=name):
                ca = self.run / name
                ca.mkdir(mode=0o700)
                key = ca / 'ca-key.pem'
                key.write_text(self.openssl('genpkey', '-algorithm', algorithm, '-pkeyopt', params))
                key.chmod(0o600)
                cert = ca / 'ca.pem'
                cert.write_text(self.openssl('req', '-new', '-x509', digest, '-key', key,
                    '-subj', '/CN=Lookout Local TLS CA', '-days', '3650',
                    '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
                    '-addext', 'subjectKeyIdentifier=hash',
                    '-addext', 'authorityKeyIdentifier=keyid:always'))
                cert.chmod(0o600)
                leaf = self.run / f'leaf-{name}'
                public = self.run / f'public-{name}.pem'
                self.cli('issue', ca, leaf, ok=False)
                self.cli('export-ca', ca, public, ok=False)
                self.assertFalse(leaf.exists())
                self.assertFalse(public.exists())


if __name__ == '__main__':
    unittest.main()
