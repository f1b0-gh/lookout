#!/usr/bin/env python3
"""Provision an operator-owned local TLS CA and server certificates using OpenSSL."""
import argparse
from contextlib import contextmanager, ExitStack
import ipaddress
import os
from pathlib import Path
import re
import resource
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time

MAX_FILE = 262144
TIMEOUT = 10


class Refused(Exception):
    pass


def limits():
    for kind, value in ((resource.RLIMIT_AS, 256 * 1024 * 1024),
                        (resource.RLIMIT_CPU, 10), (resource.RLIMIT_CORE, 0),
                        (resource.RLIMIT_FSIZE, MAX_FILE), (resource.RLIMIT_NOFILE, 64)):
        resource.setrlimit(kind, (value, value))


def openssl(*args, fds=()):
    """Suppress diagnostics (which can contain private input), bound all output."""
    with subprocess.Popen(['openssl', *map(str, args)], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          pass_fds=fds, start_new_session=True, preexec_fn=limits) as child:
        output = bytearray()
        deadline = time.monotonic() + TIMEOUT
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise Refused()
                    chunk = os.read(child.stdout.fileno(), min(65536, MAX_FILE + 1 - len(output)))
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > MAX_FILE:
                        raise Refused()
            if child.wait(timeout=max(0.001, deadline - time.monotonic())) != 0:
                raise Refused()
            return bytes(output)
        finally:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()


def owned(metadata, directory=False):
    if (metadata.st_uid != os.getuid() or metadata.st_mode & 0o077
            or not (stat.S_ISDIR(metadata.st_mode) if directory else stat.S_ISREG(metadata.st_mode))
            or (not directory and (metadata.st_size > MAX_FILE or metadata.st_nlink != 1))):
        raise Refused()


@contextmanager
def directory(path, private=True):
    """Walk from / with O_NOFOLLOW and retain the directory handle for all I/O."""
    if not path.is_absolute() or '..' in path.parts:
        raise Refused()
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        if private:
            owned(os.fstat(fd), directory=True)
        else:
            metadata = os.fstat(fd)
            if metadata.st_uid != os.getuid() or metadata.st_mode & 0o022:
                raise Refused()
        yield fd
    finally:
        os.close(fd)


@contextmanager
def read_file(parent, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        owned(os.fstat(fd))
        yield fd
    finally:
        os.close(fd)


def fdpath(fd):
    return f'/proc/self/fd/{fd}'


@contextmanager
def memory_file(data):
    """Give OpenSSL a bounded, private snapshot without a temporary disk file."""
    if len(data) > MAX_FILE:
        raise Refused()
    with os.fdopen(os.memfd_create('lookout-tls', os.MFD_CLOEXEC), 'w+b') as stream:
        stream.write(data)
        stream.flush()
        yield stream.fileno()


@contextmanager
def root_certificate(source):
    with read_file(source, 'ca.pem') as original:
        raw = os.pread(original, MAX_FILE + 1, 0)
        if (len(raw) > MAX_FILE
                or len(re.findall(rb'-----BEGIN (?:TRUSTED )?CERTIFICATE-----', raw)) != 1):
            raise Refused()
        # Private PEM blocks may be present, but must never become trust material.
        # All checks, signing and export use this same single-certificate snapshot.
        with memory_file(raw) as snapshot:
            canonical = openssl('x509', '-in', fdpath(snapshot), '-outform', 'PEM', fds=(snapshot,))
    with memory_file(canonical) as cert:
        yield cert


def write_new(parent, name, data, public=False):
    if len(data) > MAX_FILE:
        raise Refused()
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644 if public else 0o600)
            os.fsync(stream.fileno())
    except BaseException:
        os.unlink(name, dir_fd=parent)
        raise


@contextmanager
def new_directory(path):
    with directory(path.parent) as parent:
        os.mkdir(path.name, mode=0o700, dir_fd=parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            yield fd
        except BaseException:
            for name in os.listdir(fd):
                os.unlink(name, dir_fd=fd)
            os.rmdir(path.name, dir_fd=parent)
            raise
        finally:
            os.close(fd)


def serial():
    # A positive DER INTEGER must fit in 20 octets, including its sign bit.
    return hex(secrets.randbelow((1 << 159) - 1) + 1)


def new_key(parent, name):
    write_new(parent, name, openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256'))


def init_ca(destination, days):
    if not 1 <= days <= 3650:
        raise Refused()
    with new_directory(destination) as output:
        new_key(output, 'ca-key.pem')
        with read_file(output, 'ca-key.pem') as key:
            certificate = openssl('req', '-new', '-x509', '-sha256', '-key', fdpath(key),
                                  '-subj', '/CN=Lookout Local TLS CA', '-days', days,
                                  '-set_serial', serial(),
                                  '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                                  '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
                                  '-addext', 'subjectKeyIdentifier=hash',
                                  '-addext', 'authorityKeyIdentifier=keyid:always', fds=(key,))
        write_new(output, 'ca.pem', certificate)


def validate_ca(cert, key=None, days=0):
    cert_public = openssl('x509', '-in', fdpath(cert), '-pubkey', '-noout', fds=(cert,))
    with memory_file(cert_public) as public:
        key_details = openssl('pkey', '-pubin', '-in', fdpath(public), '-text_pub', '-noout',
                              fds=(public,)).splitlines()
    if b'ASN1 OID: prime256v1' not in key_details:
        raise Refused()
    openssl('verify', '-x509_strict', '-check_ss_sig', '-CAfile', fdpath(cert),
            '-no-CApath', '-no-CAstore', fdpath(cert), fds=(cert,))
    # Include a minute of issuance margin so the leaf never extends past its root.
    openssl('x509', '-in', fdpath(cert), '-checkend', days * 86400 + 60, '-noout', fds=(cert,))
    extensions = openssl('x509', '-in', fdpath(cert), '-noout', '-ext',
                         'basicConstraints,keyUsage', fds=(cert,))
    if (b'CA:TRUE, pathlen:0' not in extensions
            or b'Certificate Sign' not in extensions):
        raise Refused()
    identity = openssl('x509', '-in', fdpath(cert), '-noout', '-subject', '-issuer',
                       '-nameopt', 'RFC2253', fds=(cert,)).splitlines()
    if len(identity) != 2 or identity[0].removeprefix(b'subject=') != identity[1].removeprefix(b'issuer='):
        raise Refused()
    if key is not None:
        key_public = openssl('pkey', '-in', fdpath(key), '-pubout', fds=(key,))
        if cert_public != key_public:
            raise Refused()


def san_names(dns, ips):
    if not dns and not ips:
        dns, ips = ['localhost'], ['127.0.0.1', '::1']
    if len(dns) + len(ips) > 32:
        raise Refused()
    values = []
    for name in dns:
        if (len(name) > 253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',
                                                   label) for label in name.split('.'))):
            raise Refused()
        values.append('DNS:' + name.lower())
    for value in ips:
        if '%' in value:
            raise Refused()
        values.append('IP:' + str(ipaddress.ip_address(value)))
    return ','.join(dict.fromkeys(values))


def issue(ca, destination, days, dns, ips):
    if not 1 <= days <= 397:
        raise Refused()
    names = san_names(dns, ips)
    with ExitStack() as stack:
        source = stack.enter_context(directory(ca))
        root = stack.enter_context(root_certificate(source))
        root_key = stack.enter_context(read_file(source, 'ca-key.pem'))
        validate_ca(root, root_key, days)
        output = stack.enter_context(new_directory(destination))
        new_key(output, 'server-key.pem')
        key = stack.enter_context(read_file(output, 'server-key.pem'))
        request = openssl('req', '-new', '-sha256', '-key', fdpath(key),
                          '-subj', '/CN=Lookout Local TLS Server', fds=(key,))
        write_new(output, 'request.pem', request)
        write_new(output, 'extensions.cnf', (
            'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
            'extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\n'
            'authorityKeyIdentifier=keyid:always\nsubjectAltName=' + names + '\n').encode())
        csr = stack.enter_context(read_file(output, 'request.pem'))
        extensions = stack.enter_context(read_file(output, 'extensions.cnf'))
        certificate = openssl('x509', '-req', '-sha256', '-in', fdpath(csr),
                              '-CA', fdpath(root), '-CAkey', fdpath(root_key),
                              '-set_serial', serial(), '-days', days, '-extfile', fdpath(extensions),
                              fds=(csr, root, root_key, extensions))
        write_new(output, 'server.pem', certificate)
        cert = stack.enter_context(read_file(output, 'server.pem'))
        openssl('verify', '-x509_strict', '-purpose', 'sslserver', '-CAfile', fdpath(root),
                '-no-CApath', '-no-CAstore', fdpath(cert), fds=(root, cert))
        os.unlink('request.pem', dir_fd=output)
        os.unlink('extensions.cnf', dir_fd=output)


def export_ca(ca, destination):
    with directory(ca) as source, root_certificate(source) as cert:
        validate_ca(cert)
        # Re-encode only the certificate, even if a private input PEM has extra blocks.
        public = openssl('x509', '-in', fdpath(cert), '-outform', 'PEM', fds=(cert,))
        with directory(destination.parent, private=False) as output:
            write_new(output, destination.name, public, public=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    init = commands.add_parser('init-ca', help='Create a separate private root key and CA certificate')
    init.add_argument('destination', type=Path)
    init.add_argument('--days', type=int, default=3650, help='Root validity: 1..3650 days (default 3650)')
    leaf = commands.add_parser('issue', help='Issue a fresh server key and certificate')
    leaf.add_argument('ca', type=Path)
    leaf.add_argument('destination', type=Path)
    leaf.add_argument('--days', type=int, default=30, help='Leaf validity: 1..397 days (default 30)')
    leaf.add_argument('--dns', action='append', default=[], help='DNS SAN; repeatable; explicit SANs replace defaults')
    leaf.add_argument('--ip', action='append', default=[], help='IP SAN; repeatable; defaults are localhost and loopbacks')
    export = commands.add_parser('export-ca', help='Export only the public root certificate; never install trust')
    export.add_argument('ca', type=Path)
    export.add_argument('destination', type=Path)
    args = parser.parse_args()
    try:
        # Absolute paths only; reject traversal before directory creation or file access.
        for path in (args.destination, getattr(args, 'ca', args.destination)):
            if not path.is_absolute() or '..' in path.parts or path.name in ('', '.', '..'):
                raise Refused()
        if args.command == 'init-ca':
            init_ca(args.destination, args.days)
        elif args.command == 'issue':
            issue(args.ca, args.destination, args.days, args.dns, args.ip)
        else:
            export_ca(args.ca, args.destination)
    except (Refused, OSError, ValueError, subprocess.SubprocessError):
        print('TLS provisioning refused; check paths, permissions, issuer, names, validity and OpenSSL 3 availability.',
              file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
