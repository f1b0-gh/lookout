#!/usr/bin/env python3
"""Export operator-owned Nickel once into a new private deployment JSON file.

Nickel is trusted deployment code, not a sandbox for user-supplied programs.
Rust remains responsible for semantic checks and private secret-file resolution.
"""
import argparse
import json
import math
import os
from pathlib import Path
import resource
import selectors
import signal
import stat
import subprocess
import sys
import time

MAX_FILE = 262144
CONTRACT = Path(__file__).resolve().parents[1] / 'config/deployment-contract.ncl'


class InvalidConfiguration(Exception):
    pass


def private_path(path, directory=False):
    metadata = path.lstat()
    if (not path.is_absolute() or path.resolve() != path
            or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077
            or not (stat.S_ISDIR(metadata.st_mode) if directory else stat.S_ISREG(metadata.st_mode))
            or (not directory and metadata.st_size > MAX_FILE)):
        raise InvalidConfiguration()


def child_limits():
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def evaluate(source, nickel, timeout):
    deadline = time.monotonic() + timeout
    with subprocess.Popen([nickel, 'export', '--format', 'json', '--apply-contract',
                           str(CONTRACT), str(source)], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          start_new_session=True, preexec_fn=child_limits) as process:
        try:
            output = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise InvalidConfiguration()
                    chunk = os.read(process.stdout.fileno(), min(65536, MAX_FILE + 1 - len(output)))
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > MAX_FILE:
                        raise InvalidConfiguration()
            if process.wait(timeout=max(0.001, deadline - time.monotonic())) != 0:
                raise InvalidConfiguration()
            return bytes(output)
        finally:
            # Also terminate any descendants if a configured executable misbehaves.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def export(source, destination, nickel, timeout):
    private_path(source)
    private_path(destination.parent, directory=True)
    if (not destination.is_absolute() or destination.resolve() != destination
            or os.path.lexists(destination) or not math.isfinite(timeout) or not 0 < timeout <= 30):
        raise InvalidConfiguration()
    output = evaluate(source, nickel, timeout)
    # Validate the output independently before publication, even for a wrong executable.
    value = json.loads(output)
    required = {'origin', 'listen', 'issuer', 'client_id', 'state', 'site', 'certificate',
                'private_key', 'resource', 'policy'}
    if (not isinstance(value, dict) or not required <= value.keys()
            or value.keys() - required - {'access', 'issuer_ca_file', 'database', 'database_file', 'generation_file', 'capacity_file', 'hunts_file', 'source_file', 'site_alerts_file', 'site_alerts_staging_file', 'security_events_file'}
            or value.get('access', 'loopback') not in ('loopback', 'private_network')
            or ('site_alerts_file' in value and 'site_alerts_staging_file' in value)
            or ('database' in value) == ('database_file' in value)
            or any(not isinstance(item, str) or not item for item in value.values())):
        raise InvalidConfiguration()
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(output)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        destination.unlink()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--nickel', default='nickel', help='Nickel executable (1.18 or newer)')
    parser.add_argument('--timeout', type=float, default=10, help='Evaluation seconds, at most 30')
    args = parser.parse_args()
    try:
        export(args.source, args.destination, args.nickel, args.timeout)
    except (InvalidConfiguration, OSError, ValueError, RecursionError, subprocess.SubprocessError):
        # Nickel diagnostics may contain source values, including inline credentials.
        print('Configuration export refused; check the private input, contract, paths and evaluation limits.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
