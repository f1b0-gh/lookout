#!/usr/bin/env python3
"""Build pinned generation component and worker using only maintained sources.

Usage: build.py /tmp/lookout/<owned-run> [--native-target /tmp/lookout/<run>/target]
The printed artifact directory and descriptor pin become operator configuration.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess


def owned_directory(path):
    path = Path(os.path.abspath(path))
    if not path.is_relative_to('/tmp/lookout') or path == Path('/tmp/lookout'):
        raise ValueError('build directory must be below /tmp/lookout/<run>')
    # Reject symlinks in every existing ancestor, including /tmp/lookout.
    for part in reversed((path, *path.parents)):
        if part.exists() or part.is_symlink():
            info = part.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise ValueError('build directory has non-directory or symlink ancestor')
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.stat().st_uid != os.getuid():
        raise ValueError('build directory must be owned by this user')
    return path


def owned_file(path):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('native binary must have an absolute owned path')
    for part in (path, *path.parents):
        if stat.S_ISLNK(part.lstat().st_mode):
            raise ValueError('native binary must not have a symlink ancestor')
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        raise ValueError('native binary must be an owned regular file')
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('--native-target', type=Path)
    parser.add_argument('--component-target', type=Path, help='owned reusable WASI build cache; artifact output remains create-only')
    parser.add_argument('--worker', type=Path, help='explicit already-built optimized maintained worker')
    parser.add_argument('--binding-checker', type=Path, help='explicit already-built maintained generation-binding helper')
    args = parser.parse_args()
    if (args.worker is None) != (args.binding_checker is None):
        parser.error("--worker and --binding-checker must be supplied together")
    root = Path(__file__).resolve().parent
    workspace = root.parents[1]
    run = owned_directory(args.run)
    component_target = owned_directory(args.component_target or run / 'component-target')
    if args.worker is None:
        native = owned_directory(args.native_target or run / 'native-target')
        env = dict(os.environ, CARGO_TARGET_DIR=str(native))
        subprocess.run(['cargo', 'build', '--release', '-j2', '--locked', '--offline', '-p', 'lookout-generation',
                        '--bin', 'lookout-generation-worker', '--example', 'generation-binding'],
                       cwd=workspace, env=env, check=True)
        worker = owned_file(native / 'release/lookout-generation-worker')
        checker = owned_file(native / 'release/examples/generation-binding')
    else:
        worker = owned_file(args.worker)
        checker = owned_file(args.binding_checker)
    binding = subprocess.check_output([str(checker)], text=True).strip()
    if len(binding) != 64 or any(c not in '0123456789abcdef' for c in binding):
        raise ValueError('invalid binding-checker output')
    wasm_rustc = subprocess.check_output(['rustup', 'which', '--toolchain', 'nightly-2026-10-29', 'rustc'], text=True).strip()
    subprocess.run(['rustup', 'run', 'nightly-2026-10-29', 'cargo', 'build', '-j2', '--locked', '--offline',
                    '--release', '--target', 'wasm32-wasip3', '-p', 'lookout-generation-component'],
                   cwd=workspace, env=dict(os.environ, CARGO_TARGET_DIR=str(component_target), RUSTC=wasm_rustc), check=True)
    component = (component_target / 'wasm32-wasip3/release/lookout_generation_component.wasm').read_bytes()
    digest = hashlib.sha256(component).hexdigest()
    installed = owned_directory(run / 'generation-artifacts')
    components = owned_directory(installed / 'components')
    reference = {'binding': binding, 'tool': 'generation.propose'}
    descriptor = {'format': 1, 'component': digest, 'imports': {'provider': reference},
                  'exports': {'generate': reference}}
    pin = hashlib.sha256(json.dumps(descriptor, separators=(',', ':')).encode()).hexdigest()
    # Never follow an existing output symlink or overwrite operator material.
    for path, data in [(components / f'{digest}.wasm', component),
                       (components / f'{binding}.binding.json', (root / 'binding.json').read_bytes()),
                       (installed / 'artifact.json', (json.dumps({'descriptor': descriptor, 'pin': pin,
                        'binding': binding}, indent=2) + '\n').encode())]:
        with path.open('xb') as output:
            output.write(data)
    print(json.dumps({'artifact_directory': str(installed), 'artifact_pin': pin,
                      'worker': str(worker)}))


if __name__ == '__main__':
    main()
