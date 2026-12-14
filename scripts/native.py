#!/usr/bin/env python3
"""Run a command using the toolchain of the pinned GNAP dependency."""
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parent.parent
target = Path(os.environ.get("CARGO_TARGET_DIR", ""))
if (not target.is_absolute() or len(target.parts) < 5
        or target.parts[1:3] != ("tmp", "lookout") or target.resolve() != target):
    sys.exit("Set CARGO_TARGET_DIR to /tmp/lookout/<owned-run>/target")
run = Path(*target.parts[:4])
for path in (Path("/tmp/lookout"), run):
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.getuid():
        sys.exit("The Lookout temporary root and run must be owned non-symlink directories")
if any(path.is_symlink() for path in (target, *target.parents)):
    sys.exit("CARGO_TARGET_DIR must not traverse a symlink")
if len(sys.argv) < 2:
    sys.exit("Usage: scripts/native.py setup | <command> [arguments]")
temporary = run / "tmp"
temporary.mkdir(mode=0o700, exist_ok=True)
if temporary.is_symlink() or not temporary.is_dir() or temporary.stat().st_uid != os.getuid():
    sys.exit("The run's temporary directory must be an owned non-symlink directory")
# Scoped to this command and its children, including the native-library probe.
child_env = dict(os.environ, TMPDIR=str(temporary))
metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=root, env=child_env
))
host = next(p for p in metadata["packages"] if p["name"] == "lo-gnap-host")
gnap = Path(host["manifest_path"]).parents[3]
os.chdir(root)
if sys.argv[1] == "setup":
    if len(sys.argv) != 2:
        sys.exit("Usage: scripts/native.py setup")
    setup = gnap / "scripts/setup-dev"
    os.execve(setup, [str(setup)], child_env)
os.execve(gnap / "scripts/with-native-openssl", [str(gnap / "scripts/with-native-openssl"), *sys.argv[1:]], child_env)
