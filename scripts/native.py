#!/usr/bin/env python3
"""Use Lookout's pinned Rust with the GNAP native OpenSSL environment."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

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
    sys.exit("Usage: scripts/native.py setup | fetch-tests | <command> [arguments]")
temporary = run / "tmp"
temporary.mkdir(mode=0o700, exist_ok=True)
if temporary.is_symlink() or not temporary.is_dir() or temporary.stat().st_uid != os.getuid():
    sys.exit("The run's temporary directory must be an owned non-symlink directory")
# Scoped to this command and its children, including the native-library probe.
with (root / "rust-toolchain.toml").open("rb") as toolchain:
    channel = tomllib.load(toolchain)["toolchain"]["channel"]
child_env = dict(os.environ, TMPDIR=str(temporary), RUSTUP_TOOLCHAIN=channel)
pins = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["metadata"]["native"]
packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]


def checkout(name, package, fetch):
    """Only use the upstream revision identified by the locked Git dependency."""
    revision = pins[name]
    sources = [p.get("source") for p in packages if p["name"] == package]
    expected = f"git+https://github.com/f1b0-gh/{name}.git?rev={revision}#{revision}"
    if sources != [expected]:
        sys.exit(f"Check the {name} revision against the locked {package} package")
    directory = run / name
    if fetch and not directory.exists():
        with tempfile.TemporaryDirectory(dir=temporary) as staging:
            repo = Path(staging) / name
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "fetch", "--depth=1", "--no-tags",
                            f"https://github.com/f1b0-gh/{name}.git", revision], cwd=repo, check=True)
            subprocess.run(["git", "checkout", "--detach", revision], cwd=repo, check=True)
            repo.rename(directory)
    if (directory.resolve() != directory or not directory.is_dir()
            or directory.stat().st_uid != os.getuid() or not (directory / ".git").is_dir()):
        sys.exit(f"Missing private {name} checkout. Run scripts/native.py setup or fetch-tests")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=directory, text=True)
    changes = subprocess.check_output(["git", "status", "--porcelain", "--ignored"], cwd=directory)
    if head.strip() != revision or changes:
        sys.exit(f"Unexpected {name} checkout. Use a fresh run directory")
    return directory


command = sys.argv[1]
if command in {"setup", "fetch-tests"} and len(sys.argv) != 2:
    sys.exit("Usage: scripts/native.py setup | fetch-tests | <command> [arguments]")
os.chdir(root)
gnap = checkout("gnap", "lo-gnap-host", command in {"setup", "fetch-tests"})
if command == "fetch-tests":
    checkout("lo-commons", "lo-ledger-vsr", True)
    sys.exit(0)
if command == "setup":
    setup = gnap / "scripts/setup-dev"
    os.execve(setup, [str(setup)], child_env)
# Nix puts its own rustc first on PATH. Restore the pinned toolchain inside the
# guard, including for commands that spawn Cargo.
compiler = subprocess.check_output(
    ["rustup", "which", "--toolchain", channel, "rustc"], env=child_env, text=True
).strip()
tool_bin = Path(compiler).parent
if not tool_bin.is_absolute() or not (tool_bin / "cargo").is_file():
    sys.exit("The pinned Rust toolchain is missing Cargo")
guard = gnap / "scripts/with-native-openssl"
launch = 'export PATH="$1:$PATH"; shift; exec "$@"'
os.execve(guard, [str(guard), "sh", "-c", launch, "lookout", str(tool_bin), *sys.argv[1:]], child_env)
