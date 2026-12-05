"""Build the experiment's three-process WIC test against Lookout's pinned LO checkout."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
LO = "https://github.com/f1b0-gh/lo.git"
PIN = "701bb6ae3ecc2400ffb036d3fa4762a2ad9e9a68"
TEST = "independent_wic_processes_refuse_substitution_and_preserve_half_close"


def cached_repo():
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    for repo in (home / "git" / "db").glob("lo-*"):
        if subprocess.run(["git", "-C", repo, "cat-file", "-e", PIN + "^{commit}"],
                          stderr=subprocess.DEVNULL).returncode == 0:
            return str(repo)
    return LO


def build(run, source, jobs):
    if (run.parent != Path("/tmp/lookout") or run.resolve() != run or not run.is_dir()
            or run.stat().st_uid != os.getuid() or run.stat().st_mode & 0o077):
        raise ValueError("expected an owned private /tmp/lookout/<run> directory")
    if jobs < 1:
        raise ValueError("jobs must be positive")
    os.umask(0o077)
    default_env = dict(os.environ, TMPDIR=str(run), CARGO_TARGET_DIR=str(run / "wic-target"),
                       CARGO_PROFILE_TEST_OPT_LEVEL="2", CARGO_PROFILE_TEST_DEBUG="0",
                       CARGO_PROFILE_TEST_INCREMENTAL="false")
    checkout = Path(tempfile.mkdtemp(prefix="wic-source-", dir=run))
    def command(*args, **kwargs):
        return subprocess.run(args, cwd=checkout, env=default_env, check=True, **kwargs)

    command("git", "init", "--quiet")
    command("git", "fetch", "--quiet", "--depth=1", source, PIN)
    command("git", "checkout", "--quiet", "--detach", PIN)
    command("git", "apply", HERE / "wic-fixture.patch")
    manifest = checkout / "crates" / "mssp-wic-fixture"
    manifest.mkdir()
    shutil.copyfile(HERE / "fixture.toml", manifest / "Cargo.toml")
    shutil.copyfile(HERE / "pivot.rs",
                    checkout / "crates" / "lo-hop" / "tests" / "wic_rendezvous_process" / "pivot.rs")

    # Cargo selects the artifact built for this invocation, even with a reused target directory.
    messages = checkout / "artifacts.jsonl"
    with messages.open("w") as output:
        command("cargo", "test", "--locked", "--jobs", str(jobs), "-p", "mssp-wic-fixture",
                "--test", "mssp_wic", "--no-run", "--message-format", "json-render-diagnostics",
                stdout=output)
    artifacts = [json.loads(line) for line in messages.read_text().splitlines()]
    (binary,) = [Path(row["executable"]) for row in artifacts if row["reason"] == "compiler-artifact"
                 and row["target"]["name"] == "mssp_wic" and row.get("executable")]
    listed = command(binary, "--list", capture_output=True, text=True).stdout.splitlines()
    if (TEST + ": test" not in listed or "wic_process_child: test" not in listed
            or "pivot::ndjson_frames_are_complete_bounded_and_separate: test" not in listed):
        raise ValueError("a required WIC fixture test is absent")
    command(binary, "--exact", "pivot::ndjson_frames_are_complete_bounded_and_separate")
    target = run / "mssp-wic"
    with tempfile.NamedTemporaryFile(prefix=".mssp-wic-", dir=run, delete=False) as staging:
        temporary = Path(staging.name)
    try:
        shutil.copy2(binary, temporary)
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    print(target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--lo-repository", help="local Git object source for the pinned LO revision")
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    build(args.run, args.lo_repository or cached_repo(), args.jobs)
