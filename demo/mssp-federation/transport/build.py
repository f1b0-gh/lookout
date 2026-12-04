"""Build the four-role rendezvous fixture in a fresh private directory from the pinned LO source."""
import argparse
import json
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent

spec = spec_from_file_location("single_relay_build", HERE.parent / "relay" / "build.py")
baseline = module_from_spec(spec)
spec.loader.exec_module(baseline)


def stage(run, repository):
    src = run / "lo"
    subprocess.run(["git", "init", "--quiet", str(src)], check=True)
    def git(*args):
        subprocess.run(["git", "-C", src, *args], check=True)
    git("fetch", "--quiet", "--depth=1", repository, baseline.PIN)
    git("checkout", "--quiet", "--detach", baseline.PIN)
    git("apply", "--include=Cargo.toml", "--include=Cargo.lock",
        HERE.parent / "relay" / "wic-fixture.patch")
    suite = src / "crates" / "mssp-wic-fixture"
    suite.mkdir()
    manifest = (HERE.parent / "relay" / "fixture.toml").read_text()
    (suite / "Cargo.toml").write_text(manifest.replace("../lo-hop/tests/wic_rendezvous_process.rs", "multi.rs"))
    custody = src / "crates/lo-hop/tests/wic_rendezvous_process/custody.rs"
    original = custody.read_text()
    mapping = '"service" => 2,\n            "client" => 3,'
    if original.count(mapping) != 1:
        raise ValueError("pinned LO custody role table changed")
    custody.write_text(original.replace(mapping, '"X1" => 2,\n            "Y" => 3,\n            "X2" => 4,'))
    shutil.copyfile(src / "scripts/routing-network.py", run / "routing-network.py")
    return suite


def build(run, repository, jobs):
    if (run.parent != Path("/tmp/lookout") or run.resolve(strict=True) != run
            or run.stat().st_uid != os.getuid() or run.stat().st_mode & 0o077
            or any(run.iterdir())):
        raise ValueError("build requires a new private /tmp/lookout/<run> directory")
    suite = stage(run, repository)
    for path in HERE.glob("*.rs"):
        shutil.copy(path, suite)
    env = dict(os.environ, TMPDIR=str(run), CARGO_TARGET_DIR=str(run / "target"),
               CARGO_PROFILE_TEST_OPT_LEVEL="1", CARGO_PROFILE_TEST_DEBUG="0",
               CARGO_PROFILE_TEST_INCREMENTAL="false")
    with (run / "artifacts.jsonl").open("x") as out:
        subprocess.run(["cargo", "test", "--locked", "--jobs", str(jobs), "-p", "mssp-wic-fixture",
                        "--test", "mssp_wic", "--no-run", "--message-format", "json-render-diagnostics"],
                       cwd=suite, stdout=out, check=True, env=env)
    entries = (json.loads(line) for line in (run / "artifacts.jsonl").read_text().splitlines())
    binary, = (row["executable"] for row in entries if row.get("executable") and
               row.get("target", {}).get("name") == "mssp_wic")
    listed = subprocess.check_output([binary, "--list"], env=env, text=True).splitlines()
    frame_test = "bridge::frames_reject_overflow_and_truncation"
    if not {frame_test + ": test", "transport_role: test"} <= set(listed):
        raise ValueError("missing protected transport role or frame boundary test")
    subprocess.run([binary, "--exact", frame_test], check=True, env=env)
    shutil.copy2(binary, run / "transport")
    print(run / "transport", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--lo-repository", default=baseline.cached_repo())
    parser.add_argument("--jobs", default=2, type=int)
    args = parser.parse_args()
    build(args.run, args.lo_repository, args.jobs)
