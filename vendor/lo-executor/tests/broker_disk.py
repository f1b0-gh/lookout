#!/usr/bin/env python3
"""Qualify broker recovery with real, separately capped tmpfs filesystems.

Run on Linux with bubblewrap user namespaces enabled. Requires the built worker
path as the sole argument. The test owns only a temporary incoming directory;
the two capped filesystems disappear with its namespace. No cloud or container
daemon is used. This is storage qualification, not LO authority admission.
"""
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode()


def child():
    artifact = json.loads(Path("/incoming/artifact.json").read_bytes())
    descriptor, pin = artifact["descriptor"], artifact["pin"]
    for directory, capacity in [("/artifacts", 262144), ("/control", 65536)]:
        stat = os.statvfs(directory)
        assert stat.f_blocks * stat.f_frsize == capacity, (directory, stat)

    def call(operation):
        result = subprocess.run(
            ["/broker", "broker", "/control", "/artifacts", "/incoming"],
            input=encoded({"format": 1, "operation": operation}),
            capture_output=True, check=True, timeout=15, env={},
        )
        return json.loads(result.stdout)

    token = "d" * 64
    assert call({"kind": "initialize", "token": token})["Ok"]["accepting"]
    first = call({"kind": "stage", "descriptor": descriptor, "approved": pin})
    assert first["Ok"]["pin"] == pin, first
    # Each immutable package includes its own bytes. Both packages cannot fit.
    newer = dict(descriptor, actions={"alerts.review-v2": "summarize"})
    new_pin = hashlib.sha256(encoded(newer)).hexdigest()
    refused = call({"kind": "stage", "descriptor": newer, "approved": new_pin})
    assert "Err" in refused and "No space left" in refused["Err"], refused
    assert not Path("/artifacts", new_pin).exists()
    assert call({"kind": "inspect", "pin": pin})["Ok"]["pin"] == pin

    payload = '{"alerts":[],"inventory":{"devices":[]}}'
    start = {
        "request": {
            "worker": "worker", "deployment": "tmpfs-qualification",
            "incarnation": "a" * 64, "sequence": 1,
            "binding": {
                "task": "task", "invocation": "invocation", "attempt": 1,
                "generation": 1, "package": pin, "action": "alerts.review",
                "input_digest": hashlib.sha256(payload.encode()).hexdigest(),
                "context_digest": "b" * 64, "not_after": 4102444800,
            },
        },
        "input": payload,
    }
    completed = call({"kind": "execute", "start": start})["Ok"]
    assert completed["record"]["phase"] == "completed", completed
    assert json.loads(completed["record"]["result"]["Ok"]) == {
        "high_priority": 0, "matched_assets": 0,
    }
    observe = {
        "kind": "observe", "request": start["request"],
        "request_digest": completed["record"]["request_digest"],
    }
    filler = Path("/control/fill")
    def fill_control():
        with filler.open("wb", buffering=0) as output:
            try:
                for _ in range(32):
                    output.write(bytes(4096))
            except OSError as error:
                assert error.errno == errno.ENOSPC, error
            else:
                raise AssertionError("control storage did not enforce its hard cap")

    fill_control()
    changed = json.loads(json.dumps(start))
    changed["request"]["sequence"] = 2
    refused = call({"kind": "execute", "start": changed})
    assert "Err" in refused and "No space left" in refused["Err"], refused
    assert call(observe)["Ok"] == completed
    filler.unlink()
    assert call(observe)["Ok"] == completed
    assert "Err" in call({"kind": "execute", "start": start})
    # Even an incomplete dispatch remains occupied. Its files may be empty.
    incomplete = [p for p in Path("/control").iterdir()
                  if p.is_dir() and p.name != ".lifecycle" and not (p / "result.json").exists()]
    assert len(incomplete) == 1, incomplete
    retry = call({"kind": "execute", "start": changed})
    assert "File exists" in retry.get("Err", ""), retry
    # Refill before sealing so both dispatch occupancy and full-capacity sealing
    # are independently observed, not masked by the one-way mutation gate.
    fill_control()
    assert call({"kind": "seal", "token": token}) == {
        "Ok": {"token": token, "accepting": False},
    }
    assert call(observe)["Ok"] == completed
    filler.unlink()
    print("PASS: 256 KiB artifacts / 64 KiB control enforce ENOSPC; original result survives; incomplete dispatch cannot run again; seal succeeded at ENOSPC")


def main():
    if sys.argv[1:] == ["--child"]:
        child()
        return
    if len(sys.argv) != 2:
        raise SystemExit("usage: broker_disk.py /absolute/path/to/lo-executor-worker")
    worker = Path(sys.argv[1]).resolve(strict=True)
    fixture = Path(__file__).resolve().parent / "fixtures/summary"
    with tempfile.TemporaryDirectory(prefix="lo-broker-disk-") as temporary:
        incoming = Path(temporary)
        shutil.copyfile(fixture / "artifact.json", incoming / "artifact.json")
        for component in (fixture / "components").glob("*.wasm"):
            shutil.copyfile(component, incoming / component.name)
        command = ["/usr/bin/prlimit", "--as=2147483648", "--cpu=20", "--",
                   "/usr/bin/bwrap", "--unshare-all", "--die-with-parent",
                   "--new-session", "--clearenv"]
        for path in ["/usr", "/lib", "/lib64", "/nix/store"]:
            if Path(path).exists():
                command += ["--ro-bind", path, path]
        command += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                    "--ro-bind", str(worker), "/broker",
                    "--ro-bind", str(Path(__file__).resolve()), "/test.py",
                    "--ro-bind", str(incoming), "/incoming",
                    "--size", "262144", "--tmpfs", "/artifacts",
                    "--size", "65536", "--tmpfs", "/control",
                    "--chdir", "/", "/usr/bin/python3", "/test.py", "--child"]
        subprocess.run(command, check=True, timeout=90, env={})


if __name__ == "__main__":
    main()
