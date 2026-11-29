#!/usr/bin/env python3
"""Actual intake ENOSPC on an owned namespace; no remote authority is inferred."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def child():
    def call(mode, body, *args):
        output = subprocess.run(
            ["/broker", mode, "/control", "/artifacts", "/incoming", *args],
            input=body, capture_output=True, check=True, timeout=15, env={},
        )
        return json.loads(output.stdout)

    def lifecycle(kind):
        return call("broker", json.dumps({"format": 1, "operation": {
            "kind": kind, "token": "a" * 64,
        }}).encode())

    stat = __import__("os").statvfs("/incoming")
    assert stat.f_blocks * stat.f_frsize == 65536
    assert lifecycle("initialize")["Ok"]["accepting"]
    filler = Path("/incoming/owned-test-padding")
    filler.write_bytes(bytes(49152))
    blob = bytes(range(256)) * 128
    digest = hashlib.sha256(blob).hexdigest()
    reply = call("broker-upload", blob, digest)
    assert "No space left" in reply.get("Err", ""), reply
    original = Path("/incoming", digest + ".wasm")
    partial = original.read_bytes()
    assert 0 < len(partial) < len(blob) and partial == blob[:len(partial)]
    assert __import__("os").statvfs("/incoming").f_bavail == 0
    # Only synthetic padding is removed. The original interrupted intake remains.
    filler.unlink()
    assert __import__("os").statvfs("/incoming").f_bavail * stat.f_frsize >= len(blob)
    retry = call("broker-upload", blob, digest)
    assert "File exists" in retry.get("Err", ""), retry
    assert original.read_bytes() == partial
    assert lifecycle("seal")["Ok"]["accepting"] is False
    other = b"new upload after permanent seal"
    other_digest = hashlib.sha256(other).hexdigest()
    assert call("broker-upload", other, other_digest) == {"Err": "broker_sealed"}
    assert not Path("/incoming", other_digest + ".wasm").exists()
    print(f"PASS: 64 KiB intake cap returned ENOSPC; {len(partial)} original partial bytes retained; retry refused after space recovery; seal refused new intake")


def main():
    if sys.argv[1:] == ["--child"]:
        child()
        return
    if len(sys.argv) != 2:
        raise SystemExit("usage: broker_upload_disk.py /absolute/path/to/worker")
    worker = Path(sys.argv[1]).resolve(strict=True)
    command = ["/usr/bin/prlimit", "--as=2147483648", "--cpu=20", "--",
               "/usr/bin/bwrap", "--unshare-all", "--die-with-parent",
               "--new-session", "--clearenv"]
    for path in ["/usr", "/lib", "/lib64", "/nix/store"]:
        if Path(path).exists():
            command += ["--ro-bind", path, path]
    command += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                "--ro-bind", str(worker), "/broker",
                "--ro-bind", str(Path(__file__).resolve()), "/test.py",
                "--size", "65536", "--tmpfs", "/incoming",
                "--size", "65536", "--tmpfs", "/control",
                "--size", "65536", "--tmpfs", "/artifacts",
                "--chdir", "/", "/usr/bin/python3", "/test.py", "--child"]
    subprocess.run(command, check=True, timeout=90, env={})


if __name__ == "__main__":
    main()
