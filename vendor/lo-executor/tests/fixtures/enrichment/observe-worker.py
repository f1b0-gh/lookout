#!/usr/bin/python3
"""Test-only launcher for the real isolated worker; no task authority lives here."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

config = json.loads(Path(__file__).with_name("observer.json").read_text())
request = sys.stdin.buffer.read(65537)
operation = json.loads(request)["operation"]


def record(value):
    # Each event uses one append write, so independently launched clients share
    # the oracle without overlapping records. Never retain input/output values.
    data = (json.dumps(value, separators=(",", ":")) + "\n").encode()
    fd = os.open(config["log"], os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        if os.write(fd, data) != len(data):
            raise RuntimeError("short_oracle_write")
        os.fsync(fd)
    finally:
        os.close(fd)


# Popen returns after the child exec succeeds. This counts actual worker
# processes attempting execution, including guest refusals; it is independent
# of task admission and accepted-result counters. Inspection is recorded
# separately. No counter purports to prove that a failed worker ran guest code.
worker = subprocess.Popen(
    [config["worker"], *sys.argv[1:]],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    env={"LO_EXECUTOR_PARENT": str(os.getpid())},
)
try:
    event = {"event": "spawned", "pid": worker.pid, "kind": operation["kind"]}
    if operation["kind"] == "Execute":
        event.update({
            "action": operation["action"],
            "input_sha256": hashlib.sha256(operation["input"].encode()).hexdigest(),
        })
    record(event)
    output, _ = worker.communicate(request)
    record({
        "event": "exited", "pid": worker.pid, "exit_code": worker.returncode,
        "reply_sha256": hashlib.sha256(output).hexdigest(),
    })
except BaseException:
    worker.kill()
    worker.wait()
    raise
sys.stdout.buffer.write(output)
sys.exit(worker.returncode)
