#!/usr/bin/env python3
"""Rebuild the pinned, test-only enrichment component with the WASI 0.3 toolchain."""
import hashlib
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parent
subprocess.run([
    "cargo", "+nightly-2026-10-29", "build", "--offline", "--locked", "--release",
    "--target", "wasm32-wasip3", "--manifest-path", str(root / "Cargo.toml"),
], check=True)
component = (root / "target/wasm32-wasip3/release/lo_executor_enrichment_fixture.wasm").read_bytes()
digest = hashlib.sha256(component).hexdigest()
installed = root / "components"
installed.mkdir(exist_ok=True)
(installed / f"{digest}.wasm").write_bytes(component)
descriptor = {
    "format": 1,
    "component": digest,
    "actions": {
        "alert.confidence": "confidence",
        "alert.join": "join",
        "alert.risk": "risk",
        "case.update": "decision",
    },
}
pin = hashlib.sha256(json.dumps(descriptor, separators=(",", ":")).encode()).hexdigest()
(root / "artifact.json").write_text(json.dumps({"descriptor": descriptor, "pin": pin}, indent=2) + "\n")
print(json.dumps({"component": digest, "package": pin}))
