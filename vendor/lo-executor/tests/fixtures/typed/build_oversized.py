#!/usr/bin/env python3
"""Rebuild the large WIT reply fixture using the retained reviewed interface."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parent
target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
environment = os.environ.copy()
environment["RUSTC"] = subprocess.check_output([
    "rustup", "which", "--toolchain", "nightly-2026-10-29", "rustc",
], text=True).strip()
subprocess.run([
    "rustup", "run", "nightly-2026-10-29", "cargo", "build",
    "--offline", "--locked", "--release",
    "-j1", "--target", "wasm32-wasip3", "--features", "oversized",
    "--target-dir", str(target), "--manifest-path", str(root / "Cargo.toml"),
], check=True, env=environment)
component = (target / "wasm32-wasip3/release/lo_executor_typed_fixture.wasm").read_bytes()
digest = hashlib.sha256(component).hexdigest()
(root / "components" / f"{digest}.wasm").write_bytes(component)
artifact = json.loads((root / "artifact.json").read_text())
artifact["component"] = digest
(root / "oversized-artifact.json").write_text(json.dumps(artifact, indent=2) + "\n")
print(json.dumps(artifact))
