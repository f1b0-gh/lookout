#!/usr/bin/env python3
"""Generate the reviewed WIT, build the actual guest, and retain its digest."""
import hashlib
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parent
workspace = root.parents[4]
mapping = json.loads(subprocess.check_output([
    "cargo", "run", "--release", "--offline", "--locked", "-p", "lo-mcp-wit",
    "--example", "compile", "--", str(root / "binding.json"), str(root / "wit"),
], cwd=workspace))
with (root / "wit/bridge.wit").open("a") as output:
    output.write("\ninterface resource-host { resource ticket { constructor(); read: func() -> u64; } }\nworld mcp-proxy { import resource-host; import v-arithmetic-add; export v-arithmetic-add; }\n")
module = mapping["package"].split(":", 1)[1].split("@", 1)[0].replace("-", "_")
(root / "bindings.rs").write_text(
    'wit_bindgen::generate!({ path: "wit", world: "mcp-proxy" });\n'
    f'use exports::lo::{module}::v_arithmetic_add as api;\n'
    f'use lo::{module}::v_arithmetic_add as upstream;\n'
    f'use lo::{module}::resource_host;\n'
)
subprocess.run([
    "cargo", "+nightly-2026-10-29", "build", "--offline", "--locked", "--release",
    "--target", "wasm32-wasip3", "--manifest-path", str(root / "Cargo.toml"),
], check=True)
component = (root / "target/wasm32-wasip3/release/lo_executor_typed_resource_fixture.wasm").read_bytes()
digest = hashlib.sha256(component).hexdigest()
(root / "components").mkdir(exist_ok=True)
(root / "components" / f"{digest}.wasm").write_bytes(component)
artifact = {"component": digest, "binding": mapping["pin"], "package": mapping["package"]}
(root / "artifact.json").write_text(json.dumps(artifact, indent=2) + "\n")
print(json.dumps(artifact))
