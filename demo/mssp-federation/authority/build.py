"""Link the isolated harness against one maintained Lookout server's Cargo artifacts.

Usage: python3 -B build.py /tmp/lookout/<run> .../.fingerprint/<server>/bin-lookout-server.json [lib-lookout_executor.json]
"""
import json
import os
from pathlib import Path
import subprocess
import sys

NEEDED = set("""
lo_appkey lo_gnap_as lo_gnap_core lo_gnap_db lo_gnap_http lo_gnap_jwt
lo_gnap_policy lo_kernel lo_sig lo_sig_appkey lo_gnap_binding_host lookout_access
lookout_executor rand_chacha rand_core serde serde_json sha2 tokio
""".split())


def main(run, fingerprint, executor=None):
    os.umask(0o077)
    if (run.parent != Path("/tmp/lookout") or run.resolve() != run or not run.is_dir()
            or run.stat().st_uid != os.getuid() or run.stat().st_mode & 0o077):
        raise ValueError("Expected an owned private /tmp/lookout/<run> directory")
    if fingerprint.name != "bin-lookout-server.json":
        raise ValueError("Expected a Lookout server binary Cargo fingerprint")
    profile = fingerprint.parents[2]
    args = ["rustc", "--edition=2024", "-Dwarnings", "-Copt-level=2",
            "-Cstrip=debuginfo", "-L", f"dependency={profile}/deps"]
    dependencies = json.loads(fingerprint.read_text())["deps"]

    def resolve(name, fingerprint_hash):
        expected = fingerprint_hash.to_bytes(8, "little").hex()
        candidates = [p for p in (profile / ".fingerprint").glob(f"*/lib-{name}")
                      if p.read_text() == expected]
        if len(candidates) != 1:
            raise ValueError(f"Missing or ambiguous Cargo fingerprint for {name}")
        suffix = candidates[0].parent.name.rsplit("-", 1)[1]
        archive = profile / "deps" / f"lib{name}-{suffix}.rlib"
        if not archive.is_file():
            raise ValueError(f"Missing Cargo build output for {name}")
        return archive, candidates[0].with_name(f"lib-{name}.json")

    def add(name, dependencies):
        match = next((d for d in dependencies if d[1] == name), None)
        if not match:
            raise ValueError(f"Missing dependency {name}")
        archive, metadata = resolve(name, match[3])
        args.extend(["--extern", f"{name}={archive}"])
        return metadata

    if executor:
        if executor.name != "lib-lookout_executor.json" or executor.parents[2] != profile:
            raise ValueError("Expected a Lookout executor library fingerprint in the same Cargo profile")
        fingerprint_hash = int.from_bytes(bytes.fromhex(executor.with_suffix("").read_text()), "little")
        dependencies = [d if d[1] != "lookout_executor" else [*d[:3], fingerprint_hash]
                        for d in dependencies]
    for name in sorted(NEEDED):
        add(name, dependencies)
    api = next(d for d in dependencies if d[1] == "lookout_api")
    _, api_metadata = resolve(api[1], api[3])
    api_dependencies = json.loads(api_metadata.read_text())["deps"]
    for name in ("http", "httparse"):
        add(name, api_dependencies)
    storage = next(d for d in dependencies if d[1] == "lo_storage_slatedb")
    _, storage_metadata = resolve(storage[1], storage[3])
    add("uuid", json.loads(storage_metadata.read_text())["deps"])
    # Dogwood belongs to the pinned lo-pdp dependency of the field-policy crate.
    fields = next(d for d in dependencies if d[1] == "lookout_policy_fields")
    _, fields_metadata = resolve(fields[1], fields[3])
    add("lo_pdp", json.loads(fields_metadata.read_text())["deps"])
    if ssl := os.environ.get("OPENSSL_LIB_DIR"):
        args += ["-L", "native=" + ssl]
    for path in (profile / "build").glob("*/output"):
        for line in path.read_text().splitlines():
            if line.startswith("cargo:rustc-link-search=native="):
                args += ["-L", line.removeprefix("cargo:rustc-link-search=")]
    args += [str(Path(__file__).with_name("main.rs")), "-o", str(run / "authority")]
    subprocess.run(args, check=True, env=dict(os.environ, TMPDIR=str(run)))


if __name__ == "__main__":
    main(*(Path(v) for v in sys.argv[1:]))
