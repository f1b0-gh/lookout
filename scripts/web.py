#!/usr/bin/env python3
"""Stage the maintained UI and run npm inside an owned Lookout run directory."""
import json
import os
from pathlib import Path
import shutil
import sys

root = Path(__file__).resolve().parent.parent
run = Path(os.environ.get("LOOKOUT_RUN", ""))
if (not run.is_absolute() or len(run.parts) != 4
        or run.parts[1:3] != ("tmp", "lookout") or run.resolve() != run):
    sys.exit("Set LOOKOUT_RUN to /tmp/lookout/<owned-run>")
for path in (run.parent, run):
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.getuid():
        sys.exit("The temporary root and run must be owned non-symlink directories")
if len(sys.argv) < 2:
    sys.exit("Usage: scripts/web.py ci | run check | run test | run build | run preview")
app = run / "web"
temporary = run / "web-tmp"
cache = run / "npm-cache"
for path in (app, temporary, cache):
    path.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.getuid():
        sys.exit("Web staging directories must be owned non-symlink directories")
# Keep an inventory of copied sources so removed pages/tests cannot survive a
# rebuild. Dependency and generated-output directories are never synchronized.
excluded = {"node_modules", ".astro", "dist"}
inventory = app / ".lookout-source-files.json"
if inventory.is_symlink():
    sys.exit("The source inventory must not be a symlink")
sources = {}
for source in (root / "web").rglob("*"):
    relative = source.relative_to(root / "web")
    if any(p in excluded for p in relative.parts):
        continue
    if source.is_symlink():
        sys.exit("Web source and staging files must not be symlinks")
    if source.is_file():
        sources[str(relative)] = source
if inventory.exists():
    previous = json.loads(inventory.read_text())
    if not isinstance(previous, list) or not all(isinstance(name, str) for name in previous):
        sys.exit("Invalid source inventory")
else:
    # Adopt only the known generated source areas from an older staging run.
    previous = [str(path.relative_to(app)) for area in ("src", "tests", "public")
                for path in (app / area).rglob("*") if path.is_file() or path.is_symlink()]
for name in set(previous) | sources.keys():
    relative = Path(name)
    destination = app / relative
    if (relative.is_absolute() or not relative.parts or '..' in relative.parts
            or any(part in excluded for part in relative.parts)
            or destination.resolve() != destination):
        sys.exit("Invalid or symlinked staged source path")
for name in set(previous) - sources.keys():
    destination = app / name
    if destination.is_file():
        destination.unlink()
for name, source in sources.items():
    destination = app / name
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
inventory.write_text(json.dumps(sorted(sources)) + '\n')
os.chdir(app)
environment = dict(os.environ, TMPDIR=str(temporary), npm_config_cache=str(cache),
                   PLAYWRIGHT_BROWSERS_PATH=str(run / "playwright"),
                   ASTRO_TELEMETRY_DISABLED="1")
os.execvpe("npm", ["npm", *sys.argv[1:]], environment)
