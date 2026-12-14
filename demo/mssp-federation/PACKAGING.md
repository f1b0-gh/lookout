# Package the headless Lookout federation demo

For a live presentation, give the presenter a prepared Linux x86-64 VM. Docker runs six database containers inside it. The operator runs the Python coordinator and native authority, transport and SQL guard in the guest. The same layout works on a dedicated Linux demo host. For a talk without the lab, the source kit includes the presenter’s walkthrough, protocol diagram and recorded outcomes.

| What the presenter receives | How it is prepared |
| --- | --- |
| Source kit | A small archive containing the federation harness, build inputs, operator instructions and walkthrough. A compatible private Lookout build and pinned LO dependencies are required to compile the native tools. |
| Live demo VM | Install the kit, its native executables and their shared libraries. Cache both database images. Snapshot the prepared guest and rehearse a clone offline. Each invocation generates fresh identities and evidence. |

The supervisor runs `unshare`, `nsenter`, `ip` and `nft` to establish and verify the direct-path blocks. It uses `/usr/bin/docker --host unix:///run/docker.sock` and bind-mounts absolute paths under `/tmp/lookout` into the database containers. An outer controller container would need the Docker socket, matching paths on the daemon host and permission to create nested network namespaces. The VM keeps those requirements inside the demo machine. [Docker bind mounts](https://docs.docker.com/engine/storage/bind-mounts/#considerations-and-constraints) · [Docker seccomp restrictions](https://docs.docker.com/engine/security/seccomp/#significant-syscalls-blocked-by-the-default-profile)

## Cut the source kit

Run the following commands with GNU tar from Lookout’s `demo/mssp-federation/` directory, or from the root of an unpacked kit. The manifest includes the presenter’s README, sources and build inputs. Run outputs, Docker volumes, private keys, Cargo caches and repository history stay on the operator’s machine.

```bash
set -eu
umask 077
mkdir -p -m 700 /tmp/lookout
test ! -L /tmp/lookout
test -O /tmp/lookout
kit_dir=$(mktemp -d /tmp/lookout/federation-kit.XXXXXXXX)
tar --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner \
  --transform='s,^,lookout-mssp/,' -czf "$kit_dir/lookout-mssp-source.tar.gz" \
  --files-from=federation-kit.files
(cd "$kit_dir" && sha256sum lookout-mssp-source.tar.gz > SHA256SUMS)
printf '%s\n' "$kit_dir"
```

Transfer the archive and checksum to a fresh directory on the guest. There, run `sha256sum -c SHA256SUMS`, then `tar -xzf lookout-mssp-source.tar.gz` and enter `lookout-mssp`. Open the [presenter’s walkthrough](README.md).

## Prepare the guest once

Use a regular operator account with access to the guest’s local Docker Engine. Install uv, Python 3.11 or later, util-linux, iproute2, nftables and jq. The three Antalya containers have 1 GiB memory limits each and the three PostgreSQL containers have 256 MiB limits each. Allow additional memory for the OS, Docker and relay processes, and separate disk space for builds and rehearsal data.

1. Build on a matching Linux builder with the authorized Lookout native build environment. Follow the build commands in [the federation instructions](FEDERATION.md#reproduce). Install the resulting `authority`, `transport`, `routing-network.py` and the matching `sql-scope` into `bin/` under the unpacked kit. The helper must sit next to `transport`. If transferring native executables between systems, include their runtime library closure, including any referenced Nix store paths. The transport role subprocesses start with a restricted environment.
2. Install the locked Python environment with `uv sync --locked` in the kit directory during preparation. The database worker uses Pydantic for its private read commands. Warm the image cache **inside the guest** using the commands below. The campaign uses `--pull never`. The three PostgreSQL instances all use the image containing pg_clickhouse, including Y’s queue. The guest only needs these two images for this campaign.
3. Keep the guest free of private repository credentials and previous run directories when taking the distribution snapshot. A clean boot may empty `/tmp`. The launcher commands recreate the operator-owned parent there. Put the installed kit on persistent storage.

```bash
set -eu
for image in $(python3 -B -c 'from source import PG, CH; print(PG, CH)'); do
  /usr/bin/docker --host unix:///run/docker.sock pull "$image"
  /usr/bin/docker --host unix:///run/docker.sock image inspect --format '{{.Id}}' "$image"
done
sha256sum bin/authority bin/transport bin/routing-network.py bin/sql-scope > runtime.sha256
```

## Rehearse a clean clone offline

Boot a fresh clone with its external network disconnected. Leave Docker and the guest’s internal networking enabled. Run these commands in the installed kit as the presenter’s account.

```bash
set -eu
umask 077
mkdir -p -m 700 /tmp/lookout
test ! -L /tmp/lookout
test -O /tmp/lookout
sha256sum -c runtime.sha256
for image in $(python3 -B -c 'from source import PG, CH; print(PG, CH)'); do
  /usr/bin/docker --host unix:///run/docker.sock image inspect --format '{{.Id}}' "$image"
done
unshare --user --map-root-user --net sh -ec 'ip link add probe0 type veth peer name probe1; nft add table ip probe'
uv run --offline --locked python -B federation.py --authority bin/authority --transport bin/transport \
  --sql-scope bin/sql-scope --ip 203.0.113.7
```

Use the reports from the directory printed on the final `PASS` line. The presenter’s walkthrough has the commands to show the late alert, alias rejection and withdrawal. After a successful offline rehearsal, distribute the clean prepared snapshot. Keep the rehearsal clone and its private evidence with the operator for questions.
