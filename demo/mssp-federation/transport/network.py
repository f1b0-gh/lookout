"""Run and verify a shared IPv4 LO rendezvous for Y and two private beneficiaries."""
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROLES = ("relay", "Y", "X1", "X2")
ENDPOINTS = ROLES[1:]
TENANTS = ROLES[2:]
MAX_BYTES = 1 << 20
DEADLINE = 210
ROOT = Path("/tmp/lookout")
NETWORK_HELPER_SHA256 = "38c65889428af0165582f4f45bac06512ddc110df65ea4573e6b594c0d4a6fa6"


def require(value, message):
    if not value:
        raise RuntimeError(message)


def read(path):
    return json.loads(path.read_bytes())


def publish(path, value):
    temp = path.with_suffix(".new")
    temp.write_text(json.dumps(value, indent=2) + "\n")
    temp.replace(path)


def wait_for(test, processes, deadline, label):
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        for name, process in processes.items():
            code = process.poll()
            require(code is None, f"{name} exited with {code} waiting for {label}")
        if test():
            return
        time.sleep(0.05)
    raise TimeoutError(label)


def private_run(run):
    require(run.parent == ROOT and run.resolve(strict=True) == run and run.is_dir()
            and all(p.stat().st_uid == os.getuid() for p in (ROOT, run))
            and run.stat().st_mode & 0o077 == 0, "expected a private owned /tmp/lookout/<run>")


def roundtrip(path, raw):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(120)
        conn.connect(str(path))
        conn.sendall(raw)
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as reply:
            result = reply.read(MAX_BYTES + 1)
        require(len(result) <= MAX_BYTES, "oversized response from Y's transport")
        return result


class Network:
    """Forward one bounded HTTP message per local connection on the tenant's original WIC stream.

    A missing HTTP backend produces ConnectionError for its exchange. Both bridges continue
    with the next request. A fatal WIC role exit ends the qualification and its evidence run.
    """
    def __init__(self, run, binary, backends):
        self.run = Path(run)
        private_run(self.run)
        self.binary = Path(binary).resolve(strict=True)
        require(set(backends) == set(TENANTS), "supply X1 and X2 HTTP service sockets")
        self.backends = {k: Path(v).resolve(strict=True) for k, v in backends.items()}
        require(all(path.is_socket() for path in self.backends.values()), "HTTP service socket missing")
        self.sockets = {k: self.run / "wic" / "Y" / (k + ".sock") for k in TENANTS}
        self.evidence = None
        self.process = None

    def __enter__(self):
        work = self.run / "wic"
        work.mkdir(mode=0o700)
        cmd = ["unshare", "--user", "--map-root-user", "--net", sys.executable, "-B",
               Path(__file__).resolve(), "--inside", os.readlink("/proc/self/ns/net"), self.run,
               self.binary, *(self.backends[k] for k in TENANTS)]
        with (work / "network.log").open("x") as log:
            self.process = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                                            start_new_session=True, env=dict(os.environ, TMPDIR=str(self.run)))
        try:
            wait_for(lambda: all(p.is_socket() for p in self.sockets.values()),
                     {"network": self.process}, DEADLINE, "both authenticated Y streams")
        except BaseException:
            self._stop()
            raise
        return self

    def request(self, tenant, raw):
        require(tenant in TENANTS and isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES,
                "HTTP request must name an enrolled beneficiary and fit the message bound")
        response = roundtrip(self.sockets[tenant], raw)
        if not response:
            raise ConnectionError(f"{tenant} transport returned no HTTP response")
        return response

    def _stop(self):
        try:
            os.killpg(self.process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=5)

    def __exit__(self, kind, error, traceback):
        try:
            if error is None:
                for path in self.sockets.values():
                    require(roundtrip(path, b"") == b"", "unexpected termination reply")
                require(self.process.wait(timeout=60) == 0, f"network failed; see {self.run}/wic/network.log")
                self.evidence = read(self.run / "transport.json")
        finally:
            if self.process.poll() is None:
                self._stop()


def probes_and_firewall(base, gateway, spaces, work):
    base.run(["ip", "link", "set", "lo", "up"])
    base.link("public", "wan", None, gateway, base.PUBLIC + "/24", base.GATEWAY + "/24")
    interfaces = {"relay": "wan"}
    addresses = {"relay": base.PUBLIC}
    rules = []
    translation = []
    counts = []
    checks = []
    for number, role in enumerate(ENDPOINTS, start=1):
        lan = f"net{number}"
        edge = f"edge{number}"
        subnet = f"10.77.{number}"
        interfaces[role], addresses[role] = lan, subnet + ".2"
        base.link(lan, edge, gateway, spaces[role], subnet + ".1/24", subnet + ".2/24")
        base.run(["ip", "route", "add", "default", "via", subnet + ".1"], spaces[role])
        name = "nat_" + role
        counts.append(name)
        translation.append(f'ip saddr {subnet}.0/24 oifname "wan" counter name {name} masquerade')
        rules.append(f'iifname "{lan}" oifname "wan" ip daddr {base.PUBLIC} tcp dport {base.PORT} accept')
    for source in ROLES:
        for target in ENDPOINTS:
            if target == source:
                continue
            name = source + "_to_" + target
            counts.append(name)
            checks.append((name, source, target))
            rules.append(f'iifname "{interfaces[source]}" oifname "{interfaces[target]}" '
                         f'ip daddr {addresses[target]} ct state new counter name {name} drop')
    base.run(["ip", "route", "add", "10.77.0.0/16", "via", base.GATEWAY])
    base.run([sys.executable, "-c", 'open("/proc/sys/net/ipv4/ip_forward","w").write("1")'], gateway)
    policy = ["table ip lo_routing {", *(f"counter {n} {{ }}" for n in counts),
              "chain forward {", "type filter hook forward priority filter; policy drop;",
              "ct state established,related accept", *rules, "}", "chain translate {",
              "type nat hook postrouting priority srcnat; policy accept;", *translation, "}", "}"]
    base.run(["nft", "-f", "-"], gateway, "\n".join(policy) + "\n")
    original = base.counters(gateway, work, "initial")
    blocked = {}
    probe = ("import socket,sys\nwith socket.socket() as s:\n s.settimeout(.35)\n try:\n"
             "  s.connect((sys.argv[1],39999))\n except TimeoutError:\n  sys.exit(0)\n"
             " raise RuntimeError('direct path accepted')\n")
    for name, source, target in checks:
        base.run([sys.executable, "-c", probe, addresses[target]], spaces.get(source))
    after = base.counters(gateway, work, "probe")
    for name, _, _ in checks:
        require(after[name] > original[name], f"missing kernel drop for {name}")
        blocked[name] = {"kind": "filtered", "before": original[name], "after": after[name]}
    return addresses, blocked, after


def stop_child(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def start_roles(base, stack, work, binary, spaces, backends):
    scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="k.", dir=work.parent)))
    authority = scratch / "a"
    authority.mkdir(mode=0o700)
    processes, pins = {}, {}
    for role in ROLES:
        directory = work / role
        directory.mkdir(mode=0o700)
        pins[role] = list(secrets.token_bytes(32))
        env = dict(PATH=os.environ["PATH"], TMPDIR=str(directory), TRANSPORT_ROLE=role,
                   TRANSPORT_DIR=str(directory), CONSUMPTION_PIN=json.dumps(pins[role]),
                   CONSUMPTION_AUTHORITY=str(authority / role), WIC_CUSTODY=str(scratch / role))
        if role == "relay":
            env["RELAY_ADDRESS"] = f"{base.PUBLIC}:{base.PORT}"
        if role in TENANTS:
            env["HTTP_BACKEND"] = str(backends[role])
        cmd = [binary, "--ignored", "--exact", "transport_role", "--nocapture"]
        if role in spaces:
            cmd = ["nsenter", "--no-fork", f"--net=/proc/{spaces[role].pid}/ns/net", *cmd]
        log = stack.enter_context((directory / "role.log").open("x"))
        processes[role] = subprocess.Popen(cmd, env=env, stdout=log, stderr=subprocess.STDOUT)
        stack.callback(stop_child, processes[role])
    wait_for(lambda: all((work / k / "public.json").is_file() for k in ROLES),
             processes, DEADLINE, "protected custody")
    public = {role: read(work / role / "public.json") for role in ROLES}
    for role, item in public.items():
        expected = os.readlink(f"/proc/{spaces[role].pid}/ns/net" if role in spaces else "/proc/self/ns/net")
        require(item["pid"] == processes[role].pid and item["netns"] == expected
                and item["uri"] == f"wimse://process.test/{role}" and item["consumption_pin"] == pins[role],
                f"invalid identity for {role}")
    for field in ("aid", "uri", "pid", "netns", "consumption_pin", "source"):
        require(len({json.dumps(item[field]) for item in public.values()}) == len(ROLES), f"duplicate {field}")
    for role in ROLES:
        publish(work / role / "pins.json", public)
    wait_for(lambda: (work / "relay/address.json").is_file(), processes, DEADLINE, "bound relay")
    address = read(work / "relay/address.json")
    require(address == {"relay": f"{base.PUBLIC}:{base.PORT}"}, "incorrect relay address")
    for role in TENANTS:
        publish(work / role / "address.json", address)
        wait_for(lambda: (work / role / "registered.json").is_file(), processes, DEADLINE,
                 f"validated {role} alias registration")
    publish(work / "Y/address.json", address)
    return public, processes, address


def verify(work, public, results):
    def identity(role):
        return {key: public[role][key] for key in ("aid", "uri")}
    streams = {}
    for role in TENANTS:
        y, x = results["Y"][role], results[role]
        require(y["peer"] == identity(role) and x["peer"] == identity("Y")
                and y["alias"] == x["alias"] == role and y["counts"] == x["counts"],
                f"stream evidence mismatch for {role}")
        streams[role] = {"y_peer": y["peer"], "beneficiary_peer": x["peer"], **x["counts"],
                         "admitted_application_streams": 1}
    relay = results["relay"]
    require(results["X1"]["wrong_owner_refused"] and relay["denied_legs"] == 1
            and relay["refusals"] == [{"uri": public["X1"]["uri"], "alias": "X2", "register": True}]
            and relay["accepted_legs"] == 4 and relay["remaining"] == [32, 1048576]
            and relay["pending"] == 0, "unexpected relay admission or unreleased route")
    normalize = lambda path: json.loads(path.read_text(), object_hook=lambda obj: {
        k: v for k, v in obj.items() if k not in ("packets", "bytes")})
    require(normalize(work / "rules-initial.json") == normalize(work / "rules-final.json"),
            "gateway firewall policy changed")
    return streams, relay


def supervise(previous_net, run, binary, backends):
    # The parent validates ownership before entering the user namespace; uid maps to 0 inside.
    os.umask(0o077)
    require(os.geteuid() == 0 and os.readlink("/proc/self/ns/net") != previous_net,
            "refusing network configuration outside disposable user/net namespaces")
    work = run / "wic"
    helper = binary.parent / "routing-network.py"
    require(hashlib.sha256(helper.read_bytes()).hexdigest() == NETWORK_HELPER_SHA256,
            "expected the routing-network helper from the pinned LO revision")
    spec = importlib.util.spec_from_file_location("pinned_routing_network", helper)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    with ExitStack() as stack:
        def namespace():
            net = base.Namespace()
            stack.callback(net.close)
            return net
        gateway = namespace()
        spaces = {k: namespace() for k in ENDPOINTS}
        addresses, blocked, before = probes_and_firewall(base, gateway, spaces, work)
        public, processes, address = start_roles(base, stack, work, binary, spaces, backends)
        wait_for(lambda: all((work / k / "result.json").is_file() for k in ROLES),
                 processes, 600, "completed WIC streams")
        after = base.counters(gateway, work, "final")
        mappings = {k: after["nat_" + k] - before["nat_" + k] for k in ENDPOINTS}
        require(all(n > 0 for n in mappings.values()), "one or more endpoints never opened an outbound NAT mapping")
        results = {k: read(work / k / "result.json") for k in ROLES}
        streams, relay = verify(work, public, results)
        for role in ROLES:
            (work / role / "stop").touch()
        for role, child in processes.items():
            require(child.wait(timeout=15) == 0, role + " failed to close its identity")
    with binary.open("rb") as data:
        digest = hashlib.file_digest(data, "sha256").hexdigest()
    publish(run / "transport.json", {"streams": streams, "relay": {**relay, **address},
            "direct_paths_blocked": blocked, "outbound_nat_mappings": mappings, "addresses": addresses,
            "network_namespaces": {k: v["netns"] for k, v in public.items()},
            "firewall_rules_unchanged": True, "transport_sha256": digest})


if __name__ == "__main__":
    require(len(sys.argv) == 7 and sys.argv[1] == "--inside", "use Network from a coordinator")
    def terminate(_signal, _frame):
        raise InterruptedError("transport supervisor terminated")
    signal.signal(signal.SIGTERM, terminate)
    supervise(sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]),
              dict(zip(TENANTS, map(Path, sys.argv[5:]), strict=True)))
