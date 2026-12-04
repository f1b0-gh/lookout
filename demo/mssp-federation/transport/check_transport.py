"""Exercise the real WIC transport against two tiny opaque HTTP byte fixtures."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import socketserver
import sys
import tempfile
import threading

from network import Network, ROOT, TENANTS, require


class Backend(socketserver.UnixStreamServer):
    def __init__(self, path, tenant):
        self.tenant = tenant
        self.withdrawn = False
        self.received = []
        super().__init__(str(path), Handler)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        data = self.rfile.read(1 << 20)
        self.server.received.append(hashlib.sha256(data).hexdigest())
        status = b"403 Forbidden" if self.server.withdrawn else b"200 OK"
        # Echo the exact opaque payload in the allowed reply; local withdrawal is test-only.
        body = b"" if self.server.withdrawn else self.server.tenant.encode() + b"\0" + data
        self.wfile.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)


def check(binary):
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix="wtest.", dir=ROOT))
    print(run, flush=True)
    data = bytes(range(256)) * 256
    request = (b"POST /v1/resource?x=%2F HTTP/1.1\r\nHost: service\r\n"
               b"Signature: fixture=:YQ==:\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n" + data)
    paths = {k: run / (k + ".sock") for k in TENANTS}
    with ExitStack() as stack:
        services = {}
        for k in TENANTS:
            stack.callback(paths[k].unlink, missing_ok=True)
            server = stack.enter_context(Backend(paths[k], k))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join, 2)
            stack.callback(server.shutdown)
            services[k] = server
        with Network(run, binary, paths) as net:
            for k in TENANTS:
                reply = net.request(k, request)
                require(reply.startswith(b"HTTP/1.1 200 OK") and reply.split(b"\r\n\r\n", 1)[1]
                        == k.encode() + b"\0" + request, "opaque HTTP exchange changed")
            # Unpublish X2's actual listening socket while both authenticated carriers remain open.
            offline = run / "X2.offline"
            paths["X2"].rename(offline)
            try:
                try:
                    net.request("X2", request)
                except ConnectionError:
                    pass
                else:
                    raise AssertionError("X2 answered through a missing beneficiary socket")
                require(net.request("X1", request).endswith(b"X1\0" + request),
                        "a disconnected X2 HTTP backend interrupted X1")
            finally:
                offline.rename(paths["X2"])
            require(net.request("X2", request).endswith(b"X2\0" + request),
                    "restored X2 did not answer on its original WIC carrier")
            services["X1"].withdrawn = True
            require(net.request("X1", request).startswith(b"HTTP/1.1 403 Forbidden"),
                    "X1 local withdrawal fixture did not refuse the original bytes")
            require(net.request("X2", request).endswith(b"X2\0" + request),
                    "X2 read changed after X1's local withdrawal")
        digest = hashlib.sha256(request).hexdigest()
        for k in TENANTS:
            counts = net.evidence["streams"][k]
            unavailable = int(k == "X2")
            require(services[k].received == [digest] * 3 and counts["backend_unavailable"] == unavailable
                    and counts["requests"] == 3 + unavailable,
                    "HTTP payload changed or an extra application stream was opened")
    print(json.dumps(net.evidence, indent=2), flush=True)


if __name__ == "__main__":
    check(Path(sys.argv[1]))
