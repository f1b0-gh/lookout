"""Private control pipes for the sender and tenant authorities; HTTP travels separately."""
from dataclasses import dataclass
import json
import os
import selectors
import subprocess
import threading
import time


@dataclass(frozen=True)
class HttpRequest:
    method: str
    path: str
    headers: list[tuple[str, str]]
    body: bytes

    def wire(self):
        return {"method": self.method, "path": self.path, "headers": self.headers,
                "body": self.body.decode("utf-8")}

    @classmethod
    def read(cls, wire):
        return cls(wire["method"], wire["path"], [tuple(h) for h in wire["headers"]],
                   wire["body"].encode("utf-8"))


class _Peer:
    def __init__(self, binary, *args):
        self.process = subprocess.Popen([binary, *args], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, bufsize=0)
        os.set_blocking(self.process.stdin.fileno(), False)
        os.set_blocking(self.process.stdout.fileno(), False)
        self.lock = threading.Lock()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()

    def ask(self, command, **data):
        payload = memoryview(json.dumps({"command": command, **data},
                                        separators=(",", ":")).encode()+b"\n")
        if len(payload) > 524288:
            raise ValueError("authority pipe request exceeds limit")
        with self.lock, selectors.DefaultSelector() as poll:
            deadline = time.monotonic() + 45
            output = bytearray()
            writer, reader = self.process.stdin, self.process.stdout
            poll.register(writer, selectors.EVENT_WRITE)
            try:
                while time.monotonic() < deadline:
                    ready = poll.select(max(0, deadline-time.monotonic()))
                    if not ready:
                        break
                    if payload:
                        payload = payload[os.write(writer.fileno(), payload):]
                        if not payload:
                            poll.unregister(writer)
                            poll.register(reader, selectors.EVENT_READ)
                        continue
                    chunk = os.read(reader.fileno(), 65536)
                    if not chunk:
                        raise EOFError("authority helper closed")
                    output.extend(chunk)
                    if len(output) > 524288:
                        raise ValueError("authority pipe response exceeds limit")
                    if output.endswith(b"\n"):
                        return json.loads(output)
                raise TimeoutError("authority helper timed out")
            except BaseException:
                self.close()
                raise


class Signer(_Peer):
    def __init__(self, binary):
        super().__init__(binary, "--signer")
        try:
            self.public = self.ask("public")["public"]
        except BaseException:
            self.close()
            raise

    def grant(self, tenant):
        return HttpRequest.read(self.ask("grant", tenant=tenant)["request"])

    def accept(self, tenant, grant):
        if self.ask("accept", tenant=tenant, grant=grant).get("accepted") is not True:
            raise ValueError("sender rejected the GNAP response")

    def sign(self, tenant, path, body, *, token_tenant=None):
        result = self.ask("sign", tenant=tenant, path=path, body=body.decode("utf-8"),
                          token_tenant=token_tenant or tenant)
        return HttpRequest.read(result["request"])


class Issuer(_Peer):
    def __init__(self, binary, tenant, public, *, run=None):
        args = ("--issuer", tenant) if run is None else ("--receiver", tenant, str(run))
        super().__init__(binary, *args)
        try:
            self.identity = self.ask("provision", public=public)
            if self.identity.get("tenant") != tenant or not self.identity.get("issuer_key_sha256"):
                raise ValueError("tenant authority failed to provision")
        except BaseException:
            self.close()
            raise

    def handle(self, request):
        return self.ask("http", request=request.wire())

    def incident(self, active, source):
        return self.ask("incident", active=active, source=source)

    def release(self, context, raw_result_bytes):
        return self.ask("release", context=context, result=raw_result_bytes.decode("utf-8"))

    def discard(self, context):
        if self.ask("discard", context=context).get("discarded") is not True:
            raise RuntimeError("issuer failed to discard the admission context")

    def export(self, body_bytes):
        return self.ask("export", body=body_bytes.decode("utf-8"))

    def revoke(self):
        return self.ask("revoke")
