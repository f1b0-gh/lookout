"""Y's HTTP/1.1 request encoder and response decoder for the WIC stream."""

from http.client import HTTPException, HTTPResponse
from io import BytesIO

MAX_BODY = 65536
MAX_HEADER = 16384


def request_bytes(request):
    headers = [(key.encode("ascii"), value.encode("ascii")) for key, value in request.headers]
    if not any(key.lower() == b"content-length" for key, _ in headers):
        headers.append((b"Content-Length", str(len(request.body)).encode("ascii")))
    if not any(key.lower() == b"connection" for key, _ in headers):
        headers.append((b"Connection", b"close"))
    return (f"{request.method} {request.path} HTTP/1.1\r\n".encode("ascii")
            + b"".join(key + b": " + value + b"\r\n" for key, value in headers)
            + b"\r\n" + request.body)


class ReplyStream:
    def __init__(self, wire):
        self.stream = BytesIO(wire)

    def makefile(self, mode):
        return self.stream


def decode_reply(wire):
    import json
    if len(wire) > MAX_BODY + MAX_HEADER:
        raise ValueError("Response exceeds budget")
    reply = HTTPResponse(ReplyStream(wire))
    reply.begin()
    if reply.chunked or reply.length is None or reply.length > MAX_BODY:
        raise HTTPException("Unbounded response")
    return reply.status, json.loads(reply.read())
