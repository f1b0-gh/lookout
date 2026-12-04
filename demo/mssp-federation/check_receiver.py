"""Exercise the native HTTP listener with real signatures and a controlled in-flight read."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import json
import os
import socket
import sys
import tempfile

from authority.peers import Issuer, Signer
from cross_search import END, START, SUMMARY, SUMMARY_PATH, encode, path_for, search_body
from federation_http import decode_reply, request_bytes


def post(run, wire):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(45)
        conn.connect(str(run / "api.sock"))
        conn.sendall(wire)
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as stream:
            return decode_reply(stream.read(81921))


def check(binary):
    root = Path("/tmp/lookout")
    assert root.resolve(strict=True) == root and root.stat().st_uid == os.getuid()
    with tempfile.TemporaryDirectory(prefix="receiver-check.", dir=root) as work, ExitStack() as stack:
        run = Path(work)
        print(f"Testing Rust receiver in {run}", flush=True)
        y = stack.enter_context(Signer(binary))
        worker = stack.enter_context(socket.socket(socket.AF_UNIX))
        worker.settimeout(45)
        worker.bind(str(run / "source.sock"))
        worker.listen(1)
        x = stack.enter_context(Issuer(binary, "X2", y.public, run=run))
        for headers in (b"Host: X2\r\nhOst: X2\r\nContent-Length: 0", b"Host: X2",
                        b"Host: X2\r\nContent-Length: 65537", b"Host: X2\r\nContent-Length: 3",
                        b"Host: X2\r\nContent-Length: 0\r\nTransfer-Encoding: chunked"):
            assert post(run, b"POST / HTTP/1.1\r\n"+headers+b"\r\n\r\n") == (400, {"status":"invalid_request"})
        status, grant = post(run, request_bytes(y.grant("X2")))
        assert status == 200
        y.accept("X2", grant)
        body = encode(search_body("203.0.113.7"))

        def search():
            return post(run, request_bytes(y.sign("X2", path_for("X2"), body)))

        assert search() == (403, {"status": "denied"})
        x.incident(True, "fixture-alert")
        with ThreadPoolExecutor(1) as pool:
            def complete(read, reply, *, withdraw=False, command=None):
                pending = pool.submit(read)
                conn, _ = worker.accept()
                with conn, conn.makefile("rb") as stream:
                    expected = command or {"op": "search", "ip": "203.0.113.7"}
                    assert json.loads(stream.readline()) == expected
                    if withdraw:
                        assert x.revoke()["allow"]
                    conn.sendall(encode(reply) + b"\n")
                return pending.result()

            unavailable = complete(search, {"status": "unavailable"})
            assert unavailable == (503, {"status": "unavailable", "coverage": "unknown"})
            status, zero = complete(search, {"rows": [], "native_query_id": "private-zero"})
            assert status == 200 and zero["status"] == "complete" and zero["rows"] == []
            receipt = run / f"execution-{zero['execution']}.json"
            assert json.loads(receipt.read_bytes())["native_query_id"] == "private-zero"

            def summary():
                req = y.sign("X2", SUMMARY_PATH, encode(SUMMARY))
                return post(run, request_bytes(req))

            counts = {"rule": "rule-42", "count": 2, "window_start": START, "window_end": END}
            status, batch = complete(summary, counts, command={"op":"summary"})
            assert status == 200 and batch["count"] == 2 and batch["tenant"] == "X2"
            refused = complete(search, {"rows": [], "native_query_id": "private-withdrawn"}, withdraw=True)
            assert refused == (403, {"status": "denied"})
        assert search() == (403, {"status": "denied"})
        assert list(run.glob("execution-*.json")) == [receipt]
        audit = x.ask("audit")["audit"]
        assert any(row["stage"] == "release" and not row["allow"] for row in audit)
        print("PASS native HTTP framing, signed grant, scoped zero, outage, summary and withdrawal during source read")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
