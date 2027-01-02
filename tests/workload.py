"""Companion scenario only. The original matched M4 fixture is separate."""
from contextlib import closing
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import statistics
import subprocess
import sys
import threading
import time

assert Path.cwd() == Path("/tmp") and os.getuid() == 1000
os.umask(0o077)
Path("service").mkdir()
os.chdir("service")
Path("gateway.toml").write_text('version=1\norigin="origin.sock"\nenabled=true\n'
                               'trusted_proxy_uid=1000\nlab_enforcement=true\n')
memcheck = sys.argv[1:] == ["memcheck"]
allocations = sys.argv[1:] == ["allocations"]
previous = 0
begin = time.monotonic()


def pace():
    global previous
    time.sleep(max(0, previous+.023-time.monotonic()))
    previous = time.monotonic()
    assert previous - begin < 60


class Catalog(BaseHTTPRequestHandler):
    """Read-only local API, synthetic catalog with a projection and validation."""
    protocol_version = "HTTP/1.1"
    rows = [{"item": n, "stock": 7*n % 31} for n in range(160)]

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.connection.settimeout(1)
        self.close_connection = True
        size = int(self.headers["Content-Length"])
        assert 0 < size <= 4096 and self.path == "/api"
        query = json.loads(self.rfile.read(size))
        assert set(query) == {"items"} and len(query["items"]) == 96
        rows = [self.rows[n] for n in query["items"] if type(n) is int and 0 <= n < 160]
        result = json.dumps({"stock": sum(r["stock"] for r in rows), "rows": rows},
                            separators=(",", ":")).encode()
        self.send_response_only(200)
        self.send_header("Content-Length", str(len(result)))
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(result)


def control(line):
    p.stdin.write((line+"\n").encode())
    p.stdin.flush()
    assert select.select([p.stdout], [], [], 2)[0]
    return json.loads(p.stdout.readline())


def connect(path):
    pace()
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(2)
    s.connect(path)
    return s


def receive(s):
    result = bytearray()
    while chunk := s.recv(8192):
        result.extend(chunk)
        assert len(result) <= 8192
    header, body = bytes(result).split(b"\r\n\r\n", 1)
    assert header.startswith(b"HTTP/1.1 200 ")
    return body


def request(i):
    body = json.dumps({"items": [(i+j) % 160 for j in range(96)]}).encode()
    return (f"POST /api HTTP/1.1\r\nHost: gateway.test\r\nX-Forwarded-For: 192.0.2.{i%4+1}\r\n"
            f"Content-Type: application/octet-stream\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n").encode()+body


def matched():
    samples = {"direct": [], "shadow": []}
    for i in range(110):
        msg = request(i)
        replies = []
        for name in (["direct", "shadow"] if i%2 else ["shadow", "direct"]):
            with closing(connect("origin.sock" if name == "direct" else "gateway.sock")) as conn:
                conn.sendall(msg)
                conn.shutdown(socket.SHUT_WR)
                replies.append(receive(conn))
                elapsed = (time.monotonic()-previous)*1e6
            if i >= 10:
                samples[name].append(elapsed)
        assert replies[0] == replies[1]
        decoded = json.loads(replies[0])
        assert len(decoded["rows"]) == 96 and decoded["rows"][0]["item"] == i
        assert decoded["stock"] == sum(row["stock"] for row in decoded["rows"])
    for name, values in samples.items():
        print(name, "catalog p50/p95/max us", round(statistics.median(values), 3),
              round(sorted(values)[94], 3), round(max(values), 3))
    status = control("status")
    assert status["completed"] == 110 and not status["delivery_errors"]
    assert not status["origin_errors"] and not status["active"]
    if not allocations:
        assert not status["outstanding"]
    if "profile_ns" in status:
        times = status["profile_ns"]
        assert all(n == 110 and total > 0 for n, total in times.values())
        # Compare only a quiescent cohort of successful one-hop operations.
        assert status["active"] == status["queued"] == 0
        assert 0 < times["ADMISSION"][1] <= times["HANDOFF"][1]
        assert sum(times[k][1] for k in ("PRECHECK","DIAL","POSTCHECK")) <= times["CONNECT"][1]
        print("catalog mean stage us", {k: round(v/1000/n, 3) for k, (n, v) in times.items()})
    print("Q01 validated catalog responses match direct origin")


def queue():
    assert control("preview api")["result"] == "preview"
    for _ in range(10):
        with closing(connect("gateway.sock")) as s:
            s.sendall(request(0))
            s.shutdown(socket.SHUT_WR)
            receive(s)
    assert control("status")["affected"] > 0
    held = []
    try:
        for _ in range(6):
            s = connect("gateway.sock")
            held.append(s)
            s.sendall(request(0)[:12])
        for _ in range(40):
            status = control("status")
            if status["active"] == 4 and status["queued"] == 2:
                break
            time.sleep(.002)
        assert status["outstanding"] == 6 and status["queued"] == 2
        assert control("lease api 3")["result"] == "denied"
        print("Q02 supervisor observes four active and two queued jobs")
        for s in held:
            s.sendall(request(0)[12:])
            s.shutdown(socket.SHUT_WR)
        for s in held:
            assert len(json.loads(receive(s))["rows"]) == 96
        status = control("status")
        assert not status["outstanding"] and status["completed"] == 126
        assert control("lease api 3")["result"] == "leased"
        assert control("revoke")["result"] == "revoked"
        print("Q03 fragmented backlog drains in shadow before activation")
    finally:
        for s in held:
            s.close()


with socketserver.UnixStreamServer("origin.sock", Catalog) as service:
    os.chmod("origin.sock", 0o600)
    thread = threading.Thread(target=service.serve_forever, daemon=True)
    thread.start()
    # Optional heap profiling runs only in this disposable guest.
    # The separate allocation comparison also supports the original M4 binary.
    args = ["/gateway", "run-lab"]
    env = {}
    if memcheck:
        import resource
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        args = ["/valgrind", "--error-exitcode=42", "--leak-check=full",
                "--track-origins=yes"] + args
    if allocations:
        args = ["/lib64/ld-linux-x86-64.so.2", "--preload", "/profiler.so"] + args
        env["DUMP_HEAPTRACK_OUTPUT"] = "/tmp/allocations"
    p = subprocess.Popen(args, env=env, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert control("status")["mode"] == "shadow"
        matched()
        if not allocations:
            queue()
        p.stdin.close()
        assert p.wait(timeout=3) == 0
        errors = p.stderr.read(16384)
        if memcheck:
            assert b"ERROR SUMMARY: 0 errors" in errors
            print(errors.decode("ascii"))
        else:
            assert not errors
        if allocations:
            report = Path("/tmp/allocations").read_bytes()
            sizes = [int(line.split()[1], 16) for line in report.splitlines()
                     if line.startswith(b"+ ")]
            assert sizes
            print("heaptrack allocation events/bytes", len(sizes), sum(sizes))
        assert not Path("gateway.sock").exists()
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        service.shutdown()
        thread.join(timeout=2)
