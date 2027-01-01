"""Bounded synthetic lab. Use tests/gateway.sh, never a live HTTP endpoint."""
import atexit
import json
import os
from pathlib import Path
import re
import select
import socket
import statistics
import subprocess
import threading
import time

assert os.getuid() == 1000 and Path.cwd() == Path("/tmp")
os.umask(0o077)
Path("work").mkdir()
os.chdir("work")
cfg = Path("gateway.toml")
front = Path("gateway.sock")
base = 'version=1\norigin="origin.sock"\n'
enabled = base + "enabled=true\n"
proxy = enabled + "trusted_proxy_uid=1000\n"
lab = proxy + 'lab_enforcement=true\nallow=["192.0.2.7","2001:db8::7"]\n'
client = "192.0.2.1"
records = []
mode = "ok"
proc = None
previous = 0
stage = time.monotonic()


def passed(name):
    assert time.monotonic()-stage < 60
    print(name, flush=True)


def pace():
    global previous
    time.sleep(max(0, previous+.023-time.monotonic()))
    previous = time.monotonic()


def trial(config, valid=False, command="check"):
    cfg.write_text(config)
    p = subprocess.run(["/gateway", command], capture_output=True, timeout=2)
    assert p.returncode == (0 if valid else 3), p.returncode
    assert not front.exists()
    return p.stdout


def command(line):
    proc.stdin.write((line+"\n").encode())
    proc.stdin.flush()
    assert select.select([proc.stdout], [], [], 2)[0]
    return json.loads(proc.stdout.readline())


def start(config):
    global proc
    cfg.write_text(config)
    proc = subprocess.Popen(["/gateway", "run-lab"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for _ in range(200):
        if front.exists() or proc.poll() is not None:
            break
        time.sleep(.005)
    assert front.exists(), proc.poll()
    assert command("status")["mode"] == "shadow"


def stop():
    proc.stdin.close()
    assert proc.wait(timeout=3) == 0 and not proc.stderr.read()
    assert not front.exists()


@atexit.register
def cleanup():
    if proc and proc.poll() is None:
        proc.kill()
        proc.wait()


def stream(path):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(2)
    s.connect(path)
    return s


def receive(s):
    buf = bytearray()
    while True:
        chunk = s.recv(8192)
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
        assert len(buf) <= 16384


def origin(listener):
    while True:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(2)
            try:
                msg = receive(conn)
                records.append(msg)
                if mode == "slow":
                    time.sleep(.48)
                if mode == "bad":
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n")
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except (BrokenPipeError, ConnectionResetError):
                pass


def request(route="login", ip=client, extra="", body=b"", method="GET"):
    via = f"X-Forwarded-For: {ip}\r\n" if ip else ""
    return (f"{method} /{route} HTTP/1.1\r\nHost: gateway.test\r\n{via}{extra}\r\n".encode()+body)


def exchange(msg, path="gateway.sock"):
    pace()
    begin = time.perf_counter_ns()
    with stream(path) as s:
        s.sendall(msg)
        s.shutdown(socket.SHUT_WR)
        result = receive(s)
    return result, (time.perf_counter_ns()-begin)/1000


def expect(code=200, msg=None, **kw):
    before = len(records)
    out, _ = exchange(msg if msg is not None else request(**kw))
    assert out.startswith(f"HTTP/1.1 {code} ".encode()), (code, out[:30])
    assert (b"Retry-After: 1\r\n" in out) == (code == 429)
    if code == 200:
        assert out.endswith(b"\r\n\r\nok") and len(records) == before+1
    if code in (400, 404, 405, 413, 429, 431, 503):
        assert len(records) == before
    return out


def control(line, expected):
    if expected == "leased":
        for _ in range(20):
            if command("status")["active"] == 0:
                break
            time.sleep(.002)
    assert command(line) == {"result": expected}, line


assert trial(base, True, "run-lab") == b"disabled\n"
passed("G01 disabled without origin or socket")
trial(lab, True)
passed("G02 check validates without binding")
trial('version=1\norigin="other.sock"\n')
passed("G03 origin substitution")
trial(enabled+"other=true\n")
passed("G04 unknown configuration")
trial(proxy.replace("1000", "1001"))
passed("G05 proxy UID mismatch")
trial(enabled+'allow=["192.0.2.1"]\n')
passed("G06 direct IP exemption refused")
trial(proxy+'allow=["::ffff:192.0.2.1"]\n')
passed("G07 noncanonical exemption")
trial(enabled+" "*2049)
passed("G08 oversized configuration")
cfg.chmod(0o644)
trial(base)
cfg.chmod(0o600)
passed("G09 public config permissions")
cfg.rename("old")
cfg.symlink_to("old")
assert subprocess.run(["/gateway", "check"], capture_output=True).returncode == 3
cfg.unlink()
passed("G10 config symlink refusal")

listener = socket.socket(socket.AF_UNIX)
listener.bind("origin.sock")
os.chmod("origin.sock", 0o600)
listener.listen(8)
threading.Thread(target=origin, args=(listener,), daemon=True).start()
start(enabled)
expect(ip=None)
passed("G11 local direct peer")
expect(400)
passed("G12 forwarded identity refused in direct mode")
stop()
start(proxy)
expect(400, ip=None)
passed("G13 missing attribution")
expect(400, ip="192.0.2.1, 192.0.2.2")
passed("G14 chained attribution")
expect(400, ip="::")
passed("G15 unspecified address")
expect(400, msg=request().replace(b"gateway.test", b"other.test"))
passed("G16 strict authority")
expect(400, extra="hOsT: gateway.test\r\n")
passed("G17 duplicate authority")
expect(404, route="other")
passed("G18 unsupported route")
expect(404, route="api?x=fixture")
passed("G19 query outside profile")
expect(405, route="admin", method="POST")
passed("G20 management route method")
expect(400, extra="Transfer-Encoding: chunked\r\n")
passed("G21 alternate framing refused")
expect(400, extra="Content-Length: 0\r\nContent-Length: 0\r\n")
passed("G22 repeated length")
expect(400, method="POST", body=b"ok")
passed("G23 absent body length")
expect(400, method="POST", extra="Content-Length: 3\r\n", body=b"ok")
passed("G24 incomplete body")
expect(400, msg=request().replace(b"\r\n", b"\n"))
passed("G25 noncanonical line endings")
expect(400, msg=request()+request())
passed("G26 trailing second message")
expect(431, extra="X: "+"x"*4096+"\r\n")
passed("G27 header bound")
expect(413, body=bytes(4097), method="POST", extra="Content-Length: 4097\r\n")
passed("G28 body bound")
expect(method="POST", extra="Content-Length: 4096\r\n", body=b"z"*4096)
assert records[-1].endswith(b"z"*4096) and b"origin.test" in records[-1] and client.encode() not in records[-1]
passed("G29 body boundary and reconstructed origin request")
expect(400, extra="X-Request-ID: fixture-secret\r\n")
passed("G30 supplied request ID denied")
control("preview login", "preview")
for _ in range(6):
    expect()
assert command("status")["affected"] >= 2
passed("G31 shadow reports potential denials without blocking")
control("lease login 2", "denied")
passed("G32 explicit lab opt-in required")
stop()
stage = time.monotonic()
start(lab)
control("lease login 2", "denied")
passed("G33 missing preview")
control("preview login", "preview")
control("lease login 2", "denied")
passed("G34 no affected requests")
for _ in range(4):
    expect()
assert command("status")["affected"] == 0
passed("G35 shared NAT burst at threshold")
expect(ip="::ffff:192.0.2.1")
assert command("status")["affected"] == 1
passed("G36 mapped IPv4 shares canonical budget")
control("lease api 1", "denied")
passed("G37 preview bound to route")
control("lease login 31", "denied")
passed("G38 excessive lease duration")
with stream("gateway.sock") as pending:
    pending.sendall(b"GET ")
    time.sleep(.02)
    assert command("status")["active"] == 1
    control("lease login 2", "denied")
    pending.shutdown(socket.SHUT_WR)
    assert receive(pending).startswith(b"HTTP/1.1 400 ")
passed("G67 in-flight request prevents policy activation")
control("lease login 2", "leased")
blocked = expect(429)
passed("G39 scoped rejection and retry guidance")
expect(ip="2001:db8::1")
passed("G40 separate client unaffected")
expect(route="api")
passed("G41 independent route")
for ip in ["192.0.2.7", "2001:db8::7"]:
    for _ in range(6):
        expect(ip=ip)
passed("G42 IPv4 and IPv6 exemptions")
for _ in range(6):
    expect(route="admin")
passed("G43 management path excluded")
control("lease login 30", "denied")
assert command("status")["remaining_ms"] <= 2000
passed("G44 lease cannot be extended")
control("revoke", "revoked")
expect()
assert command("status")["mode"] == "shadow"
passed("G45 rollback to shadow")
control("preview login", "preview")
for _ in range(3):
    expect()
control("lease login 1", "leased")
expect(429)
time.sleep(1.02)
assert command("status")["mode"] == "shadow"
expect()
passed("G46 automatic expiry")
control("preview login", "preview")
for _ in range(4):
    expect()
control("lease login 30", "leased")
stop()
start(lab)
assert not command("status")["lease"]
passed("G47 restart drops prior grants")
control("preview api", "preview")
for _ in range(8):
    expect(route="api")
expect(route="api")
control("lease api 4", "leased")
expect(429, route="api")
time.sleep(.27)
expect(route="api")
passed("G48 API refill after burst")
control("revoke", "revoked")
with stream(front.as_posix()) as slow:
    slow.sendall(b"GET /")
    expect(route="admin")
    assert receive(slow).startswith(b"HTTP/1.1 408 ")
passed("G49 slow client deadline with independent progress")
held = []
try:
    for _ in range(9):
        pace()
        held.append(stream("gateway.sock"))
    assert receive(held[-1]).startswith(b"HTTP/1.1 503 ")
    status = command("status")
    assert status["peak"] == 4 and status["active"] <= 4
finally:
    for s in held:
        s.close()
time.sleep(.1)
passed("G50 four active workers and bounded queue")
control("preview login", "preview")
for _ in range(6):
    expect()
mode = "slow"
expect(504)
mode = "ok"
time.sleep(.2)
passed("G51 upstream timeout")
assert command("status")["preview_incomplete"]
control("lease login 2", "denied")
passed("G65 upstream failure invalidates approval evidence")
mode = "bad"
expect(502)
expect(502)
mode = "ok"
passed("G52 incomplete origin response refused")
expect(503)
assert command("status")["circuit"] == "open"
passed("G53 circuit stops forwarding")
time.sleep(1.05)
expect()
assert command("status")["circuit"] == "closed"
passed("G54 successful recovery probe")
before = len(records)
expect(400, extra="X-Request-ID: fixture-secret\r\n")
out = expect(method="POST", extra="Content-Length: 14\r\n", body=b"fixture-secret")
assert len(records) == before+1
time.sleep(.02)
audit = command("audit")
events = audit["records"]
assert not any(v in json.dumps(audit) for v in ["fixture-secret", client, "origin.sock"])
passed("G55 redacted audit")
rid = re.search(rb"X-Request-ID: ([0-9a-f]{32})", out)[1].decode()
assert rid == events[-1]["id"] and rid.encode() not in blocked
passed("G56 fresh request identifier joins local evidence")
control("x"*300, "denied")
assert command("status")["mode"] == "shadow"
passed("G57 oversized control rejected and parser resynchronized")
stop()
stage = time.monotonic()
start(lab)
control("preview login", "preview")
for _ in range(5):
    expect()
control("lease login 20", "leased")
for n in range(2, 129):
    expect(ip=f"2001:db8:1::{n}")
expect(503, ip="2001:db8:2::1")
status = command("status")
assert status["keys"] == [128, 0] and status["key_pressure"] == 1
passed("G58 saturated lease fails closed for unknown clients")
expect(ip="192.0.2.7")
expect(ip="2001:db8:2::1", route="api")
passed("G59 exemptions and second route survive pressure")
audit = command("audit")
assert len(audit["records"]) == 64 and audit["evicted"] > 0
passed("G60 audit retention reports gaps")
control("revoke", "revoked")
control("preview login", "preview")
for _ in range(6):
    expect()
expect(ip="2001:db8:2::1")
assert command("status")["key_pressure"] == 2
passed("G61 shadow pressure is visible without policy denial")
assert command("status")["preview_incomplete"]
control("lease login 2", "denied")
passed("G66 incomplete attribution prevents lease")
stop()

stage = time.monotonic()
start(lab)
cycle_samples = []
for i in range(100):
    ip = ["192.0.2.90", "2001:db8::90"][i%2]
    control("preview login", "preview")
    for _ in range(6):
        expect(ip=ip)
        if command("status")["affected"]:
            break
    control("lease login 10", "leased")
    for _ in range(2):
        reply, _ = exchange(request(ip=ip))
        if reply.startswith(b"HTTP/1.1 429 "):
            break
        assert reply.startswith(b"HTTP/1.1 200 ")
    assert reply.startswith(b"HTTP/1.1 429 ")
    expect(route="admin", ip=ip)
    begin = time.monotonic()
    control("revoke", "revoked")
    expect(ip=ip)
    assert time.monotonic()-begin < 2
    mem = Path("/proc", str(proc.pid), "smaps_rollup").read_text()
    cycle_samples.append(int(next(x for x in mem.splitlines() if x.startswith("Pss:")).split()[1]))
print("lease sampled peak KiB", max(cycle_samples))
passed("G62 one hundred alternating address-family rollback cycles")
stop()

stage = time.monotonic()
start(lab)
pid = Path("/proc", str(proc.pid))


def pss():
    return int(next(line for line in (pid/"smaps_rollup").read_text().splitlines()
                    if line.startswith("Pss:")).split()[1])


def ticks():
    return sum(map(int, (pid/"stat").read_text().split()[13:15]))


def cpu(t0, initial):
    return round(100*(ticks()-initial)/os.sysconf("SC_CLK_TCK")/(time.monotonic()-t0), 3)


t0, initial = time.monotonic(), ticks()
idle = []
for _ in range(100):
    idle.append(pss())
    time.sleep(.1)
print("idle median/peak KiB", statistics.median(idle), max(idle), "CPU %", cpu(t0, initial))
peak = pss()
times = {"direct": [], "shadow": []}
t0, initial = time.monotonic(), ticks()
msg = request(route="api")
for i in range(110):
    for label in (["direct", "shadow"] if i%2 else ["shadow", "direct"]):
        data, us = exchange(msg, "origin.sock" if label == "direct" else "gateway.sock")
        assert data.endswith(b"\r\n\r\nok")
        if i >= 10:
            times[label].append(us)
        peak = max(peak, pss())
print("matched peak KiB", peak, "CPU %", cpu(t0, initial))
for label, values in times.items():
    print(label, "p50/p95/max us", statistics.median(values), sorted(values)[94], max(values))
assert time.monotonic()-stage < 60
Path("origin.sock").rename("previous.sock")
replacement = socket.socket(socket.AF_UNIX)
replacement.bind("origin.sock")
os.chmod("origin.sock", 0o600)
replacement.listen(1)
status = command("status")
assert not status["origin_identity_ok"] and not status["lease_gate_enabled"]
assert status["last_origin_success_ms"] is not None
passed("G68 health distinguishes historical success from lost origin")
expect(502)
assert not select.select([replacement], [], [], 0)[0]
passed("G63 origin replacement refused before connection")
front.rename("previous-gateway.sock")
front.write_bytes(b"sentinel")
proc.stdin.close()
assert proc.wait(timeout=3) == 3 and front.read_bytes() == b"sentinel"
passed("G64 replacement survives cleanup")
