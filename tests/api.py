"""Only benign, synthetic orders in an isolated private namespace."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import statistics
import subprocess
import threading
import time

assert Path.cwd() == Path("/tmp") and os.getuid() == 1000
os.umask(0o077)
os.mkdir("work")
os.chdir("work")
base = 'version=1\norigin="origin.sock"\nenabled=true\napi_profile=true\ntrusted_proxy_uid=1000\n'
cfg = Path("gateway.toml")
cfg.write_text(base)
spec = Path("contract.json")
raw = Path("/example").read_bytes()
digest = hashlib.sha256(raw).hexdigest()
op = ["/usr/bin/python3", "-I", "-S", "/operator.py"]


def cli(arg="lint", data=b"", code=0):
    r = subprocess.run(["/gateway", arg], input=data, capture_output=True, timeout=3)
    assert r.returncode == code, (arg, r.returncode)
    return json.loads(r.stdout) if not code else None


cli(code=3)
print("A01 profile requires explicit registry")
spec.symlink_to("/example")
cli(code=3)
spec.unlink()
print("A02 registry symlink refused")
for invalid in (raw.replace(b'"version":1', b'"version":1,"version":1'),
                raw.replace(b'"path"', b'"other"'), raw.replace(b'"version":1', b'"version":2')):
    spec.write_bytes(invalid)
    cli(code=3)
print("A03 strict versioned schema")
spec.write_bytes(raw.replace(b"gateway.test", b"elsewhere.test"))
cli(code=3)
print("A04 fixed host")
spec.write_bytes(raw.replace(b"/api", b"/api/{item}"))
cli(code=3)
print("A05 dynamic paths refused")
spec.write_bytes(raw.replace(b":50,", b":101,"))
cli(code=3)
print("A06 conflicting cost thresholds")
spec.write_bytes(raw)
assert cli()["contract_sha256"] == digest
print("A07 digest preview")
rows = [dict(units=n, priority=False, bytes=64, legitimate=good)
        for n, good in [(1, True), (130, True), (180, False)]]
counts = cli("replay", json.dumps(rows).encode())["preview"]
assert counts["matches"] == 2 and counts["labeled_false_positives"] == 1 and counts["expensive"] == 2
print("A08 labeled policy replay")
cli("replay", json.dumps(rows*43).encode(), 3)
print("A09 row limit")
cli("replay", b" "*16385, 3)
print("A10 byte limit")
cli("replay", json.dumps([dict(rows[0], user="CANARY")]).encode(), 3)
print("A11 no identity fields in replay")
cli("replay",b"[[2,false,64,true]]",3)
print("A40 positional replay records refused")
backup = spec.read_bytes()
spec.write_bytes(raw.replace(b":50,", b":60,"))
assert cli()["contract_sha256"] != digest
spec.write_bytes(backup)
assert cli()["contract_sha256"] == digest
print("A12 offline backup restore simulation")

seen = []


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(1)
        seen.append(read(self.request))
        self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


def read(s):
    data = b""
    while part := s.recv(8192):
        data += part
        assert len(data) <= 8192
    return data


@contextmanager
def running(command):
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        yield child
    finally:
        child.stdin.close()
        try:
            child.wait(timeout=8)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise
        assert child.returncode == 0 and not child.stderr.read(), command


def ask(p, line):
    p.stdin.write((line+"\n").encode())
    p.stdin.flush()
    assert select.select([p.stdout], [], [], 6)[0]
    data = p.stdout.readline()
    assert b"CANARY" not in data and b"192.0.2." not in data and b"774411" not in data
    return json.loads(data)


def post(code=200, n=1, who=1, body=None, route="/api", media="application/json", extra=""):
    time.sleep(.025)
    if body is None:
        body = json.dumps(dict(item=774411, units=n, priority=False)).encode()
    msg = (f"POST {route} HTTP/1.1\r\nHost: gateway.test\r\nX-Forwarded-For: 192.0.2.1\r\n"
           f"X-Lab-Subject: {who}\r\nContent-Type: {media}\r\nContent-Length: {len(body)}\r\n"
           f"{extra}\r\n").encode()+body
    before = len(seen)
    start = time.perf_counter_ns()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(2)
        sock.connect("gateway.sock")
        sock.sendall(msg)
        sock.shutdown(socket.SHUT_WR)
        reply = read(sock)
    elapsed = (time.perf_counter_ns()-start)/1000
    assert int(reply.split()[1]) == code, (code,reply[:36])
    assert len(seen)-before == int(code==200)
    if code==429:
        assert b"Retry-After: 1" in reply
    return elapsed


def sample(p):
    proc = Path(f"/proc/{p.pid}")
    pss = next(int(l.split()[1]) for l in (proc/"smaps_rollup").read_text().splitlines()
               if l.startswith("Pss:"))
    return pss, sum(map(int,(proc/"stat").read_text().split()[13:15]))


with socketserver.UnixStreamServer("origin.sock", Origin) as service:
    os.chmod("origin.sock", 0o600)
    thread = threading.Thread(target=service.serve_forever,daemon=True)
    thread.start()
    with running(op) as p:
        assert ask(p,"status")["mode"] == "shadow"
        assert ask(p,"preview api")["result"] == "denied"
        idle,ticks=sample(p)
        start=time.monotonic()
        peak=idle
        for _ in range(20):
            time.sleep(.05)
            ask(p,"status")
            peak=max(peak,sample(p)[0])
        print("Supervisor only PSS KiB idle/peak",idle,peak,"CPU %",
              round(100*(sample(p)[1]-ticks)/os.sysconf("SC_CLK_TCK")/(time.monotonic()-start),3))
        print("A13 read-only supervisor default")
        assert ask(p,"timeline")["host"]["status"] == "unavailable"
        print("A14 absent core explicitly unavailable")
    with running(["/gateway","run-lab"]) as p:
        assert ask(p,"preview api")["result"] == "preview"
        post(n=104)
        assert ask(p,"status")["contract_matches"] == 1
        assert ask(p,"approve "+digest+" 2")["result"] == "denied"
        print("A15 shadow mismatch forwarded without approval")
        assert b"application/json" in seen[-1] and b"Subject" not in seen[-1] and b"192." not in seen[-1]
        print("A16 attribution stripped at origin")
        post(400,body=b'{"units":1,"item":1,"priority":true,"units":1}')
        print("A17 duplicate JSON key")
        post(400,body=b'{"item":1,"units":2}')
        print("A18 required fields")
        post(400,body=b'{"item":1,"units":"2","priority":false}')
        print("A19 strict integer type")
        post(415,media="application/octet-stream")
        print("A20 media mismatch")
        post(400,who="01")
        print("A21 noncanonical identity")
        post(400,extra="X-Lab-Subject: 1\r\n")
        print("A22 duplicate attribution")
        post(404,route="/other")
        assert ask(p,"status")["unknown_routes"] == 1
        print("A23 unknown route accounting")
        idle,ticks = sample(p)
        start = time.monotonic()
        peak = idle
        times = []
        for i in range(100):
            times.append(post(who=i+10))
            peak=max(peak,sample(p)[0])
        span = time.monotonic()-start
        print("API PSS KiB idle/peak",idle,peak,"CPU %",round(100*(sample(p)[1]-ticks)/os.sysconf("SC_CLK_TCK")/span,3),
              "p50/p95/max us",statistics.median(times),sorted(times)[94],max(times))
    cfg.write_text(base+"lab_enforcement=true\n")
    Path("aevr.toml").write_text('version=1\nsource="normalized"\nintegrity=true\n')
    Path("events.jsonl").touch()
    Path("watched.bin").write_text("initial")
    subprocess.run(["/aevr","baseline"],check=True)
    core=subprocess.Popen(["/aevr","serve"])
    try:
        with running(op+["control-lab"]) as p:
            assert ask(p,"preview api")["result"]=="preview"
            post(n=101)
            assert ask(p,"approve "+"0"*64+" 5")["result"]=="denied"
            print("A24 wrong approval digest")
            spec.write_bytes(raw+b" ")
            assert ask(p,"approve "+digest+" 5")["result"]=="denied"
            spec.write_bytes(raw)
            print("A25 on-disk drift prevents approval")
            assert ask(p,"approve "+digest+" 6")["result"]=="leased"
            post(422,n=101,who=2)
            print("A26 scoped range lease")
            post(422,body=b'{"item":1,"units":1,"priority":true}',who=3)
            print("A27 priority rule")
            post(413,body=b'{"item":1,"units":1,"priority":false}'+b" "*260,who=4)
            print("A28 body policy")
            post(n=50,who=5)
            post(n=50,who=5)
            post(429,n=50,who=5)
            print("A29 weighted burst and retry")
            post(n=50,who=6)
            print("A30 same NAT separate subject")
            assert ask(p,"status")["bot_confidence"]=="unknown"
            print("A31 no inferred bot identity")
            assert ask(p,"revoke")["result"]=="revoked"
            post(n=101,who=9)
            print("A32 immediate rollback")
            Path("watched.bin").write_text("CANARY")
            for _ in range(35):
                view=ask(p,"timeline")
                if view["host"].get("integrity")=="changed":
                    break
                time.sleep(.1)
            assert view["host"]["integrity"]=="changed" and view["host"]["readable"]
            print("A33 real integrity and collector observations")
            assert ask(p,"preview api")["result"]=="preview"
            post(n=111,who=12)
            assert ask(p,"approve "+digest+" 1")["result"]=="leased"
            time.sleep(1.1)
            assert ask(p,"status")["mode"]=="shadow"
            print("A34 automatic lease expiry")
            view=ask(p,"export")
            assert json.loads(Path("receipt.json").read_text())==view
            assert any(r.get("event")=="expired" for r in view["audit"]["records"])
            assert Path("receipt.json").stat().st_mode & 0o777 == 0o600
            print("A35 durable redacted expiry receipt")
    finally:
        core.terminate()
        core.wait(timeout=6)
    with running(op) as p:
        assert ask(p,"status")["mode"]=="shadow"
        result=subprocess.run(op,input=b"status\n",capture_output=True,timeout=4)
        assert result.returncode==3 and ask(p,"status")["mode"]=="shadow"
        print("A36 concurrent supervisor refused")
    with running(["/gateway","run-lab"]) as p:
        assert ask(p,"preview api")["result"]=="preview"
        post(n=110)
        assert ask(p,"lease api 3")["result"]=="denied"
        print("A41 legacy lease cannot bypass digest")
        assert ask(p,"approve "+digest+" 31")["result"]=="denied"
        print("A42 duration ceiling retained")
    saved=Path("receipt.json").read_bytes()
    result=subprocess.run(op,input=b"export\n",capture_output=True,timeout=8)
    assert result.returncode==3 and Path("receipt.json").read_bytes()==saved
    print("A37 existing receipt preserved")
    Path("operator.lock").unlink()
    Path("operator.lock").symlink_to("contract.json")
    result=subprocess.run(op,input=b"status\n",capture_output=True,timeout=5)
    assert result.returncode==3 and spec.read_bytes()==raw
    print("A38 lock symlink refusal")
    Path("operator.lock").unlink()
    cfg.write_text(base.replace("trusted_proxy_uid=1000\n",""))
    with running(["/gateway","run-lab"]) as p:
        assert not ask(p,"status")["proxy_mode"]
        post(400)
        print("A39 attribution headers denied without proxy opt-in")
    service.shutdown()
    thread.join()
