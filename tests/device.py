"""Offline public entry-point checks. Run only through tests/device.sh."""
import atexit
import base64
import json
import os
from pathlib import Path
import resource
import socket
import ssl
import subprocess
import time

assert Path.cwd() == Path("/tmp") and os.getuid() == 1000
os.umask(0o077)
cli = ["/usr/bin/python3", "-I", "-S", "/device.py"]


def call(home, *args, data=b"", fail=False):
    result = subprocess.run(cli+list(args), cwd=home, input=data, capture_output=True, timeout=7)
    assert result.returncode == (3 if fail else 0) and not result.stderr, (home, args)
    return json.loads(result.stdout)


def proof(me, other):
    return json.dumps(dict(local=me["fingerprint"], public=other["public"],
                           verify=other["fingerprint"])).encode()+b"\n"


def start(a, b, scope="012"):
    for d in [a, b]:
        Path(d).mkdir()
    first = call(a, "invite", "source", scope)
    second = call(b, "invite", "reader", scope)
    return proof(first, second), proof(second, first)


def pair(a, b, scope="012"):
    left, right = start(a, b, scope)
    call(a, "confirm", data=left)
    call(b, "confirm", data=right)
    return left


children = set()


@atexit.register
def reap():
    for child in children:
        if child.poll() is None:
            child.kill()
        child.communicate()


def launch(path, action, stream):
    p = subprocess.Popen(cli+[action], cwd=path, stdin=stream, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    children.add(p)
    return p


def finish(p, fail=False):
    try:
        out, err = p.communicate(timeout=6)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        raise
    children.discard(p)
    assert not err and p.returncode == (3 if fail else 0), (p.args[-1], p.returncode)
    return json.loads(out)


def query(a, b, action, fail=False):
    x, y = socket.socketpair()
    with x, y:
        src = launch(a, "answer", x)
        reader = launch(b, action, y)
    try:
        result = finish(reader, fail)
    finally:
        finish(src, fail)
    return result


def state(d):
    return Path(d, ".device", "state")


def edit(d, **changes):
    path = state(d)
    data = json.loads(path.read_bytes())
    data.update(changes)
    path.write_text(json.dumps(data))


def raw(a, b, data, fragmented=False, truncate=False):
    # Independent TLS client using only disposable guest credentials.
    s = json.loads(state(b).read_bytes())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.load_verify_locations(cadata=base64.b64decode(s["trust"]))
    with os.fdopen(os.memfd_create("fixture"), "wb") as f:
        f.write(s["pem"].encode())
        f.flush()
        ctx.load_cert_chain(f"/proc/self/fd/{f.fileno()}")
    x, y = socket.socketpair()
    with x:
        p = launch(a, "answer", x)
    try:
        y.settimeout(3)
        with ctx.wrap_socket(y) as conn:
            assert conn.version() == "TLSv1.3"
            frame = len(data).to_bytes(2, "big")+data
            if fragmented:
                for byte in frame:
                    conn.sendall(bytes([byte]))
                response = bytearray()
                while len(response) < 66:
                    part = conn.recv(66-len(response))
                    assert part
                    response.extend(part)
                assert response == bytes([0, 64]) + s["peer"].encode()
                return
            if truncate:
                conn.sendall(frame[:2])
            else:
                conn.sendall(frame)
            try:
                assert conn.recv(128) == b""
            except (BrokenPipeError, ConnectionResetError):
                pass
    finally:
        if fragmented:
            assert finish(p) == {"authorized": "identity"}
        else:
            assert finish(p, True) == {"error": "denied_or_unavailable"}
    events = call(a, "audit")["events"]
    assert events[-1]["action"] == "answer" and events[-1]["outcome"] == "denied"
    if data == bytes([2]):
        assert (events[-2]["action"], events[-2]["outcome"]) == ("alerts", "scope_denied")
    assert not any(e["outcome"] == "authorized" for e in events)


def usage():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


def measure():
    pair("ms", "mr")
    elapsed, peaks, cpu = [], [], []
    for _ in range(5):
        begin, cost = time.monotonic(), usage()
        x, y = socket.socketpair()
        with x, y:
            jobs = [launch("ms", "answer", x), launch("mr", "identity", y)]
        peak = 0
        while any(p.poll() is None for p in jobs):
            total = 0
            for p in jobs:
                proc = Path("/proc", str(p.pid))
                try:
                    children = (proc/"task"/str(p.pid)/"children").read_text().split()
                    for path in [proc]+[Path("/proc", c) for c in children]:
                        for line in (path/"smaps_rollup").read_text().splitlines():
                            if line.startswith("Pss:"):
                                total += int(line.split()[1])
                except (OSError, ProcessLookupError):
                    pass
            peak = max(total, peak)
            time.sleep(.002)
        for p in jobs:
            finish(p)
        elapsed.append(round((time.monotonic()-begin)*1000, 1))
        peaks.append(peak)
        cpu.append(round(usage()-cost, 3))
    print("paired identity ms", elapsed, "combined sampled peak KiB", peaks, "CPU seconds", cpu)


Path("off").mkdir()
assert call("off", "list") == {"phase": "off"}
call("off", "answer", fail=True)
assert not list(Path("off").iterdir())
print("T01 off creates no state")
left, right = start("a", "b")
call("a", "confirm", data=right, fail=True)
print("T02 local invitation binding")
wrong = json.loads(left)
wrong["verify"] = "0"*64
call("a", "confirm", data=json.dumps(wrong).encode()+b"\n", fail=True)
print("T03 fingerprint mismatch")
call("a", "confirm", data=b"x"*2050, fail=True)
print("T04 enrollment size limit")
call("a", "confirm", data=left)
query("a", "b", "identity", True)
print("T05 unilateral approval cannot establish session")
call("b", "confirm", data=right)
call("b", "confirm", data=right, fail=True)
print("T06 replayed approval refused")
a = call("a", "list")
assert a["active"] and a["peer"] == call("b", "list")["local"]
assert query("a", "b", "identity") == {"identity": a["local"]}
print("T07 pinned identity survives process restart")
assert call("a", "list")["last_seen"] and a["operations"] == ["identity", "health", "alerts"]
print("T08 grants and last contact visible")
pair("c", "d")
query("c", "b", "identity", True)
print("T09 adjacent pair cannot impersonate peer")
query("d", "c", "identity", True)
print("T10 role reversal denied")
pair("e", "f", "0")
raw("e", "f", b"\x02")
print("T11 source denies ungranted alert scope")
raw("e", "f", b"\xff")
print("T12 unknown operation denied")
raw("e", "f", bytes(4096))
print("T13 oversized application record denied")
raw("e", "f", b"\x00\x01")
print("T14 compound operation denied")
edit("f", scope="012")
query("e", "f", "health", True)
print("T15 local scope drift rejected")
p, q = start("g", "h")
edit("g", expires=int(time.time())-1)
call("g", "confirm", data=p, fail=True)
print("T16 expired invitation")
call("h", "revoke")
call("h", "confirm", data=q, fail=True)
assert "pem" not in json.loads(state("h").read_bytes())
print("T17 cancellation clears pending key")
pair("i", "j")
edit("i", expires=int(time.time())-1)
assert not call("i", "list")["active"]
query("i", "j", "identity", True)
print("T18 expired grant denies fresh connection")
edit("j", start=10**12)
assert not call("j", "list")["active"]
print("T19 inconsistent clock disables trust")
pair("k", "l")
call("k", "revoke")
query("k", "l", "identity", True)
assert "pem" not in json.loads(state("k").read_bytes())
print("T20 offline revocation denies former reader")
call("k", "invite", "source", "0")
assert call("k", "list")["local"] != call("l", "list")["peer"]
print("T21 rotation replaces fingerprint")
pair("m", "n")
x, y = socket.socketpair()
with x:
    stalled = launch("m", "answer", x)
time.sleep(.25)
call("m", "answer", fail=True)
print("T22 one worker admitted")
begin = time.monotonic()
finish(stalled, True)
y.close()
assert time.monotonic()-begin < 4
print("T23 silent peer times out")
x, y = socket.socketpair()
y.close()
with x:
    finish(launch("m", "answer", x), True)
assert query("m", "n", "identity")["identity"]
print("T24 disconnect and recovery")
for _ in range(8):
    call("n", "confirm", data=b"{}\n", fail=True)
assert call("n", "audit")["events"][-1]["outcome"] == "throttled"
print("T25 repeated failures throttled")
call("n", "revoke")
assert call("n", "list")["phase"] == "revoked"
print("T26 revoke bypasses request throttle")
pair("o", "p")
state("o").chmod(0o644)
call("o", "list", fail=True)
print("T27 unsafe state permissions")
state("p").unlink()
state("p").symlink_to("/tmp/o/.device/state")
call("p", "list", fail=True)
print("T28 symlink substitution")
pair("r", "s")
pending = state("r").with_name("pending")
pending.write_bytes(b"orphan")
call("r", "answer", fail=True)
assert pending.read_bytes() == b"orphan"
print("T29 incomplete state publication stops access")
pair("core", "client")
query("core", "client", "health", True)
print("T30 offline status never returns cached health")
Path("core/aevr.toml").write_text('version=1\nsource="normalized"\n')
events = Path("core/events.jsonl")
events.touch()
core = subprocess.Popen(["/aevr", "serve"], cwd="core")
try:
    time.sleep(.4)
    assert query("core", "client", "health") == {"health": "healthy"}
    print("T31 live health projection")
    row = dict(v=2, kind="auth", peer="192.0.2.7", account=42, at=int(time.time()), success=False)
    events.write_text((json.dumps(row)+"\n")*5)
    time.sleep(.4)
    assert query("core", "client", "alerts") == {"alerts": "1"}
    print("T32 alert count without evidence")
    with events.open("a") as f:
        f.write("private-fixture\n")
    time.sleep(.4)
    assert query("core", "client", "health") == {"health": "degraded"}
    print("T33 invalid input degrades projection")
    log = json.dumps(call("core", "audit"))
    assert all(v not in log for v in ["PRIVATE", "private-fixture", "192.0.2.7",
                                       json.loads(state("core").read_bytes())["trust"]])
    print("T34 audit excludes secrets and raw input")
    call("core", "revoke")
    assert subprocess.run(["/aevr", "status", "--json"], cwd="core",
                          capture_output=True).returncode == 2
    print("T35 local status survives revocation")
finally:
    core.terminate()
    core.wait(timeout=3)

pair("u", "v")
raw("u", "v", bytes([0]), fragmented=True)
print("T36 fragmented TLS header and payload")
assert call("r", "revoke")["recovery_required"]
assert pending.read_bytes() == b"orphan" and "pem" not in json.loads(state("r").read_bytes())
print("T37 emergency revoke preserves interrupted staging")
edit("u", unexpected=True)
call("u", "audit", fail=True)
print("T38 unknown state field rejected")
edit("v", events=[{"time": 1, "action": "private-fixture"}])
call("v", "audit", fail=True)
print("T39 malformed audit withheld")
pair("w", "z")
audit = call("w", "audit")["events"]
edit("w", events=[audit[0]]*64)
call("w", "revoke")
history = call("w", "audit")
assert len(history["events"]) == 64 and history["lost"] == 1
print("T40 audit ring reports evictions")
old = call("z", "list")["peer"]
call("z", "revoke")
first = call("w", "invite", "source", "0")
second = call("z", "invite", "reader", "0")
call("w", "confirm", data=proof(first, second))
call("z", "confirm", data=proof(second, first))
assert query("w", "z", "identity")["identity"] != old
print("T41 rotated credentials require fresh approvals")
p1, p2 = start("cc", "dd", "1")
mismatch = call("cc", "list")
call("dd", "revoke")
offer = call("dd", "invite", "reader", "2")
call("cc", "confirm", data=proof({"fingerprint": mismatch["local"]}, offer), fail=True)
print("T42 mismatched proposed scopes")
pair("aa", "bb")
edit("aa", boot="0"*36)
assert not call("aa", "list")["active"]
print("T43 boot change invalidates trust")
state("bb").write_bytes(bytes(65537))
call("bb", "list", fail=True)
print("T44 oversized private state")
pair("ff", "gg")
raw("ff", "gg", bytes([0]), truncate=True)
print("T45 truncated frame denies identity")
state("gg").write_bytes(state("gg").read_bytes().replace(b'{"v":1', b'{"v":1,"v":1'))
call("gg", "list", fail=True)
print("T46 duplicate state fields denied")
edit("ff", expires=int(time.time())+7200)
call("ff", "list", fail=True)
print("T47 extending grant past original lifetime rejected")
measure()
assert not children

import runpy
ops = runpy.run_path("/device.py")


def reject_projection(label, fn, *args):
    try:
        fn(*args)
    except ValueError:
        print(label)
        return
    raise AssertionError(label)


with open("stream","w+b") as stream:
    stream.write(b"x"*8193)
    stream.seek(0)
    reject_projection("Y07 bounded child output",ops["read_status"],stream,time.monotonic()+1)
    reject_projection("Y08 exhausted child deadline",ops["read_status"],stream,0)
sample = dict(v=1,status="healthy",mode="monitor-only",enforcement="off",
              coverage=dict(storage_ok=True,clock_jump=False,stale=False,restart_required=False,
                            snapshot_age_ms=1500,unacknowledged=128))
project = ops["project"]
assert project(json.dumps(sample),0,"alerts")=="128"
print("Y09 exact fresh projection boundary")
reject_projection("Y10 mismatched child exit",project,json.dumps(sample),2,"health")
reject_projection("Y11 duplicate status fields",project,'{"v":1,"v":1}',0,"health")
for key,value,label in [
    ("snapshot_age_ms",1501,"Y12 stale age behind false flag"),
    ("storage_ok",1,"Y13 numeric storage truth refused"),
    ("restart_required",True,"Y14 paused source cannot supply remote alert count")]:
    changed = dict(sample,coverage=dict(sample["coverage"],**{key:value}))
    reject_projection(label,project,json.dumps(changed),0,"alerts")
os.mkfifo("fifo")
state("bb").unlink()
Path("fifo").rename(state("bb"))
call("bb","list",fail=True)
assert state("bb").is_fifo()
print("Y15 nonregular state left untouched")
