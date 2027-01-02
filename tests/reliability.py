"""Labelled benign corpus, local state faults and private status IPC."""
import json
import os
from pathlib import Path
import random
import socket
import sqlite3
import struct
import subprocess
import time
from smoke import start, stop, run

assert Path.cwd() == Path("/tmp/work")
seed = 70123
rng = random.Random(seed)
print("seed", seed)
cfg = Path("aevr.toml")
src = Path("events.jsonl")
cfg.write_text('version=1\nsource="fixture"\n')
src.touch()
corpus = json.loads(Path("/tests/labeled.json").read_text())
expected = []
bad = 0


def status():
    r = subprocess.run(["/aevr","status","--json"],capture_output=True,timeout=4)
    assert r.returncode in (0,2) and not r.stderr
    return json.loads(r.stdout)["coverage"]


def until(key, value):
    for _ in range(70):
        h = status()
        if h[key] == value:
            return h
        time.sleep(.07)
    raise AssertionError((seed, key, value))


p = start()
try:
    until("readable", True)
    for i in range(6):
        start_time = time.monotonic()
        rows = list(corpus) + rng.choices(corpus, k=49)
        rng.shuffle(rows)
        with src.open("ab", buffering=0) as f:
            for label, text in rows:
                data = b" "*rng.randrange(5)+text.encode()+b" "*rng.randrange(8)+b"\n"
                split = rng.randrange(len(data))
                f.write(data[:split])
                f.write(data[split:])
                if label:
                    expected.append(label)
                else:
                    bad += 1
        h = until("accepted", len(expected))
        assert h["invalid"] == bad
        time.sleep(max(0, start_time+1.05-time.monotonic()))
    with sqlite3.connect("file:state.db?mode=ro",uri=True) as db:
        assert [r[0] for r in db.execute("SELECT code FROM events ORDER BY id")] == expected
    print("L02 labelled ordering and rejection",len(expected),bad)
    assert b"CANARY" not in Path("state.db").read_bytes()+run("audit")+run("alerts")
    print("L03 no retained corpus payload")
    cfg.write_text("version=1\n")
    h = until("restart_required", True)
    assert not h["readable"] and not h["rules_active"]
    with src.open("a") as f:
        print(corpus[0][1],file=f)
    cfg.write_text('version=1\nsource="fixture"\n')
    time.sleep(1.5)
    h = status()
    assert h["restart_required"] and h["accepted"] == len(expected)
    print("L04 consent drift latches until restart")
finally:
    stop(p)
p = start()
try:
    valid = until("accepted",len(expected)+1)
    assert valid["readable"] and not valid["restart_required"]
    print("L05 restart resumes committed position")
finally:
    stop(p)


def bad_response(**fields):
    body = json.dumps(dict(valid, **fields)).encode()
    with socket.socket(socket.AF_UNIX) as server:
        server.bind("status.sock")
        os.chmod("status.sock",0o600)
        server.settimeout(3)
        server.listen(1)
        with subprocess.Popen(["/aevr","status","--json"],stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as client:
            try:
                s,_ = server.accept()
                with s:
                    s.settimeout(2)
                    while s.recv(256):
                        pass
                    s.sendall(struct.pack(">I",len(body))+body)
                out, err = client.communicate(timeout=4)
                assert client.returncode == 3 and not out and json.loads(err) == {"error":"unavailable","exit":3}
            finally:
                if client.poll() is None:
                    client.kill()
        Path("status.sock").unlink()


bad_response(snapshot_age_ms=1,last_poll_ms=valid["uptime_ms"])
print("Y24 poll after publication")
bad_response(snapshot_age_ms=1,last_input_ms=valid["uptime_ms"])
print("Y25 input after publication")
bad_response(normalized=True,rules_active=False)
print("Y26 readable normalized source without engine")
bad_response(journal=True, handoff=False)
print("X25 journal requires separate producer")
bad_response(attribution=True)
print("X26 fixture cannot attribute clients")
bad_response(clock_jump=True, restart_required=False)
print("X27 clock discontinuity requires restart")
bad_response(last_poll_ms=None)
print("X28 readable without poll")
bad_response(low_space=True)
print("X29 storage pressure contradicts readable state")
bad_response(pending_bytes=16777217)
print("X30 backlog exceeds source cap")
bad_response(scanner_enabled=True, definition_hours=2**64-1)
print("L06 invalid definition age rejected before scan lookup")
bad_response(last_poll_ms=valid["uptime_ms"]+1)
print("L07 future monotonic poll rejected")
bad_response(stale=False,snapshot_age_ms=1501,uptime_ms=5000)
print("L08 stale flag contradiction")
bad_response(unacknowledged=129)
print("L09 impossible alert count")
bad_response(rules_active=True,normalized=False,journal=False)
print("L10 unconfigured engine activity")
bad_response(readable=True,storage_ok=False)
print("L11 lost storage cannot report live collection")

with sqlite3.connect("state.db") as db:
    now = int(time.time())
    for i, (rule, scope, at) in enumerate([(0,0,1),(0,0,now+3600),(9,0,now),(0,0,now)],1):
        db.execute("INSERT INTO alerts VALUES(?,?,?,?,?,1,1,0)",(i,rule,scope,at,at))
run("ack","1",code=3)
print("L12 expired offline finding refused")
run("ack","2",code=3)
print("L13 future finding refused")
with sqlite3.connect("state.db") as db:
    db.execute("UPDATE alerts SET scope=3 WHERE id=3")
run("ack","3",code=3)
run("alerts",code=3)
print("L14 incompatible rule and scope cannot be acknowledged or exported")
for alias in ["04","+4","9223372036854775808"]:
    run("ack",alias,code=4)
print("L15 canonical SQLite identifiers")
with sqlite3.connect("state.db") as db:
    assert db.execute("SELECT sum(ack) FROM alerts").fetchone()==(0,)
    db.execute("DELETE FROM alerts WHERE id=3")
rows=json.loads(run("alerts"))
assert all(r["historical"] for r in rows) and rows[1]["age_seconds"] is None
print("L16 historical output preserves clock uncertainty")
run("ack","4")
assert len([r for r in json.loads(run("audit")) if r["action"]=="ack_alert_id"])==1
print("L17 legitimate acknowledgement commits once after denials")
