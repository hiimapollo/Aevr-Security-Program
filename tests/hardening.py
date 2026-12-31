"""Isolated scheduling, configuration and continuity regressions."""
from pathlib import Path
import json
import socket
import time
from smoke import start, stop, run

cfg = Path("aevr.toml")
src = Path("events.jsonl")
cfg.write_text('version=1\nsource="fixture"\nproducer_uid=1000\n')
run("check",code=4)
print("H01 handoff requires distinct UID")
cfg.write_text('version=1\nsource="fixture"\n')
src.touch()
p = start()

def health(code=2):
    return json.loads(run("status","--json",code=code))["coverage"]

def until(field, val, code=2):
    for _ in range(60):
        h = health(code)
        if h[field] == val:
            return h
        time.sleep(.04)
    raise AssertionError((field,h))

event=b'{"v":1,"kind":"auth","outcome":"failure"}\n'
with socket.socket(socket.AF_UNIX) as s:
    s.connect("status.sock")
    s.sendall(b"\0")
    t=time.monotonic()
    src.write_bytes(event)
    h=until("accepted",1,0)
    assert time.monotonic()-t<1
    print("H02 slow peer leaves collection and status responsive")
assert h["last_poll_ms"]<=h["uptime_ms"] and h["snapshot_age_ms"]<1000
print("H03 monotonic freshness")
src.write_bytes(event.replace(b"failure",b"success"))
time.sleep(.4)
assert until("gaps",1)["accepted"]==2
print("H04 same-size rewrite detected")
with src.open("ab") as f:
    f.write(b'[1,"auth","success"]\n')
assert until("invalid",1)["accepted"]==2
print("H05 JSON positional arrays rejected")
with src.open("ab") as f:
    f.truncate(16*1024*1024+1)
h=until("source_oversize",True)
assert not h["readable"] and h["interruptions"]==1
print("H06 sparse source over budget")
src.write_bytes(event)
h=until("readable",True)
assert h["interruptions"]==1
print("H07 interruption visible after recovery")
limits=Path(f"/proc/{p.pid}/limits").read_text()
assert "268435456" in limits and "Max open files" in limits
print("H08 bounded service address space")
stop(p)
p=start()
cfg.write_text('version=1\n')
assert until("restart_required",True)["sources"]==1
print("H09 config drift requires restart and preserves active coverage")
stop(p)
cfg.write_text('a.'*10000+'x=1\n')
run("check",code=4)
print("H10 dotted key depth rejected before decoding")
