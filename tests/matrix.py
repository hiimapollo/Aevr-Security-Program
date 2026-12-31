"""Run only via container.sh matrix. All files are disposable synthetic fixtures."""
import errno
import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import time

from smoke import run, start, stop

assert Path.cwd() == Path("/tmp/work") and os.statvfs(".").f_blocks * os.statvfs(".").f_frsize <= 8388608
cfg, src, db, sock = map(Path, ["aevr.toml", "events.jsonl", "state.db", "status.sock"])
base = b'version=1\n'
enabled = base + b'source="fixture"\n'
event = b'{"v":1,"kind":"auth","outcome":"failure"}\n'
service = b'{"v":1,"kind":"service","outcome":"success"}\n'
request = b'{"v":1,"op":"status"}'
counts = {"S": 0, "F": 0}


def case(title, ok, group="S"):
    counts[group] += 1
    key = f"{group}{counts[group]:02}"
    assert ok, (key, title)
    print(key, title, flush=True)


def functional(title, ok):
    case(title, ok, "F")


def reject(*args, code=4):
    r = subprocess.run(["/aevr", *args], capture_output=True, timeout=4)
    return r.returncode == code and not r.stdout and b"CANARY" not in r.stderr


def status():
    r = subprocess.run(["/aevr", "status", "--json"], capture_output=True, timeout=4)
    h = json.loads(r.stdout)
    assert not r.stderr and r.returncode == {"healthy": 0, "degraded": 2}[h["status"]]
    return h["coverage"]


def wait(**fields):
    until = time.monotonic() + 8
    while time.monotonic() < until:
        h = status()
        if all(h[k] == v for k, v in fields.items()):
            return h
        time.sleep(.05)
    raise AssertionError((fields, h))


def append(data):
    with src.open("ab") as f:
        f.write(data)


def frame(data):
    return struct.pack(">I", len(data)) + data


def interact(data, finish=True):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(3)
        s.connect(str(sock))
        s.sendall(data)
        if finish:
            s.shutdown(socket.SHUT_WR)
        try:
            return s.recv(4096)
        except ConnectionResetError:
            return b""


def query(sql):
    with sqlite3.connect(db) as conn:
        return conn.execute(sql).fetchall()


case("Missing configuration fails closed", reject("check"))
for title, raw in [
    ("Required schema version cannot be omitted", b""),
    ("Unsupported schema generation", b"version=2"),
    ("Duplicate configuration key", base + base),
    ("Unknown enforcement switch rejected before startup", base + b"enforce=true"),
    ("Source path outside fixed enum refused", base + b'source="../CANARY"'),
    ("Wrong scalar type", b'version="1"'),
    ("Nested TOML rejected before recursion", base + b"x=" + b"["*5000),
    ("Malformed configuration encoding", base + b"#\xff"),
    ("Configuration read ceiling", base + b" "*65527),
]:
    cfg.write_bytes(raw)
    case(title, reject("serve"))
cfg.write_bytes(base + b" "*65526)
functional("Exact 64 KiB configuration accepted offline", run("check") == b"configuration valid\n" and not db.exists())
cfg.write_bytes(base)
case("Unknown CLI flag cannot select a file", reject("check", "CANARY"))
cfg.chmod(0o644)
case("Readable-by-others config rejected", reject("check"))
cfg.chmod(0o600)
os.link(cfg, "alias")
case("Hard-linked input rejected", reject("check"))
cfg.unlink()
cfg.symlink_to("alias")
case("Config symlink refused even with safe target", reject("check"))
cfg.unlink()
os.mkfifo(cfg)
case("FIFO cannot stall config validation", reject("check"))
cfg.unlink()
cfg.write_bytes(base)
os.chmod(".", 0o750)
case("Workspace accessible to group rejected", reject("serve"))
os.chmod(".", 0o700)
sock.write_bytes(b"keep")
case("Socket collision preserves unrelated file", reject("serve", code=3) and sock.read_bytes()==b"keep")
sock.unlink()
db.symlink_to("alias")
case("Database symlink refused", reject("serve", code=3) and Path("alias").read_bytes()==base)
db.unlink()
journal = Path("state.db-journal")
journal.symlink_to("alias")
case("Journal substitution refused", reject("serve", code=3))
journal.unlink()
db.write_bytes(b"invalid")
case("Corrupt state preserved for recovery", reject("serve", code=3) and db.read_bytes()==b"invalid")
db.unlink()
db.touch()
with db.open("wb") as f:
    f.truncate(8388609)
case("Oversized sparse database refused", reject("serve", code=3))
db.unlink()
src.write_bytes(event)
p = start()
case("Disabled source never consumed", status()["sources"]==0 and not query("SELECT * FROM position"))
case("Created state and socket are owner-only", all(x.stat().st_mode & 0o777 == 0o600 for x in (db,sock)))
case("Second startup leaves original endpoint live", reject("serve", code=3) and status()["storage_ok"])
info = Path(f"/proc/{p.pid}")
meta = dict(line.split(":",1) for line in (info/"status").read_text().splitlines())
case("Nonroot UID and no permitted or effective capabilities", int(meta["Uid"].split()[0])>0 and not int(meta["CapEff"],16) and not int(meta["CapPrm"],16))
case("No additional open socket at idle in isolated namespace", sum(os.readlink(x).startswith("socket:") for x in (info/"fd").iterdir())==1 and all(len((info/"net"/x).read_text().splitlines())==1 for x in ["tcp","udp","tcp6","udp6"]))
case("Oversize prefix alone rejected before payload", not interact(b"\xff"*4,False))
case("Empty operation rejected", not interact(frame(b"")))
case("Partial length header rejected", not interact(b"\x00\x00"))
case("Truncated frame rejected", not interact(frame(request)[:-1]))
case("Unknown IPC operation denied", not interact(frame(b'{"v":1,"op":"stop"}')))
case("Second operation rejected", not interact(frame(request)*2))
case("Non-UTF8 IPC rejected", not interact(frame(b"\xff"*len(request))))
t = time.monotonic()
case("Missing half-close hits two-second deadline", not interact(frame(request),False) and 1.7<time.monotonic()-t<3)
functional("Health survives rejected traffic", b"monitor-only" in run("status",code=2))
sock.chmod(0o666)
case("Client refuses unsafe endpoint mode", reject("status",code=3))
sock.chmod(0o600)
stop(p)
functional("Offline CLI reports unreachable", reject("status",code=3))
db.chmod(0o644)
case("Unsafe state permissions refused", reject("serve",code=3))
db.chmod(0o600)
query("PRAGMA user_version=2")
case("Future database version left untouched", reject("serve",code=3) and query("PRAGMA user_version")==[(2,)])
query("PRAGMA user_version=1")
query("CREATE TABLE extra(n)")
case("Undeclared schema object refused", reject("serve",code=3))
query("DROP TABLE extra")
cfg.write_bytes(enabled)
src.rename("real")
src.symlink_to("real")
p = start()
case("Source symlink produces degraded coverage", not status()["readable"] and b"degraded" in run("status",code=2))
src.unlink()
Path("real").rename(src)
functional("First attachment starts at EOF", wait(readable=True)["accepted"]==0)
functional("Healthy empty tail has unknown freshness", json.loads(run("status","--json"))["coverage"]["last_event_unix"] is None)
append(event[:-1])
case("Partial record remains pending", wait(pending_bytes=len(event)-1)["retained"]==0)
append(b"\n"+service)
functional("Completed auth and service rows normalized in order", wait(accepted=2)["retained"]==2 and query("SELECT code FROM events ORDER BY id")==[(2,),(3,)])
case("Collector leaves source intact", src.read_bytes()==event*2+service)
src.chmod(0o644)
append(event)
case("Revoked permissions pause collection", wait(readable=False)["accepted"]==2)
src.chmod(0o600)
functional("Recovery resumes at prior cursor", wait(accepted=3)["readable"])
for i,(title,line) in enumerate([
    ("Invalid event UTF-8",b"\xff"),
    ("Unknown event version",event.replace(b":1",b":2")),
    ("Unknown kind cannot expand cardinality",event.replace(b"auth",b"other")),
    ("Arbitrary outcome cannot enter evidence",event.replace(b"failure",b"CANARY")),
    ("Duplicate event key",event.replace(b'{',b'{"v":1,')),
    ("Unapproved credential field",event.replace(b'{',b'{"secret":"CANARY",')),
    ("Nested JSON depth bounded",b"["*4000+b"]"*4000),
    ("Trailing event data rejected",event.strip()+b"{}"),
],1):
    append(line.rstrip(b"\n")+b"\n")
    case(title, wait(invalid=i)["accepted"]==3)
case("Secret canary absent from database and status", b"CANARY" not in db.read_bytes()+run("status","--json",code=2))
append(b"x"*70000)
case("Overlong record discarded across read windows", wait(invalid=9,pending_bytes=0)["accepted"]==3)
stop(p)
p=start()
append(event+service)
case("Skip state survives restart until newline", wait(accepted=4)["invalid"]==9 and query("SELECT code FROM events ORDER BY id DESC LIMIT 1")==[(3,)])
src.rename("old")
src.write_bytes(event*3)
case("Rotation reports continuity gap", wait(gaps=1)["accepted"]==7)
src.write_bytes(service)
case("Observed truncation resets cursor", wait(gaps=2)["accepted"]==8)
p.kill()
p.wait()
p=start()
case("Stale socket recovery and no replay after kill", status()["accepted"]==8 and query("PRAGMA quick_check")==[("ok",)])
conn=sqlite3.connect(db)
conn.execute("BEGIN IMMEDIATE")
append(event)
case("Blocked writer never acknowledges uncommitted event", wait(storage_ok=False)["accepted"]==8 and conn.execute("SELECT count(*) FROM events").fetchone()==(8,))
conn.rollback()
conn.close()
functional("Retry commits position with row", wait(accepted=9)["storage_ok"] and query("SELECT offset FROM position")==[(src.stat().st_size,)])
append((event+service)*5000)
case("Bounded intake exposes backlog", wait(limited=True)["pending_bytes"]>0)
h=wait(accepted=10009,pending_bytes=0)
case("Retention row cap holds after 10000 events", h["retained"]==4096 and db.stat().st_size<=8388608)
functional("Retained suffix preserves alternating event order",query("SELECT code FROM events ORDER BY id")==[(2,),(3,)]*2048)
stop(p)
query("UPDATE events SET received=0")
p=start()
case("Age pruning operates without new events",wait(retained=0)["last_event_unix"] is None)
stop(p)
# This is a private 8 MiB tmpfs. Only reserve free space in this disposable mount.
p=start()
filler=Path("reserve")
with filler.open("wb") as f:
    try:
        for _ in range(2049):
            f.write(bytes(4096))
    except OSError as err:
        assert err.errno==errno.ENOSPC
append(event)  # Existing source page has room for this record.
case("Full tmpfs prevents false acknowledgement", wait(storage_ok=False)["accepted"]==10009)
filler.unlink()
case("Space recovery retries once without cursor loss", wait(storage_ok=True,accepted=10010)["retained"]==1)
db.rename("moved")
case("Renamed state invalidates live coverage", not wait(storage_ok=False)["storage_ok"])
Path("moved").rename(db)
stop(p)
p=start()
sock.unlink()
sock.write_bytes(b"preserve")
p.terminate()
case("Shutdown refuses to unlink substituted file",p.wait(timeout=4)==3 and sock.read_bytes()==b"preserve")
sock.unlink()
with socket.socket(socket.AF_UNIX) as fake:
    fake.bind(str(sock))
    sock.chmod(0o600)
    fake.listen(1)
    fake.settimeout(3)
    child = subprocess.Popen(["/aevr","status","--json"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    with fake.accept()[0] as peer:
        peer.settimeout(3)
        while peer.recv(512):
            pass
        peer.sendall(frame(b'{"extra":"CANARY"}'))
    out,err=child.communicate(timeout=3)
    case("Unrecognized server response never printed",child.returncode==3 and not out and b"CANARY" not in err)
sock.unlink()
# Alternate two names while collection is active. Only the link points at valid data.
src.unlink()
src.touch()
target=Path("denied")
target.write_bytes(event*32)
p=start()
before=status()["accepted"]
for _ in range(35):
    Path("swap").symlink_to(target)
    os.replace("swap",src)
    time.sleep(.025)
    Path("swap").touch()
    os.replace("swap",src)
    time.sleep(.015)
case("Live path replacement never ingests symlink target",status()["accepted"]==before)
stop(p)
print(counts)
