"""Offline recovery rehearsal, fixed temporary workspace only."""
import hashlib
import json
from pathlib import Path
import sqlite3
import time
from smoke import start, stop, run

assert Path.cwd() == Path("/tmp/work")
caps = json.loads(run("capabilities"))
assert not list(Path(".").iterdir()) and caps["qualification"] == "held"
assert not any(caps[k] for k in ("remote_admin","firewall","telemetry","automatic_repair"))
print("X01 capability discovery leaves no state")
cfg = Path("aevr.toml")
cfg.write_text('version=1\nsource="normalized"\nproxy="255.255.255.255"\n')
run("check", code=4)
print("X02 broadcast cannot identify a proxy")
original = 'version=1\nsource="fixture"\n# CANARY\n'
cfg.write_text(original)
Path("events.jsonl").touch()
db = Path("state.db")
run("inspect", code=3)
assert not db.exists()
print("X03 missing database never initialized")
p = start()
try:
    time.sleep(.5)
    Path("events.jsonl").write_text('{"v":1,"kind":"auth","outcome":"success"}\n')
    time.sleep(.6)
    run("inspect", code=3)
finally:
    stop(p)
print("X04 exclusive inspection refuses live writer")
backup = db.read_bytes()
raw = run("inspect")
assert b"CANARY" not in raw and len(raw)<1200 and db.read_bytes()==backup
view = json.loads(raw)
assert view["state"]["events"]==1 and view["state"]["audit"]==3
print("X05 bounded redacted offline counts")
digest = lambda raw: hashlib.sha256(raw).hexdigest()
receipt = digest(f"aevr-offline-v1\n{digest(cfg.read_bytes())}\n{digest(backup)}\n".encode())
assert json.loads(run("inspect",receipt))["matches"] is True
print("X06 independent receipt verification")
run("inspect","Z"*64,code=4)
print("X07 malformed reference")
cfg.write_text(original+'retention_hours=1\n')
assert json.loads(run("inspect",receipt,code=2))["matches"] is False
cfg.write_text(original)
print("X08 configuration drift")
for name, sql in [
    ("X09 impossible offset","UPDATE position SET offset=16777217"),
    ("X10 orphan event","UPDATE position SET accepted=0"),
    ("X11 alert scope","INSERT INTO alerts VALUES(1,9,3,1,1,1,1,0)"),
    ("X12 inverted alert time","INSERT INTO alerts VALUES(1,9,0,2,1,1,1,0)"),
    ("X13 foreign schema","CREATE TABLE unexpected(x)"),
    ("X14 audit domain","UPDATE audit SET value=1 WHERE action=0"),
    ("X15 audit overflow",None),
    ("X16 negative event timestamp","UPDATE events SET received=-1"),
]:
    db.write_bytes(backup)
    with sqlite3.connect(db) as conn:
        if name.startswith("X15"):
            for _ in range(7):
                conn.execute("INSERT INTO audit(at,uid,action,value) SELECT at,uid,action,value FROM audit")
        else:
            conn.execute(sql)
    conn.close()
    run("inspect",code=3)
    if name.startswith("X14"):
        run("audit",code=3)
    print(name)
for name,sql,key in [
    ("X17 expired evidence","UPDATE events SET received=1","expired"),
    ("X18 clock ahead","UPDATE events SET received=4102444800","future"),
    ("X19 outstanding incident","INSERT INTO alerts VALUES(1,9,0,unixepoch(),unixepoch(),1,1,0)","open"),
    ("X20 loss history","UPDATE position SET gaps=1","gaps"),
    ("X21 rejection history","UPDATE position SET invalid=1","invalid"),
]:
    db.write_bytes(backup)
    with sqlite3.connect(db) as conn:
        conn.execute(sql)
    conn.close()
    result = json.loads(run("inspect",code=2))
    assert result["state"][key]==1 and result["state"]["review"]
    print(name)
db.write_bytes(backup)
sidecar = Path("state.db-journal")
sidecar.write_bytes(b"partial")
run("inspect",code=3)
assert sidecar.read_bytes()==b"partial"
sidecar.unlink()
print("X22 interrupted transaction preserved")
db.rename("copy")
db.symlink_to("copy")
run("inspect",code=3)
db.unlink()
Path("copy").rename(db)
print("X23 state symlink refused")
with sqlite3.connect(db) as conn:
    conn.execute("UPDATE events SET code=3")
conn.close()
assert json.loads(run("inspect",receipt,code=2))["matches"] is False
db.write_bytes(backup)
assert json.loads(run("inspect",receipt))["matches"]
print("X24 valid database mutation detected and restored")
db.write_bytes(backup[:18]+bytes([2,2])+backup[20:])
for op in ("inspect","audit"):
    run(op,code=3)
assert not list(Path(".").glob("state.db-*"))
print("X41 foreign WAL header causes no writes")
db.write_bytes(backup)
with sqlite3.connect(db) as conn:
    conn.execute("UPDATE audit SET value=39 WHERE action=4")
conn.close()
run("audit",code=3)
print("X42 incompatible attribution flags")
db.write_bytes(backup)
with sqlite3.connect(db) as conn:
    conn.execute("UPDATE position SET dev=-1")
conn.close()
run("inspect",code=3)
print("X43 negative checkpoint identity")

def denied_start(label):
    before = db.read_bytes()
    run("serve",code=3)
    assert db.read_bytes()==before and not Path("status.sock").exists()
    print(label)


db.write_bytes(backup[:18]+bytes([2,2])+backup[20:])
denied_start("Y01 foreign WAL blocked before writable open")
assert not list(Path(".").glob("state.db-*"))
for label,sql in [
        ("Y02 contradictory checkpoint cannot resume","UPDATE position SET accepted=0"),
        ("Y03 invalid audit cannot be laundered by startup","UPDATE audit SET value=1 WHERE action=0"),
        ("Y04 duplicate history over cap preserved","INSERT INTO alerts(rule,scope,first,last,hits,evidence,ack) VALUES(9,0,1,1,1,1,0)"),
        ("Y05 invalid rule scope prevents startup","INSERT INTO alerts VALUES(1,9,3,1,1,1,1,0)")]:
    db.write_bytes(backup)
    with sqlite3.connect(db) as conn:
        for _ in range(129 if label.startswith("Y04") else 1):
            conn.execute(sql)
    conn.close()
    denied_start(label)
db.write_bytes(backup)
p = start()
try:
    assert json.loads(run("status","--json"))["coverage"]["accepted"]==1
finally:
    stop(p)
print("Y06 restored pair resumes exactly once")
