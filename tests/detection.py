"""Black-box M2 detector, privacy and integrity checks. No live endpoints."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time
from smoke import run, start, stop

cfg, src, watched = map(Path, ["aevr.toml", "events.jsonl", "watched.bin"])
base = 'version=1\nsource="normalized"\n'
ip = "192.0.2.7"
edge = "192.0.2.100"
other = "2001:db8::17"
checks = 0


def test(name, ok):
    global checks
    checks += 1
    assert ok, (checks, name)
    print(f"D{checks:02}", name, flush=True)


def health():
    res = subprocess.run(["/aevr","status","--json"], capture_output=True, timeout=4)
    assert res.returncode in (0, 2), res
    return json.loads(res.stdout)["coverage"]


def until(field, value):
    for _ in range(100):
        h = health()
        if h[field] == value:
            return h
        time.sleep(.04)
    raise AssertionError((field,value,h))


def alerts():
    return {a["rule"]["id"]: a for a in json.loads(run("alerts"))}


def feed(*items, invalid=0):
    h = health()
    with src.open("ab") as stream:
        for fields in items:
            data = {"v":2, "at":int(time.time()), **fields}
            stream.write(json.dumps(data).encode()+b"\n")
    until("accepted",h["accepted"]+len(items)-invalid)
    if invalid:
        until("invalid",h["invalid"]+invalid)


def fresh(name, settings=""):
    Path(name).mkdir()
    os.chdir(name)
    cfg.write_text(base+settings)
    src.touch()
    p = start()
    until("readable",True)
    return p


for line in ["auth_threshold=2","retention_hours=25",'direct=true\nproxy="192.0.2.1"','proxy="::"']:
    cfg.write_text(base+line)
    run("check",code=4)
test("Unsafe configuration matrix refused", True)
p = fresh("auth","auth_threshold=3\nretention_hours=1\n")
r = json.loads(run("rules"))
test("Policy preview matches configuration", r["auth_threshold"]==3 and r["retention_seconds"]==3600)
test("No scanner or enforcement claimed",json.loads(run("status","--json"))["scanner"]=="unavailable" and r["enforcement"]=="off")
failure=dict(kind="auth",account=12,peer=ip,success=False)
login=dict(failure,success=True)
feed(failure,failure,dict(failure,account=13))
test("Accounts isolated below threshold",not alerts())
feed(dict(failure,peer="::ffff:192.0.2.7"))
a=alerts()["auth.fail.v1"]
test("Mapped IPv4 canonicalized and evidence present",a["evidence"]==3 and a["first"] and a["rule"]["confidence"]=="medium")
feed(login)
test("Correlated successful login flagged for review",alerts()["auth.sequence.v1"]["rule"]["severity"]=="high")
feed(login)
test("Repeat origin avoids travel finding","auth.change.v1" not in alerts())
feed(dict(login,peer=other))
test("New IPv6 origin after history",alerts()["auth.change.v1"]["rule"]["confidence"]=="low")
feed(failure,failure,failure)
test("Repeated finding deduplicated",alerts()["auth.fail.v1"]["signals"]==2)
listener=dict(kind="listener",port=8443,public=True)
feed(listener,dict(listener,public=False))
test("First observed public service alone insufficient","listener.public.v1" not in alerts())
feed(listener)
test("Private to public transition",alerts()["listener.public.v1"]["evidence"]==8443)
remote=dict(kind="remote",peer=other,port=2222,denied=True)
feed(*([remote]*4),dict(remote,port=443),dict(remote,denied=False))
test("Remote attempts separate ports and permitted sessions","remote.denied.v1" not in alerts())
feed(remote)
test("Repeated denied remote connections",alerts()["remote.denied.v1"]["evidence"]==5)
feed(dict(login,at=1),dict(login,at=int(time.time())+120),invalid=2)
test("Stale and future records excluded", health()["invalid"]==2)
feed(dict(login,password="CANARY"),dict(remote,port=0),dict(login,peer="bad"),dict(login,account=0),invalid=4)
test("Unknown or malformed attributes discarded",health()["invalid"]==6)
data = Path("state.db").read_bytes()+run("audit")+run("alerts")
test("No literal origin or credential in export or state",all(x.encode() not in data for x in [ip,other,"CANARY"]))
run("ack",str(a["id"]),code=3)
test("Offline mutation lock",not alerts()["auth.fail.v1"]["acknowledged"])
stop(p)
run("ack",str(a["id"]))
run("ack",str(a["id"]),code=3)
test("Acknowledgement audited exactly once",sum(x["action"]=="ack_alert_id" for x in json.loads(run("audit")))==1)
p=start()
test("Restart retains acknowledged state",alerts()["auth.fail.v1"]["acknowledged"])
stop(p)
with sqlite3.connect("state.db") as db:
    db.execute("UPDATE alerts SET first=1,last=1")
    db.execute("UPDATE audit SET at=1")
p=start()
test("Alert and audit aging",not alerts() and len(json.loads(run("audit")))==3)
stop(p)

p=fresh("proxy",f'proxy="{edge}"\n')
req=dict(kind="request",route="login",status=200,ms=10,peer=edge,client=other)
feed(dict(req,peer=ip),dict(req,client=edge),dict(req,client=None),invalid=3)
test("Forged forwarding and edge attribution rejected",not alerts())
feed(*([dict(req,route="admin",status=500,ms=3000)]*45))
test("Administrative route excluded",not alerts())
feed(*([req]*11),dict(req,client=ip))
test("Fair client burst allowance",not alerts())
feed(req)
test("Attributed login burst",alerts()["login.burst.v1"]["scope"]=="login")
api=dict(req,route="api")
feed(*([api]*39))
test("Independent API threshold","api.burst.v1" not in alerts())
feed(api)
test("API threshold reached",alerts()["api.burst.v1"]["evidence"]==40)
stop(p)
p=fresh("aggregate")
req=dict(kind="request",peer=ip,status=503,ms=2500,route="login")
feed(*([req]*9))
test("Small sample suppression",not alerts())
feed(req)
test("Error anomaly","route.errors.v1" in alerts())
test("Latency anomaly","route.slow.v1" in alerts())
feed(*([req]*90))
test("Aggregate-only client privacy","login.burst.v1" not in alerts())
test("Distributed volume warning",alerts()["route.volume.v1"]["scope"]=="login")
feed(*[dict(remote,port=i+1) for i in range(530)])
test("Cardinality pressure surfaced",health()["dropped_keys"]>0)
stop(p)
p=fresh("integrity","integrity=true\n")
test("Missing baseline unavailable",health()["integrity"]=="unavailable")
stop(p)
watched.symlink_to("events.jsonl")
run("baseline",code=3)
test("Baseline refuses symlink",not Path("baseline.bin").exists())
watched.unlink()
watched.write_bytes(b"a"*1048577)
run("baseline",code=3)
test("Oversized baseline refused",not Path("baseline.bin").exists())
watched.write_bytes(b"sample")
run("baseline")
run("baseline",code=3)
p=start()
test("Baseline protected against accidental replacement",health()["integrity"]=="match")
watched.write_bytes(b"change")
until("integrity","changed")
test("Equal-length edit detected without quarantine", "file.change.v1" in alerts() and watched.read_bytes()==b"change")
watched.unlink()
watched.symlink_to("events.jsonl")
test("Replaced link no longer covered",until("integrity","unavailable")["unacknowledged"]==1)
stop(p)
p=fresh("freshness")
with src.open("ab") as stream:
    stream.write(b'{"v":2,"kind":"listener","port":80,"port":81,"at":'+str(int(time.time())).encode()+b',"public":true}\n')
    stream.write(b'{"v":3,"time":"0.001","duration":"-1.0","peer":"192.0.2.7","route":"api","status":200}\n')
test("Duplicate key and malformed proxy duration rejected",until("invalid",2)["accepted"]==0)
stop(p)
