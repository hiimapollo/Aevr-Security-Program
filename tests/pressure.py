"""Use only through the network-isolated test runner."""
import json
import time
from pathlib import Path
from smoke import start, stop, run

Path("aevr.toml").write_text('version=1\nsource="normalized"\ndirect=true\n')
src = Path("events.jsonl")
src.touch()
p = start()


def emit(*records):
    with src.open("a") as f:
        for r in records:
            f.write(json.dumps(dict(v=2,at=int(time.time()),**r))+"\n")


def wait(n):
    for _ in range(120):
        h=json.loads(run("status","--json",code=2))["coverage"]
        if h["accepted"] == n:
            return h
        time.sleep(.04)
    raise AssertionError(h)


def ids():
    return {x["rule"]["id"] for x in json.loads(run("alerts"))}


try:
    peer = "192.0.2.3"
    request = dict(kind="request",peer=peer,route="login",status=200,ms=15)
    emit(*(dict(kind="remote",peer=peer,port=i,denied=True) for i in range(1,530)))
    time.sleep(.5)
    h=wait(529)
    assert h["dropped_keys"] and not ids()
    print("K01 pressure recorded without false finding")
    emit(*[request]*99)
    wait(628)
    assert "route.volume.v1" not in ids()
    print("K02 aggregate below threshold")
    emit(request)
    wait(629)
    assert "route.volume.v1" in ids()
    print("K03 login aggregate under saturated remote keys")
    emit(*(dict(request,peer=f"192.0.2.{i}",route="api") for i in range(1,200)))
    emit(*[dict(request,peer="2001:db8::1",route="api",ms=4000,status=503)]*301)
    h=wait(1129)
    assert {"route.slow.v1","route.errors.v1"} <= ids()
    assert h["client_drops"] and h["route_capacity"]==2
    print("K04 route health retained during client saturation")
    assert any(a["scope"]=="api" and a["rule"]["id"]=="route.volume.v1" for a in json.loads(run("alerts")))
    print("K05 independent API volume")
    emit(*[dict(kind="auth",account=1,peer=peer,success=False)]*5)
    emit(*(dict(kind="listener",port=80,public=b) for b in [False,True]))
    wait(1136)
    assert {"auth.fail.v1","listener.public.v1"} <= ids()
    print("K06 authentication and listener reserves")
finally:
    stop(p)
