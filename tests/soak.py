"""Bounded fixture-only load probe. Never opens IP sockets."""
import json
import os
from pathlib import Path
import statistics
import time
from smoke import run, start, stop

Path("aevr.toml").write_text('version=1\nsource="normalized"\n')
src = Path("events.jsonl")
src.touch()
p = start()
proc = Path(f"/proc/{p.pid}")


def ticks():
    return sum(map(int, (proc/"stat").read_text().split()[13:15]))


try:
    rss, latency = [], []
    start_time = time.monotonic()
    cpu = ticks()
    for i in range(180):
        # 45 routine successes across established aliases and 5 failures.
        now = int(time.time())
        with src.open("a") as out:
            for j in range(50):
                print(json.dumps(dict(v=2,kind="auth",peer="192.0.2.3",at=now,
                                      account=j+1 if j<45 else 101,success=j<45)),file=out)
        t = time.monotonic()
        for _ in range(40):
            h = json.loads(run("status","--json"))["coverage"]
            if h["accepted"] == (i+1)*50:
                break
            time.sleep(.025)
        assert h["accepted"] == (i+1)*50 and not h["dropped_keys"]
        if i==0 or i%60==0:
            assert json.loads(run("alerts"))[0]["rule"]["id"]=="auth.fail.v1"
        latency.append((time.monotonic()-t)*1000)
        rss.append(int(next(x for x in (proc/"smaps_rollup").read_text().splitlines()
                            if x.startswith("Pss:")).split()[1]))
        time.sleep(max(0,start_time+i+1-time.monotonic()))
    elapsed=time.monotonic()-start_time
    print("elapsed",round(elapsed,2),"processed",h["accepted"],"retained",h["retained"],
          "db bytes",Path("state.db").stat().st_size,"PSS KiB first/peak/last",rss[0],max(rss),rss[-1],
          "CPU %",round(100*(ticks()-cpu)/os.sysconf("SC_CLK_TCK")/elapsed,3),
          "batch ms median/p95",round(statistics.median(latency),2),round(sorted(latency)[170],2))
finally:
    stop(p)
