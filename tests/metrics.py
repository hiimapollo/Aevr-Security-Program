"""Matched short runs. Throughput and soak qualification require longer trials."""
import json
import os
from pathlib import Path
import statistics
import time
from smoke import start, stop, run


def ticks(proc):
    return sum(map(int, (proc/"stat").read_text().split()[13:15]))


def sample(enabled):
    name="enabled" if enabled else "core"
    Path(name).mkdir()
    os.chdir(name)
    Path("aevr.toml").write_text("version=1\n"+('source="normalized"\nintegrity=true\n' if enabled else ""))
    Path("events.jsonl").touch()
    Path("watched.bin").write_bytes(bytes(65536))
    if enabled:
        run("baseline")
    p=start()
    proc=Path(f"/proc/{p.pid}")
    try:
        time.sleep(1)
        base=ticks(proc)
        t=time.monotonic()
        samples=[]
        for _ in range(30):
            lines=(proc/"smaps_rollup").read_text().splitlines()
            samples.append(int(next(x for x in lines if x.startswith("Pss:")).split()[1]))
            time.sleep(1)
        cpu=100*(ticks(proc)-base)/os.sysconf("SC_CLK_TCK")/(time.monotonic()-t)
        print(name,"idle PSS median / max KiB",statistics.median(samples), max(samples),"CPU %",round(cpu,3),flush=True)
        latencies=[]
        for i in range(20):
            # Each login sequence begins with a distinct account and ends in five failures.
            row=dict(v=2,kind="auth",at=int(time.time()),peer="192.0.2.38",account=i+1,success=False)
            t=time.monotonic()
            with Path("events.jsonl").open("a") as f:
                f.write((json.dumps(row)+"\n")*5)
            for _ in range(100):
                hits=json.loads(run("alerts"))
                if (enabled and hits and hits[0]["signals"]==i+1) or (not enabled and not hits):
                    break
                time.sleep(.01)
            else:
                raise AssertionError("missing finding")
            latencies.append(round(1000*(time.monotonic()-t),1))
            time.sleep(.04)
        print(name,"append to CLI observation ms" if enabled else "disabled empty query ms",sorted(latencies),flush=True)
    finally:
        stop(p)
        os.chdir("..")


sample(False)
sample(True)
