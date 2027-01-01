"""One bounded soak case. Every event is synthetic and independently labelled."""
import json
import os
from pathlib import Path
import random
import sqlite3
import time
from smoke import start, stop, run

seed = 70123
rng = random.Random(seed)
corpus = json.loads(Path("/tests/labeled.json").read_text())[:4]
Path("aevr.toml").write_text('version=1\nsource="fixture"\n')
src = Path("events.jsonl")
src.touch()
p = start()
proc = Path(f"/proc/{p.pid}")


def cost():
    pss = next(int(s.split()[1]) for s in (proc/"smaps_rollup").read_text().splitlines()
               if s.startswith("Pss:"))
    return pss, sum(map(int, (proc/"stat").read_text().split()[13:15]))


print("seed", seed, "48 x 90 events")
begin = time.monotonic()
expected = []
try:
    initial, ticks = cost()
    peak = initial
    for i in range(48):
        batch = rng.choices(corpus, k=90)
        expected.extend(x[0] for x in batch)
        with src.open("a") as f:
            f.writelines(x[1]+"\n" for x in batch)
        time.sleep(.65)
        obj = json.loads(run("status", "--json"))
        h = obj["coverage"]
        assert h["accepted"] == len(expected) and h["pending_bytes"] == 0, (seed, i)
        assert not h["gaps"] and not h["invalid"] and not h["stale"], (seed, i)
        last, end = cost()
        peak = max(peak, last)
        if (i+1) % 12 == 0:
            print("progress", i+1, "accepted", h["accepted"], "retained", h["retained"], "PSS KiB", last)
        time.sleep(.35)
    elapsed = time.monotonic()-begin
    assert elapsed < 57 and peak <= 32768 and h["retained"] == 4096
    with sqlite3.connect("file:state.db?mode=ro", uri=True) as db:
        assert [r[0] for r in db.execute("select code from events order by id")] == expected[-4096:]
    print("L01 elapsed", round(elapsed,3), "PSS first/peak/last KiB", initial, peak, last,
          "CPU percent", round(100*(end-ticks)/os.sysconf("SC_CLK_TCK")/elapsed,3),
          "DB bytes", Path("state.db").stat().st_size)
finally:
    stop(p)
