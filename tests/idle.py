"""Short diagnostic sample only, not the acceptance benchmark."""
import os
import statistics
from pathlib import Path
import time

from smoke import start, stop

Path("aevr.toml").write_text("version=1\n")
p = start()
proc = Path(f"/proc/{p.pid}")


def ticks():
    return sum(map(int, (proc/"stat").read_text().split()[13:15]))


try:
    time.sleep(1)
    baseline = ticks()
    start_time = time.monotonic()
    samples = []
    for _ in range(60):
        lines = (proc/"smaps_rollup").read_text().splitlines()
        samples.append(int(next(x for x in lines if x.startswith("Pss:")).split()[1]))
        time.sleep(1)
    elapsed = time.monotonic() - start_time
    cpu = 100*(ticks()-baseline)/os.sysconf("SC_CLK_TCK")/elapsed
    print(f"PSS KiB median={statistics.median(samples)} max={max(samples)} CPU={cpu:.3f}%")
finally:
    stop(p)
