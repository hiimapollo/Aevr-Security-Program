"""Offline review of the fixed paired timing archives. Exit 2 means release held."""
from decimal import Decimal
import hashlib
from pathlib import Path
import re
import sys


def require(valid):
    if not valid:
        raise ValueError("invalid measurement archive")


def read_pairs(data, labels=("M9","M10")):
    lines = iter(data.splitlines())
    require(next(lines, None) == "series,run,index,direct_us,shadow_us")
    groups = []
    for series in labels:
        for run in range(1,4):
            direct,shadow = [],[]
            for index in range(100):
                fields = next(lines,"").split(",")
                require(len(fields)==5 and fields[:3]==[series,str(run),str(index)])
                for samples,text in zip((direct,shadow),fields[3:]):
                    require(re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,9})?",text))
                    value = Decimal(text)
                    require(0 < value <= 60_000_000)
                    samples.append(value)
            groups.append((series,run,sorted(direct),sorted(shadow)))
    require(next(lines,None) is None)
    return groups


def describe(xs):
    return "/".join(str(x) for x in ((xs[49]+xs[50])/2,xs[94],xs[98],xs[99]))


def passes(direct,shadow):
    return shadow * 100 <= direct * 105


def main():
    require(hashlib.sha256(Path("tests/gateway.py").read_bytes()).hexdigest() ==
            "161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019")
    data = sys.stdin.buffer.read(32769)
    require(len(data)<=32768)
    require(sys.argv[1:] in ([],["--m10-1"]))
    labels = ("M10","M10.1") if sys.argv[1:] else ("M9","M10")
    groups = read_pairs(data.decode("ascii"),labels)
    if sys.argv[1:]:
        original = read_pairs(Path("docs/M10-PAIRS.csv").read_text("ascii"))
        require(groups[:3] == original[3:])
    ok = True
    for series,run,direct,shadow in groups:
        delta = shadow[94]-direct[94]
        print(series,run,describe(direct),describe(shadow),delta,f"{100*delta/direct[94]:+.2f}%")
        if series==labels[-1]:
            ok &= passes(direct[94],shadow[94])
    return 0 if ok else 2


if __name__=="__main__":
    sys.exit(main())
