"""Fixed offline self-checks for the M10 measurement reader."""
from decimal import Decimal
from pathlib import Path
import runpy

api = runpy.run_path("tests/verify_pairs.py")
data = Path("docs/M10-PAIRS.csv").read_text("ascii")
rows = data.splitlines()
assert len(api["read_pairs"](data))==6
for label,dirty in (
    ("X68 missing pair", rows[:-1]),
    ("X69 duplicate index", rows[:2]+[rows[1]]+rows[3:]),
    ("X70 nonfinite duration", rows[:-1]+["M10,3,99,NaN,1"]),
    ("X71 unreviewed extra run", rows+rows[-100:])):
    try:
        api["read_pairs"]("\n".join(dirty))
    except ValueError:
        print(label)
    else:
        raise AssertionError(label)
assert api["passes"](Decimal(100),Decimal(105))
assert not api["passes"](Decimal(100),Decimal("105.0001"))
print("X72 gate uses exact decimal boundary before display rounding")
