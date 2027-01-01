"""Configuration, integrity recovery and profile restrictions."""
from pathlib import Path
from smoke import run
import json

cfg=Path("aevr.toml")
cfg.write_text('version=1\nsource="journal"\n')
run("check",code=4)
print("J01 no same-user journal fallback")
cfg.write_text('version=1\nsource="journal"\nproducer_uid=1002\n')
assert json.loads(run("rules"))["journal"]
print("J02 journal preview")
for field in ['direct=true','proxy="192.0.2.1"','scan_timeout=1']:
    cfg.write_text('version=1\nsource="journal"\nproducer_uid=1002\n'+field)
    run("check",code=4)
print("J03 incompatible options rejected")
for field in ["scan_timeout=0","scan_timeout=91","definition_hours=0","definition_hours=169"]:
    cfg.write_text("version=1\nscanner=true\n"+field)
    run("check",code=4)
print("J04 scanner configuration bounds")
cfg.write_text("version=1\nintegrity=true\n")
Path("watched.bin").write_bytes(b"baseline")
old=Path(".baseline-new")
old.write_bytes(b"interrupted")
run("baseline")
assert old.read_bytes()==b"interrupted"
print("B01 orphan staging file preserved")
old.unlink()
old.symlink_to("watched.bin")
baseline=Path("baseline.bin")
initial=baseline.read_bytes()
run("baseline",code=3)
assert baseline.read_bytes()==initial and old.is_symlink()
print("B02 existing baseline cannot be replaced or staging link removed")
baseline.unlink()
baseline.symlink_to("watched.bin")
run("baseline",code=3)
assert baseline.is_symlink() and Path("watched.bin").read_bytes()==b"baseline"
print("B03 publication collision cannot redirect write")
