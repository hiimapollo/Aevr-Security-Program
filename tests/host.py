"""Private offline entry-point regression tests."""
import fcntl
import json
import os
from pathlib import Path
import runpy
import subprocess
import time

assert Path.cwd() == Path("/tmp") and os.getuid() == 1000
os.umask(0o077)
os.mkdir("lab")
os.chdir("lab")
tool = runpy.run_path("/host.py")


def call(op, token="", denied=False):
    r = subprocess.run(["/usr/bin/python3", "-I", "-S", "/host.py", op],
                       input=(token+"\n").encode(), capture_output=True, timeout=8)
    assert not r.stderr and b"CANARY" not in r.stdout
    obj = json.loads(r.stdout)
    if denied:
        assert r.returncode == 3 and obj == {"state": "unavailable"}, obj
    else:
        assert not r.returncode, (op, obj)
    return obj


def write(name, value):
    Path(name).write_text(json.dumps(value))


def plan():
    return call("plan")["approval"]


def diff():
    return call("inspect")["changes"]


call("plan", denied=True)
print("H01 no implicit manifest")
manifest = Path("manifest.json")
for raw in ['{"v":1,"v":1,"slots":["slot01"]}', '['*9+']'*9,
            '{"v":true,"slots":["slot01"]}', '{"v":1,"slots":["slot01"],"extra":1}']:
    manifest.write_text(raw)
    call("plan", denied=True)
print("H02 strict document decoding")
for names in [["../slot01"], ["slot01"]*2, ["slot01"]*17]:
    write(manifest, dict(v=1, slots=names))
    call("plan", denied=True)
print("H03 bounded explicit scope")
write(manifest, dict(v=1, slots=["slot01", "slot02"]))
a, b = Path("slot01.bin"), Path("slot02.bin")
a.write_text("CANARY")
assert call("inspect")["state"] == "uninitialized"
print("H04 missing baseline visible")
old = plan()
a.write_text("other")
call("approve", old, True)
assert not Path("host.state").exists()
print("H05 stale preview refused")
token = plan()
assert call("approve", token)["approved"] == 1
assert call("inspect")["state"] == "unchanged"
print("H06 initial approval and absent slot")
call("approve", token, True)
print("H07 consumed approval refused")
b.write_text("CANARY")
assert diff() == {"slot02": ["added"]}
print("H08 addition")
a.write_text("equal")
assert diff()["slot01"] == ["content"]
print("H09 equal-size content drift")
a.chmod(0o640)
assert "permissions" in diff()["slot01"]
print("H10 permission drift")
b.write_text("other")
b.replace(a)
assert diff() == {"slot01": ["replaced"]}
print("H11 same-content inode substitution")
a.unlink()
assert diff()["slot01"] == ["removed"]
print("H12 removal")
a.symlink_to("manifest.json")
assert call("inspect")["state"] == "incomplete"
call("plan", denied=True)
print("H13 symlink blocks approval")
a.unlink()
os.mkfifo(a)
assert diff()["slot01"] == ["unknown"]
print("H14 FIFO refused without blocking")
a.unlink()
os.link(manifest, a)
call("inspect", denied=True)
a.unlink()
print("H15 hardlink refusal")
a.write_bytes(bytes(1048577))
assert diff()["slot01"] == ["unknown"]
print("H16 oversized selection")
for i in range(2, 7):
    a.write_text(str(i))
    assert call("approve", plan())["approved"] == i
rows = call("history")["history"]
assert [r["seq"] for r in rows] == [3, 4, 5, 6] and rows[-1]["changed"] == 1
print("H17 history retention")
d = os.open(".", os.O_DIRECTORY)
fcntl.flock(d, fcntl.LOCK_EX)
call("plan", denied=True)
os.close(d)
print("H18 concurrent writer refusal")
Path("host.pending").write_text("CANARY")
call("inspect", denied=True)
assert Path("host.pending").read_text() == "CANARY"
Path("host.pending").unlink()
assert call("inspect")["state"] == "unchanged"
print("H19 interruption and recovery")
state = Path("host.state")
obj = json.loads(state.read_text())
obj["records"][-1]["seq"] -= 1
write(state, obj)
call("history", denied=True)
print("H20 corrupted state rejected")
now = int(time.time())
doc = dict(v=1, at=now, release="trixie", packages=[
    dict(name="openssh-client", arch="amd64", source="openssh", version="1:10.0p1-7+deb13u3+b1",
         source_version="1:10.0p1-7+deb13u3", origin="debian"),
    dict(name="libssl3t64", arch="amd64", source="openssl", version="3.5.6-1~deb13u1",
         source_version="3.5.6-1~deb13u1", origin="debian"),
    dict(name="custom", arch="all", source=None, version="1.0", source_version=None, origin="debian")])
inv = "inventory.json"
write(inv, doc)
assert call("inventory")["unknown"] == 3
print("H21 feed absent")
feed = Path("advisories.json")
feed.write_bytes(Path("/feed").read_bytes()+b" ")
call("inventory", denied=True)
print("H22 feed digest mismatch")
feed.write_bytes(Path("/feed").read_bytes())
data = json.loads(feed.read_text())
res = call("inventory")
assert "openssh" not in str(res)
print("H23 redacted inventory")
at = data["at"]
doc["at"] = at
def assess():
    return tool["assess"](doc, data, at)["items"]
assert assess()[0]["state"] == "at_or_above_fix"
print("H24 exact source fix including epoch")
assert assess()[1]["state"] == "review"
print("H25 vendor revision below fix")
assert assess()[2]["state"] == "unknown"
print("H26 ambiguous mapping")
doc["packages"][1]["source_version"] = "3.5.6-1"
assert assess()[1]["state"] == "at_or_above_fix"
print("H27 Debian tilde ordering")
doc["release"] = "noble"
assert all(i["state"] == "unknown" for i in assess())
print("H28 unsupported release")
doc["release"] = "trixie"
doc["at"] = at + 1
assert assess()[0]["reason"] == "snapshot_clock_or_age"
print("H29 future inventory")
doc["at"] = at + 7*86400
assert tool["assess"](doc, data, doc["at"])["items"][0]["reason"] == "feed_clock_or_age"
print("H30 feed expiry")
sbom = call("sbom")
assert sbom["bomFormat"] == "CycloneDX" and len(sbom["components"]) == 3
assert sbom["components"][0]["name"] == "openssh-client"
print("H31 explicit component export")
doc["packages"].append(doc["packages"][0])
write(inv, doc)
call("sbom", denied=True)
print("H32 duplicate package architecture")
doc["packages"].pop()
doc["packages"][0]["version"] = "--help"
write(inv, doc)
call("inventory", denied=True)
print("H33 option-like version")
settings = dict(v=1, root_login=False, passwords=False, max_tries=6, no_new_privileges=True,
                private_tmp=True, writable_system=False, capabilities=False, signed_updates=True)
write("settings.json", settings)
assert call("hygiene")["findings"] == []
print("H34 settings negative control")
for key, val in settings.copy().items():
    if type(val) is bool:
        settings[key] = not val
settings["max_tries"] = 7
write("settings.json", settings)
assert {r["rule"] for r in call("hygiene")["findings"]} == {
    "ssh.root", "ssh.password", "ssh.retries", "unit.privileges", "unit.tmp", "unit.system",
    "unit.caps", "package.signing"}
print("H35 eight distinct recommendations")
settings["max_tries"] = True
write("settings.json", settings)
call("hygiene", denied=True)
print("H36 boolean cannot substitute for count")
assert tool["changes"]({"slot01": []}, {"slot01": "owner_drift"}) == {"slot01": ["owner_drift"]}
print("H37 owner drift classification only")
call("restore", denied=True)
print("H38 unknown operation")
