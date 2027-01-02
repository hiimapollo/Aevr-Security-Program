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
print("MH01 no implicit manifest")
manifest = Path("manifest.json")
for raw in ['{"v":1,"v":1,"slots":["slot01"]}', '['*9+']'*9,
            '{"v":true,"slots":["slot01"]}', '{"v":1,"slots":["slot01"],"extra":1}']:
    manifest.write_text(raw)
    call("plan", denied=True)
print("MH02 strict document decoding")
for names in [["../slot01"], ["slot01"]*2, ["slot01"]*17]:
    write(manifest, dict(v=1, slots=names))
    call("plan", denied=True)
print("MH03 bounded explicit scope")
write(manifest, dict(v=1, slots=["slot01", "slot02"]))
a, b = Path("slot01.bin"), Path("slot02.bin")
a.write_text("CANARY")
assert call("inspect")["state"] == "uninitialized"
print("MH04 missing baseline visible")
old = plan()
a.write_text("other")
call("approve", old, True)
assert not Path("host.state").exists()
print("MH05 stale preview refused")
token = plan()
assert call("approve", token)["approved"] == 1
assert call("inspect")["state"] == "unchanged"
print("MH06 initial approval and absent slot")
call("approve", token, True)
print("MH07 consumed approval refused")
b.write_text("CANARY")
assert diff() == {"slot02": ["added"]}
print("MH08 addition")
a.write_text("equal")
assert diff()["slot01"] == ["content"]
print("MH09 equal-size content drift")
a.chmod(0o640)
assert "permissions" in diff()["slot01"]
print("MH10 permission drift")
b.write_text("other")
b.replace(a)
assert diff() == {"slot01": ["replaced"]}
print("MH11 same-content inode substitution")
a.unlink()
assert diff()["slot01"] == ["removed"]
print("MH12 removal")
a.symlink_to("manifest.json")
assert call("inspect")["state"] == "incomplete"
call("plan", denied=True)
print("MH13 symlink blocks approval")
a.unlink()
os.mkfifo(a)
assert diff()["slot01"] == ["unknown"]
print("MH14 FIFO refused without blocking")
a.unlink()
os.link(manifest, a)
call("inspect", denied=True)
a.unlink()
print("MH15 hardlink refusal")
a.write_bytes(bytes(1048577))
assert diff()["slot01"] == ["unknown"]
print("MH16 oversized selection")
for i in range(2, 7):
    a.write_text(str(i))
    assert call("approve", plan())["approved"] == i
rows = call("history")["history"]
assert [r["seq"] for r in rows] == [3, 4, 5, 6] and rows[-1]["changed"] == 1
print("MH17 history retention")
d = os.open(".", os.O_DIRECTORY)
fcntl.flock(d, fcntl.LOCK_EX)
call("plan", denied=True)
os.close(d)
print("MH18 concurrent writer refusal")
Path("host.pending").write_text("CANARY")
call("inspect", denied=True)
assert Path("host.pending").read_text() == "CANARY"
Path("host.pending").unlink()
assert call("inspect")["state"] == "unchanged"
print("MH19 interruption and recovery")
state = Path("host.state")
obj = json.loads(state.read_text())
obj["records"][-1]["seq"] -= 1
write(state, obj)
call("history", denied=True)
print("MH20 corrupted state rejected")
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
print("MH21 feed absent")
feed = Path("advisories.json")
feed.write_bytes(Path("/feed").read_bytes()+b" ")
call("inventory", denied=True)
print("MH22 feed digest mismatch")
feed.write_bytes(Path("/feed").read_bytes())
data = json.loads(feed.read_text())
res = call("inventory")
assert "openssh" not in str(res)
print("MH23 redacted inventory")
at = data["at"]
doc["at"] = at
def assess():
    return tool["assess"](doc, data, at)["items"]
assert assess()[0]["state"] == "at_or_above_fix"
print("MH24 exact source fix including epoch")
assert assess()[1]["state"] == "review"
print("MH25 vendor revision below fix")
assert assess()[2]["state"] == "unknown"
print("MH26 ambiguous mapping")
doc["packages"][1]["source_version"] = "3.5.6-1"
assert assess()[1]["reason"] == "inconsistent_source"
print("MH39 conflicting binary and source revisions")
doc["packages"][1]["version"] = "3.5.6-1"
doc["packages"][1]["name"] = "unrelated"
assert assess()[1]["reason"] == "inconsistent_source"
print("MH40 unexpected binary name for a known source")
doc["packages"][1]["name"] = "libssl3t64"
assert assess()[1]["state"] == "at_or_above_fix"
print("MH27 Debian tilde ordering")
package = doc["packages"][1]
for revision,reason,label in (
        ("3.5.6-1~bpo13+1","backports_suite_unverified","X44 unverified backports suite"),
        ("3.5.6-1ubuntu1","foreign_revision","X45 conflicting distribution revision")):
    package["version"] = package["source_version"] = revision
    assert assess()[1] == dict(index=1,state="unknown",reason=reason)
    print(label)
package["version"] = "3.5.6-1+b2"
package["source_version"] = "3.5.6-1"
assert assess()[1]["state"] == "at_or_above_fix"
print("X46 known binary rebuild retains source mapping")
package["version"] = "3.5.6-1"
doc["release"] = "noble"
assert all(i["state"] == "unknown" for i in assess())
print("MH28 unsupported release")
doc["release"] = "trixie"
doc["at"] = at + 1
assert assess()[0]["reason"] == "snapshot_clock_or_age"
print("MH29 future inventory")
doc["at"] = at + 7*86400
assert tool["assess"](doc, data, doc["at"])["items"][0]["reason"] == "feed_clock_or_age"
print("MH30 feed expiry")
sbom = call("sbom")
assert sbom["bomFormat"] == "CycloneDX" and len(sbom["components"]) == 3
assert sbom["components"][0]["name"] == "openssh-client"
print("MH31 explicit component export")
doc["packages"].append(doc["packages"][0])
write(inv, doc)
call("sbom", denied=True)
print("MH32 duplicate package architecture")
doc["packages"].pop()
doc["packages"][0]["version"] = "--help"
write(inv, doc)
call("inventory", denied=True)
print("MH33 option-like version")
settings = dict(v=1, root_login=False, passwords=False, max_tries=6, no_new_privileges=True,
                private_tmp=True, writable_system=False, capabilities=False, signed_updates=True)
write("settings.json", settings)
assert call("hygiene")["findings"] == []
print("MH34 settings negative control")
for key, val in settings.copy().items():
    if type(val) is bool:
        settings[key] = not val
settings["max_tries"] = 7
write("settings.json", settings)
assert {r["rule"] for r in call("hygiene")["findings"]} == {
    "ssh.root", "ssh.password", "ssh.retries", "unit.privileges", "unit.tmp", "unit.system",
    "unit.caps", "package.signing"}
print("MH35 eight distinct recommendations")
settings["max_tries"] = True
write("settings.json", settings)
call("hygiene", denied=True)
print("MH36 boolean cannot substitute for count")
assert tool["changes"]({"slot01": []}, {"slot01": "owner_drift"}) == {"slot01": ["owner_drift"]}
print("MH37 owner drift classification only")
call("restore", denied=True)
print("MH38 unknown operation")
