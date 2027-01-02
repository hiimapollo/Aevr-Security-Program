"""One-shot offline release rehearsal. Use tests/attest.sh only."""
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import subprocess

if Path.cwd() != Path("/tmp") or os.getuid() != 1000 or not Path("/core").is_file():
    raise SystemExit(2)
os.umask(0o077)
for key, cap in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_AS, 192 << 20),
                 (resource.RLIMIT_CPU, 5), (resource.RLIMIT_FSIZE, 8 << 20)):
    resource.setrlimit(key, (cap, cap))


def require(ok):
    if not ok:
        raise ValueError("rejected")


def digest(name):
    with open(name, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def openssl(*args):
    subprocess.run(["/usr/bin/openssl", *args], check=True, timeout=3,
                   env={"OPENSSL_CONF": "/dev/null"}, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("ascii")


def expected():
    return dict(profile="aevr-core-offline-test-v1", platform="linux-x86_64",
                schema=1, sequence=7, version="0.7.0-dev.1", core=digest("/core"),
                lock=digest("/lock"), inventory=digest("/inventory"))


def verify(anchor, floor, tick=100):
    # Synthetic operator time and key windows. No clock or trust derived from the manifest.
    require(type(tick) is int and type(floor) is int and floor > 0)
    start,end = windows[anchor]
    require(start <= tick < end)
    for name,limit in (("public",512),("manifest",1024),("signature",64)):
        m = Path(name).lstat()
        require(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == os.getuid()
                and stat.S_IMODE(m.st_mode) == 0o600 and 0 < m.st_size <= limit)
    require(digest("public") == anchor and Path("signature").stat().st_size == 64)
    openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "public",
            "-in", "manifest", "-sigfile", "signature")
    raw = Path("manifest").read_bytes()
    require(raw == encode(expected()))
    require(json.loads(raw)["sequence"] >= floor)


def reject(anchor, floor=7, tick=100):
    try:
        verify(anchor, floor, tick)
    except (ValueError, KeyError, subprocess.CalledProcessError):
        return
    raise AssertionError("unexpected acceptance")


manifest = Path("manifest")
signature = Path("signature")
manifest.write_bytes(encode(expected()))


def sign():
    try:
        openssl("genpkey", "-algorithm", "Ed25519", "-out", "ephemeral")
        openssl("pkey", "-in", "ephemeral", "-pubout", "-out", "public")
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", "ephemeral", "-in", "manifest",
                "-out", "signature")
        return digest("public")
    finally:
        Path("ephemeral").unlink(missing_ok=True)


anchor = sign()
windows = {anchor:(90,110)}
# A separate OpenSSL process uses only the pinned public test key.
verify(anchor, 6)
print("P02 verified upgrade", digest("/core"))
original = manifest.read_bytes()
manifest.write_bytes(original+b" ")
reject(anchor)
manifest.write_bytes(original)
print("P03 altered manifest")
sig = signature.read_bytes()
signature.write_bytes(sig[:-1])
reject(anchor)
print("P04 interrupted signature")
signature.write_bytes(bytes([sig[0]^1])+sig[1:])
reject(anchor)
signature.write_bytes(sig)
print("P05 signature modification")
reject("0"*64)
print("P06 untrusted anchor")
reject(anchor, 8)
print("P07 valid but below operator floor")
verify(anchor, 7)
print("P08 same-generation recovery")

# The guest has one owner and no other writers. Keep this slot non-executable.
def stage(pin, tick):
    verify(pin, 7, tick)
    with open("/core", "rb") as source, open("pending","xb") as dest:
        while chunk := source.read(65536):
            dest.write(chunk)
        dest.flush()
        os.fsync(dest.fileno())
    require(digest("pending")==digest("/core"))
    os.link("pending","slot")
    Path("pending").unlink()
    fd = os.open(".",os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def revalidate(pin, tick):
    verify(pin, 7, tick)
    m = Path("slot").lstat()
    require(stat.S_ISREG(m.st_mode) and m.st_uid == os.getuid() and
            stat.S_IMODE(m.st_mode) == 0o600 and m.st_nlink==1 and 0 < m.st_size <= 8<<20)
    require(digest("slot")==digest("/core"))


stage(anchor,100)
revalidate(anchor,100)
print("X78 pinned signature to non-executable private slot")
try:
    stage(anchor,100)
except FileExistsError:
    revalidate(anchor,100)
    require(digest("pending")==digest("/core"))
    Path("pending").unlink()
else:
    raise AssertionError("replaced occupied slot")
print("X79 occupied slot and staging evidence preserved")
try:
    revalidate(anchor,110)
except ValueError:
    pass
else:
    raise AssertionError("stale approval")
print("X80 staged copy loses approval at verifier expiry")
with open("slot","r+b") as f:
    f.truncate(512)
try:
    revalidate(anchor,100)
except ValueError:
    pass
else:
    raise AssertionError("accepted incomplete stage")
print("X81 independently damaged slot fails revalidation")

reject(anchor,tick=89)
print("X61 premature signing identity")
reject(anchor,tick=110)
print("X62 exclusive key expiry")
manifest.chmod(0o644)
reject(anchor)
manifest.chmod(0o600)
print("X63 nonprivate manifest")
old = Path("public").read_bytes()
second = sign()
windows[second]=(105,130)
verify(second,7,105)
assert not Path("ephemeral").exists() and second != anchor
print("X64 rotation verified without either private key")
reject(anchor,tick=106)
print("X65 mismatched pinned verifier during overlap")
del windows[anchor]
Path("public").write_bytes(old)
signature.write_bytes(sig)
reject(anchor,tick=106)
print("X66 retired fully signed generation denied")
