"""One-shot offline release rehearsal. Use tests/attest.sh only."""
import hashlib
import json
import os
from pathlib import Path
import resource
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


def verify(anchor, floor):
    require(digest("public") == anchor)
    require(Path("manifest").stat().st_size <= 1024 and Path("signature").stat().st_size == 64)
    openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "public",
            "-in", "manifest", "-sigfile", "signature")
    raw = Path("manifest").read_bytes()
    require(raw == encode(expected()))
    require(json.loads(raw)["sequence"] >= floor)


def reject(anchor, floor=7):
    try:
        verify(anchor, floor)
    except (ValueError, subprocess.CalledProcessError):
        return
    raise AssertionError("unexpected acceptance")


manifest = Path("manifest")
signature = Path("signature")
manifest.write_bytes(encode(expected()))
try:
    openssl("genpkey", "-algorithm", "Ed25519", "-out", "ephemeral")
    openssl("pkey", "-in", "ephemeral", "-pubout", "-out", "public")
    anchor = digest("public")
    openssl("pkeyutl", "-sign", "-rawin", "-inkey", "ephemeral", "-in", "manifest",
            "-out", "signature")
finally:
    Path("ephemeral").unlink(missing_ok=True)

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
