"""Offline CLI supervisor. Use only inside the private API guest."""
import fcntl
import json
import os
from pathlib import Path
import re
import resource
import select
import stat
import subprocess
import sys
import time


def require(ok):
    if not ok:
        raise ValueError()


def command(child, text):
    child.stdin.write(text.encode("ascii") + b"\n")
    child.stdin.flush()
    require(select.select([child.stdout], [], [], 2)[0])
    data = child.stdout.readline(32769)
    require(len(data) <= 32768 and data.endswith(b"\n"))
    return json.loads(data)


def observe():
    try:
        result = subprocess.run(["/aevr", "status", "--json"], capture_output=True, timeout=3, env={})
        require(result.returncode in (0, 2))
        obj = json.loads(result.stdout)
        health = obj["coverage"]
        return dict(at=int(time.time()), status=obj["status"], integrity=health["integrity"],
                    stale=health["stale"], sources=health["sources"], gaps=health["gaps"],
                    readable=health["readable"], age_ms=health["snapshot_age_ms"],
                    open=health["unacknowledged"])
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired):
        return dict(at=int(time.time()), status="unavailable")


def snapshot(child):
    status = command(child, "status")
    audit = command(child, "audit")
    return dict(version=1, at=int(time.time()), gateway=status, audit=audit, host=observe(),
                caveat="Sequential snapshots. Gateway ms use boot time. No causal inference.",
                next="Review coverage gaps and legitimate matches before considering a lease.")


def save(directory, report):
    # One export, never follow or silently replace another file.
    data = json.dumps(report, separators=(",", ":")).encode()
    require(len(data) <= 32768)
    with open("receipt.pending", "xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.link("receipt.pending", "receipt.json", follow_symlinks=False)
    os.unlink("receipt.pending")
    os.fsync(directory)


def supervise(directory, writable):
    child = subprocess.Popen(["/gateway", "run-lab"], env={}, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for _ in range(128):
            line = sys.stdin.buffer.readline(98)
            if not line or line == b"quit\n":
                return
            require(line.endswith(b"\n") and len(line) <= 97)
            text = line[:-1].decode("ascii")
            if text == "status":
                result = command(child, text)
            elif text in ("timeline", "export"):
                result = snapshot(child)
                if text == "export":
                    save(directory, result)
            elif writable and (text in ("preview api", "revoke") or
                               re.fullmatch(r"approve [a-f0-9]{64} ([1-9]|[12][0-9]|30)", text)):
                result = command(child, text)
            else:
                result = {"result": "denied"}
            print(json.dumps(result), flush=True)
    finally:
        child.stdin.close()
        try:
            child.wait(timeout=6)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def main():
    require(sys.flags.isolated and sys.flags.no_site and os.getuid() == os.geteuid() != 0)
    require(os.getgid() == os.getegid() and sys.argv[1:] in ([], ["control-lab"]))
    os.umask(0o077)
    for key, cap in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_NOFILE, 64),
                     (resource.RLIMIT_FSIZE, 32768), (resource.RLIMIT_AS, 256 << 20)):
        resource.setrlimit(key, (cap, cap))
    directory = os.open(".", os.O_DIRECTORY | os.O_RDONLY)
    m = os.fstat(directory)
    require(m.st_uid == os.getuid() and stat.S_IMODE(m.st_mode) == 0o700)
    with open("/proc/thread-self/status", "rb") as f:
        lines = f.read(16385).splitlines()
    for name in (b"CapEff:", b"CapPrm:", b"CapInh:", b"CapAmb:"):
        require([s[len(name):].strip() for s in lines if s.startswith(name)] == [b"0000000000000000"])
    # Separate supervisor lock from the directory lock held by aevr serve.
    try:
        fd = os.open("operator.lock", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pin = os.open("operator.lock", os.O_PATH | os.O_NOFOLLOW)
        original = os.fstat(pin)
        require(stat.S_ISREG(original.st_mode) and original.st_uid == os.getuid()
                and original.st_nlink == 1 and stat.S_IMODE(original.st_mode) == 0o600)
        fd = os.open(f"/proc/self/fd/{pin}", os.O_RDONLY)
        os.close(pin)
    m = os.fstat(fd)
    require(stat.S_ISREG(m.st_mode) and m.st_uid == os.getuid() and m.st_nlink == 1
            and m.st_size == 0 and stat.S_IMODE(m.st_mode) == 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    supervise(directory, len(sys.argv) == 2)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print('{"error":"operator_unavailable"}')
        sys.exit(3)
