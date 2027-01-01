"""Offline CLI supervisor. Use only inside the private API guest."""
import fcntl
import json
import os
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


def unique(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs))
    return data


def count(n):
    return type(n) is int and 0 <= n < 2**64


def frame(stream, deadline):
    buf = bytearray()
    while not buf.endswith(b"\n"):
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([stream], [], [], remaining)[0])
        part = os.read(stream.fileno(), 32769 - len(buf))
        require(part and len(part) + len(buf) <= 32768)
        buf.extend(part)
    require(buf.count(b"\n") == 1)
    obj = json.loads(buf.decode("ascii"), object_pairs_hook=unique)
    require(type(obj) is dict)
    return obj


def command(child, text):
    data = text.encode("ascii") + b"\n"
    require(len(data) <= 97 and child.stdin.write(data) == len(data))
    child.stdin.flush()
    return frame(child.stdout, time.monotonic() + 2)


def project(result):
    require(result.returncode in (0, 2) and len(result.stdout) <= 8192)
    obj = json.loads(result.stdout, object_pairs_hook=unique)
    require(count(obj["v"]) and obj["v"] == 1 and obj["mode"] == "monitor-only")
    require(obj["status"] == ("healthy" if result.returncode == 0 else "degraded"))
    health = obj["coverage"]
    require(health["integrity"] in ("off", "unavailable", "match", "changed"))
    require(all(count(health[k]) for k in ("sources", "gaps", "snapshot_age_ms", "unacknowledged")))
    require(health["sources"] <= 1 and type(health["readable"]) is bool
            and type(health["stale"]) is bool)
    require(not health["stale"] or result.returncode == 2)
    return dict(at=int(time.time()), status=obj["status"], integrity=health["integrity"],
                stale=health["stale"], sources=health["sources"], gaps=health["gaps"],
                readable=health["readable"], age_ms=health["snapshot_age_ms"],
                open=health["unacknowledged"])


def read_core(stream, deadline):
    data = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([stream], [], [], remaining)[0])
        chunk = os.read(stream.fileno(), 8193 - len(data))
        if not chunk:
            return bytes(data)
        data.extend(chunk)
        require(len(data) <= 8192)


def observe():
    try:
        deadline = time.monotonic() + 3
        with subprocess.Popen(["/aevr", "status", "--json"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={}) as child:
            try:
                raw = read_core(child.stdout, deadline)
                code = child.wait(timeout=max(0, deadline - time.monotonic()))
                return project(subprocess.CompletedProcess([], code, raw))
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
    except (ValueError, KeyError, TypeError, RecursionError, OSError, subprocess.TimeoutExpired):
        return dict(at=int(time.time()), status="unavailable")


def snapshot(child):
    status = command(child, "snapshot")
    audit = status.pop("audit")
    require(count(audit["evicted"]) and type(audit["records"]) is list
            and len(audit["records"]) <= 64 and count(status["ms"]))
    require(all(count(r["ms"]) and r["ms"] <= status["ms"] for r in audit["records"]))
    return dict(version=1, at=int(time.time()), gateway=status, audit=audit, host=observe(),
                caveat="Sequential snapshots. Gateway ms use boot time. No causal inference.",
                next="Review coverage gaps and legitimate matches before considering a lease.")


def save(directory, report):
    # One export, never follow or silently replace another file.
    data = json.dumps(report, separators=(",", ":")).encode()
    require(len(data) <= 32768)
    try:
        os.stat("receipt.pending", dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise ValueError()
    # Never link a replaceable staging name. Require Linux anonymous tmpfile support.
    fd = os.open(".", os.O_TMPFILE | os.O_WRONLY, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as f:
        require(f.write(data) == len(data))
        f.flush()
        os.fsync(fd)
        os.link(f"/proc/self/fd/{fd}", "receipt.json", dst_dir_fd=directory, follow_symlinks=True)
        os.fsync(directory)


def locked(directory, fd):
    current = os.stat("operator.lock", dir_fd=directory, follow_symlinks=False)
    parent = os.fstat(directory)
    require(parent.st_uid == os.getuid() and stat.S_IMODE(parent.st_mode) == 0o700)
    require(os.path.samestat(current, os.fstat(fd)) and current.st_nlink == 1
            and stat.S_IMODE(current.st_mode) == 0o600 and current.st_uid == os.getuid()
            and current.st_size == 0)


def supervise(directory, fd, writable):
    child = subprocess.Popen(["/gateway", "run-lab"], env={}, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for _ in range(128):
            line = sys.stdin.buffer.readline(98)
            if not line or line == b"quit\n":
                return
            require(line.endswith(b"\n") and len(line) <= 97)
            locked(directory, fd)
            text = line[:-1].decode("ascii")
            if text == "status":
                result = command(child, text)
            elif text in ("timeline", "export"):
                result = snapshot(child)
                if text == "export":
                    locked(directory, fd)
                    save(directory, result)
            elif writable and (text in ("preview api", "revoke") or
                               re.fullmatch(r"approve [a-f0-9]{64} ([1-9]|[12][0-9]|30)", text)):
                result = command(child, text)
            else:
                result = {"result": "denied"}
            print(json.dumps(result), flush=True)
    finally:
        try:
            child.stdin.close()
        except BrokenPipeError:
            pass
        try:
            require(child.wait(timeout=6) == 0)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise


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
    locked(directory, fd)
    supervise(directory, fd, len(sys.argv) == 2)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print('{"error":"operator_unavailable"}')
        sys.exit(3)
