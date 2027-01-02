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
    require(health["unacknowledged"] <= 128)
    require(health["stale"] == (health["snapshot_age_ms"] > 1500))
    require(not health["readable"] or (health["sources"] == 1 and not health["stale"]))
    require(result.returncode == 2 or (not health["stale"] and not health["gaps"]
            and (not health["sources"] or health["readable"])
            and health["integrity"] != "unavailable"))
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


def validate_gateway(status):
    # Only reviewed public fields may cross into an operator receipt.
    counters = set(("ms completed origin_attempts would_limit blocked key_pressure congested "
                    "invalid unknown_routes contract_matches expensive origin_errors delivery_errors "
                    "queued outstanding active peak audit_evicted allow_count").split())
    flags = set("lease_gate_enabled isolated_origin settings_current origin_identity_ok proxy_mode".split())
    optional = {"last_origin_success_ms","remaining_ms","affected"}
    required = counters | flags | optional | {"lease","preview","preview_incomplete","keys",
                                             "circuit","mode","behavior","bot_confidence"}
    require(set(status) in (required, required | {"contract_sha256","version"}))
    if "version" in status:
        require(count(status["version"]) and status["version"] == 1
                and re.fullmatch("[a-f0-9]{64}",status["contract_sha256"]))
    require(all(count(status[k]) for k in counters))
    require(all(type(status[k]) is bool for k in flags))
    require(all(status[k] is None or count(status[k]) for k in optional))
    require(status["circuit"] in ("open","probe","closed") and status["bot_confidence"]=="unknown")
    require(status["behavior"] in ("unknown","budget_exceeded"))
    require(status["queued"] <= 4 and status["active"] <= status["peak"] <= 4)
    require(status["allow_count"] <= 16 and (not status["allow_count"] or status["proxy_mode"]))
    require(not status["lease_gate_enabled"] or (status["settings_current"] and status["origin_identity_ok"]))
    require(status["last_origin_success_ms"] is None or status["last_origin_success_ms"] <= status["ms"])
    require(status["outstanding"] == status["active"] + status["queued"])
    require(type(status["keys"]) is list and len(status["keys"]) == 2
            and all(count(n) and n <= 128 for n in status["keys"]))
    for k in ("lease","preview"):
        require(status[k] in (None,"api","login"))
    leased = status["lease"] is not None
    require(status["mode"] == ("lease" if leased else "shadow"))
    require(leased == (status["remaining_ms"] is not None))
    if leased:
        require(0 < status["remaining_ms"] <= 30000 and status["preview"] is None)
    if status["preview"] is None:
        require(status["preview_incomplete"] is None and status["affected"] is None)
    else:
        require(type(status["preview_incomplete"]) is bool and count(status["affected"]))


def validate_audit(audit,status):
    require(set(audit)=={"evicted","records"} and count(audit["evicted"])
            and audit["evicted"] == status["audit_evicted"]
            and type(audit["records"]) is list and len(audit["records"]) <= 64)
    reasons = ("unknown_route invalid congested excluded key_pressure would_limit within_budget "
               "route_budget shared_budget body_budget range priority rate_limit circuit_open").split()
    previous = 0
    for r in audit["records"]:
        require(type(r) is dict and count(r.get("ms")) and previous <= r["ms"])
        previous = r["ms"]
        require(count(r["ms"]) and r["ms"] <= status["ms"])
        if "event" in r:
            expected = {"ms","event"}
            if r["event"] != "preview_ended":
                expected.add("route")
            if r["event"] not in ("preview_ended","expired"):
                expected.add("end_ms")
            require(set(r) == expected)
            if r["event"] in ("leased","expired","preview"):
                require(r["route"] in ("login","api"))
            if r["event"]=="leased":
                require(count(r["end_ms"]) and 1000 <= r["end_ms"]-r["ms"] <= 30000)
            if r["event"] in ("revoked","preview"):
                require(r["end_ms"] is None)
            require(r["event"] in ("leased","expired","preview","preview_ended","revoked","denied"))
            require(r.get("route","") in ("","login","api"))
            require(r.get("end_ms") is None or count(r["end_ms"]))
        else:
            require(set(r)=={"ms","id","route","reason","code","delivered"})
            require(re.fullmatch("[a-f0-9]{32}",r["id"]) and type(r["delivered"]) is bool)
            require(r["route"] in ("none","login","api","admin") and r["reason"] in reasons)
            require(count(r["code"]) and r["code"] in (200,400,404,405,408,413,415,422,429,431,502,503,504))


def snapshot(child):
    status = command(child, "snapshot")
    audit = status.pop("audit")
    validate_gateway(status)
    validate_audit(audit,status)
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


def action_reply(text, reply):
    # A valid status word alone cannot acknowledge a different command.
    expected = {"preview":"preview", "approve":"leased", "revoke":"revoked"}[text.split()[0]]
    require(set(reply) in ({"result"}, {"result","version","contract_sha256"}))
    require(reply["result"] in ("denied", expected))
    if "version" in reply:
        require(count(reply["version"]) and reply["version"] == 1
                and type(reply["contract_sha256"]) is str
                and re.fullmatch("[0-9a-f]{64}",reply["contract_sha256"]))
    if reply["result"] == "leased":
        require(reply.get("contract_sha256") == text.split()[1])
    return {"result":reply["result"]}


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
                validate_gateway(result)
            elif text in ("timeline", "export"):
                result = snapshot(child)
                if text == "export":
                    locked(directory, fd)
                    save(directory, result)
            elif writable and (text in ("preview api", "revoke") or
                               re.fullmatch(r"approve [a-f0-9]{64} ([1-9]|[12][0-9]|30)", text)):
                result = action_reply(text,command(child, text))
                locked(directory, fd)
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
