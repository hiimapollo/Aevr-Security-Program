"""Single-pair, one-shot lab companion. Run with python3 -I -S in the guest."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import select
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time

HOME = Path(".device")
STATE = HOME / "state"
OPS = ("identity", "health", "alerts")
WIDTH = {"identity": 64, "health": 8, "alerts": 3}
ROLES = {"source": "serverAuth", "reader": "clientAuth"}


def check(ok):
    if not ok:
        raise ValueError()


def now():
    return int(time.time())


def ticks():
    return int(time.clock_gettime(time.CLOCK_BOOTTIME))


def boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs))
    return result


def private(path):
    m = path.lstat()
    check(m.st_uid == os.getuid() and m.st_mode == stat.S_IFDIR | 0o700)


def number(n):
    return type(n) is int and 0 <= n < 2**63


def digest(v):
    return isinstance(v, str) and re.fullmatch("[a-f0-9]{64}", v)


def scope_ok(v):
    return isinstance(v, str) and v in ("0", "1", "2", "01", "02", "12", "012")


def validate(s):
    fields = {"v", "phase", "lost", "events"}
    phase = s["phase"]
    check(type(s["v"]) is int and s["v"] == 1 and number(s["lost"]))
    check(phase in ("off", "pending", "paired", "revoked"))
    check(type(s["events"]) is list and len(s["events"]) <= 64)
    for e in s["events"]:
        check(set(e) == {"time", "uid", "action", "outcome", "peer", "role", "scope"})
        check(number(e["time"]) and number(e["uid"]) and e["uid"] == os.getuid())
        check(e["action"] in (*OPS, "answer", "invite", "confirm", "revoke"))
        check(e["outcome"] in ("pending", "attempt", "paired", "revoked", "authorized",
                               "received", "denied", "throttled", "scope_denied"))
        check(e["peer"] is None or digest(e["peer"]))
        check(e["role"] is None or e["role"] in ROLES)
        check(e["scope"] is None or scope_ok(e["scope"]))
    if phase != "off":
        fields.update(("role", "scope", "local", "peer", "created", "expires", "boot",
                       "start", "attempts", "last_seen"))
        check(s["role"] in ROLES and scope_ok(s["scope"]) and digest(s["local"]))
        check(s["peer"] is None or digest(s["peer"]))
        check(all(number(s[k]) for k in ("created", "expires", "start")))
        check(re.fullmatch("[0-9a-f-]{36}", s["boot"]))
        check(s["last_seen"] is None or number(s["last_seen"]))
        check(type(s["attempts"]) is list and len(s["attempts"]) <= 8)
        check(all(number(t) for t in s["attempts"]))
    if phase in ("pending", "paired"):
        fields.add("pem")
        check(type(s["pem"]) is str and 200 < len(s["pem"]) < 3072)
        local = s["pem"].split("-----BEGIN CERTIFICATE-----")
        check(len(local) == 2)
        own = ssl.PEM_cert_to_DER_cert("-----BEGIN CERTIFICATE-----" + local[1])
        check(pin(own) == s["local"])
        if phase == "pending":
            check(s["peer"] is None and s["last_seen"] is None)
        else:
            fields.add("trust")
            check(type(s["trust"]) is str and len(s["trust"]) <= 1400)
            check(pin(base64.b64decode(s["trust"], validate=True)) == s["peer"])
    check(set(s) == fields)


def load():
    try:
        fd = os.open(STATE, os.O_PATH | os.O_NOFOLLOW)
    except FileNotFoundError:
        return dict(v=1, phase="off", events=[], lost=0)
    try:
        m = os.fstat(fd)
        check(m.st_uid == os.getuid() and m.st_mode == stat.S_IFREG | 0o600)
        check(m.st_nlink == 1 and 0 < m.st_size <= 65536)
        with open(f"/proc/self/fd/{fd}", "rb") as source:
            raw = source.read(65537)
        for after in (os.fstat(fd), STATE.lstat()):
            check(os.path.samestat(m, after) and m.st_ctime_ns == after.st_ctime_ns
                  and m.st_size == len(raw) == after.st_size and after.st_nlink == 1)
        s = json.loads(raw, object_pairs_hook=unique)
    finally:
        os.close(fd)
    validate(s)
    return s


def record(s, action, outcome):
    events = s["events"]
    if len(events) >= 64:
        events.pop(0)
        s["lost"] += 1
    events.append(dict(time=now(), uid=os.getuid(), action=action, outcome=outcome,
                       peer=s.get("peer"), role=s.get("role"), scope=s.get("scope")))
    validate(s)
    data = json.dumps(s, separators=(",", ":")).encode()
    check(len(data) <= 65536)
    # Never silently reuse or remove staging state left by an interrupted job.
    stage = "revoking" if action == "revoke" else "pending"
    with (HOME / stage).open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f)
        os.replace(f.name, STATE)
        os.fsync(lock)



def tool(*args, data=b""):
    return subprocess.run(["/usr/bin/openssl", *args], input=data, env={"LC_ALL": "C"},
                          capture_output=True, check=True, timeout=1).stdout


def cert_info(der):
    check(200 <= len(der) <= 1024)
    subject, start = tool("x509", "-inform", "DER", "-noout", "-subject",
                          "-nameopt", "RFC2253", "-startdate", data=der).decode().splitlines()
    prefix, role, scope = subject.split("-")
    check(prefix == "subject=CN=Aevr" and role in ROLES)
    check(scope_ok(scope))
    return role, scope, int(ssl.cert_time_to_seconds(start.removeprefix("notBefore=")))


def pin(der):
    return hashlib.sha256(der).hexdigest()


def invite(s, role, scope):
    check(s["phase"] in ("off", "revoked") and role in ROLES)
    check(scope_ok(scope))
    raw = tool("req", "-new", "-x509", "-newkey", "ed25519", "-noenc",
               "-keyout", "-", "-out", "-", "-days", "1", "-config", "/dev/null",
               "-subj", f"/CN=Aevr-{role}-{scope}", "-addext", "basicConstraints=critical,CA:FALSE",
               "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=" + ROLES[role])
    _, _, cert = raw.partition(b"-----BEGIN CERTIFICATE-----")
    der = ssl.PEM_cert_to_DER_cert("-----BEGIN CERTIFICATE-----" + cert.decode())
    stamp = cert_info(der)[2]
    s.update(phase="pending", role=role, scope=scope, local=pin(der), created=stamp,
             expires=stamp+120, boot=boot(), start=ticks(), pem=raw.decode(),
             attempts=[], last_seen=None, peer=None)
    record(s, "invite", "pending")
    return dict(fingerprint=s["local"], public=base64.b64encode(der).decode(),
                expires=s["expires"], role=role, operations=operations(s))


def operations(s):
    return [OPS[int(i)] for i in s.get("scope", "")]


def fresh(s):
    elapsed = ticks() - s["start"]
    age = now() - s["created"]
    return (s["boot"] == boot() and elapsed >= 0 and age >= 0
            and abs(elapsed - age) <= 2 and now() < s["expires"]
            and s["expires"] <= s["created"] + (120 if s["phase"] == "pending" else 3600))


def confirm(s):
    check(s["phase"] == "pending" and fresh(s))
    line = sys.stdin.buffer.readline(2049)
    check(len(line) <= 2048 and line.endswith(b"\n"))
    msg = json.loads(line, object_pairs_hook=unique)
    check(set(msg) == {"local", "public", "verify"} and msg["local"] == s["local"])
    der = base64.b64decode(msg["public"], validate=True)
    check(pin(der) == msg["verify"] and pin(der) != s["local"])
    role, scope, stamp = cert_info(der)
    check(role != s["role"] and scope == s["scope"] and 0 <= now()-stamp < 120)
    check(fresh(s))
    candidate = dict(s, phase="paired", peer=pin(der), trust=msg["public"],
                     expires=min(s["created"], stamp)+3600)
    credentials(candidate)
    check(fresh(s))
    record(candidate, "confirm", "paired")


def credentials(s):
    der = base64.b64decode(s["trust"], validate=True)
    check(pin(der) == s["peer"])
    local = s["pem"].split("-----BEGIN CERTIFICATE-----")
    own = ssl.PEM_cert_to_DER_cert("-----BEGIN CERTIFICATE-----" + local[1])
    check(pin(own) == s["local"])
    check(cert_info(own) == (s["role"], s["scope"], s["created"]))
    role, scope, stamp = cert_info(der)
    check(role != s["role"] and scope == s["scope"])
    check(s["expires"] <= min(s["created"], stamp) + 3600)
    return der


def connect(s, server):
    check(s["phase"] == "paired" and fresh(s))
    check(s["role"] == ("source" if server else "reader"))
    der = credentials(s)
    sock = socket.socket(fileno=0)
    check(sock.family == socket.AF_UNIX and sock.type == socket.SOCK_STREAM)
    check(sock.getpeername() == sock.getsockname() == "")
    sock.settimeout(1.5)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.options |= ssl.OP_NO_TICKET
    if server:
        ctx.num_tickets = 0
    ctx.load_verify_locations(cadata=der)
    with os.fdopen(os.memfd_create("identity"), "wb") as f:
        f.write(s["pem"].encode())
        f.flush()
        ctx.load_cert_chain(f"/proc/self/fd/{f.fileno()}")
    tls = ctx.wrap_socket(sock, server_side=server, suppress_ragged_eofs=False)
    check(not tls.session_reused and tls.getpeercert(True) == der)
    return tls


def read_status(stream, deadline):
    data = bytearray()
    while True:
        left = deadline - time.monotonic()
        check(left > 0 and select.select([stream], [], [], left)[0])
        part = os.read(stream.fileno(), 8193-len(data))
        if not part:
            return bytes(data)
        data.extend(part)
        check(len(data) <= 8192)


def project(raw, code, op):
    check(code in (0, 2) and op in ("health","alerts"))
    body = json.loads(raw, object_pairs_hook=unique)
    label = "healthy" if code == 0 else "degraded"
    check(number(body["v"]) and body["v"] == 1 and body["mode"] == "monitor-only"
          and body["enforcement"] == "off" and body["status"] == label)
    coverage = body["coverage"]
    check(coverage["stale"] is False and coverage["storage_ok"] is True
          and coverage["clock_jump"] is False and coverage["restart_required"] is False
          and number(coverage["snapshot_age_ms"]) and coverage["snapshot_age_ms"] <= 1500)
    count = coverage["unacknowledged"]
    check(number(count) and count <= 128)
    return label if op == "health" else str(count)


def summary(s, op):
    if op == "identity":
        return s["local"]
    deadline = time.monotonic()+1
    with subprocess.Popen(["/aevr","status","--json"], env={}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            raw = read_status(child.stdout, deadline)
            return project(raw, child.wait(timeout=max(0,deadline-time.monotonic())), op)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def receive(tls, size):
    # Exactly one length-prefixed frame per fresh session. Never dispatch a second.
    def exact(n):
        buf = bytearray()
        while len(buf) < n:
            part = tls.recv(n - len(buf))
            check(part)
            buf.extend(part)
        return bytes(buf)
    check(int.from_bytes(exact(2), "big") == size)
    return exact(size)


def send(tls, data):
    tls.sendall(len(data).to_bytes(2, "big") + data)


def exchange(s, action):
    server = action == "answer"
    check(server or action in operations(s))
    with connect(s, server) as tls:
        if server:
            request = receive(tls, 1)
            check(len(request) == 1 and request[0] < len(OPS))
            op = OPS[request[0]]
            if op not in operations(s):
                record(s, op, "scope_denied")
                raise ValueError()
            value = summary(s, op)
        else:
            op = action
            send(tls, bytes([OPS.index(op)]))
            size = WIDTH[op]
            data = receive(tls, size)
            value = data.decode("ascii").rstrip(" ")
            if op == "identity":
                check(value == s["peer"])
            elif op == "health":
                check(value in ("healthy", "degraded"))
            else:
                check(value in {str(i) for i in range(129)})
        check(fresh(s))
        s["last_seen"] = now()
        record(s, op, "authorized" if server else "received")
        if server:
            check(fresh(s))
            send(tls, value.ljust(WIDTH[op]).encode())
            return {"authorized": op}
        return {op: value}


def main(args):
    global lock
    check(sys.flags.isolated and sys.flags.no_site and os.getuid() == os.geteuid() != 0)
    check(os.getgid() == os.getegid())
    with open("/proc/thread-self/status", "rb") as status:
        data = status.read(16385)
    check(len(data) <= 16384)
    for field in (b"CapEff:", b"CapPrm:", b"CapInh:", b"CapAmb:"):
        check([line[len(field):].strip() for line in data.splitlines()
               if line.startswith(field)] == [b"0000000000000000"])
    os.umask(0o077)
    private(Path("."))
    check(len(args) == 1 and args[0] in (*OPS, "answer", "confirm", "list", "audit", "revoke")
          or len(args) == 3 and args[0] == "invite")
    action = args[0]
    if not HOME.exists() and action == "list":
        return {"phase": "off"}
    if action == "invite":
        HOME.mkdir(mode=0o700, exist_ok=True)
        parent = os.open(".", os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    private(HOME)
    lock = os.open(HOME, os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX | (0 if action == "revoke" else fcntl.LOCK_NB))
    check(not os.path.lexists(HOME / "revoking"))
    staged = os.path.lexists(HOME / "pending")
    if action != "revoke":
        check(not staged)
    s = load()
    if action == "audit":
        return {"events": s["events"], "lost": s["lost"]}
    if action == "list":
        if s["phase"] == "paired":
            credentials(s)
        info = {k: s.get(k) for k in ("phase", "local", "peer", "role", "expires", "last_seen")}
        info.update(operations=operations(s), active=s["phase"] == "paired" and fresh(s))
        return info
    if action == "revoke":
        check(s["phase"] != "off")
        s.update(phase="revoked", expires=0)
        for name in ("trust", "pem"):
            s.pop(name, None)
        record(s, action, "revoked")
        return {"phase": "revoked", "recovery_required": staged}
    if action == "invite":
        try:
            return invite(s, *args[1:])
        except Exception:
            record(load(), "invite", "denied")
            raise
    check(s["phase"] in ("pending", "paired"))
    attempts = [t for t in s["attempts"] if ticks()-t < 10]
    if len(attempts) >= 8:
        if s["events"][-1]["outcome"] != "throttled":
            record(s, action, "throttled")
        raise ValueError()
    s["attempts"] = attempts + [ticks()]
    record(s, action, "attempt")
    try:
        if action == "confirm":
            confirm(s)
            return {"phase": "paired"}
        return exchange(s, action)
    except Exception:
        record(load(), action, "denied")
        raise


if __name__ == "__main__":
    try:
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(6 if sys.argv[1:] == ["revoke"] else 4)
        for limit, cap in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 2),
                           (resource.RLIMIT_AS, 128 << 20), (resource.RLIMIT_NOFILE, 32)):
            resource.setrlimit(limit, (cap, cap))
        print(json.dumps(main(sys.argv[1:])))
    except Exception:
        print('{"error":"denied_or_unavailable"}')
        sys.exit(3)
