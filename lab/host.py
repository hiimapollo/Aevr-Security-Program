"""One-shot offline host assessment. Operate only in the owner's private fixture directory."""
import fcntl
import hashlib
import json
import os
import re
import resource
import signal
import stat
import subprocess
import sys
import time

PIN = "b232e12ae94144ee7812060a4c78f57b4a97e2fa09bbc8f7d43f30372462a9b0"
# Deliberately narrower than the set of all binaries built from each source.
MAPPINGS = {"curl": {"curl", "libcurl4t64"}, "openssh": {"openssh-client", "openssh-server"},
            "openssl": {"openssl", "libssl3t64"}}
SLOT = r"slot(0[1-9]|1[0-6])"
PACKAGE = r"[a-z0-9][a-z0-9+.-]{1,63}"
VERSION = r"(?:[0-9]{1,8}:)?[0-9][0-9a-zA-Z.~+-]{0,79}"
DIGEST = r"[0-9a-f]{64}"


def check(ok):
    if not ok:
        raise ValueError()


def shape(obj, names):
    check(type(obj) is dict and obj.keys() == set(names.split()))


def number(n):
    return type(n) is int and 0 <= n < 2**64


def unique(pairs):
    data = dict(pairs)
    check(len(data) == len(pairs))
    return data


def invalid(_):
    raise ValueError()


def decode(raw):
    # Count even quoted brackets conservatively. None occur in valid fields.
    depth = 0
    for c in raw:
        depth += (c in b"[{") - (c in b"]}")
        check(0 <= depth <= 8)
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique,
                      parse_constant=invalid, parse_float=invalid)


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stamp(m):
    return (m.st_dev, m.st_ino, m.st_size, m.st_uid, m.st_gid, m.st_mode,
            m.st_ctime_ns, m.st_mtime_ns, m.st_nlink)


def read(name, limit=65536, monitor=False):
    pin = os.open(name, os.O_PATH | os.O_NOFOLLOW)
    try:
        m = os.fstat(pin)
        check(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_size <= limit)
        check(m.st_uid == os.getuid() and (monitor or stat.S_IMODE(m.st_mode) == 0o600))
        with open(f"/proc/self/fd/{pin}", "rb") as f:
            data = f.read(limit + 1)
            check(len(data) == m.st_size and stamp(m) == stamp(os.fstat(f.fileno())))
        check(stamp(m) == stamp(os.lstat(name)))
        return data, m
    finally:
        os.close(pin)


def document(name, keys):
    obj = decode(read(name)[0])
    shape(obj, "v " + keys)
    check(number(obj["v"]) and obj["v"] == 1)
    return obj


def slots(names):
    check(1 <= len(names) <= 16 and len(set(names)) == len(names))
    check(all(re.fullmatch(SLOT, n) for n in names))


def observe(name):
    path = name + ".bin"
    try:
        meta = os.lstat(path)
    except FileNotFoundError:
        return "missing"
    if meta.st_uid != os.getuid():
        return "owner_drift"
    try:
        raw, m = read(path, 1 << 20, True)
        check(stamp(meta) == stamp(m))
        return [digest(raw), m.st_size, m.st_dev, m.st_ino, m.st_gid, stat.S_IMODE(m.st_mode)]
    except (ValueError, OSError):
        return "unknown"


def snapshot():
    names = document("manifest.json", "slots")["slots"]
    check(type(names) is list)
    slots(names)
    return {name: observe(name) for name in sorted(names)}


def validate_record(row):
    shape(row, "seq at files")
    check(number(row["seq"]) and 0 < row["seq"] < 2**63 and number(row["at"]))
    files = row["files"]
    check(type(files) is dict)
    slots(files)
    for entry in files.values():
        if entry != "missing":
            check(type(entry) is list and len(entry) == 6 and re.fullmatch(DIGEST, entry[0]))
            check(all(number(i) for i in entry[1:]) and entry[1] <= 1 << 20 and entry[5] <= 0o7777)


def history():
    try:
        os.lstat("host.pending")
    except FileNotFoundError:
        pass
    else:
        raise ValueError()
    try:
        state = document("host.state", "records checksum")
    except FileNotFoundError:
        # A removed baseline must never imply a clean assessment.
        return []
    rows = state["records"]
    check(type(rows) is list and 1 <= len(rows) <= 4)
    check(digest(encode(rows)) == state["checksum"])
    for row in rows:
        validate_record(row)
    check(all(a["seq"] + 1 == b["seq"] and a["at"] <= b["at"]
              for a, b in zip(rows, rows[1:])))
    check(rows[-1]["at"] <= int(time.time()))
    return rows


def publish(directory, rows):
    record = encode(dict(v=1, records=rows, checksum=digest(encode(rows))))
    check(len(record) <= 65536)
    with open("host.pending", "xb") as f:
        check(f.write(record) == len(record))
        f.flush()
        os.fsync(f.fileno())
        check(stamp(os.fstat(f.fileno())) == stamp(os.lstat("host.pending")))
    os.replace("host.pending", "host.state")
    os.fsync(directory)


def changes(old, new):
    result = {}
    for key in sorted(old.keys() | new.keys()):
        a, b = old.get(key), new.get(key)
        if a is None or b is None:
            flags = ["scope_changed"]
        elif b in ("unknown", "owner_drift"):
            flags = [b]
        elif a == b:
            flags = []
        elif b == "missing":
            flags = ["removed"]
        elif a == "missing":
            flags = ["added"]
        else:
            flags = [name for name, part in (("content", slice(2)), ("replaced", slice(2, 4)),
                                              ("group", 4), ("permissions", 5)) if a[part] != b[part]]
        if flags:
            result[key] = flags
    return result


def integrity(op, directory):
    rows = history()
    if op == "history":
        return {"history": [dict(seq=r["seq"], at=r["at"], count=len(r["files"]),
                                 changed=None if not i else len(changes(rows[i-1]["files"], r["files"])))
                            for i, r in enumerate(rows)]}
    files = snapshot()
    prev = rows[-1] if rows else {"seq": 0, "files": {}}
    diff = changes(prev["files"], files)
    complete = all(v not in ("unknown", "owner_drift") for v in files.values())
    if op == "inspect":
        return dict(state="uninitialized" if not rows else "incomplete" if not complete
                    else "review" if diff else "unchanged", seq=prev["seq"], changes=diff,
                    next="Compare with an independent trusted copy before approving changes.")
    check(complete)
    seq = prev["seq"] + 1
    token = digest(encode([rows, files, seq]))
    if op == "plan":
        return dict(next_seq=seq, changes=diff, approval=token)
    check(sys.stdin.buffer.read(66) == token.encode() + b"\n")
    check(files == snapshot() and rows == history())
    row = dict(at=int(time.time()), files=files, seq=seq)
    validate_record(row)
    check(not rows or row["at"] >= prev["at"])
    publish(directory, (rows + [row])[-4:])
    return dict(approved=seq)


def dpkg(*args):
    rc = subprocess.run(["/usr/bin/dpkg", *args], env={"LC_ALL": "C"},
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, timeout=0.3).returncode
    check(rc in (0, 1))
    return rc == 0


def inventory():
    doc = document("inventory.json", "release at packages")
    check(doc["release"] in ("trixie", "bookworm", "noble") and number(doc["at"]))
    packages = doc["packages"]
    check(type(packages) is list and 1 <= len(packages) <= 128)
    seen = set()
    for p in packages:
        shape(p, "name version arch source source_version origin")
        check(re.fullmatch(PACKAGE, p["name"]) and p["arch"] in ("amd64", "arm64", "all"))
        ident = (p["name"], p["arch"])
        check(ident not in seen)
        seen.add(ident)
        check(p["origin"] in ("debian", "other", "unknown"))
        check(re.fullmatch(VERSION, p["version"]) and dpkg("--validate-version", p["version"]))
        if p["source"] is None:
            check(p["source_version"] is None)
        else:
            check(re.fullmatch(PACKAGE, p["source"]) and re.fullmatch(VERSION, p["source_version"]))
            check(dpkg("--validate-version", p["source_version"]))
    return doc


def assess(doc, feed, now):
    fresh = 0 <= now - doc["at"] < 86400
    current = feed and 0 <= now - feed["at"] < 7 * 86400
    items = []
    for i, p in enumerate(doc["packages"]):
        reason = None
        if not fresh:
            reason = "snapshot_clock_or_age"
        elif not current:
            reason = "feed_clock_or_age" if feed else "feed_missing"
        elif doc["release"] != feed["release"] or p["origin"] != "debian":
            reason = "distribution_or_origin"
        elif p["source"] not in feed["fixed"]:
            reason = "unmapped"
        elif (p["name"] not in MAPPINGS.get(p["source"], set())
              or p["arch"] == "all"
              or re.sub(r"\+b[0-9]+$", "", p["version"]) != p["source_version"]):
            reason = "inconsistent_source"
        elif "~bpo" in p["source_version"]:
            reason = "backports_suite_unverified"
        elif "ubuntu" in p["source_version"].lower():
            reason = "foreign_revision"
        if reason:
            items.append(dict(index=i, state="unknown", reason=reason))
            continue
        cve, fixed = feed["fixed"][p["source"]]
        older = dpkg("--compare-versions", p["source_version"], "lt", fixed)
        items.append(dict(index=i, advisory=cve, fixed=fixed,
                          state="review" if older else "at_or_above_fix"))
    return dict(snapshot_fresh=fresh, feed_fresh=bool(current), scope="three source advisories",
                unknown=sum(item["state"] == "unknown" for item in items), items=items,
                next="Confirm source mapping and vendor backports before planning updates.")


def packages(op):
    doc = inventory()
    if op == "sbom":
        return dict(bomFormat="CycloneDX", specVersion="1.6", version=1,
                    components=[dict(type="library", name=p["name"], version=p["version"],
                                     properties=[dict(name="aevr:architecture", value=p["arch"])])
                                for p in doc["packages"]])
    try:
        raw = read("advisories.json", 4096)[0]
    except FileNotFoundError:
        feed = None
    else:
        check(digest(raw) == PIN)
        feed = decode(raw)
    return assess(doc, feed, int(time.time()))


def hygiene():
    cfg = document("settings.json", "root_login passwords max_tries no_new_privileges private_tmp "
                                    "writable_system capabilities signed_updates")
    check(number(cfg["max_tries"]) and 1 <= cfg["max_tries"] <= 100)
    check(all(type(v) is bool for k, v in cfg.items() if k not in ("v", "max_tries")))
    rules = [
        ("ssh.root", cfg["root_login"], "high", "Review direct root login policy."),
        ("ssh.password", cfg["passwords"], "medium", "Verify key access and recovery first."),
        ("ssh.retries", cfg["max_tries"] > 6, "low", "Review the retry budget."),
        ("unit.privileges", not cfg["no_new_privileges"], "high", "Review privilege transitions."),
        ("unit.tmp", not cfg["private_tmp"], "low", "Check temporary directory sharing."),
        ("unit.system", cfg["writable_system"], "high", "Review required write paths."),
        ("unit.caps", cfg["capabilities"], "medium", "Review required capabilities."),
        ("package.signing", not cfg["signed_updates"], "high", "Verify vendor signing policy.")]
    return dict(catalog=1, assessed=len(rules), scope="supplied settings only",
                findings=[dict(rule=r, severity=s, next=a) for r, hit, s, a in rules if hit])


def main(op):
    check(sys.flags.isolated and sys.flags.no_site and os.getuid() == os.geteuid() != 0)
    check(os.getgid() == os.getegid())
    with open("/proc/thread-self/status", "rb") as f:
        data = f.read(16385)
    check(len(data) <= 16384)
    for label in (b"CapEff:", b"CapInh:", b"CapPrm:", b"CapAmb:"):
        check([s[len(label):].strip() for s in data.splitlines()
               if s.startswith(label)] == [b"0000000000000000"])
    os.umask(0o077)
    directory = os.open(".", os.O_DIRECTORY | os.O_RDONLY)
    try:
        m = os.fstat(directory)
        check(m.st_uid == os.getuid() and stat.S_IMODE(m.st_mode) == 0o700)
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if op in ("plan", "approve", "inspect", "history"):
            return integrity(op, directory)
        if op in ("inventory", "sbom"):
            return packages(op)
        check(op == "hygiene")
        return hygiene()
    finally:
        os.close(directory)


if __name__ == "__main__":
    try:
        signal.alarm(6)
        for limit, maxval in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 3),
                              (resource.RLIMIT_AS, 96 << 20), (resource.RLIMIT_NOFILE, 32),
                              (resource.RLIMIT_FSIZE, 65536)):
            resource.setrlimit(limit, (maxval, maxval))
        check(len(sys.argv) == 2)
        print(encode(main(sys.argv[1])).decode())
    except Exception:
        print('{"state":"unavailable"}')
        sys.exit(3)
