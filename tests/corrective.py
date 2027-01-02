"""Control, receipt and snapshot regressions. Only disposable local sockets."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess
import threading
import time

assert Path.cwd() == Path("/tmp") and os.getuid() == 1000
os.umask(0o077)
os.mkdir("private")
os.chdir("private")
cfg = Path("gateway.toml")
settings = 'version=1\norigin="origin.sock"\nenabled=true\nlab_enforcement=true\n'
cfg.write_text(settings)
op = ["/usr/bin/python3", "-I", "-S", "/operator.py"]
functions = runpy.run_path("/operator.py")


def refused(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("accepted")


action_reply = functions["action_reply"]
approval = "approve "+"a"*64+" 5"
grant = dict(result="leased",version=1,contract_sha256="a"*64)
assert action_reply(approval,grant)=={"result":"leased"}
refused(action_reply,"revoke",grant)
print("Y33 mismatched control acknowledgement")
refused(action_reply,approval,dict(grant,contract_sha256="b"*64))
print("Y34 different approved digest")
refused(action_reply,approval,dict(result="leased"))
print("Y35 grant without digest")
assert action_reply(approval,dict(grant,result="denied",contract_sha256="b"*64))=={"result":"denied"}
print("Y36 legitimate denial despite configuration mismatch")


def malformed(data):
    rd, wr = os.pipe()
    with os.fdopen(rd, "rb") as stream, os.fdopen(wr, "wb", buffering=0) as writer:
        writer.write(data)
        refused(functions["frame"], stream, time.monotonic()+.15)


malformed(b'{"unfinished":')
print("C01 incomplete child record expires with writer open")
malformed(b'{"ms":1,"ms":2}\n')
print("C02 duplicate child fields")
malformed(b'{}\n{}\n')
print("C03 unsolicited extra record")
health = dict(integrity="match", stale=False, sources=1, readable=True, gaps=0,
              snapshot_age_ms=1, unacknowledged=0)
obj = dict(v=1, mode="monitor-only", status="healthy", coverage=health)


def project(code):
    return functions["project"](subprocess.CompletedProcess([], code, json.dumps(obj).encode()))


refused(project, 2)
print("C04 contradicting exit and status")
health["stale"] = True
refused(project, 0)
print("C05 stale cannot be healthy")
health["stale"] = False
health["gaps"] = "CANARY"
refused(project, 0)
print("C06 malformed counter cannot reach export")
health["gaps"] = 0
health["other"] = "CANARY"
assert "CANARY" not in str(project(0))
print("C07 extra core fields discarded")
for label,field,value in [
        ("X31 open count exceeds retention","unacknowledged",129),
        ("X32 contradictory freshness","snapshot_age_ms",1501),
        ("X33 readable with no input","sources",0),
        ("X34 healthy with coverage loss","gaps",1)]:
    old=health[field]
    health[field]=value
    refused(project,0)
    health[field]=old
    print(label)


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(1)
        while self.request.recv(8192):
            pass
        self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


def ask(p, line):
    p.stdin.write(line.encode()+b"\n")
    p.stdin.flush()
    assert select.select([p.stdout], [], [], 3)[0]
    raw = p.stdout.readline()
    assert b"CANARY" not in raw
    return json.loads(raw)


@contextmanager
def running(command, code=0):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as p:
        try:
            yield p
            p.stdin.close()
            assert p.wait(timeout=8) == code and not p.stderr.read()
            assert not Path("gateway.sock").exists()
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()


def submit():
    time.sleep(.03)
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(2)
        s.connect("gateway.sock")
        s.sendall(b"GET /login HTTP/1.1\r\nHost: gateway.test\r\n\r\n")
        s.shutdown(socket.SHUT_WR)
        response = b""
        while data := s.recv(8192):
            response += data
        assert response.endswith(b"\r\n\r\nok")


with socketserver.UnixStreamServer("origin.sock", Origin) as server:
    os.chmod("origin.sock", 0o600)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    with running(["/gateway", "run-lab"]) as p:
        assert ask(p, "preview login")["result"] == "preview"
        for _ in range(6):
            submit()
        assert ask(p, "status")["affected"] > 0
        cfg.write_text(settings.replace("enforcement=true", "enforcement=false"))
        assert ask(p, "lease login 3")["result"] == "denied"
        print("C08 legacy approval respects withdrawn consent")
        cfg.write_text(settings + "trusted_proxy_uid=1000\n")
        assert ask(p, "lease login 3")["result"] == "denied"
        print("C09 changed attribution prevents grant")
        cfg.unlink()
        os.mkfifo(cfg)
        status = ask(p, "status")
        assert not status["settings_current"] and not status["lease_gate_enabled"]
        assert ask(p, "lease login 3")["result"] == "denied"
        print("C10 special-file settings never block approval")
        cfg.unlink()
        cfg.write_text(settings)
        assert ask(p, "lease login 3")["result"] == "leased"
        cfg.unlink()
        assert ask(p, "revoke")["result"] == "revoked"
        print("C11 revoke works during settings loss")
        cfg.write_text(settings)
        for _ in range(70):
            ask(p, "CANARY")
        summary = ask(p, "snapshot")
        audit = summary["audit"]
        assert audit["evicted"] > 0 and len(audit["records"]) == 64
        assert all(event["ms"] <= summary["ms"] for event in audit["records"])
        print("C12 bounded snapshot with visible eviction and common clock")
        projection = summary.copy()
        projection.pop("audit")
        validate = functions["validate_gateway"]
        validate(projection)
        refused(validate,dict(projection,extra="CANARY"))
        print("X35 unexpected status payload")
        refused(validate,dict(projection,mode="lease",lease=None))
        print("X36 phantom lease")
        refused(validate,dict(projection,outstanding=12345))
        print("X37 contradictory queue accounting")
        verify = functions["validate_audit"]
        verify(audit,projection)
        refused(verify,dict(audit,evicted=0),projection)
        print("X38 inconsistent eviction count")
        refused(verify,dict(audit,records=[dict(audit["records"][0],extra="CANARY")]),projection)
        print("X39 private fields in receipt")
        refused(verify,dict(audit,records=[dict(ms=0,event="CANARY")]),projection)
        print("X40 unknown control event")
        refused(validate,dict(projection,active=5,peak=5,queued=0,outstanding=5))
        print("Y16 impossible worker total")
        refused(validate,dict(projection,allow_count=1,proxy_mode=False))
        print("Y17 exemption without trusted proxy")
        refused(validate,dict(projection,settings_current=False,lease_gate_enabled=True))
        print("Y18 authorization despite stale settings")
        refused(validate,dict(projection,last_origin_success_ms=projection["ms"]+1))
        print("Y19 future origin success")
        def with_records(*rows):
            return dict(audit,records=list(rows))
        row = dict(ms=1,event="leased",route="login",end_ms=1001)
        verify(with_records(row),projection)
        refused(verify,with_records(dict(row,end_ms=30002)),projection)
        print("Y20 lease audit lifetime")
        refused(verify,with_records(row,dict(ms=0,event="preview_ended")),projection)
        print("Y21 reversed audit chronology")
        refused(verify,with_records(dict(ms=1,event="expired")),projection)
        print("Y22 expiry missing scope")
        refused(verify,with_records(dict(ms=1,route="api",reason="invalid",id="0"*32,
                                        delivered=True,code=201)),projection)
        print("Y23 unsupported response in receipt")
    with running(op, 3) as p:
        assert ask(p,"status")["mode"] == "shadow"
        Path("operator.lock").rename("old")
        Path("operator.lock").touch()
        assert ask(p,"export") == {"error":"operator_unavailable"}
        assert not Path("receipt.json").exists()
        print("C13 replaced supervisor lock prevents export")
    pending = Path("receipt.pending")
    pending.write_text("CANARY")
    with running(op, 3) as p:
        assert ask(p,"export") == {"error":"operator_unavailable"}
    assert pending.read_text()=="CANARY" and not Path("receipt.json").exists()
    pending.unlink()
    print("C14 pending legacy receipt preserved")
    with running(op) as p:
        report = ask(p,"export")
        assert report["host"]["status"] == "unavailable"
        assert report == json.loads(Path("receipt.json").read_text())
    assert not pending.exists() and Path("receipt.json").stat().st_nlink == 1
    print("C15 anonymous publication with unavailable core")
    with running(op, 3) as p:
        p.stdin.write(b"preview api")
        p.stdin.flush()
    print("C16 truncated CLI input exits and reaps child")
    server.shutdown()
    thread.join()

# A regular anonymous memory file avoids relying on the pipe buffer size.
with os.fdopen(os.memfd_create("bounded"),"w+b") as f:
    f.write(bytes(8193))
    f.seek(0)
    refused(functions["read_core"], f, time.monotonic()+1)
print("C17 oversized core output refused")
obj["v"] = True
refused(project, 0)
print("C18 boolean cannot substitute for schema version")
