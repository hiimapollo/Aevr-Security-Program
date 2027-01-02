"""Guest-only fixed integration scenarios. No interface, address or payload arguments."""
import hashlib
import json
import os
from pathlib import Path
import resource
import runpy
import select
import socket
import ssl
import subprocess
import sys
import time

if "AevrBridge=1" not in Path("/proc/cmdline").read_text().split() or os.getppid() < 1:
    raise SystemExit(2)
resource.setrlimit(resource.RLIMIT_AS, (192 << 20, 192 << 20))
resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
adapter = runpy.run_path("/edge.py")
pin = adapter["pin"]


def endpoint(server):
    assert os.getuid() == (1000 if server else 1003)
    ctrl = socket.socket(fileno=int(sys.argv[2]))
    ctrl.settimeout(10)
    names = ("old","new") if server else ("first","second","other","past")
    peers = ("first","second","other","past") if server else ("old","new")
    trust = {n: Path("/"+n+".crt").read_text() for n in peers}
    pins = {n: pin(ssl.PEM_cert_to_DER_cert(raw)) for n,raw in trust.items()}
    keys = list(map(int,sys.argv[3:]))
    contexts = {n: adapter["context"](server,n,"".join(trust.values()),
                key_fd=keys[i] if server else None) for i,n in enumerate(names)}
    for fd in keys:
        os.close(fd)
    for n in (() if server else names):
        Path(n+".key").unlink()
        Path(n+".pem").unlink()
    revoked = set()
    ctrl.send(b"ready")
    for _ in range(120):
        data, fds, flags, _ = socket.recv_fds(ctrl,64,1)
        if data == b"stop" and not fds:
            return
        assert not flags and len(fds)==1
        name, setting, *policy = data.decode().split()
        result = "refused"
        with socket.socket(fileno=fds[0]) as sock:
            sock.settimeout(1)
            try:
                with contexts[name].wrap_socket(sock, server_side=server,
                        server_hostname=None if server else "gateway.test") as tls:
                    assert tls.version()=="TLSv1.3" and not tls.session_reused
                    if server:
                        epoch,deadline=map(int,policy)
                        try:
                            revoked=adapter["revocations"](epoch,pins["first"],deadline)
                        except (OSError,ValueError):
                            result="policy"
                            ctrl.send(result.encode())
                            continue
                        if setting=="barrier":
                            ctrl.send(b"validated")
                            assert ctrl.recv(16)==b"resume"
                        adapter["admitted"](tls,{pins["first"]:1,pins["second"]:2},revoked,
                                            gateway_pid=int(Path("/gateway.pid").read_text()),
                                            authority=(epoch,pins["first"],deadline))
                        result="sent"
                    else:
                        if setting=="retire":
                            revoked.add(pins["old"])
                            setting="old"
                        result=str(adapter["exchange"](tls,pins[setting],revoked))
            except ssl.SSLCertVerificationError as e:
                result="verify"+str(e.verify_code)
            except PermissionError:
                result="denied"
            except (OSError,EOFError,ValueError):
                result="closed"
        ctrl.send(result.encode())
    raise RuntimeError("fixture exhausted")


if len(sys.argv)>1:
    endpoint(sys.argv[1]=="adapter")
    raise SystemExit

assert os.getuid()==0 and os.getppid()==1
children=[]
custody=[]
epoch=1
deadline=time.monotonic_ns()+45_000_000_000


def publish(raw):
    with open("/next","xb") as f:
        f.write(raw)
        f.flush()
        os.fchmod(f.fileno(),0o444)
        os.fsync(f.fileno())
    os.replace("/next","/revocations")
    fd=os.open("/",os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def policy(version,until):
    first=pin(ssl.PEM_cert_to_DER_cert(Path("/first.crt").read_text()))
    return adapter["snapshot"](version,first,until)


def restore(candidate):
    if candidate != policy(epoch,deadline):
        raise PermissionError
    publish(candidate)

python=["/usr/bin/python3.13","-I","-B","-S","/bridge.py"]


def cmd(uid,gid):
    return ["/bin/setpriv","--no-new-privs","--clear-groups","--bounding-set=-all",
            "--reuid="+str(uid),"--regid="+str(gid)]


def launch(args, **kwargs):
    child=subprocess.Popen(args,**kwargs)
    children.append(child)
    return child


def directory(path,uid,gid,mode=0o700):
    Path(path).mkdir(exist_ok=True)
    os.chown(path,uid,gid)
    os.chmod(path,mode)


def provision():
    directory("/tmp/work",1000,1005)
    directory("/client",1003,1003)
    directory("/edge",1002,1004,0o710)
    directory("/bridge",1001,1005,0o2710)
    directory("/state",1001,1004)
    for n in ("old","new","first","second","other","past"):
        server=n in ("old","new")
        home="/tmp/work" if server else "/client"
        prefix=cmd(1000,1005) if server else cmd(1003,1003)
        def openssl(*args):
            subprocess.run(prefix+["/bin/openssl",*args],cwd=home,timeout=3,
                           check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        role="serverAuth" if server else "clientAuth"
        openssl("req","-new","-x509","-newkey","ed25519","-noenc","-keyout",n+".key",
                "-out",n+".pem","-days","1","-config","/dev/null","-subj","/CN="+n+".test",
                "-addext","subjectAltName=DNS:gateway.test","-addext","basicConstraints=critical,CA:FALSE",
                "-addext","keyUsage=critical,digitalSignature","-addext","extendedKeyUsage="+role)
        if n=="past":
            openssl("x509","-in","past.pem","-signkey","past.key","-not_before","20200101000000Z",
                    "-not_after","20200102000000Z","-out","expired.pem")
            os.replace(home+"/expired.pem",home+"/past.pem")
        pub=Path("/"+n+".crt")
        pub.write_bytes(Path(home+"/"+n+".pem").read_bytes())
        pub.chmod(0o444)
        if server:
            key=Path(home+"/"+n+".key")
            key.chmod(0o400)
            custody.append(os.open(key,os.O_RDONLY|os.O_NOFOLLOW))
            key.unlink()
            Path(home+"/"+n+".pem").unlink()
    publish(policy(epoch,deadline))
    cfg=Path("/state/gateway.toml")
    cfg.write_text('version=1\nenabled=true\norigin="/edge/origin.sock"\nedge_budgets=true\n'
                   'trusted_proxy_uid=1000\napi_profile=true\nlab_enforcement=true\n')
    spec=Path("/state/contract.json")
    spec.write_bytes(Path("/contract.json").read_bytes())
    for path in (cfg,spec):
        os.chown(path,1001,1004)
        path.chmod(0o600)


def spawn_role(server):
    a,b=socket.socketpair(type=socket.SOCK_SEQPACKET)
    a.settimeout(4)
    role,home,prefix=("adapter","/tmp/work",cmd(1000,1005)) if server else ("client","/client",cmd(1003,1003))
    keys=custody if server else []
    p=launch(prefix+python+[role,str(b.fileno()),*map(str,keys)],cwd=home,pass_fds=(b.fileno(),*keys))
    b.close()
    assert a.recv(32)==b"ready"
    return p,a


def write_pid(name,pid):
    path=Path("/"+name+".pid")
    path.write_text(str(pid))
    path.chmod(0o444)


def control(text):
    gateway.stdin.write((text+"\n").encode())
    gateway.stdin.flush()
    assert select.select([gateway.stdout],[],[],3)[0]
    raw=gateway.stdout.readline(32768)
    assert raw and all(x not in raw for x in (b"192.0.2.",b"item",b"priority",b"gateway.test",b"Subject"))
    return json.loads(raw)


def start():
    global gateway,origin
    gateway=launch(cmd(1001,1004)+["/bin/sh","-c","read ready && exec /bin/gateway run-lab"],
                   cwd="/state",stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    write_pid("gateway",gateway.pid)
    with open("/observations","ab") as log:
        origin=launch(cmd(1002,1004)+["/bin/edge_origin"],stdout=log)
    for _ in range(100):
        if Path("/edge/origin.sock").is_socket():
            break
        time.sleep(.01)
    gateway.stdin.write(b"ready\n")
    assert control("status")["mode"]=="shadow"


def stop():
    gateway.stdin.close()
    assert gateway.wait(timeout=3)==0 and not Path("/bridge/gateway.sock").exists()
    origin.terminate()
    assert origin.wait(timeout=2)==-15
    Path("/edge/origin.sock").unlink()


def count():
    return Path("/observations").read_bytes().count(b"ADMITTED\n")


def visit(client="second",server="old",setting="normal",expect=None,code="200",failure=None):
    global epoch
    if setting=="revoke":
        publish(policy(2,deadline))
        epoch=2
    time.sleep(.025)
    before=count()
    t=time.monotonic_ns()
    left,right=socket.socketpair()
    with left,right:
        socket.send_fds(front,[f"{server} {setting} {epoch} {deadline}".encode()],[left.fileno()])
        socket.send_fds(back,[(client+" "+(expect or server)).encode()],[right.fileno()])
    if setting=="barrier":
        assert front.recv(32)==b"validated"
        publish(policy(2,deadline+1))
        front.send(b"resume")
    got=back.recv(32).decode()
    state=front.recv(32).decode()
    us=(time.monotonic_ns()-t)/1000
    if failure:
        assert (state if failure[0]=="server" else got)==failure[1] and got in ("closed","denied"),(state,got)
    else:
        assert state=="sent" and got in code.split(),(state,got)
    assert count()-before==int(got=="200")
    return got,us


def bypass(uid,gid,path):
    probe="""import socket,sys
s=socket.socket(socket.AF_UNIX)
s.settimeout(1)
try:
    s.connect(sys.argv[1])
    s.shutdown(socket.SHUT_WR)
    assert s.recv(32)==b""
except ConnectionResetError:
    pass
"""
    subprocess.run(cmd(uid,gid)+python[:-1]+["-c",probe,path],timeout=3,check=True)


def costs():
    pss=ticks=0
    for p in (worker,client,gateway,origin):
        proc=Path("/proc/"+str(p.pid))
        pss+=next(int(r.split()[1]) for r in (proc/"smaps_rollup").read_text().splitlines()
                  if r.startswith("Pss:"))
        ticks+=sum(map(int,(proc/"stat").read_text().split()[13:15]))
    return pss,ticks


def check():
    global worker,client,front,back,deadline
    provision()
    worker,front=spawn_role(True)
    client,back=spawn_role(False)
    write_pid("adapter",worker.pid)
    cfg=Path("/state/gateway.toml")
    original=cfg.read_text()
    cfg.write_text(original.replace("trusted_proxy_uid=1000\n",""))
    assert subprocess.run(cmd(1001,1004)+["/bin/gateway","check"],cwd="/state",
                          capture_output=True,timeout=2).returncode==3
    cfg.write_text(original)
    print("I17 missing proxy cannot downgrade isolated origin")
    start()
    visit("first")
    assert count()==1
    print("I01 four-role TLS to private origin")
    bypass(1001,1004,"/edge/origin.sock")
    assert Path("/observations").read_bytes().count(b"DENIED")==1
    print("I02 same-account non-gateway origin denied")
    bypass(1000,1005,"/bridge/gateway.sock")
    assert control("status")["completed"]==1 and count()==1
    print("I03 same-account non-adapter front denied")
    visit("other",failure=("server","denied"))
    print("I04 trusted leaf without subject refused")
    visit("past",failure=("server","verify10"))
    print("I05 expired client refused")
    visit(server="new",expect="old",failure=("client","denied"))
    print("I06 wrong server pin withheld operation")
    visit(server="new")
    visit()
    print("I07 rotate and roll back while authorized")
    visit(expect="retire",failure=("client","denied"))
    print("I08 retired server cannot return")
    assert control("preview api")["result"]=="preview"
    approve="approve "+hashlib.sha256(Path("/contract.json").read_bytes()).hexdigest()
    for _ in range(12):
        visit("first","new")
    assert control(approve+" 5")["result"]=="leased"
    for _ in range(4):
        if visit("first","new",code="200 429")[0]=="429":
            break
    else:
        raise AssertionError("no client limit")
    visit("second","new")
    assert control("revoke")["result"]=="revoked"
    assert control("status")["keys"]==[0,2]
    print("I16 second verified subject behind same address admitted")
    visit("first","new","revoke",failure=("server","denied"))
    visit("first","new",failure=("server","denied"))
    assert control("status")["origin_attempts"]==count()
    print("I09 revoked subject remains excluded")
    # Restart the pair with a fresh gateway PID and a new pinned origin socket.
    stop()
    start()
    visit("first","new",failure=("server","denied"))
    visit(server="new")
    print("I10 gateway restart retains independent adapter revocation")
    stop()
    front.send(b"stop")
    front.close()
    assert worker.wait(timeout=3)==0
    worker,front=spawn_role(True)
    write_pid("adapter",worker.pid)
    start()
    visit("first","new",failure=("server","denied"))
    visit(server="new")
    print("M901 revocation survives adapter replacement with valid peer admitted")
    good=policy(2,deadline)
    Path("/revocations").unlink()
    invalid=("server","policy")
    visit(server="new",failure=invalid)
    print("M902 missing state denies")
    publish(good[:-5])
    visit(server="new",failure=invalid)
    print("M903 interrupted policy denies")
    publish(policy(1,deadline))
    visit("first","new",failure=invalid)
    print("M904 old grant cannot replay")
    saved=deadline
    deadline=time.monotonic_ns()-1
    publish(policy(2,deadline))
    visit(server="new",failure=invalid)
    print("M905 expired policy denies")
    deadline=saved
    publish(good[:-2]+(b"a" if good[-2:-1]!=b"a" else b"b")+b"\n")
    visit(server="new",failure=invalid)
    print("X47 snapshot checksum mismatch")
    other=adapter["snapshot"](2,bytes(32),deadline)
    publish(other)
    visit("first","new",failure=invalid)
    print("X48 checksummed but unauthorized leaf")
    publish(good)
    os.chmod("/revocations",0o644)
    visit(server="new",failure=invalid)
    print("X49 writable policy denied")
    publish(good)
    os.link("/revocations","/alias")
    visit(server="new",failure=invalid)
    Path("/alias").unlink()
    print("X50 aliased policy denied")
    os.rename("/revocations","/approved")
    os.symlink("/approved","/revocations")
    visit(server="new",failure=invalid)
    print("X51 indirect policy denied")
    try:
        restore(policy(1,deadline))
        raise AssertionError("restored old epoch")
    except PermissionError:
        assert Path("/revocations").is_symlink()
    print("X52 rollback blocked before replacement")
    Path("/next").write_bytes(b"partial")
    try:
        restore(good)
        raise AssertionError("overwrote pending file")
    except FileExistsError:
        assert Path("/next").read_bytes()==b"partial"
    visit(server="new",failure=invalid)
    print("X53 staging collision preserves evidence and denial")
    Path("/next").unlink()
    restore(Path("/approved").read_bytes())
    visit(server="new")
    assert control("status")["origin_attempts"]==2
    print("M906 restored authoritative policy and reconciled receipts")
    completed=control("status")["completed"]
    visit(server="new",setting="barrier",failure=("server","denied"))
    after=control("status")
    assert after["completed"]==completed and after["outstanding"]==0
    restore(good)
    print("X67 policy replacement during admission prevents forwarding")
    assert control("preview api")["result"]=="preview"
    for _ in range(12):
        visit(server="new")
    assert control(approve+" 1")["result"]=="leased"
    for _ in range(4):
        if visit(server="new",code="200 429")[0]=="429":
            break
    else:
        raise AssertionError("no rate denial")
    print("I11 approved rejection never reached origin")
    time.sleep(1.05)
    assert control("status")["mode"]=="shadow"
    visit(server="new")
    print("I12 expiry restores admission")
    assert control("preview api")["result"]=="preview"
    for _ in range(8):
        visit(server="new")
    assert control(approve+" 5")["result"]=="leased"
    assert control("revoke")["result"]=="revoked"
    visit(server="new")
    print("I13 revoke restores shadow under pressure")
    assert control("preview api")["result"]=="preview"
    for _ in range(5):
        visit(server="new")
    assert control(approve+" 5")["result"]=="leased"
    stop()
    start()
    visit(server="new")
    assert control("status")["edge"]["api"]["succeeded"]==1
    print("I14 no lease inherited across EOF and restart")
    idle,ticks=costs()
    peak=idle
    t=time.monotonic()
    timings=[]
    for _ in range(40):
        timings.append(visit(server="new")[1])
        peak=max(peak,costs()[0])
    span=time.monotonic()-t
    cpu=round(100*(costs()[1]-ticks)/os.sysconf("SC_CLK_TCK")/span,3)
    h=control("snapshot")
    assert h["origin_attempts"]==h["edge"]["api"]["succeeded"]==41 and h["keys"]==[0,1]
    print("I15 redacted receipt totals and one subject")
    print("INTEGRATED sampled KiB",idle,peak,"CPU%",cpu,"elapsed",round(span,3))
    print("TLS_US",*timings)
    stop()
    for ctl,p in ((front,worker),(back,client)):
        ctl.send(b"stop")
        ctl.close()
        assert p.wait(timeout=3)==0


try:
    check()
finally:
    for fd in custody:
        os.close(fd)
    for child in children:
        if child.poll() is None:
            child.kill()
        child.wait()
