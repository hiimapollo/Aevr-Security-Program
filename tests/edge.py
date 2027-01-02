"""Two finite offline scenarios. No URL, target, load or credential arguments."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import socket
import socketserver
import ssl
import statistics
import subprocess
import sys
import threading
import time

assert Path.cwd() == Path("/tmp") and os.getuid() == 1000
os.umask(0o077)
os.mkdir("work")
os.chdir("work")
config = Path("gateway.toml")
base = ('version=1\norigin="origin.sock"\nenabled=true\nedge_budgets=true\n'
        'trusted_proxy_uid=1000\nlab_enforcement=true\nallow=["192.0.2.7"]\n')
contract = Path("/example").read_bytes()
Path("contract.json").write_bytes(contract)
digest = hashlib.sha256(contract).hexdigest()
seen = 0


def read(s):
    data = bytearray()
    while len(data) < 8193:
        part = s.recv(8193-len(data))
        if not part:
            return data
        data.extend(part)
    raise ValueError


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        global seen
        self.request.settimeout(1)
        msg = read(self.request)
        assert b"Host: origin.test" in msg and b"192.0.2." not in msg and b"Subject" not in msg
        seen += 1
        self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


def control(p, cmd):
    p.stdin.write((cmd+"\n").encode())
    p.stdin.flush()
    assert select.select([p.stdout], [], [], 3)[0]
    data = p.stdout.readline(32768)
    assert data and b"192.0.2." not in data and b"item" not in data
    return json.loads(data)


@contextmanager
def gateway(api=False):
    config.write_text(base+("api_profile=true\n" if api else ""))
    with subprocess.Popen(["/gateway","run-lab"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            assert control(p,"status")["mode"] == "shadow"
            yield p
        finally:
            p.stdin.close()
            try:
                assert p.wait(timeout=3)==0 and not p.stderr.read()
            except subprocess.TimeoutExpired:
                p.kill()
                raise
            assert not Path("gateway.sock").exists()


def sample(p):
    proc = Path(f"/proc/{p.pid}")
    return (next(int(r.split()[1]) for r in (proc/"smaps_rollup").read_text().splitlines()
                 if r.startswith("Pss:")), sum(map(int,(proc/"stat").read_text().split()[13:15])))


def get(route, n, want=(200,), direct=False):
    time.sleep(.016)
    headers = "Host: origin.test" if direct else f"Host: gateway.test\r\nX-Forwarded-For: 192.0.2.{n}"
    wire = f"GET /{route} HTTP/1.1\r\n{headers}\r\n\r\n".encode()
    before = seen
    start = time.perf_counter_ns()
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(2)
        s.connect("origin.sock" if direct else "gateway.sock")
        s.sendall(wire)
        s.shutdown(socket.SHUT_WR)
        reply = read(s)
    elapsed = (time.perf_counter_ns()-start)/1000
    code = int(reply.split()[1])
    assert code in want and seen-before==int(code==200), (code,seen-before)
    if code in (429,503):
        assert b"Retry-After: 1\r\n" in reply and b"no-store" in reply
    return code, elapsed


def budgets():
    config.write_text(base.replace("origin.sock","/edge/origin.sock"))
    assert subprocess.run(["/gateway","check"],capture_output=True,timeout=2).returncode==3
    print("E08 isolated path refused outside guest")
    with gateway() as p:
        assert control(p,"lease login 2")["result"]=="denied"
        assert control(p,"preview login")["result"]=="preview"
        for n in range(10,26):
            get("login",n)
        h=control(p,"status")
        assert h["edge"]["login"]["route_limit"]==h["affected"]>0
        assert h["edge"]["login"]["attempted"]==16 and h["blocked"]==0
        print("E09 route saturation across distinct clients stays shadow")
        config.write_text(base.replace("edge_budgets=true","edge_budgets=false"))
        assert control(p,"lease login 2")["result"]=="denied"
        print("E10 changed budget profile blocks approval")
        config.write_text(base)
        assert control(p,"lease login 5")["result"]=="leased"
        codes=[get("login",n,(200,503))[0] for n in range(30,42)]
        assert codes.count(503)>=6
        print("E11 aggregate shedding and retry",codes.count(503),"of 12")
        for route,n in (("login",7),("admin",2),("api",2)):
            get(route,n)
        assert control(p,"status")["edge"]["login"]["bypass"]==1
        print("E12 exemption management and other route preserved")
        time.sleep(.35)
        get("login",55)
        print("E13 fractional route refill restores admission")
        assert control(p,"revoke")["result"]=="revoked"
        for _ in range(6):
            get("login",56)
        assert control(p,"status")["edge"]["login"]["rejected"]==codes.count(503)
        print("E14 rollback stops shedding")
    with gateway() as p:
        control(p,"preview api")
        for n in range(10,22):
            get("login",n)
        for n in range(10,21):
            get("api",n)
        h=control(p,"status")
        assert h["edge"]["api"]["shared_limit"]>0 and not h["edge"]["api"]["route_limit"]
        print("E15 shared reserve exhausted across routes")
        assert control(p,"lease api 1")["result"]=="leased"
        codes=[get("api",n,(200,503))[0] for n in range(25,31)]
        assert 503 in codes and control(p,"audit")["records"][-1]["route"]=="api"
        time.sleep(1.1)
        assert control(p,"status")["mode"]=="shadow"
        get("api",31)
        print("E16 shared shedding expires")
    with gateway() as p:
        control(p,"preview login")
        for _ in range(6):
            get("login",1)
        assert control(p,"lease login 3")["result"]=="leased"
        get("login",1,(429,))
        get("login",2)
        h=control(p,"snapshot")
        assert h["edge"]["login"]["client_limit"]==3 and h["edge"]["login"]["succeeded"]==7
        assert h["edge"]["login"]["rejected"]==1 and h["origin_attempts"]==7
        print("E17 client rejection preserves another client and reconciles counters")
    with gateway() as p:
        for i in range(6):
            get("api",9)
        idle,ticks=sample(p)
        peak=idle
        times=[[],[]]
        start=time.monotonic()
        for i in range(100):
            for idx in ([0,1] if i%2 else [1,0]):
                times[idx].append(get("api",10+i,direct=idx==0)[1])
            peak=max(peak,sample(p)[0])
        cpu=100*(sample(p)[1]-ticks)/os.sysconf("SC_CLK_TCK")/(time.monotonic()-start)
        h=control(p,"status")
        assert h["keys"]==[0,101] and peak<32768 and h["edge"]["api"]["succeeded"]==106
        print("E18 bounded matched sample KiB",idle,peak,"CPU%",round(cpu,3))
        for name,t in zip(("direct","edge shadow"),times):
            print(name,"p50/p95/max us",statistics.median(t),sorted(t)[94],max(t))


def tool(*args):
    subprocess.run(["/usr/bin/openssl",*args], check=True,timeout=3,
                   env={"OPENSSL_CONF":"/dev/null"},stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def issue(name, role, expired=False):
    key, cert = name+".key", name+".pem"
    tool("req","-new","-x509","-newkey","ed25519","-noenc","-keyout",key,
         "-out",cert,"-days","1","-config","/dev/null","-subj","/CN="+name+".test",
         "-addext","subjectAltName=DNS:gateway.test","-addext","basicConstraints=critical,CA:FALSE",
         "-addext","keyUsage=critical,digitalSignature","-addext","extendedKeyUsage="+role)
    if expired:
        tool("x509","-in",cert,"-signkey",key,"-not_before","20200101000000Z",
             "-not_after","20200102000000Z","-out","past.pem")
        os.replace("past.pem",cert)
    return Path(cert).read_text()


def tls():
    adapter=runpy.run_path("/edge.py")
    valid = (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n"
             b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
             b"X-Request-ID: "+b"f"*32+b"\r\nContent-Length: 2\r\n\r\nok")
    assert adapter["receipt"](valid)==b"200"
    for label,data in [
            ("Y27 status prefix alone", valid[:12]),
            ("Y28 inconsistent response length",valid.replace(b"Length: 2",b"Length: 3")),
            ("Y29 invalid request ID",valid.replace(b"f"*32,b"z"*32)),
            ("Y30 trailing response bytes",valid+b"extra"),
            ("Y31 unexpected success payload",valid[:-2]+b"no")]:
        try:
            adapter["receipt"](data)
        except ValueError:
            print(label)
        else:
            raise AssertionError(label)
    assert adapter["status_code"](b"503")==503
    try:
        adapter["status_code"](b"+20")
    except ValueError:
        print("Y32 signed decimal cannot stand in for TLS status")
    else:
        raise AssertionError()
    print(ssl.OPENSSL_VERSION)
    pem={name:issue(name,"serverAuth",name=="expired") for name in ("old","new","expired")}
    pem.update({name:issue(name,"clientAuth") for name in ("first","second","other")})
    pins={name:adapter["pin"](ssl.PEM_cert_to_DER_cert(cert)) for name,cert in pem.items()}
    permitted={pins["first"]:1,pins["second"]:2}
    servers={s:adapter["context"](True,s,pem["first"]+pem["second"]+pem["other"])
             for s in ("old","new","expired")}
    clients={c:adapter["context"](False,c,pem["old"]+pem["new"]+pem["expired"])
             for c in ("first","second","other")}
    for name in pem:
        Path(name+".key").unlink()
        Path(name+".pem").unlink()

    def visit(server="old",client="first",host="gateway.test",expected="old",
              revoked=(),op=b"A",want=200):
        time.sleep(.025)
        before=seen
        tokens={pins[x] for x in revoked}
        left,right=socket.socketpair()
        left.settimeout(1)
        right.settimeout(1)
        result=[]
        def serve():
            try:
                with left, servers[server].wrap_socket(left,server_side=True) as stream:
                    assert stream.version()=="TLSv1.3" and not stream.session_reused
                    adapter["admitted"](stream,permitted,tokens)
                    result.append("sent")
            except (OSError,ValueError) as e:
                result.append(type(e).__name__)
        thread=threading.Thread(target=serve)
        thread.start()
        try:
            with right, clients[client].wrap_socket(right,server_hostname=host) as stream:
                actual=adapter["exchange"](stream,pins[expected],tokens,op)
        except ssl.SSLCertVerificationError as e:
            actual=e.verify_code
        except PermissionError:
            actual="pin"
        except (EOFError,ConnectionResetError,BrokenPipeError,ssl.SSLEOFError):
            actual="closed"
        finally:
            thread.join(3)
        assert not thread.is_alive() and len(result)==1
        choices = want if isinstance(want,tuple) else (want,)
        assert actual in choices and seen-before==int(actual==200), (actual,want,result)
        if want=="closed":
            assert result==["ValueError" if op!=b"A" else "PermissionError"]
        if actual in (200,429):
            assert result==["sent"]
        return actual

    with gateway(api=True) as p:
        visit()
        print("E19 fresh mutually verified TLS 1.3 order")
        visit(host="wrong.test",want=62)
        print("E20 hostname mismatch")
        visit(server="expired",expected="expired",want=10)
        print("E21 expired certificate")
        visit(server="new",want="pin")
        print("E22 valid chain with wrong approved pin")
        visit(client="other",want="closed")
        print("E23 known but unauthorized client")
        visit(revoked=("first",),want="closed")
        print("E24 client pin revoked")
        visit(op=b"Z",want="closed")
        print("E25 unknown operation excluded")
        visit(server="new",expected="new")
        visit()
        print("E26 rotate then return to still trusted previous identity")
        visit(revoked=("old",),want="pin")
        visit(server="new",expected="new",revoked=("old",))
        print("E27 revoked predecessor excluded on rotation")
    with gateway(api=True) as p:
        assert control(p,"preview api")["result"]=="preview"
        for _ in range(15):
            visit()
        assert control(p,"approve "+digest+" 5")["result"]=="leased"
        for admitted_before_limit in range(3):
            if visit(want=(200,429)) == 429:
                break
        else:
            raise AssertionError("client budget did not engage")
        visit(client="second")
        h=control(p,"snapshot")
        assert h["edge"]["api"]["rejected"]==1 and h["edge"]["api"]["succeeded"]==16+admitted_before_limit
        assert b"gateway.test" not in json.dumps(h).encode()
        print("E28 certificate-mapped clients sharing one synthetic address")
        assert control(p,"revoke")["result"]=="revoked"
        visit()
        print("E29 TLS client restored after local rollback")


def nodes():
    import runpy
    lab = runpy.run_path("/nodes.py")
    tls = runpy.run_path("/edge.py")
    pem = {n: issue(n,"serverAuth" if n in ("old","new") else "clientAuth")
           for n in ("old","new","first","other")}
    pins = {n: tls["pin"](ssl.PEM_cert_to_DER_cert(v)) for n,v in pem.items()}
    contexts = {}
    for n in pem:
        server = n in ("old","new")
        roots = ("first","other") if server else ("old","new")
        contexts[n] = tls["context"](server,n,"".join(pem[k] for k in roots))
        for ext in (".key",".pem"):
            Path(n+ext).unlink()
    # Explicit local pairings. Neither shared trust store nor address grants access.
    replicas = {n:lab["Replica"](pins["first"],7,time.monotonic()+30) for n in ("old","new")}
    online = {"old","new"}

    def read_status(node,seq,epoch=7,op=1,version=1,client="first"):
        time.sleep(.03)
        if node not in online:
            return b"offline"
        left,right = socket.socketpair()
        left.settimeout(2)
        right.settimeout(2)
        result = []
        def serve():
            with left, contexts[node].wrap_socket(left,server_side=True) as s:
                answer = replicas[node].status(s)
                s.sendall(answer)
                result.append(answer)
        worker = threading.Thread(target=serve)
        worker.start()
        try:
            with right, contexts[client].wrap_socket(right,server_hostname="gateway.test") as s:
                assert tls["pin"](s.getpeercert(True)) == pins[node]
                s.sendall(lab["FRAME"].pack(version,op,epoch,seq))
                answer = s.recv(1)
        finally:
            worker.join(3)
        assert result == [answer] and not worker.is_alive()
        return answer

    assert read_status("old",1,client="other")==b"D"
    print("N01 trusted but unpaired leaf denied")
    assert read_status("old",1,op=2)==b"D"
    print("N02 status-only scope")
    assert read_status("old",1,version=2)==b"D"
    print("N03 incompatible schema")
    assert read_status("old",1,epoch=6)==b"D"
    print("N04 previous epoch")
    assert read_status("old",1)==b"Y"
    online.remove("old")
    assert read_status("old",2)==b"offline" and read_status("new",2)==b"Y"
    print("N05 explicit failover on simulated partition")
    online.add("old")
    assert read_status("old",1)==b"D" and read_status("old",3)==b"Y"
    print("N06 rejoin preserves high water mark")
    assert read_status("old",4)==b"L" and read_status("new",4)==b"Y"
    print("N07 independent admission caps")
    replicas["new"].expires = time.monotonic()-1
    assert read_status("new",5)==b"D"
    print("N08 stale policy fails closed")
    peer = pins["first"]
    for key,epoch,ttl,label in [
            (peer[:-1],7,30,"X54 truncated identity"),
            (peer,True,30,"X55 boolean epoch"),
            (peer,2**32,30,"X56 unencodable epoch"),
            (peer,7,float("nan"),"X57 indeterminate validity"),
            (peer,7,3600,"X58 excessive lifetime")]:
        try:
            lab["Replica"](key,epoch,time.monotonic()+ttl)
        except ValueError:
            print(label)
        else:
            raise AssertionError(label)
    replicas["new"]=lab["Replica"](peer,8,time.monotonic()+30)
    assert read_status("new",1)==b"D"
    assert read_status("new",1,epoch=8)==b"Y"
    print("X59 replacement refuses prior generation and admits fresh sequence")
    results=[]
    def duplicate():
        results.append(read_status("new",2,epoch=8))
    workers=[threading.Thread(target=duplicate) for _ in range(2)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(4)
    assert sorted(results)==[b"D",b"Y"]
    print("X60 duplicate reads consume one final grant")


if sys.argv[1]=="nodes":
    nodes()
    raise SystemExit


with socketserver.UnixStreamServer("origin.sock",Origin) as service:
    os.chmod("origin.sock",0o600)
    worker=threading.Thread(target=service.serve_forever)
    worker.start()
    try:
        {"budgets":budgets,"tls":tls}[sys.argv[1]]()
    finally:
        service.shutdown()
        worker.join(2)
        assert not worker.is_alive()
