"""One fixed trial on two private Unix sockets. No destinations or payload arguments."""
import os
from pathlib import Path
import socket
import statistics
import subprocess
import threading
import time

assert Path.cwd()==Path("/tmp") and os.getuid()==1000
os.umask(0o077)
Path("work").mkdir()
os.chdir("work")
front = b"GET /api HTTP/1.1\r\nHost: gateway.test\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n"
wire = (b"GET /api HTTP/1.1\r\nHost: origin.test\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
out = (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n"
       b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
       b"X-Request-ID: 00000000000000000000000000000000\r\nContent-Length: 2\r\n\r\nok")


def receive(s):
    data = bytearray()
    while part := s.recv(512):
        data.extend(part)
        assert len(data)<=512
    return bytes(data)


def origin(listener):
    for _ in range(210):
        conn,_ = listener.accept()
        with conn:
            conn.settimeout(2)
            assert receive(conn) in (front,wire)
            conn.sendall(reply)
    finished.append(True)


def describe(values):
    return round(statistics.median(values),3),round(sorted(values)[56],3),round(max(values),3)


finished=[]
times={"direct":[],"inline":[],"pool":[]}
with socket.socket(socket.AF_UNIX) as server:
    server.bind("origin")
    server.settimeout(3)
    server.listen(4)
    worker=threading.Thread(target=origin,args=(server,))
    worker.start()
    with subprocess.Popen(["/relay"],stdout=subprocess.PIPE,stdin=subprocess.DEVNULL) as child:
        try:
            assert child.stdout.readline()==b"READY\n"
            for i in range(70):
                order=("inline","direct","pool") if i%2==0 else ("pool","direct","inline")
                for label in order:
                    time.sleep(.023)
                    begin=time.perf_counter_ns()
                    with socket.socket(socket.AF_UNIX) as conn:
                        conn.settimeout(2)
                        conn.connect("origin" if label=="direct" else "front")
                        conn.sendall(front)
                        conn.shutdown(socket.SHUT_WR)
                        result=receive(conn)
                    duration=(time.perf_counter_ns()-begin)/1000
                    assert result==(reply if label=="direct" else out)
                    if i>=10:
                        times[label].append(duration)
            data=child.communicate(timeout=3)[0].splitlines()
            assert child.returncode==0 and len(data)==140
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            worker.join(3)
assert finished==[True] and not worker.is_alive()
stages={"inline":[],"pool":[]}
for i,line in enumerate(data):
    n,*values=map(int,line.split())
    assert n==i and len(values)==4
    if i>=20:
        stages["inline" if i%4 in (0,3) else "pool"].append([v/1000 for v in values])
for label,samples in times.items():
    assert len(samples)==60
    print(label,"p50/p95/max us",*describe(samples))
for arm,rows in stages.items():
    for stage,values in zip(("admission_to_start","connect","upstream","total"),zip(*rows)):
        print(arm,stage,*describe(values))
