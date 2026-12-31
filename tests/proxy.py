"""Disposable Unix socket only. No listener or reload on the host."""
import json
import socket
import subprocess
import time
from pathlib import Path
from smoke import start, stop, run

Path("events.jsonl").touch()
Path("aevr.toml").write_text('version=1\nsource="normalized"\ndirect=true\n')
Path("login").write_text("fixture")
Path("admin").write_text("fixture")
core=start()
template = """
daemon off;
master_process off;
error_log stderr warn;
pid /tmp/work/nginx.pid;
events {worker_connections 32;}
http {
    client_body_temp_path /tmp/body;
    proxy_temp_path /tmp/proxy;
    fastcgi_temp_path /tmp/fast;
    uwsgi_temp_path /tmp/uwsgi;
    scgi_temp_path /tmp/scgi;
    # Unix test transport represents a single synthetic client.
    log_format aevr escape=json '{"v":3,"peer":"192.0.2.8","time":"$msec","duration":"$request_time","route":"login","status":$status}';
    access_log off;
    limit_req_zone $binary_remote_addr zone=fixture:1m rate=1r/s;
    limit_req_status 429;
    map $status $retry { 429 1; default ""; }
    server {
        listen unix:/tmp/work/proxy.sock;
        root /tmp/work;
        location = /login {
            access_log /tmp/work/events.jsonl aevr;
            limit_req zone=fixture burst=2 nodelay;
            limit_req_dry_run DRY;
            add_header Retry-After $retry always;
        }
        location = /admin { }
        location / { return 404; }
    }
}
"""

def request(route):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(2)
        s.connect("proxy.sock")
        s.sendall(f"GET /{route} HTTP/1.0\r\nHost: fixture\r\n\r\n".encode())
        data=b""
        while chunk:=s.recv(4096):
            data+=chunk
        return int(data.split()[1]), b"Retry-After: 1\r\n" in data


def phase(dry,count):
    Path("nginx.conf").write_text(template.replace("DRY",dry))
    p=subprocess.Popen(["/nginx","-p","/tmp/work/","-c","nginx.conf","-e","stderr"],stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            if Path("proxy.sock").exists():
                break
            if p.poll() is not None:
                raise RuntimeError(p.stderr.read())
            time.sleep(.01)
        responses=[request("login") for _ in range(count)]
        assert request("admin")== (200,False)
    finally:
        p.terminate()
        p.wait(timeout=3)
    assert p.returncode==0
    return responses,p.stderr.read()

try:
    result,log=phase("on",14)
    assert result==[(200,False)]*14 and b"dry run" in log
    print("P01 native dry run preserves requests")
    for _ in range(50):
        a=json.loads(run("alerts"))
        if a:
            break
        time.sleep(.03)
    assert a[0]["rule"]["id"]=="login.burst.v1"
    print("P02 NGINX adapter detects login burst")
    result,_=phase("off",6)
    assert result[:3]==[(200,False)]*3 and result[3:]==[(429,True)]*3
    print("P03 fixture-only burst allowance and Retry-After")
    print("P04 administrator path remains available")
    time.sleep(1.1)
    result,_=phase("on",5)
    assert result==[(200,False)]*5
    print("P05 teardown and return to dry run")
finally:
    stop(core)
