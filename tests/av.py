"""Run through av.sh only. No network, no file submission, no retained samples."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import zipfile

assert Path.cwd() == Path("/tmp/work")
mode = sys.argv[1]
cfg, target = Path("aevr.toml"), Path("scan.bin")
base = "version=1\nscanner=true\n"
cfg.write_text(base)
target.write_bytes(b"ordinary synthetic text\n")


def invoke(expected, code=2, op="scan"):
    r = subprocess.run(["/aevr",op], capture_output=True, timeout=95)
    assert r.returncode == code and not r.stderr, (r.returncode,r.stdout)
    result = json.loads(r.stdout)
    assert result["state"] == expected, result
    assert "stdin:" not in str(result) and "ordinary" not in str(result)
    return result


def measure(expected, code):
    begin = time.monotonic()
    usage = {}
    p = subprocess.Popen(["/aevr","scan"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    peak = 0
    while p.poll() is None:
        total = 0
        for proc in Path("/proc").glob("[0-9]*"):
            if proc.name == str(os.getpid()):
                continue
            try:
                stat=(proc/"stat").read_text().split()
                usage[proc.name]=int(stat[13])+int(stat[14])
                for row in (proc/"smaps_rollup").read_text().splitlines():
                    if row.startswith("Pss:"):
                        total += int(row.split()[1])
            except (OSError, ProcessLookupError):
                pass
        peak=max(total,peak)
        time.sleep(.05)
    out, err = p.communicate()
    elapsed = time.monotonic()-begin
    cpu = sum(usage.values())/os.sysconf("SC_CLK_TCK")
    report = json.loads(out)
    assert not err and p.returncode == code and report["state"]==expected,report
    assert report["daily_version"] and report["finished_unix"] and report["definitions_unix"]
    assert "stdin:" not in str(report) and "EICAR" not in str(report)
    print("AV",expected,"PSS KiB",peak,"elapsed",round(elapsed,3),"CPU seconds",round(cpu,3),flush=True)


if mode in ("absent","missing","invalid"):
    state,key = {"absent":("unavailable","V01"),"missing":("definitions_missing","V02"),
                 "invalid":("definitions_invalid","V03")}[mode]
    invoke(state)
    print(key,state)
    if mode=="absent":
        for _ in range(18):
            invoke(state)
        history=json.loads(subprocess.check_output(["/aevr","scan-history"]))
        assert history["historical_only"] and len(history["scans"])==16
        assert all(set(s)=={"outcome","daily","finished"} and s["outcome"]=="unavailable"
                   for s in history["scans"])
        print("V20 bounded redacted scan history")
elif mode=="sample":
    # The operator supplies only the standard harmless 68-byte test string via stdin.
    import hashlib
    sample=sys.stdin.buffer.read(69)
    assert len(sample)==68 and hashlib.sha256(sample).hexdigest()=="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    target.write_bytes(sample)
    measure("detected",1)
    assert target.read_bytes()==sample
    invoke("detected",1,"scan-status")
    print("V04 standard harmless scanner test, original intact")
else:
    cfg.write_text("version=1\n")
    invoke("disabled",0)
    assert not Path("scan.result").exists()
    print("V05 opt-in required")
    cfg.write_text(base+"definition_hours=1\n")
    invoke("definitions_stale")
    print("V06 stale definition policy")
    cfg.write_text(base)
    target.unlink()
    prior=Path("scan.result").read_bytes()
    kit=json.loads(subprocess.check_output(["/aevr","verify-kit"],timeout=30))
    assert kit["verified"] and kit["daily_version"]==28227 and not kit["scanned"]
    assert Path("scan.result").read_bytes()==prior
    target.write_bytes(b"ordinary synthetic text\n")
    print("V21 independent signed kit verification")
    cfg.write_text(base+"scan_timeout=1\n")
    invoke("timed_out")
    print("V07 hard deadline")
    cfg.write_text(base)
    p=subprocess.Popen(["/aevr","scan"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    time.sleep(.3)
    invoke("running",2,"scan-status")
    assert subprocess.run(["/aevr","scan"],capture_output=True).returncode==3
    print("V08 single worker lock")
    p.terminate()
    out,err=p.communicate(timeout=5)
    assert json.loads(out)["state"]=="cancelled" and not err and p.returncode==2
    print("V09 cancellation")
    target.unlink()
    target.symlink_to("aevr.toml")
    invoke("scan_failed")
    print("V10 symlink refusal")
    target.unlink()
    target.write_bytes(bytes(1048577))
    invoke("scan_failed")
    print("V11 oversized selection refused")
    target.write_bytes(b"clean control\n")
    measure("clean",0)
    receipt = invoke("clean",0,"scan-status")
    assert receipt["scope"]=="printable_ascii" and receipt["bytes"]==target.stat().st_size
    assert receipt["daily_version"]==28227 and receipt["receipt_version"]==1
    print("V18 bounded receipt metadata")
    pending=Path("scan.pending")
    pending.write_bytes(b"interrupted")
    invoke("scan_failed",2,"scan-status")
    assert subprocess.run(["/aevr","scan"],capture_output=True).returncode==3
    assert pending.read_bytes()==b"interrupted"
    pending.unlink()
    invoke("clean",0,"scan-status")
    print("V19 interrupted publication blocks reuse until explicit recovery")
    print("V12 clean text after failures")
    target.write_bytes(b"other control\n")
    invoke("file_changed",2,"scan-status")
    print("V13 clean verdict invalidated")
    def archive(payload):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w",compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("control.txt",payload)
        return buf.getvalue()
    target.write_bytes(b'{"status":"ready","count":5}\n')
    measure("clean",0)
    print("V14 clean JSON control")
    target.write_bytes(archive(bytes(5*1024*1024)))
    invoke("unsupported_input")
    print("V15 oversize expansion withheld clean verdict")
    target.write_bytes(archive(b"benign compressed text"))
    invoke("unsupported_input")
    print("V16 ordinary ZIP also outside qualified scope")
    Path("scan.result").unlink()
    Path("scan.result").symlink_to(target)
    assert subprocess.run(["/aevr","scan"],capture_output=True).returncode==3
    assert target.read_bytes().startswith(b"PK")
    print("V17 report symlink cannot overwrite input")
