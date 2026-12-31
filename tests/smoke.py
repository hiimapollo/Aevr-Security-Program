"""M1.1 developer entry point regression, run inside tests/container.sh."""
import json
import pathlib
import subprocess
import time

def run(*args, code=0):
    result = subprocess.run(["/aevr", *args], capture_output=True, timeout=4)
    assert result.returncode == code, result
    return result.stdout

def start():
    proc = subprocess.Popen(["/aevr", "serve"], stderr=subprocess.PIPE)
    for _ in range(200):
        if pathlib.Path("status.sock").is_socket() and proc.poll() is None:
            time.sleep(.03)
            return proc
        time.sleep(.01)
    proc.kill()
    raise RuntimeError(proc.communicate())

def stop(proc):
    proc.terminate()
    assert proc.wait(timeout=4) == 0 and not proc.stderr.read()
    assert not pathlib.Path("status.sock").exists()

if __name__ == "__main__":
    cfg = pathlib.Path("aevr.toml")
    for value in ["v=1", "version=1\nversion=1", "version=2", "version=1"+" "*65536]:
        cfg.write_text(value)
        cfg.chmod(0o600)
        run("check", code=4)
    cfg.write_text("version=1\n")
    run("check")
    p = start()
    assert pathlib.Path("status.sock").stat().st_mode & 0o777 == 0o600
    for _ in range(100):
        h = json.loads(run("status", "--json", code=2))
        assert h["mode"]=="monitor-only" and h["status"]=="degraded"
        assert h["coverage"]["sources"]==0 and h["coverage"]["last_event_unix"] is None
    print(next(x for x in pathlib.Path(f"/proc/{p.pid}/smaps_rollup").read_text().splitlines() if x.startswith("Pss:")))
    stop(p)
    run("status", code=3)
    print("M1.1 smoke OK")
