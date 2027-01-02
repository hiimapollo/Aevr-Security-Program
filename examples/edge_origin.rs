#![forbid(unsafe_code)]
//! One-shot gated origin fixture. Only the disposable UML init can select a PID.
use rustix::{
    net::sockopt::socket_peercred,
    process::{getegid, geteuid},
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    time::{Duration, Instant},
};

fn main() -> io::Result<()> {
    if !aevr::unprivileged()
        || geteuid().as_raw() != 1002
        || getegid().as_raw() != 1004
        || !fs::read_to_string("/proc/cmdline")?
            .split_whitespace()
            .any(|x| x == "AevrEdgeLab=1")
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let pid = fs::read_to_string("/gateway.pid")?
        .trim()
        .parse::<i32>()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let lifetime = aevr::Lifetime::pin(pid)?;
    let path = "/edge/origin.sock";
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    let integrated = fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|x| x == "AevrBridge=1");
    let expected: &[u8] = if integrated {
        b"POST /api HTTP/1.1\r\nHost: origin.test\r\nContent-Type: application/json\r\nContent-Length: 37\r\nConnection: close\r\n\r\n{\"item\":1,\"units\":1,\"priority\":false}"
    } else {
        b"GET /login HTTP/1.1\r\nHost: origin.test\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    };
    for _ in 0..if integrated { 128 } else { 12 } {
        let (mut s, _) = listener.accept()?;
        let cred = socket_peercred(&s)?;
        if cred.uid.as_raw() != 1001
            || cred.gid.as_raw() != 1004
            || cred.pid.as_raw_nonzero().get() != pid
            || !lifetime.live()
        {
            println!("DENIED");
            continue;
        }
        let end = Instant::now() + Duration::from_millis(250);
        let mut buf = [0; 512];
        let mut n = 0;
        while n < buf.len() {
            s.set_read_timeout(Some(end.saturating_duration_since(Instant::now())))?;
            let k = s.read(&mut buf[n..])?;
            if k == 0 {
                break;
            }
            n += k;
        }
        if &buf[..n] != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        s.set_write_timeout(Some(Duration::from_millis(100)))?;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
        println!("ADMITTED");
    }
    Ok(())
}
