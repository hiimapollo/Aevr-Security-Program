#![forbid(unsafe_code)]
//! Explicit lab-only gateway. No IP sockets, resolver, remote administration or background service.
mod http;
mod policy;

use policy::{Decision, Policy};
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::geteuid,
};
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::IpAddr,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        net::{UnixListener, UnixStream},
    },
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

const ORIGIN: &str = "origin.sock";
const FRONT: &str = "gateway.sock";
fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

fn now() -> u64 {
    use rustix::time::{ClockId, clock_gettime};
    let t = clock_gettime(ClockId::Boottime);
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    origin: String,
    #[serde(default)]
    enabled: bool,
    trusted_proxy_uid: Option<u32>,
    #[serde(default)]
    allow: Vec<IpAddr>,
    #[serde(default)]
    lab_enforcement: bool,
}

fn private(m: &fs::Metadata, mode: u32) -> bool {
    m.uid() == geteuid().as_raw() && m.mode() & 0o7777 == mode
}
fn config() -> io::Result<Config> {
    use rustix::fs::OFlags;
    let f = File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY).bits() as i32)
        .open("gateway.toml")?;
    let m = f.metadata()?;
    require(m.is_file() && m.nlink() == 1 && private(&m, 0o600))?;
    let mut input = String::new();
    f.take(2049).read_to_string(&mut input)?;
    require(
        input.len() <= 2048
            && !input.contains(['{', '}'])
            && input.matches('[').count() <= 1
            && input.matches(']').count() <= 1,
    )?;
    for line in input.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let (key, _) = line.split_once('=').ok_or(io::ErrorKind::InvalidData)?;
        require(
            key.trim()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_'),
        )?;
    }
    let c: Config = toml::from_str(&input).map_err(|_| io::ErrorKind::InvalidData)?;
    require(c.version == 1 && c.origin == ORIGIN && c.allow.len() <= 16)?;
    require(
        c.trusted_proxy_uid
            .is_none_or(|uid| uid == geteuid().as_raw()),
    )?;
    require(c.allow.is_empty() || c.trusted_proxy_uid.is_some())?;
    for (i, ip) in c.allow.iter().enumerate() {
        require(
            ip.to_canonical() == *ip
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !ip.is_loopback()
                && !matches!(ip,IpAddr::V4(v) if v.is_broadcast())
                && !c.allow[..i].contains(ip),
        )?;
    }
    Ok(c)
}

fn inode(f: &File) -> io::Result<(u64, u64)> {
    let m = f.metadata()?;
    Ok((m.dev(), m.ino()))
}
fn pin(name: &str) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    Ok(open(
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into())
}
fn socket_id(name: &str) -> io::Result<(u64, u64)> {
    let m = fs::symlink_metadata(name)?;
    require(m.file_type().is_socket() && m.nlink() == 1 && private(&m, 0o600))?;
    Ok((m.dev(), m.ino()))
}
fn origin() -> io::Result<(u64, u64)> {
    socket_id(ORIGIN)
}

struct Job {
    s: UnixStream,
    id: String,
    end: Instant,
}
struct Lab {
    cfg: Config,
    origin: (u64, u64),
    policy: Mutex<Policy>,
}

fn deny(reason: &'static str, code: u16) -> Decision {
    Decision {
        reason,
        reject: Some(code),
        generation: 0,
    }
}

impl Lab {
    fn complete(&self, j: Job, route: &str, d: Decision, code: u16, body: &[u8]) {
        let delivered = http::reply(&j.s, code, body, &j.id);
        self.policy
            .lock()
            .unwrap()
            .finish(now(), &j.id, route, &d, code, delivered);
    }
    fn process(&self, j: Job) {
        self.policy.lock().unwrap().started();
        let r = match http::receive(&j.s, self.cfg.trusted_proxy_uid.is_some(), j.end) {
            Ok(r) => r,
            Err(code) => return self.complete(j, "none", deny("invalid", code), code, &[]),
        };
        let d = self
            .policy
            .lock()
            .unwrap()
            .decide(&r, now(), &self.cfg.allow);
        let (code, body) = match d.reject {
            Some(code) => (code, Vec::new()),
            None => http::forward(&r, self.origin).unwrap_or_else(|code| (code, Vec::new())),
        };
        self.complete(j, r.route, d, code, &body);
    }

    fn accept(&self, listener: &UnixListener, tx: mpsc::SyncSender<Job>) -> io::Result<()> {
        let stdin = io::stdin();
        let mut control = Vec::new();
        let mut rng = File::open("/dev/urandom")?;
        loop {
            let mut fds = [
                PollFd::new(&stdin, PollFlags::IN),
                PollFd::new(listener, PollFlags::IN),
            ];
            poll(&mut fds, None)?;
            if !fds[0].revents().is_empty() {
                let mut chunk = [0; 128];
                let n = rustix::io::read(&stdin, &mut chunk)?;
                if n == 0 {
                    return Ok(());
                }
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        let line = std::str::from_utf8(&control).unwrap_or("");
                        if line == "stop" {
                            return Ok(());
                        }
                        let origin_ok = origin().is_ok_and(|v| v == self.origin);
                        let mut out = self.policy.lock().unwrap().control(
                            line,
                            now(),
                            self.cfg.lab_enforcement && origin_ok,
                        );
                        if line == "status" {
                            out["origin_identity_ok"] = origin_ok.into();
                            out["proxy_mode"] = self.cfg.trusted_proxy_uid.is_some().into();
                            out["allow_count"] = self.cfg.allow.len().into();
                        }
                        writeln!(io::stdout(), "{out}")?;
                        control.clear();
                    } else if control.len() < 65 {
                        control.push(b);
                    }
                }
            }
            if fds[1].revents().contains(PollFlags::IN) {
                let (s, _) = listener.accept()?;
                if !rustix::net::sockopt::socket_peercred(&s).is_ok_and(|p| p.uid == geteuid()) {
                    continue;
                }
                let mut bytes = [0; 16];
                rng.read_exact(&mut bytes)?;
                let j = Job {
                    s,
                    id: format!("{:032x}", u128::from_ne_bytes(bytes)),
                    end: Instant::now() + Duration::from_millis(400),
                };
                match tx.try_send(j) {
                    Ok(()) => (),
                    Err(mpsc::TrySendError::Full(j)) => {
                        self.complete(j, "none", deny("congested", 503), 503, &[])
                    }
                    Err(_) => return Err(io::ErrorKind::BrokenPipe.into()),
                }
            }
        }
    }
}

fn serve(cfg: Config) -> io::Result<()> {
    let devices = fs::read_to_string("/proc/net/dev")?;
    require(
        devices
            .lines()
            .skip(2)
            .filter_map(|s| s.split_once(':'))
            .map(|(n, _)| n.trim())
            .eq(["lo"]),
    )?;
    require(fs::metadata("/proc/self/fd/0")?.file_type().is_fifo())?;
    // The private supervisor stream cannot be an HTTP client socket.
    require(fs::metadata("/proc/self/fd/1")?.file_type().is_fifo())?;
    // Keep both inode numbers allocated, including across unlink/rebind.
    let pinned = pin(ORIGIN)?;
    let lab = Lab {
        cfg,
        origin: origin()?,
        policy: Mutex::new(Policy::default()),
    };
    require(inode(&pinned)? == lab.origin)?;
    let listener = UnixListener::bind(FRONT)?;
    fs::set_permissions(FRONT, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let front = pin(FRONT)?;
    let id = socket_id(FRONT)?;
    require(inode(&front)? == id)?;
    rustix::net::listen(&listener, 8)?;
    let (tx, rx) = mpsc::sync_channel(4);
    let rx = Mutex::new(rx);
    let result = std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                loop {
                    let job = rx.lock().unwrap().recv();
                    match job {
                        Ok(j) => lab.process(j),
                        Err(_) => break,
                    }
                }
            });
        }
        lab.accept(&listener, tx)
    });
    require(socket_id(FRONT)? == id)?;
    fs::remove_file(FRONT)?;
    result
}

fn run() -> io::Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let caps = rustix::thread::capabilities(None)?;
    require(
        caps.permitted.is_empty()
            && caps.effective.is_empty()
            && !geteuid().is_root()
            && geteuid() == rustix::process::getuid()
            && rustix::process::getgid() == rustix::process::getegid()
            && private(&fs::metadata(".")?, 0o700),
    )?;
    for (resource, cap) in [
        (Resource::Core, 0),
        (Resource::Nofile, 64),
        (Resource::As, 256 << 20),
    ] {
        let cap = cap.min(rustix::process::getrlimit(resource).current.unwrap_or(cap));
        setrlimit(
            resource,
            Rlimit {
                current: Some(cap),
                maximum: Some(cap),
            },
        )?;
    }
    let c = config()?;
    let args: Vec<_> = std::env::args_os().skip(1).take(2).collect();
    match args.as_slice() {
        [a] if a == "check" => {
            println!("configuration valid");
            Ok(())
        }
        [a] if a == "run-lab" && c.enabled => serve(c),
        [a] if a == "run-lab" => {
            println!("disabled");
            Ok(())
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
fn main() -> std::process::ExitCode {
    if run().is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        eprintln!("gateway refused or unavailable");
        std::process::ExitCode::from(3)
    }
}
