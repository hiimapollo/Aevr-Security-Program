#![forbid(unsafe_code)]
//! Explicit lab-only gateway. No IP sockets, resolver, remote administration or background service.
mod api;
mod http;
mod policy;
mod profile;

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
        fs::{FileTypeExt, MetadataExt},
        net::{UnixListener, UnixStream},
    },
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

const ORIGIN: &str = "origin.sock";
const PRIVATE: &str = "/edge/origin.sock";
const BRIDGE: &str = "/bridge/gateway.sock";
const WORKERS: usize = 4;
const INPUT_BUDGET: Duration = Duration::from_millis(400);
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
    #[serde(default)]
    api_profile: bool,
    #[serde(default)]
    edge_budgets: bool,
    #[serde(skip)]
    adapter_pid: Option<i32>,
    #[serde(skip)]
    contract: Option<api::Contract>,
}

fn private(m: &fs::Metadata, mode: u32) -> bool {
    m.uid() == geteuid().as_raw() && m.mode() & 0o7777 == mode
}
// Pin before opening data so a special file is never opened for I/O.
fn private_bytes(name: &str, limit: usize) -> io::Result<Vec<u8>> {
    use std::os::fd::AsRawFd;
    let file = pin(name)?;
    let m = file.metadata()?;
    require(m.is_file() && m.nlink() == 1 && private(&m, 0o600) && m.len() <= limit as u64)?;
    let mut data = Vec::new();
    File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?
        .take(limit as u64 + 1)
        .read_to_end(&mut data)?;
    let after = fs::symlink_metadata(name)?;
    let key = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.ctime(),
            m.ctime_nsec(),
            m.len(),
            m.mode(),
            m.uid(),
            m.nlink(),
        )
    };
    require(data.len() as u64 == m.len() && key(&m) == key(&after))?;
    Ok(data)
}

fn config() -> io::Result<Config> {
    let input = String::from_utf8(private_bytes("gateway.toml", 2048)?)
        .map_err(|_| io::ErrorKind::InvalidData)?;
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
    let mut c: Config = toml::from_str(&input).map_err(|_| io::ErrorKind::InvalidData)?;
    require(c.version == 1 && c.allow.len() <= 16)?;
    if c.origin == PRIVATE {
        let boot = fs::read_to_string("/proc/cmdline")?;
        // A missing proxy declaration must never silently select same-UID access.
        require(
            boot.split_whitespace().any(|v| v == "AevrBridge=1")
                == (c.trusted_proxy_uid == Some(1000)),
        )?;
        require(
            c.edge_budgets
                && geteuid().as_raw() == 1001
                && boot.split_whitespace().any(|v| v == "AevrEdgeLab=1"),
        )?;
    } else {
        require(c.origin == ORIGIN)?;
    }
    if c.origin == PRIVATE && c.trusted_proxy_uid == Some(1000) {
        require(c.api_profile && c.allow.is_empty())?;
        let m = fs::symlink_metadata("/adapter.pid")?;
        require(
            m.is_file()
                && m.nlink() == 1
                && m.uid() == 0
                && m.mode() & 0o7777 == 0o444
                && m.len() <= 12,
        )?;
        let pid = fs::read_to_string("/adapter.pid")?
            .trim()
            .parse::<i32>()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        require(pid > 1)?;
        c.adapter_pid = Some(pid);
    } else {
        require(
            c.trusted_proxy_uid
                .is_none_or(|uid| uid == geteuid().as_raw()),
        )?;
    }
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
    if c.api_profile {
        c.contract = Some(api::load()?);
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
fn origin(path: &str) -> io::Result<(u64, u64)> {
    if path == ORIGIN {
        return socket_id(ORIGIN);
    }
    require(path == PRIVATE)?;
    let dir = fs::symlink_metadata("/edge")?;
    require(
        dir.is_dir() && dir.uid() == 1002 && dir.gid() == 1004 && dir.mode() & 0o7777 == 0o710,
    )?;
    let m = fs::symlink_metadata(PRIVATE)?;
    require(
        m.file_type().is_socket()
            && m.uid() == 1002
            && m.gid() == 1004
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o660,
    )?;
    Ok((m.dev(), m.ino()))
}

struct Job {
    s: UnixStream,
    id: u128,
    end: Instant,
}
struct Lab {
    cfg: Config,
    origin: (u64, u64),
    address: rustix::net::SocketAddrUnix,
    gateway_uid: u32,
    adapter_lifetime: Option<aevr::Lifetime>,
    policy: Mutex<Policy>,
    ready: [Condvar; WORKERS],
}

fn deny(reason: &'static str, code: u16) -> Decision {
    Decision {
        reason,
        reject: Some(code),
        generation: 0,
    }
}

impl Lab {
    fn matches_disk(&self) -> bool {
        config().is_ok_and(|c| {
            c.enabled == self.cfg.enabled
                && c.origin == self.cfg.origin
                && c.adapter_pid == self.cfg.adapter_pid
                && c.edge_budgets == self.cfg.edge_budgets
                && c.lab_enforcement == self.cfg.lab_enforcement
                && c.allow == self.cfg.allow
                && c.trusted_proxy_uid == self.cfg.trusted_proxy_uid
                && c.contract.as_ref().map(|p| &p.hash)
                    == self.cfg.contract.as_ref().map(|p| &p.hash)
        })
    }

    fn complete(&self, j: Job, route: &'static str, d: Decision, code: u16, body: &[u8]) {
        let written = profile::REPLY.measure(|| {
            http::reply(
                &j.s,
                code,
                body,
                format_args!("{:032x}", j.id),
                self.cfg.edge_budgets,
            )
        });
        // Only the local half-close runs under the lock. Never hold it for
        // socket reads, writes or upstream work. A client observing EOF can
        // issue a control request without racing an unfinished audit update.
        let mut p = self.policy.lock().unwrap();
        let delivered = written && j.s.shutdown(std::net::Shutdown::Write).is_ok();
        profile::AUDIT.measure(|| p.finish(now(), j.id, route, &d, code, delivered));
    }

    fn worker(&self, index: usize) {
        // One bounded wire buffer per worker. Never share a request across workers.
        let mut wire = Vec::with_capacity(4256);
        loop {
            let mut p = self.policy.lock().unwrap();
            let job = loop {
                if let Some(j) = p.claim() {
                    break j;
                }
                if p.stopping {
                    return;
                }
                p.waiting[index] = true;
                p = self.ready[index].wait(p).unwrap();
                p.waiting[index] = false;
            };
            drop(p);
            self.process(job, &mut wire);
            wire.fill(0);
            wire.clear();
        }
    }

    fn process(&self, j: Job, wire: &mut Vec<u8>) {
        profile::HANDOFF.handoff(j.end);
        let r = match http::receive(
            &j.s,
            self.cfg.trusted_proxy_uid.is_some(),
            j.end,
            self.cfg.contract.as_ref(),
            wire,
        ) {
            Ok(r) => r,
            Err(code) => {
                return self.complete(
                    j,
                    "none",
                    deny(
                        if code == 404 {
                            "unknown_route"
                        } else {
                            "invalid"
                        },
                        code,
                    ),
                    code,
                    &[],
                );
            }
        };
        if self.cfg.adapter_pid.is_some()
            && (r.route != "api"
                || !matches!(r.assessment.subject, Some(1..=2))
                || r.client != Some(IpAddr::from([192, 0, 2, 9])))
        {
            return self.complete(j, "none", deny("invalid", 400), 400, &[]);
        }
        let d = profile::POLICY.measure(|| {
            self.policy
                .lock()
                .unwrap()
                .decide(&r, now(), &self.cfg.allow)
        });
        let mut buf = [0; 8193];
        let (code, body) = match d.reject {
            Some(code) => (code, &[][..]),
            None => http::forward(wire, self, &mut buf).unwrap_or_else(|code| (code, &[])),
        };
        self.complete(j, r.route, d, code, body);
    }

    fn accept(&self, listener: &UnixListener) -> io::Result<()> {
        let stdin = io::stdin();
        let mut control = Vec::new();
        let mut rng = io::BufReader::with_capacity(256, File::open("/dev/urandom")?);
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
                        let contract = self.cfg.contract.as_ref();
                        let approval = line
                            .strip_prefix("approve ")
                            .and_then(|v| v.split_once(' '));
                        let rewritten;
                        let line = match (contract, approval) {
                            (Some(p), Some((hash, ttl))) if hash == p.hash => {
                                rewritten = format!("lease api {ttl}");
                                &rewritten
                            }
                            (Some(_), _) if line.starts_with("lease api ") => "",
                            _ => line,
                        };
                        let reporting = matches!(line, "status" | "snapshot");
                        // Recheck every grant, including legacy login and rate-only grants.
                        // Local disk I/O stays outside the admission lock.
                        let current =
                            (!reporting && !line.starts_with("lease ")) || self.matches_disk();
                        let origin_ok = origin(&self.cfg.origin).is_ok_and(|v| v == self.origin);
                        let gate = self.cfg.lab_enforcement && origin_ok && current;
                        let mut out = {
                            let mut policy = self.policy.lock().unwrap();
                            let at = now();
                            let mut result =
                                policy.control(if reporting { "status" } else { line }, at, gate);
                            if line == "snapshot" {
                                result["audit"] = policy.control("audit", at, gate);
                            }
                            result
                        };
                        if let Some(contract) = contract {
                            out["contract_sha256"] = contract.hash.clone().into();
                            out["version"] = 1.into();
                        }
                        if reporting {
                            out["isolated_origin"] = (self.cfg.origin == PRIVATE).into();
                            out["settings_current"] = current.into();
                            #[cfg(feature = "gateway-profile")]
                            {
                                out["profile_ns"] = profile::snapshot();
                            }
                            out["origin_identity_ok"] = origin_ok.into();
                            out["proxy_mode"] = self.cfg.trusted_proxy_uid.is_some().into();
                            out["allow_count"] = self.cfg.allow.len().into();
                        }
                        writeln!(io::stdout(), "{out}")?;
                        control.clear();
                    } else if control.len() < if self.cfg.api_profile { 96 } else { 65 } {
                        control.push(b);
                    }
                }
            }
            if fds[1].revents().contains(PollFlags::IN) {
                let (s, _) = listener.accept()?;
                let end = Instant::now() + INPUT_BUDGET;
                if !rustix::net::sockopt::socket_peercred(&s).is_ok_and(|p| {
                    match self.cfg.adapter_pid {
                        Some(pid) => {
                            p.uid.as_raw() == 1000
                                && p.gid.as_raw() == 1005
                                && p.pid.as_raw_nonzero().get() == pid
                                && self
                                    .adapter_lifetime
                                    .as_ref()
                                    .is_some_and(aevr::Lifetime::live)
                        }
                        None => p.uid.as_raw() == self.gateway_uid,
                    }
                }) {
                    continue;
                }
                let mut bytes = [0; 16];
                rng.read_exact(&mut bytes)?;
                let j = Job {
                    s,
                    id: u128::from_ne_bytes(bytes),
                    end,
                };
                // Prefix of HANDOFF, through peer validation and ID creation.
                #[cfg(feature = "gateway-profile")]
                profile::ADMISSION.handoff(end);
                // Publish the queue entry and reserve a waiter under the same lock.
                // Release before notification so the woken worker can claim immediately.
                let admission = self.policy.lock().unwrap().admit(j);
                match admission {
                    Ok(Some(i)) => self.ready[i].notify_one(),
                    Ok(None) => (),
                    Err(j) => {
                        self.complete(j, "none", deny("congested", 503), 503, &[]);
                    }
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
    let pinned = pin(&cfg.origin)?;
    let bridge = cfg.adapter_pid.is_some();
    let (path, mode) = if bridge {
        let m = fs::symlink_metadata("/bridge")?;
        require(m.is_dir() && m.uid() == 1001 && m.gid() == 1005 && m.mode() & 0o7777 == 0o2710)?;
        (BRIDGE, 0o660)
    } else {
        (FRONT, 0o600)
    };
    let front_id = || {
        if !bridge {
            return socket_id(FRONT);
        }
        let m = fs::symlink_metadata(BRIDGE)?;
        require(
            m.file_type().is_socket() && private(&m, 0o660) && m.gid() == 1005 && m.nlink() == 1,
        )?;
        Ok((m.dev(), m.ino()))
    };
    let lab = Lab {
        address: rustix::net::SocketAddrUnix::new(cfg.origin.as_str())?,
        gateway_uid: geteuid().as_raw(),
        adapter_lifetime: cfg.adapter_pid.map(aevr::Lifetime::pin).transpose()?,
        origin: origin(&cfg.origin)?,
        policy: Mutex::new(Policy::new(cfg.edge_budgets)),
        cfg,
        ready: std::array::from_fn(|_| Condvar::new()),
    };
    require(inode(&pinned)? == lab.origin)?;
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    let front = pin(path)?;
    let id = front_id()?;
    require(inode(&front)? == id)?;
    rustix::net::listen(&listener, 8)?;
    let lab = std::sync::Arc::new(lab);
    let mut workers = Vec::with_capacity(WORKERS);
    let result = (0..WORKERS)
        .try_for_each(|index| {
            let worker = lab.clone();
            let handle = std::thread::Builder::new().spawn(move || worker.worker(index))?;
            workers.push(handle);
            Ok::<_, io::Error>(())
        })
        .and_then(|()| lab.accept(&listener));
    // Drain every started worker even on partial pool startup failure.
    {
        let mut policy = lab.policy.lock().unwrap_or_else(|e| e.into_inner());
        policy.shutdown(now());
    }
    for cv in &lab.ready {
        cv.notify_one();
    }
    let mut failed = false;
    for handle in workers {
        failed |= handle.join().is_err();
    }
    require(!failed)?;
    require(front_id()? == id)?;
    fs::remove_file(path)?;
    result
}

fn run() -> io::Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    require(
        aevr::unprivileged()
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
        [a] if a == "lint" || a == "replay" => c
            .contract
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?
            .tool(a == "replay"),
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
