#![forbid(unsafe_code)]

mod inspection;
mod intake;
mod integrity;
mod ipc;
mod journal;
mod rules;
mod scanner;
mod store;
use rustix::process::{geteuid, getuid};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    os::unix::net::UnixListener,
    process::ExitCode,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const SOCKET: &str = "status.sock";
fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

fn private(m: &fs::Metadata, mode: u32) -> bool {
    m.uid() == geteuid().as_raw() && m.mode() & 0o7777 == mode
}

fn open_input(name: &str) -> io::Result<File> {
    use rustix::fs::OFlags;
    use std::os::fd::AsRawFd;
    let pin = rustix::fs::open(
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    let pin = File::from(pin);
    let before = pin.metadata()?;
    require(before.is_file() && before.nlink() == 1 && private(&before, 0o600))?;
    let f = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
    let m = f.metadata()?;
    require(
        m.dev() == before.dev() && m.ino() == before.ino() && m.nlink() == 1 && private(&m, 0o600),
    )?;
    Ok(f)
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    source: Option<Source>,
    producer_uid: Option<u32>,
    proxy: Option<std::net::IpAddr>,
    #[serde(default)]
    direct: bool,
    #[serde(default)]
    integrity: bool,
    auth_threshold: Option<u32>,
    retention_hours: Option<u64>,
    #[serde(default)]
    scanner: bool,
    scan_timeout: Option<u64>,
    definition_hours: Option<u64>,
}

#[derive(Deserialize, PartialEq)]
enum Source {
    #[serde(rename = "fixture")]
    Fixture,
    #[serde(rename = "normalized")]
    Normalized,
    #[serde(rename = "journal")]
    Journal,
}

impl Config {
    fn av_age(&self) -> u64 {
        self.definition_hours.unwrap_or(72)
    }
    fn threshold(&self) -> u32 {
        self.auth_threshold.unwrap_or(5)
    }
    fn normalized(&self) -> bool {
        matches!(self.source, Some(Source::Normalized))
    }
    fn journal(&self) -> bool {
        matches!(self.source, Some(Source::Journal))
    }
    fn retention(&self) -> u64 {
        self.retention_hours.unwrap_or(24) * 3600
    }
}
fn config() -> io::Result<Config> {
    let mut bytes = Vec::new();
    let file = open_input("aevr.toml")?;
    let stamp = |m: fs::Metadata| {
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
    let before = stamp(file.metadata()?);
    let mut reader = file.take(65537);
    reader.read_to_end(&mut bytes)?;
    require(
        bytes.len() as u64 == before.4
            && stamp(reader.get_ref().metadata()?) == before
            && stamp(open_input("aevr.toml")?.metadata()?) == before,
    )?;
    require(bytes.len() <= 65536 && !bytes.iter().any(|c| b"[]{}".contains(c)))?;
    let input = std::str::from_utf8(&bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    // Keep keys flat before TOML parsing, even when IPv4 literals are allowed.
    for line in input.lines() {
        let key = line.split_once('=').map_or(line, |(key, _)| key);
        require(!key.contains('.'))?;
    }
    let cfg: Config = toml::from_str(input).map_err(|_| io::ErrorKind::InvalidData)?;
    require(cfg.version == 1)?;
    require(!cfg.journal() || cfg.producer_uid.is_some())?;
    if let Some(uid) = cfg.producer_uid {
        require(cfg.source.is_some() && uid > 0 && uid != geteuid().as_raw() && uid != u32::MAX)?;
    }
    require(
        (1..=24).contains(&cfg.retention_hours.unwrap_or(24))
            && (3..=20).contains(&cfg.threshold()),
    )?;
    require(
        cfg.normalized()
            || !(cfg.direct
                || cfg.proxy.is_some()
                || (!cfg.journal() && cfg.auth_threshold.is_some())),
    )?;
    if let Some(ip) = cfg.proxy {
        require(
            !cfg.direct
                && ip == ip.to_canonical()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !matches!(ip,std::net::IpAddr::V4(v) if v.is_broadcast()),
        )?;
    }
    require(
        (1..=168).contains(&cfg.av_age()) && (1..=90).contains(&cfg.scan_timeout.unwrap_or(75)),
    )?;
    require(cfg.scanner || (cfg.definition_hours.is_none() && cfg.scan_timeout.is_none()))?;
    Ok(cfg)
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
struct Health {
    sources: u8,
    scanner_enabled: bool,
    definition_hours: u64,
    normalized: bool,
    handoff: bool,
    unacknowledged: u64,
    dropped_keys: u64,
    client_drops: u64,
    repeated_cursors: u64,
    route_capacity: usize,
    journal: bool,
    attribution: bool,
    last_input_ms: Option<u64>,
    input_idle: bool,
    integrity: integrity::State,
    rules_active: bool,
    restart_required: bool,
    uptime_ms: u64,
    snapshot_age_ms: u64,
    last_poll_ms: Option<u64>,
    stale: bool,
    interruptions: u64,
    clock_jump: bool,
    low_space: bool,
    source_oversize: bool,
    readable: bool,
    storage_ok: bool,
    accepted: u64,
    invalid: u64,
    gaps: u64,
    retained: u64,
    limited: bool,
    pending_bytes: Option<u64>,
    last_event_unix: Option<u64>,
}
impl Health {
    fn healthy(&self) -> bool {
        (self.sources == 1 || self.scanner_enabled || self.integrity != integrity::State::Off)
            && !self.restart_required
            && self.dropped_keys == 0
            && self.integrity.covered()
            && !self.stale
            && !self.clock_jump
            && !self.low_space
            && (self.sources == 0 || (self.readable && self.last_poll_ms.is_some()))
            && self.storage_ok
            && !self.limited
            && self.gaps == 0
            && self.invalid == 0
    }
}

fn serve(dir: File, cfg: Config) -> io::Result<()> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    for (resource, limit) in [
        (Resource::As, 256 * 1024 * 1024),
        (Resource::Nofile, 64),
        (Resource::Core, 0),
    ] {
        let old = getrlimit(resource);
        let ceiling = Some(limit.min(old.current.unwrap_or(limit)));
        setrlimit(
            resource,
            Rlimit {
                current: ceiling,
                maximum: ceiling,
            },
        )?;
    }
    dir.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(sig, stop.clone())?;
    }
    match fs::symlink_metadata(SOCKET) {
        Ok(m) => {
            require(m.file_type().is_socket() && m.uid() == geteuid().as_raw() && m.nlink() == 1)?;
            fs::remove_file(SOCKET)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut health = Health {
        scanner_enabled: cfg.scanner,
        definition_hours: cfg.av_age(),
        sources: u8::from(cfg.source.is_some()),
        normalized: cfg.normalized(),
        journal: cfg.journal(),
        route_capacity: rules::ROUTE_CAPACITY,
        attribution: cfg.direct || cfg.proxy.is_some(),
        handoff: cfg.producer_uid.is_some(),
        ..Health::default()
    };
    let mut store = store::Store::open(&mut health).map_err(|_| io::ErrorKind::InvalidData)?;
    store.startup(&cfg)?;
    let listener = UnixListener::bind(SOCKET)?;
    rustix::net::listen(&listener, 16)?;
    fs::set_permissions(
        SOCKET,
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )?;
    let socket_inode = fs::symlink_metadata(SOCKET)?.ino();
    listener.set_nonblocking(true)?;
    let started = Instant::now();
    let shared = Mutex::new(health.clone());
    let work = fs::canonicalize(".")?;
    let mut recheck = Instant::now();
    let mut previous = std::time::SystemTime::now();
    let mut last = Instant::now();
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((s, _)) => {
                            let _ = ipc::respond(s, &shared, started);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => thread::sleep(Duration::from_millis(15)),
                    }
                }
            });
        }
        while !stop.load(Ordering::Relaxed) {
            let accessible = health.readable;
            let accepted = health.accepted;
            let wall = std::time::SystemTime::now();
            health.clock_jump |= wall.duration_since(previous).map_or(true, |d| {
                d.abs_diff(last.elapsed()) > Duration::from_secs(5)
            });
            previous = wall;
            last = Instant::now();
            if Instant::now() >= recheck {
                health.restart_required |= !config().is_ok_and(|v| v == cfg);
                recheck = Instant::now() + Duration::from_secs(1);
            }
            let stable = fs::canonicalize(".").is_ok_and(|d| d == work)
                && dir.metadata().is_ok_and(|m| private(&m, 0o700))
                && fs::symlink_metadata(SOCKET)
                    .is_ok_and(|m| m.ino() == socket_inode && private(&m, 0o600));
            // Do not advance cursors or prune by a suspect wall clock.
            if health.clock_jump || health.restart_required {
                health.restart_required = true;
                health.pending_bytes = None;
                if cfg.integrity {
                    health.integrity = integrity::State::Unavailable;
                }
                health.rules_active = false;
                health.readable = false;
            } else {
                health.storage_ok = stable && store.tick(&mut health, &cfg).is_ok();
            }
            if !health.storage_ok {
                if cfg.integrity {
                    health.integrity = integrity::State::Unavailable;
                }
                health.pending_bytes = None;
                health.readable = false;
                health.rules_active = false;
            }
            if accessible && !health.readable {
                health.interruptions = health.interruptions.saturating_add(1);
            }
            health.uptime_ms = started.elapsed().as_millis() as u64;
            if health.accepted > accepted {
                health.last_input_ms = Some(health.uptime_ms);
            }
            health.input_idle = health.sources != 0
                && health
                    .uptime_ms
                    .saturating_sub(health.last_input_ms.unwrap_or(0))
                    > 60_000;
            if health.readable {
                health.last_poll_ms = Some(health.uptime_ms);
            }
            *shared.lock().unwrap() = health.clone();
            let delay = if !health.storage_ok {
                1000
            } else if health.limited {
                25
            } else {
                200
            };
            for _ in 0..delay / 25 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    });
    let current = fs::symlink_metadata(SOCKET)?;
    require(current.file_type().is_socket() && current.ino() == socket_inode)?;
    fs::remove_file(SOCKET)
}

fn run() -> Result<u8, (u8, &'static str)> {
    let invalid = (4, "invalid_configuration");
    let unavailable = (3, "unavailable");
    let dir = File::open(".").map_err(|_| invalid)?;
    if !aevr::unprivileged()
        || rustix::process::getgid() != rustix::process::getegid()
        || geteuid().is_root()
        || geteuid() != getuid()
        || !private(&dir.metadata().map_err(|_| invalid)?, 0o700)
    {
        return Err(invalid);
    }
    let args: Vec<_> = std::env::args_os().skip(1).take(3).collect();
    match args.as_slice() {
        [a] if a == "capabilities" => {
            inspection::capabilities();
            Ok(0)
        }
        [a, ..] if a == "inspect" => {
            let expected = match args.as_slice() {
                [_] => None,
                [_, v] => Some(
                    v.to_str()
                        .filter(|s| {
                            s.len() == 64
                                && s.bytes()
                                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                        })
                        .ok_or(invalid)?,
                ),
                _ => return Err(invalid),
            };
            dir.try_lock().map_err(|_| unavailable)?;
            inspection::inspect(expected).map_err(|_| unavailable)
        }
        [a] if a == "check" => {
            config().map_err(|_| invalid)?;
            println!("configuration valid");
            Ok(0)
        }
        [a] if a == "serve" => {
            serve(dir, config().map_err(|_| invalid)?).map_err(|_| unavailable)?;
            Ok(0)
        }
        [a] if a == "scan" || a == "scan-status" => {
            scanner::run(&config().map_err(|_| invalid)?, a == "scan").map_err(|_| unavailable)
        }
        [a] if a == "broker-lab" || a == "submit-lab" => {
            let cfg = config().map_err(|_| invalid)?;
            scanner::guest::run(&cfg, a == "broker-lab").map_err(|_| unavailable)
        }
        [a] if a == "scan-history" => {
            scanner::history(&config().map_err(|_| invalid)?).map_err(|_| unavailable)
        }
        [a] if a == "verify-kit" => {
            scanner::verify(&config().map_err(|_| invalid)?).map_err(|_| unavailable)
        }
        [a] if a == "rules" => {
            let cfg = config().map_err(|_| invalid)?;
            println!(
                "{}",
                serde_json::json!({
                    "catalog":"2.1.0","rules":rules::RULES,
                    "journal":cfg.journal(),"scanner":cfg.scanner,
                    "journal_profile":"ssh.service password only",
                    "journal_exclusions":["invalid user","publickey","localized messages"],
                    "auth_threshold":cfg.threshold(),
                    "normalized":cfg.normalized(),
                    "integrity":cfg.integrity,
                    "retention_seconds":cfg.retention(),
                    "enforcement":"off"
                })
            );
            Ok(0)
        }
        [a] if a == "baseline" => {
            let cfg = config().map_err(|_| invalid)?;
            if !cfg.integrity {
                return Err(invalid);
            }
            dir.try_lock().map_err(|_| unavailable)?;
            integrity::baseline().map_err(|_| unavailable)?;
            println!("baseline created");
            Ok(0)
        }
        [a] if a == "alerts" || a == "audit" => {
            store::report(a == "audit").map_err(|_| unavailable)?;
            Ok(0)
        }
        [a, id] if a == "ack" => {
            let n = id
                .to_str()
                .and_then(|x| x.parse::<u64>().ok())
                .filter(|x| {
                    *x > 0 && *x <= i64::MAX as u64 && id.to_str() == Some(x.to_string().as_str())
                })
                .ok_or(invalid)?;
            dir.try_lock().map_err(|_| unavailable)?;
            store::ack(n, config().map_err(|_| invalid)?.retention()).map_err(|_| unavailable)?;
            println!("acknowledged");
            Ok(0)
        }
        [a] if a == "status" => ipc::status(false).map_err(|_| unavailable),
        [a, b] if a == "status" && b == "--json" => ipc::status(true).map_err(|_| unavailable),
        _ => Err((
            4,
            "usage: aevr capabilities | inspect [receipt] | check | scan | scan-status | serve | status [--json] | rules | baseline | alerts | audit | ack ID",
        )),
    }
}
fn main() -> ExitCode {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    match run() {
        Ok(c) => c.into(),
        Err((c, s)) => {
            eprintln!("{}", serde_json::json!({"error":s,"exit":c}));
            c.into()
        }
    }
}
