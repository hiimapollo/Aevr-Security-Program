#![forbid(unsafe_code)]

mod intake;
mod ipc;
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
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let f = File::options()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(name)?;
    let m = f.metadata()?;
    require(m.is_file() && m.nlink() == 1 && private(&m, 0o600))?;
    Ok(f)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    source: Option<Source>,
    producer_uid: Option<u32>,
}

#[derive(Deserialize)]
enum Source {
    #[serde(rename = "fixture")]
    Fixture,
}

fn config() -> io::Result<Config> {
    let mut bytes = Vec::new();
    open_input("aevr.toml")?
        .take(65537)
        .read_to_end(&mut bytes)?;
    require(bytes.len() <= 65536 && !bytes.iter().any(|c| b"[]{}.".contains(c)))?;
    let input = std::str::from_utf8(&bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    let cfg: Config = toml::from_str(input).map_err(|_| io::ErrorKind::InvalidData)?;
    require(cfg.version == 1)?;
    if let Some(uid) = cfg.producer_uid {
        require(cfg.source.is_some() && uid > 0 && uid != geteuid().as_raw() && uid != u32::MAX)?;
    }
    Ok(cfg)
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
struct Health {
    sources: u8,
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
        self.sources == 1
            && !self.stale
            && !self.clock_jump
            && !self.low_space
            && self.readable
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
        sources: u8::from(cfg.source.is_some()),
        ..Health::default()
    };
    let mut store = store::Store::open(&mut health).map_err(|_| io::ErrorKind::InvalidData)?;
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
            let wall = std::time::SystemTime::now();
            health.clock_jump |= wall.duration_since(previous).map_or(true, |d| {
                d.abs_diff(last.elapsed()) > Duration::from_secs(5)
            });
            previous = wall;
            last = Instant::now();
            let stable = fs::canonicalize(".").is_ok_and(|d| d == work)
                && dir.metadata().is_ok_and(|m| private(&m, 0o700))
                && fs::symlink_metadata(SOCKET)
                    .is_ok_and(|m| m.ino() == socket_inode && private(&m, 0o600));
            health.storage_ok = stable && store.tick(&mut health, &cfg).is_ok();
            if !health.storage_ok {
                health.pending_bytes = None;
                health.readable = false;
            }
            if accessible && !health.readable {
                health.interruptions = health.interruptions.saturating_add(1);
            }
            health.uptime_ms = started.elapsed().as_millis() as u64;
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
    let caps = rustix::thread::capabilities(None).map_err(|_| invalid)?;
    if !caps.permitted.is_empty()
        || !caps.effective.is_empty()
        || rustix::process::getgid() != rustix::process::getegid()
        || geteuid().is_root()
        || geteuid() != getuid()
        || !private(&dir.metadata().map_err(|_| invalid)?, 0o700)
    {
        return Err(invalid);
    }
    let args: Vec<_> = std::env::args_os().skip(1).take(3).collect();
    match args.as_slice() {
        [a] if a == "check" => {
            config().map_err(|_| invalid)?;
            println!("configuration valid");
            Ok(0)
        }
        [a] if a == "serve" => {
            serve(dir, config().map_err(|_| invalid)?).map_err(|_| unavailable)?;
            Ok(0)
        }
        [a] if a == "status" => ipc::status(false).map_err(|_| unavailable),
        [a, b] if a == "status" && b == "--json" => ipc::status(true).map_err(|_| unavailable),
        _ => Err((4, "usage: aevr check | serve | status [--json]")),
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
