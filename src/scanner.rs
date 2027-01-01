//! Explicit, one-file scans. No antivirus process or periodic AV I/O in serve.
use super::*;
pub(super) mod guest;
use rustix::fs::{MemfdFlags, OFlags, StatVfsMountFlags, memfd_create, statvfs};
use sha2::{Digest, Sha256};
use std::{
    io::{Seek, Write},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const KIT: &str = "/opt/aevr-av";
const LOCK: &str = "scan.lock";
const RESULT: &str = "scan.result";
const MAGIC: &[u8] = b"AEVR-SCAN-1\n";
const PINS: [(&str, &str); 6] = [
    (
        "clamscan",
        "0a28de842af8288fd89b6f14d6dfe16c08979029e7d68ac6126fe7408652df52",
    ),
    (
        "libclamav.so.12",
        "3cf7a1d2dda0d7eddeda6a71d150793603247076aa85c385dc8aaa2518920a73",
    ),
    (
        "libmspack.so.0",
        "0d5358b17343d9a7ff86d5050aab17e9d549943b83f2564f18ac7ad3e1388459",
    ),
    (
        "libpcre2-8.so.0",
        "d145837c882e8798b93654676773807f51274020c757108f5b5325f451f2c6f0",
    ),
    (
        "libxml2.so.16",
        "ca6d486506dc1cf19088d54aff6e3ab9ee0bac402b89aebf886ae6b9446c0795",
    ),
    (
        "sigtool",
        "efd7a5981a1b365271289428a4a16224902ec0f6f8282c9f734188e8356e21d7",
    ),
];
#[derive(Default, Debug, Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum State {
    #[default]
    Disabled,
    Unavailable,
    NotScanned,
    DefinitionsMissing,
    DefinitionsInvalid,
    DefinitionsStale,
    Running,
    ScanFailed,
    Cancelled,
    TimedOut,
    MemoryExhausted,
    Clean,
    Detected,
    FileChanged,
    UnsupportedInput,
    Expired,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    finished: Option<u64>,
    outcome: State,
    daily: Option<u32>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Report {
    state: State,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    previous: Vec<Observation>,
    engine_verified: bool,
    daily_version: Option<u32>,
    definitions_unix: Option<u64>,
    finished_unix: Option<u64>,
    target: Option<[u64; 6]>,
    database: Option<[[u64; 6]; 2]>,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn stamp(f: &File) -> io::Result<[u64; 6]> {
    let m = f.metadata()?;
    Ok([
        m.dev(),
        m.ino(),
        m.len(),
        m.ctime() as u64,
        m.ctime_nsec() as u64,
        m.mode() as u64,
    ])
}
fn same_file(target: Option<[u64; 6]>) -> bool {
    target.is_some() && open_input("scan.bin").and_then(|f| stamp(&f)).ok() == target
}
impl Report {
    pub fn json(&self) -> serde_json::Value {
        use State::*;
        let advice = match self.state {
            Detected => {
                "A ClamAV signature matched. Avoid opening the file and request independent review."
            }
            Clean => "No match in this snapshot. This does not prove safety.",
            DefinitionsStale | DefinitionsInvalid | DefinitionsMissing => {
                "Refresh and verify the offline CVD set before retrying."
            }
            UnsupportedInput => {
                "Only printable ASCII text, tabs and line endings are qualified. Archive and binary coverage is unavailable."
            }
            Disabled => "No file scanning requested.",
            Running => "Scan in progress.",
            MemoryExhausted => {
                "Worker cgroup recorded an OOM kill. Leave scanning off until sufficient memory is available."
            }
            Unavailable => "Check the approved scanner kit and sandbox availability.",
            _ => "No current verdict. Review the input, limits and worker status, then rescan.",
        };
        serde_json::json!({
            "state":self.state,"receipt_version":1,"scope":"printable_ascii","bytes":self.target.map(|m|m[2]),
            "engine":self.engine_verified.then_some("ClamAV 1.4.7"),
            "definitions_unix":self.definitions_unix,
            "daily_version":self.daily_version,
            "finished_unix":self.finished_unix,
            "incident":(self.state==Detected).then(||serde_json::json!({
              "rule":"clamav.match.v1","severity":"high","scope":"scan.bin"
            })),
            "next":advice
        })
    }
    pub fn covered(&self) -> bool {
        matches!(self.state, State::Clean | State::Disabled)
    }
    fn observation(&self) -> Observation {
        Observation {
            finished: self.finished_unix,
            outcome: if matches!(self.state, State::Running | State::Disabled) {
                State::ScanFailed
            } else {
                self.state
            },
            daily: self.daily_version,
        }
    }
    fn code(&self) -> u8 {
        match self.state {
            State::Clean | State::Disabled => 0,
            State::Detected => 1,
            _ => 2,
        }
    }
    fn refresh(&mut self, hours: u64) {
        if !matches!(self.state, State::Clean | State::Detected) {
            return;
        }
        if !self.engine_verified
            || self.daily_version != Some(28227)
            || self.database.is_none()
            || self.definitions_unix != Some(1798698501)
            || self.definitions_unix > self.finished_unix
        {
            self.state = State::ScanFailed
        } else if databases().ok() != self.database {
            self.state = State::DefinitionsInvalid
        } else if !same_file(self.target) {
            self.state = State::FileChanged
        } else if self
            .finished_unix
            .and_then(|t| now().checked_sub(t))
            .is_none_or(|age| age >= 86400)
        {
            self.state = State::Expired
        } else if !fresh(self.definitions_unix, hours) {
            self.state = State::DefinitionsStale
        }
    }
}
fn fresh(timestamp: Option<u64>, hours: u64) -> bool {
    timestamp
        .and_then(|t| now().checked_sub(t))
        .is_some_and(|age| hours.checked_mul(3600).is_some_and(|limit| age < limit))
}
fn load(f: &File) -> io::Result<Report> {
    let mut bytes = Vec::new();
    f.take(4097).read_to_end(&mut bytes)?;
    require(bytes.len() <= 4096 && bytes.starts_with(MAGIC))?;
    let r: Report = serde_json::from_slice(&bytes[MAGIC.len()..])?;
    require(
        r.previous.len() <= 15
            && r.previous
                .iter()
                .all(|item| !matches!(item.outcome, State::Running | State::Disabled)),
    )?;
    Ok(r)
}
// Serialize on a stable inode, never on the replaceable receipt itself.
fn save(r: &Report) -> io::Result<()> {
    let mut stage = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open("scan.pending")?;
    let raw = serde_json::to_vec(r)?;
    require(raw.len() + MAGIC.len() <= 4096)?;
    stage.write_all(MAGIC)?;
    stage.write_all(&raw)?;
    stage.sync_all()?;
    fs::rename("scan.pending", RESULT)?;
    File::open(".")?.sync_all()
}
fn existing(name: &str) -> io::Result<Option<File>> {
    match open_input(name) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
pub(super) fn status(enabled: bool, hours: u64) -> Report {
    if !enabled {
        return Report::default();
    }
    let fallback = |state| Report {
        state,
        ..Report::default()
    };
    let Ok(lock) = existing(LOCK) else {
        return fallback(State::ScanFailed);
    };
    if let Some(l) = &lock
        && l.try_lock_shared().is_err()
    {
        return fallback(State::Running);
    }
    if !matches!(existing("scan.pending"), Ok(None)) {
        return fallback(State::ScanFailed);
    }
    let file = match open_input(RESULT) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return fallback(if fs::metadata(KIT).is_ok() {
                State::NotScanned
            } else {
                State::Unavailable
            });
        }
        Err(_) => return fallback(State::ScanFailed),
    };
    if lock.is_none() {
        return fallback(State::ScanFailed);
    }
    let Ok(mut r) = load(&file) else {
        return fallback(State::ScanFailed);
    };
    if r.state == State::Running || r.state == State::Disabled {
        r.state = State::ScanFailed;
    }
    r.refresh(hours);
    r
}

fn asset(name: &str, max: u64) -> io::Result<File> {
    let path = format!("{KIT}/{name}");
    let f = File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(&path)?;
    let m = f.metadata()?;
    require(
        m.is_file()
            && (1..=max).contains(&m.len())
            && statvfs(&path)?.f_flag.contains(StatVfsMountFlags::RDONLY),
    )?;
    Ok(f)
}
fn databases() -> io::Result<[[u64; 6]; 2]> {
    Ok([
        stamp(&asset("main.cvd", 256 << 20)?)?,
        stamp(&asset("daily.cvd", 128 << 20)?)?,
    ])
}
const APPROVED: [(&str, &str); 2] = [
    (
        "main.cvd",
        "0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365",
    ),
    (
        "daily.cvd",
        "26c87812416795d73f26f2c2b1ad4eaf4aba8c393de31ac489c30f254e43d6a6",
    ),
];
fn pinned(files: &[(&str, &str)], max: u64, stop: &AtomicBool) -> io::Result<()> {
    for &(name, digest) in files {
        let mut hash = Sha256::new();
        let mut file = asset(name, max)?;
        let mut buf = [0; 65536];
        loop {
            require(!stop.load(Ordering::Relaxed))?;
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        require(
            hash.finalize()
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>()
                == digest,
        )?;
    }
    Ok(())
}

struct Job {
    guest: Option<guest::Permit>,
    stop: Arc<AtomicBool>,
    until: Instant,
}
impl Job {
    // The kit is a trusted, immutable mount. Bind individual files, not its parent.
    fn worker(&self, argv: &[&str], input: Stdio) -> Result<(i32, String), State> {
        let mut cmd = if let Some(permit) = &self.guest {
            permit.command(argv)?
        } else {
            let mut cmd = Command::new("/usr/bin/bwrap");
            cmd.env_clear().args([
                "--unshare-all",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--cap-drop",
                "ALL",
                "--ro-bind",
                "/usr/lib",
                "/usr/lib",
                "--symlink",
                "usr/lib",
                "/lib",
                "--ro-bind",
                "/usr/lib64",
                "/usr/lib64",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--ro-bind",
                "/usr/bin/prlimit",
                "/limit",
                "--dev",
                "/dev",
                "--size",
                "67108864",
                "--tmpfs",
                "/tmp",
                "--chdir",
                "/tmp",
                "--setenv",
                "LD_LIBRARY_PATH",
                "/av",
                "--setenv",
                "LC_ALL",
                "C",
            ]);
            for name in PINS
                .map(|(name, _)| name)
                .into_iter()
                .chain(["main.cvd", "daily.cvd"])
            {
                cmd.args([
                    "--ro-bind",
                    &format!("{KIT}/{name}"),
                    &format!("/av/{name}"),
                ]);
            }
            cmd.args([
                "/limit",
                "--as=2147483648",
                "--cpu=45",
                "--nofile=64",
                "--core=0",
                "--fsize=67108864",
                "--",
            ]);
            cmd.args(argv);
            cmd
        };
        let mut child = cmd
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| State::Unavailable)?;
        loop {
            let reason = if self.stop.load(Ordering::Relaxed) {
                State::Cancelled
            } else if Instant::now() >= self.until {
                State::TimedOut
            } else {
                match child.try_wait() {
                    Ok(None) => {
                        thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                    Ok(Some(exit)) => {
                        let mut msg = String::new();
                        child
                            .stdout
                            .take()
                            .ok_or(State::ScanFailed)?
                            .take(4097)
                            .read_to_string(&mut msg)
                            .map_err(|_| State::ScanFailed)?;
                        if msg.len() > 4096 {
                            return Err(State::ScanFailed);
                        }
                        return Ok((exit.code().ok_or(State::ScanFailed)?, msg));
                    }
                    Err(_) => State::ScanFailed,
                }
            };
            if self.guest.is_some() {
                guest::terminate_group(child.id());
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(reason);
        }
    }
    fn verify(&self, cfg: &Config, report: &mut Report) -> Result<(), State> {
        use State::*;
        pinned(&PINS, 32 << 20, &self.stop).map_err(|_| {
            if self.stop.load(Ordering::Relaxed) {
                Cancelled
            } else {
                Unavailable
            }
        })?;
        report.engine_verified = true;
        let mut daily = asset("daily.cvd", 128 << 20).map_err(|_| DefinitionsMissing)?;
        report.database = Some(databases().map_err(|_| DefinitionsMissing)?);
        pinned(&APPROVED, 256 << 20, &self.stop).map_err(|_| {
            if self.stop.load(Ordering::Relaxed) {
                Cancelled
            } else {
                DefinitionsInvalid
            }
        })?;
        for path in ["/av/main.cvd", "/av/daily.cvd"] {
            let (code, output) = self.worker(&["/av/sigtool", "--info", path], Stdio::null())?;
            if code != 0 || !output.lines().any(|line| line == "Verification OK.") {
                return Err(DefinitionsInvalid);
            }
        }
        let mut header = [0; 512];
        daily
            .read_exact(&mut header)
            .map_err(|_| DefinitionsInvalid)?;
        let mut fields = std::str::from_utf8(&header)
            .map_err(|_| DefinitionsInvalid)?
            .split(':');
        report.daily_version = fields.nth(2).and_then(|s| s.parse().ok());
        report.definitions_unix = fields.nth(5).and_then(|s| s.trim().parse().ok());
        if report.daily_version.is_none() || report.definitions_unix.is_none() {
            return Err(DefinitionsInvalid);
        }
        if !fresh(report.definitions_unix, cfg.av_age()) {
            return Err(DefinitionsStale);
        }
        Ok(())
    }
    fn execute(
        &self,
        cfg: &Config,
        report: &mut Report,
        submitted: Option<File>,
    ) -> Result<State, State> {
        use State::*;
        self.verify(cfg, report)?;
        let snapshot = match submitted {
            None => sample(report).map_err(|_| ScanFailed)?,
            Some(file) => file,
        };
        if !plain(&snapshot).map_err(|_| ScanFailed)? {
            return Err(UnsupportedInput);
        }
        let (code, text) = self.worker(
            &[
                "/av/clamscan",
                "--database=/av/main.cvd",
                "--database=/av/daily.cvd",
                "--official-db-only=yes",
                "--bytecode=no",
                "--scan-archive=no",
                "--no-summary",
                "--max-files=32",
                "--max-recursion=3",
                "--max-filesize=4M",
                "--max-scansize=16M",
                "--max-scantime=120000",
                "--alert-exceeds-max=yes",
                "--alert-encrypted=yes",
                "-",
            ],
            snapshot.into(),
        )?;
        if self.guest.is_none() && !same_file(report.target) {
            return Err(FileChanged);
        }
        match code {
            0 if text.trim() == "stdin: OK" => Ok(Clean),
            1 if text.lines().count() == 1
                && text.starts_with("stdin: ")
                && text.trim_end().ends_with(" FOUND")
                && !text.contains("Heuristics.Limits.Exceeded")
                && !text.contains("Heuristics.Encrypted") =>
            {
                Ok(Detected)
            }
            _ => Err(ScanFailed),
        }
    }
}

// A bounded, fail-closed scope check, independent of scanner results.
// No archive coverage: some decoders silently skip oversized members.
fn plain(snapshot: &File) -> io::Result<bool> {
    use std::os::unix::fs::FileExt;
    let mut chunk = [0; 8192];
    let mut offset = 0;
    loop {
        let n = snapshot.read_at(&mut chunk, offset)?;
        if n == 0 {
            return Ok(true);
        }
        if !chunk[..n]
            .iter()
            .all(|b| matches!(*b, 9 | 10 | 13 | 32..=126))
        {
            return Ok(false);
        }
        offset += n as u64;
    }
}
fn sample(report: &mut Report) -> io::Result<File> {
    let f = open_input("scan.bin")?;
    let target = stamp(&f)?;
    require((1..=1_048_576).contains(&target[2]))?;
    let mut buf = File::from(memfd_create("input", MemfdFlags::CLOEXEC)?);
    require(io::copy(&mut f.take(1_048_577), &mut buf)? == target[2] && same_file(Some(target)))?;
    report.target = Some(target);
    buf.rewind()?;
    Ok(buf)
}
fn acquire() -> io::Result<File> {
    let lock = match existing(LOCK)? {
        Some(f) => f,
        None => File::options()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(LOCK)?,
    };
    require(lock.metadata()?.len() == 0)?;
    lock.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
    Ok(lock)
}
pub(super) fn run(cfg: &Config, scan: bool) -> io::Result<u8> {
    if !cfg.scanner || !scan {
        let result = status(cfg.scanner, cfg.av_age());
        println!("{}", result.json());
        return Ok(result.code());
    }
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(sig, stop.clone())?;
    }
    let _lock = acquire()?;
    let previous = match existing(RESULT)? {
        None => Vec::new(),
        Some(file) => {
            let mut old = load(&file)?;
            if old.previous.len() == 15 {
                old.previous.remove(0);
            }
            old.previous.push(old.observation());
            old.previous
        }
    };
    let mut r = Report {
        previous,
        state: State::Running,
        ..Default::default()
    };
    save(&r)?;
    let job = Job {
        guest: None,
        stop,
        until: Instant::now() + Duration::from_secs(cfg.scan_timeout.unwrap_or(75)),
    };
    r.state = job.execute(cfg, &mut r, None).unwrap_or_else(|s| s);
    if job.stop.load(Ordering::Relaxed) {
        r.state = State::Cancelled
    } else if Instant::now() >= job.until {
        r.state = State::TimedOut
    }
    r.finished_unix = Some(now());
    r.refresh(cfg.av_age());
    save(&r)?;
    println!("{}", r.json());
    Ok(r.code())
}

#[test]
fn detection_needs_provenance() {
    let mut r = Report {
        state: State::Detected,
        ..Default::default()
    };
    r.refresh(24);
    assert_eq!(r.state, State::ScanFailed);
}

pub(super) fn history(cfg: &Config) -> io::Result<u8> {
    require(cfg.scanner)?;
    let lock = open_input(LOCK)?;
    lock.try_lock_shared()
        .map_err(|_| io::ErrorKind::WouldBlock)?;
    require(existing("scan.pending")?.is_none())?;
    let mut r = load(&open_input(RESULT)?)?;
    r.previous.push(r.observation());
    println!(
        "{}",
        serde_json::json!({"historical_only":true,"scans":r.previous})
    );
    Ok(0)
}

pub(super) fn verify(cfg: &Config) -> io::Result<u8> {
    require(cfg.scanner)?;
    let lock = acquire()?;
    let job = Job {
        stop: Arc::new(AtomicBool::new(false)),
        guest: None,
        until: Instant::now() + Duration::from_secs(cfg.scan_timeout.unwrap_or(75)),
    };
    let mut r = Report::default();
    let result = job.verify(cfg, &mut r);
    let ok = result.is_ok() && Instant::now() < job.until;
    let problem = if ok {
        None
    } else {
        Some(result.err().unwrap_or(State::TimedOut))
    };
    println!(
        "{}",
        serde_json::json!({"verified":ok,"problem":problem,
        "daily_version":r.daily_version,"built":r.definitions_unix,"scanned":false})
    );
    drop(lock);
    Ok(if ok { 0 } else { 2 })
}
