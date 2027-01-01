//! Disposable UML only. One connection consumes the entire worker admission.
//! The caller names neither a path nor an executable in the protocol.
use super::*;
use std::{
    net::Shutdown,
    os::unix::{fs::PermissionsExt, net::UnixStream, process::CommandExt},
};

const SOCKET: &str = "/exchange/scan.sock";
const MAX: usize = 1 << 20;
const GROUP: u32 = 1004;
const OWNER: u32 = 1001;
const SCANNER: u32 = 1003;

pub(super) struct Permit(());

fn expect(path: &str, value: &str) -> io::Result<()> {
    require(fs::read_to_string(path)?.trim() == value)
}

fn oom_kills() -> io::Result<u64> {
    fs::read_to_string("/sys/fs/cgroup/scan/memory.events")?
        .lines()
        .find_map(|l| l.strip_prefix("oom_kill ")?.parse().ok())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn sandbox() -> io::Result<Permit> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    expect("/proc/self/cgroup", "0::/scan")?;
    expect("/sys/fs/cgroup/scan/memory.max", "1610612736")?;
    expect("/sys/fs/cgroup/scan/pids.max", "8")?;
    expect("/sys/fs/cgroup/scan/cpu.max", "100000 100000")?;
    require(fs::canonicalize(KIT)? == std::path::Path::new("/av"))?;
    let status = fs::read_to_string("/proc/self/status")?;
    require(
        status
            .lines()
            .any(|l| l.split_whitespace().eq(["NoNewPrivs:", "1"])),
    )?;
    for (resource, limit) in [
        (Resource::Core, 0),
        (Resource::Nofile, 64),
        (Resource::As, 2 << 30),
        (Resource::Cpu, 45),
        (Resource::Fsize, 64 << 20),
    ] {
        setrlimit(
            resource,
            Rlimit {
                current: Some(limit),
                maximum: Some(limit),
            },
        )?;
    }
    Ok(Permit(()))
}

impl Permit {
    pub(super) fn command(&self, args: &[&str]) -> Result<Command, State> {
        let program = match args.first() {
            Some(&"/av/sigtool") => "/av/sigtool",
            Some(&"/av/clamscan") => "/av/clamscan",
            _ => return Err(State::Unavailable),
        };
        let mut cmd = Command::new(program);
        cmd.env_clear()
            .env("LD_LIBRARY_PATH", "/av")
            .env("LC_ALL", "C")
            .args(&args[1..])
            .current_dir("/tmp")
            .process_group(0);
        Ok(cmd)
    }
}

pub(super) fn terminate_group(id: u32) {
    use rustix::process::{Pid, Signal, kill_process_group};
    if let Some(pid) = Pid::from_raw(id as i32) {
        let _ = kill_process_group(pid, Signal::KILL);
    }
}

fn authenticate(s: &UnixStream, expected: u32) -> io::Result<()> {
    let p = rustix::net::sockopt::socket_peercred(s)?;
    require(p.uid.as_raw() == expected && p.gid.as_raw() == GROUP)?;
    s.set_write_timeout(Some(Duration::from_secs(2)))
}

fn broker(cfg: &Config) -> io::Result<u8> {
    let permit = sandbox()?;
    let kills = oom_kills()?;
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(sig, stop.clone())?;
    }
    let listener = UnixListener::bind(SOCKET)?;
    let id = fs::symlink_metadata(SOCKET)?.ino();
    rustix::net::listen(&listener, 0)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(8);
    let accepted = loop {
        if stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break Err(io::ErrorKind::TimedOut.into());
        }
        match listener.accept() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10))
            }
            other => break other,
        }
    };
    drop(listener);
    require(fs::symlink_metadata(SOCKET)?.ino() == id)?;
    fs::remove_file(SOCKET)?;
    let (mut s, _) = accepted?;
    authenticate(&s, OWNER)?;
    let request = ipc::receive(&s, MAX + 1)?;
    require(request.len() > 1 && request[0] == 1)?;
    let mut sample = File::from(memfd_create("job", MemfdFlags::CLOEXEC)?);
    sample.write_all(&request[1..])?;
    sample.rewind()?;
    let job = Job {
        guest: Some(permit),
        stop,
        until: Instant::now() + Duration::from_secs(cfg.scan_timeout.unwrap_or(75)),
    };
    let mut report = Report::default();
    report.state = job
        .execute(cfg, &mut report, Some(sample))
        .unwrap_or_else(|s| s);
    report.finished_unix = Some(now());
    if oom_kills()? != kills {
        report.state = State::MemoryExhausted;
    } else if job.stop.load(Ordering::Relaxed) {
        report.state = State::Cancelled
    } else if Instant::now() >= job.until {
        report.state = State::TimedOut
    } else if matches!(report.state, State::Clean | State::Detected)
        && !fresh(report.definitions_unix, cfg.av_age())
    {
        report.state = State::DefinitionsStale;
    }
    let bytes = serde_json::to_vec(&report)?;
    require(bytes.len() <= 1024)?;
    s.write_all(&(bytes.len() as u32).to_be_bytes())?;
    s.write_all(&bytes)?;
    s.shutdown(Shutdown::Write)?;
    Ok(0)
}

fn submit(cfg: &Config) -> io::Result<u8> {
    let mut r = Report::default();
    let mut file = sample(&mut r)?;
    let meta = fs::symlink_metadata(SOCKET)?;
    require(
        meta.file_type().is_socket()
            && meta.uid() == SCANNER
            && meta.gid() == GROUP
            && meta.mode() & 0o7777 == 0o660
            && meta.nlink() == 1,
    )?;
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    net::connect(&fd, &SocketAddrUnix::new(SOCKET)?)?;
    let mut s = UnixStream::from(fd);
    s.set_nonblocking(false)?;
    authenticate(&s, SCANNER)?;
    let size = file.metadata()?.len();
    s.write_all(&((size + 1) as u32).to_be_bytes())?;
    s.write_all(&[1])?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buf = [0; 16384];
    let mut sent = 0;
    while sent < size {
        let n = file.read(&mut buf)?;
        require(n > 0)?;
        let mut left = &buf[..n];
        while !left.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            require(!remaining.is_zero())?;
            s.set_write_timeout(Some(remaining))?;
            let written = s.write(left)?;
            require(written > 0)?;
            left = &left[written..];
        }
        sent += n as u64;
    }
    s.shutdown(Shutdown::Write)?;
    s.set_read_timeout(Some(Duration::from_secs(94)))?;
    let mut first = [0; 1];
    s.read_exact(&mut first)?;
    require(first == [0])?;
    // The remaining frame, including EOF, gets one absolute budget.
    let data = ipc::receive_tail(&s, 1024, first[0])?;
    let mut reply: Report = serde_json::from_slice(&data)?;
    require(
        reply.previous.is_empty()
            && reply.target.is_none()
            && !matches!(
                reply.state,
                State::Disabled | State::NotScanned | State::Running
            ),
    )?;
    reply.target = r.target;
    reply.refresh(cfg.av_age());
    if !same_file(reply.target) {
        reply.state = State::FileChanged
    }
    println!("{}", reply.json());
    Ok(reply.code())
}

pub(crate) fn run(cfg: &Config, server: bool) -> io::Result<u8> {
    let uid = if server { SCANNER } else { OWNER };
    require(
        cfg.scanner && geteuid().as_raw() == uid && rustix::process::getegid().as_raw() == GROUP,
    )?;
    require(
        fs::read_to_string("/proc/cmdline")?
            .split_whitespace()
            .any(|v| v == "AevrScannerLab=1"),
    )?;
    require(
        fs::read_to_string("/proc/net/dev")?
            .lines()
            .skip(2)
            .filter_map(|l| l.split_once(':'))
            .map(|v| v.0.trim())
            .eq(["lo"]),
    )?;
    let dir = fs::symlink_metadata("/exchange")?;
    require(
        dir.is_dir() && dir.uid() == SCANNER && dir.gid() == GROUP && dir.mode() & 0o7777 == 0o710,
    )?;
    if server { broker(cfg) } else { submit(cfg) }
}
