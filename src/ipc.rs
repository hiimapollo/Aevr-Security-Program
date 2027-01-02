use super::*;
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use std::{io::Write, net::Shutdown, os::unix::net::UnixStream, time::Instant};

const REQUEST: &[u8] = br#"{"v":1,"op":"status"}"#;
const LIMIT: usize = 2048;
fn authorize(peer: u32) -> io::Result<()> {
    require(peer == geteuid().as_raw())
}
fn authenticate(s: &UnixStream) -> io::Result<()> {
    authorize(net::sockopt::socket_peercred(s)?.uid.as_raw())?;
    s.set_write_timeout(Some(Duration::from_millis(250)))
}

fn send(mut s: &UnixStream, bytes: &[u8]) -> io::Result<()> {
    require(bytes.len() <= LIMIT)?;
    s.write_all(&(bytes.len() as u32).to_be_bytes())?;
    s.write_all(bytes)?;
    s.shutdown(Shutdown::Write)
}

// One operation per connection. Half-close is mandatory to reject trailing data.
pub(super) fn receive(s: &UnixStream, max: usize) -> io::Result<Vec<u8>> {
    frame(s, max, None)
}
pub(super) fn receive_tail(s: &UnixStream, max: usize, first: u8) -> io::Result<Vec<u8>> {
    frame(s, max, Some(first))
}
fn frame(mut s: &UnixStream, max: usize, first: Option<u8>) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut read = |mut buf: &mut [u8]| -> io::Result<()> {
        while !buf.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            require(!left.is_zero())?;
            s.set_read_timeout(Some(left))?;
            let n = s.read(buf)?;
            require(n > 0)?;
            buf = &mut buf[n..];
        }
        Ok(())
    };
    let mut header = [0; 4];
    if let Some(b) = first {
        header[0] = b;
        read(&mut header[1..])?;
    } else {
        read(&mut header)?;
    }
    let n = u32::from_be_bytes(header) as usize;
    require(n > 0 && n <= max)?;
    let mut bytes = vec![0; n];
    read(&mut bytes)?;
    s.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
    require(s.read(&mut [0])? == 0)?;
    Ok(bytes)
}
pub(super) fn respond(s: UnixStream, shared: &Mutex<Health>, started: Instant) -> io::Result<()> {
    authenticate(&s)?;
    require(receive(&s, REQUEST.len())? == REQUEST)?;
    let mut h = shared.lock().unwrap().clone();
    let now = started.elapsed().as_millis() as u64;
    h.snapshot_age_ms = now.saturating_sub(h.uptime_ms);
    h.uptime_ms = now;
    h.stale = h.snapshot_age_ms > 1500;
    if h.stale {
        if h.integrity != integrity::State::Off {
            h.integrity = integrity::State::Unavailable;
        }
        h.pending_bytes = None;
        h.rules_active = false;
        h.readable = false;
    }
    send(&s, &serde_json::to_vec(&h)?)
}
pub(super) fn status(json: bool) -> io::Result<u8> {
    let m = fs::symlink_metadata(SOCKET)?;
    require(private(&m, 0o600) && m.file_type().is_socket() && m.nlink() == 1)?;
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    net::connect(&fd, &SocketAddrUnix::new(SOCKET)?)?;
    let s = UnixStream::from(fd);
    s.set_nonblocking(false)?;
    authenticate(&s)?;
    send(&s, REQUEST)?;
    let response = receive(&s, LIMIT)?;
    require(
        response.first() == Some(&b'{')
            && response.iter().filter(|b| matches!(b, b'{' | b'[')).count() == 1,
    )?;
    let h: Health = serde_json::from_slice(&response)?;
    require(
        h.sources <= 1
            && h.retained <= 4096
            && h.retained <= h.accepted
            && h.unacknowledged <= 128
            && (1..=168).contains(&h.definition_hours)
            && h.route_capacity == rules::ROUTE_CAPACITY
            && h.client_drops <= h.dropped_keys
            && h.stale == (h.snapshot_age_ms > 1500)
            && h.snapshot_age_ms <= h.uptime_ms
            && h.last_poll_ms
                .is_none_or(|t| h.sources == 1 && t <= h.uptime_ms - h.snapshot_age_ms)
            && h.last_input_ms
                .is_none_or(|t| h.sources == 1 && t <= h.uptime_ms - h.snapshot_age_ms)
            && !(h.normalized && h.journal)
            && (!h.journal || h.handoff)
            && (!h.attribution || h.normalized)
            && (h.sources == 1
                || !(h.normalized || h.journal || h.handoff || h.input_idle || h.source_oversize))
            && (!h.clock_jump || h.restart_required)
            && (!h.readable
                || (!h.restart_required
                    && !h.low_space
                    && !h.source_oversize
                    && h.last_poll_ms.is_some()))
            && h.pending_bytes.is_none_or(|n| h.readable && n <= 16777216)
            && (!h.stale
                || matches!(
                    h.integrity,
                    integrity::State::Off | integrity::State::Unavailable
                ))
            && (h.rules_active == (h.readable && (h.journal || h.normalized)))
            && (!h.readable || (h.sources == 1 && h.storage_ok && !h.stale)),
    )?;
    let av = scanner::status(h.scanner_enabled, h.definition_hours);
    let ok = h.healthy() && av.covered();
    let info = av.json();
    let label = if h.scanner_enabled {
        info["state"].as_str().unwrap_or("unavailable")
    } else {
        "unavailable"
    };
    let state = if ok { "healthy" } else { "degraded" };
    if json {
        println!(
            "{}",
            serde_json::json!({"v":1,"mode":"monitor-only","scanner":label,"antivirus":info,"enforcement":"off","status":state,"coverage":h})
        );
    } else {
        println!(
            "{state} | monitor-only | sources {} | readable {} | storage_ok {} | invalid {} | gaps {} | limited {} | stale {} | open {} | integrity {:?} | scan {}",
            h.sources,
            h.readable,
            h.storage_ok,
            h.invalid,
            h.gaps,
            h.limited,
            h.stale,
            h.unacknowledged,
            h.integrity,
            info["state"].as_str().unwrap_or("unavailable")
        );
    }
    Ok(if ok { 0 } else { 2 })
}
#[test]
fn foreign_uid_denied() {
    assert!(authorize(geteuid().as_raw() ^ 1).is_err())
}
