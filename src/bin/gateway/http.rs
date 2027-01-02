//! Narrow, single-message HTTP/1.1 profile over half-closed lab streams.
use super::*;
use std::net::IpAddr;
use std::net::Shutdown;

pub struct Request {
    pub route: &'static str,
    pub client: Option<IpAddr>,
    pub assessment: api::Assessment,
}

fn remaining(end: Instant) -> io::Result<Duration> {
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

pub type Buffer = [u8; 8193];

// Ready local peers need no timeout-setting syscall. Wait only on EAGAIN,
// recomputing the remaining absolute budget after every partial transfer.
fn wait(s: &UnixStream, flags: PollFlags, end: Instant) -> io::Result<()> {
    let timeout = rustix::event::Timespec::try_from(remaining(end)?)
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    if poll(&mut [PollFd::new(s, flags)], Some(&timeout))? == 0 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn read<'a>(s: &UnixStream, end: Instant, buf: &'a mut Buffer) -> Result<&'a [u8], u16> {
    use rustix::net::{RecvFlags, recv};
    let mut used = 0;
    loop {
        remaining(end).map_err(|_| 408u16)?;
        match recv(s, &mut buf[used..], RecvFlags::DONTWAIT) {
            Ok((_, 0)) => return Ok(&buf[..used]),
            Ok((_, n)) => {
                used += n;
                if used == buf.len() {
                    return Err(413);
                }
            }
            Err(rustix::io::Errno::AGAIN) => wait(s, PollFlags::IN, end).map_err(|e| {
                if e.kind() == io::ErrorKind::TimedOut {
                    408u16
                } else {
                    400
                }
            })?,
            Err(_) => return Err(400),
        }
    }
}

fn write(s: &UnixStream, mut data: &[u8], end: Instant) -> io::Result<()> {
    use rustix::net::{SendFlags, send};
    while !data.is_empty() {
        remaining(end)?;
        match send(s, data, SendFlags::NOSIGNAL | SendFlags::DONTWAIT) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(rustix::io::Errno::AGAIN) => wait(s, PollFlags::OUT, end)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

// Canonical unsigned decimal without leading zeros or heap allocation.
fn matches_length(value: &[u8], n: usize) -> bool {
    !value.is_empty()
        && value.len() <= 4
        && (value.len() == 1 || value[0] != b'0')
        && value.iter().all(u8::is_ascii_digit)
        && value
            .iter()
            .fold(0usize, |acc, d| acc * 10 + (d - b'0') as usize)
            == n
}

fn framing(data: &[u8]) -> Result<usize, u16> {
    let size = memchr::memmem::find(data, b"\r\n\r\n").ok_or(400u16)? + 4;
    if size > 4096 {
        return Err(431);
    }
    if data.len() - size > 4096 {
        return Err(413);
    }
    let head = &data[..size];
    if head.starts_with(b"\r\n")
        || head.iter().enumerate().any(|(i, b)| match b {
            b'\r' => head.get(i + 1) != Some(&b'\n'),
            b'\n' => i == 0 || head[i - 1] != b'\r',
            _ => !(32..=126).contains(b),
        })
    {
        return Err(400);
    }
    Ok(size)
}

#[cfg(test)]
fn parse(data: &[u8], proxy: bool) -> Result<Request, u16> {
    decode(data, proxy, None, &mut Vec::new())
}
fn decode(
    data: &[u8],
    proxy: bool,
    contract: Option<&api::Contract>,
    wire: &mut Vec<u8>,
) -> Result<Request, u16> {
    wire.clear();
    let size = framing(data)?;
    let mut headers = [httparse::EMPTY_HEADER; 16];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(data) != Ok(httparse::Status::Complete(size)) || req.version != Some(1) {
        return Err(400);
    }
    let route = match req.path {
        Some("/api") => "api",
        Some("/login") => "login",
        Some("/admin") => "admin",
        _ => return Err(404),
    };
    let method = match req.method {
        Some("GET") => "GET",
        Some("POST") if route != "admin" => "POST",
        _ => return Err(405),
    };
    let active = contract.filter(|_| route == "api");
    if active.is_some() && method != "POST" {
        return Err(405);
    }
    let mut json = false;
    let mut subject = None;
    let body = &data[size..];
    let mut host = false;
    let mut length = false;
    let mut client = None;
    for (i, h) in req.headers.iter().enumerate() {
        if req.headers[..i]
            .iter()
            .any(|x| x.name.eq_ignore_ascii_case(h.name))
        {
            return Err(400);
        }
        match h.name {
            key if key.eq_ignore_ascii_case("host") && h.value == b"gateway.test" => host = true,
            key if key.eq_ignore_ascii_case("content-length")
                && matches_length(h.value, body.len()) =>
            {
                length = true
            }
            key if key.eq_ignore_ascii_case("connection")
                && h.value.eq_ignore_ascii_case(b"close") => {}
            key if key.eq_ignore_ascii_case("content-type")
                && h.value == b"application/octet-stream" => {}
            key if key.eq_ignore_ascii_case("content-type")
                && active.is_some()
                && h.value == b"application/json" =>
            {
                json = true
            }
            key if key.eq_ignore_ascii_case("x-lab-subject") && proxy && active.is_some() => {
                let value = std::str::from_utf8(h.value).map_err(|_| 400u16)?;
                let number = value.parse::<u32>().map_err(|_| 400u16)?;
                if number == 0 || number.to_string() != value {
                    return Err(400);
                }
                subject = Some(number);
            }
            key if key.eq_ignore_ascii_case("x-forwarded-for") && proxy => {
                let ip = std::str::from_utf8(h.value)
                    .ok()
                    .and_then(|v| v.parse::<IpAddr>().ok())
                    .ok_or(400u16)?
                    .to_canonical();
                if ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_loopback()
                    || matches!(ip,IpAddr::V4(v) if v.is_broadcast())
                {
                    return Err(400);
                }
                client = Some(ip);
            }
            _ => return Err(400),
        }
    }
    if !host
        || proxy != client.is_some()
        || (method == "POST" && !length)
        || (method == "GET" && !body.is_empty())
    {
        return Err(400);
    }
    let mut assessment = if let Some(p) = active {
        if !json {
            return Err(415);
        }
        p.inspect(body)?
    } else {
        api::Assessment::default()
    };
    assessment.subject = subject;
    let media = if json {
        "application/json"
    } else {
        "application/octet-stream"
    };
    wire.reserve(160 + body.len());
    write!(wire,"{method} /{route} HTTP/1.1\r\nHost: origin.test\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).expect("writing to Vec");
    wire.extend_from_slice(body);
    Ok(Request {
        route,
        client,
        assessment,
    })
}

pub fn receive(
    s: &UnixStream,
    proxy: bool,
    end: Instant,
    contract: Option<&api::Contract>,
    wire: &mut Vec<u8>,
) -> Result<Request, u16> {
    let mut buf = [0; 8193];
    let raw = profile::INPUT.measure(|| read(s, end, &mut buf))?;
    profile::PARSE.measure(|| decode(raw, proxy, contract, wire))
}

fn response(data: &[u8]) -> Option<(u16, &[u8])> {
    let size = framing(data).ok()?;
    let body = &data[size..];
    let mut headers = [httparse::EMPTY_HEADER; 16];
    let mut r = httparse::Response::new(&mut headers);
    if r.parse(data).ok()? != httparse::Status::Complete(size) || r.version != Some(1) {
        return None;
    }
    let mut length = false;
    for (i, h) in r.headers.iter().enumerate() {
        if r.headers[..i]
            .iter()
            .any(|x| x.name.eq_ignore_ascii_case(h.name))
        {
            return None;
        }
        match h.name {
            key if key.eq_ignore_ascii_case("content-length")
                && matches_length(h.value, body.len()) =>
            {
                length = true
            }
            key if key.eq_ignore_ascii_case("connection")
                && h.value.eq_ignore_ascii_case(b"close") => {}
            key if key.eq_ignore_ascii_case("content-type")
                && h.value == b"application/octet-stream" => {}
            _ => return None,
        }
    }
    match r.code? {
        code @ (200 | 404) if length => Some((code, body)),
        _ => None,
    }
}

pub fn forward<'a>(wire: &[u8], lab: &Lab, buf: &'a mut Buffer) -> Result<(u16, &'a [u8]), u16> {
    use rustix::net::{self, AddressFamily, SocketFlags, SocketType};
    let end = Instant::now() + Duration::from_millis(350);
    let path = lab.cfg.origin.as_str();
    let identity = lab.origin;
    let connect = || -> io::Result<UnixStream> {
        #[cfg(feature = "gateway-profile")]
        let before = Instant::now();
        require(origin(path)? == identity)?;
        #[cfg(feature = "gateway-profile")]
        profile::PRECHECK.record(before);
        #[cfg(feature = "gateway-profile")]
        let dial = Instant::now();
        let fd = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        net::connect(&fd, &lab.address)?;
        #[cfg(feature = "gateway-profile")]
        profile::DIAL.record(dial);
        #[cfg(feature = "gateway-profile")]
        let after = Instant::now();
        let s = UnixStream::from(fd);
        let expected = if path == PRIVATE {
            1002
        } else {
            lab.gateway_uid
        };
        require(
            net::sockopt::socket_peercred(&s)?.uid.as_raw() == expected
                && origin(path)? == identity,
        )?;
        #[cfg(feature = "gateway-profile")]
        profile::POSTCHECK.record(after);
        Ok(s)
    };
    let s = profile::CONNECT.measure(connect).map_err(|_| 502u16)?;
    let data = profile::UPSTREAM.measure(|| {
        write(&s, wire, end)
            .and_then(|_| s.shutdown(Shutdown::Write))
            .map_err(|e| {
                if e.kind() == io::ErrorKind::TimedOut {
                    504u16
                } else {
                    502
                }
            })?;
        read(&s, end, buf).map_err(|c| if c == 408 { 504u16 } else { 502 })
    })?;
    profile::VALIDATE.measure(|| response(data)).ok_or(502u16)
}

pub fn reply(
    s: &UnixStream,
    code: u16,
    body: &[u8],
    id: impl std::fmt::Display,
    edge: bool,
) -> bool {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => return false,
    };
    let retry = if code == 429 || (edge && code == 503) {
        "Retry-After: 1\r\n"
    } else {
        ""
    };
    // The bounded header lives on the stack. The validated body stays in the
    // worker's origin buffer until both slices are sent or the deadline expires.
    let mut header = [0u8; 320];
    let mut out = io::Cursor::new(&mut header[..]);
    if write!(&mut out,"HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Request-ID: {id}\r\n{retry}Content-Length: {}\r\n\r\n",body.len()).is_err(){
        return false;
    }
    let used = out.position() as usize;
    send_parts(
        s,
        &header[..used],
        body,
        Instant::now() + Duration::from_millis(100),
    )
    .is_ok()
}

fn send_parts(s: &UnixStream, header: &[u8], body: &[u8], end: Instant) -> io::Result<()> {
    use rustix::net::{SendAncillaryBuffer, SendFlags, sendmsg};
    let mut slices = [io::IoSlice::new(header), io::IoSlice::new(body)];
    let mut parts = &mut slices[..if body.is_empty() { 1 } else { 2 }];
    while !parts.is_empty() {
        remaining(end)?;
        match sendmsg(
            s,
            parts,
            &mut SendAncillaryBuffer::default(),
            SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
        ) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => io::IoSlice::advance_slices(&mut parts, n),
            Err(rustix::io::Errno::AGAIN) => wait(s, PollFlags::OUT, end)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn segmented_reply_survives_short_writes() {
        let (s, mut peer) = UnixStream::pair().unwrap();
        rustix::net::sockopt::set_socket_send_buffer_size(&s, 1024).unwrap();
        let reader = std::thread::spawn(move || {
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut out = Vec::new();
            peer.read_to_end(&mut out).unwrap();
            out
        });
        let data = [7u8; 32768];
        send_parts(&s, b"test", &data, Instant::now() + Duration::from_secs(1)).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let out = reader.join().unwrap();
        assert_eq!(&out[..4], b"test");
        assert_eq!(&out[4..], &data);
    }
    #[test]
    fn expired_segmented_reply_writes_nothing() {
        let (s, mut peer) = UnixStream::pair().unwrap();
        assert_eq!(
            send_parts(&s, b"test", b"", Instant::now())
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        s.shutdown(Shutdown::Write).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
    #[test]
    fn header_overflow_never_sends_a_prefix() {
        let (s, mut peer) = UnixStream::pair().unwrap();
        assert!(!reply(&s, 200, b"ok", "x".repeat(400), false));
        s.shutdown(Shutdown::Write).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
    #[test]
    fn no_partial_post_is_forwardable() {
        let bytes = b"POST /api HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: 4\r\n\r\ntext";
        for end in 0..bytes.len() {
            assert!(parse(&bytes[..end], false).is_err())
        }
        assert!(parse(bytes, false).is_ok());
    }
    #[test]
    fn response_framing_never_passes_extra_content() {
        let bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok!";
        assert!(response(bytes).is_none());
        assert_eq!(
            response(&bytes[..bytes.len() - 1]),
            Some((200, b"ok".as_slice()))
        );
    }
    #[test]
    fn reused_wire_has_no_previous_body_or_failed_frame() {
        let mut wire = Vec::new();
        decode(
            b"POST /api HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: 6\r\n\r\nCANARY",
            false,
            None,
            &mut wire,
        )
        .unwrap();
        assert!(wire.ends_with(b"CANARY"));
        let address = wire.as_ptr();
        decode(
            b"GET /login HTTP/1.1\r\nHost: gateway.test\r\n\r\n",
            false,
            None,
            &mut wire,
        )
        .unwrap();
        assert_eq!(address, wire.as_ptr());
        assert_eq!(wire,b"GET /login HTTP/1.1\r\nHost: origin.test\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert!(decode(b"partial", false, None, &mut wire).is_err());
        assert!(wire.is_empty());
    }

    #[test]
    fn arbitrary_octets_cannot_change_destination() {
        let mut bytes = *b"GET /api HTTP/1.1\r\nHost: gateway.test\r\n\r\n";
        for i in 0..bytes.len() {
            let old = bytes[i];
            for v in 0..=255 {
                bytes[i] = v;
                let mut wire = Vec::new();
                if decode(&bytes, false, None, &mut wire).is_ok() {
                    assert!(wire.starts_with(b"GET /api HTTP/1.1\r\nHost: origin.test\r\n"));
                }
            }
            bytes[i] = old;
        }
    }
}

#[cfg(test)]
mod boundary {
    use super::*;

    #[test]
    fn exact_length_matches_canonical_decimal_only() {
        for n in 0..=4096 {
            assert!(matches_length(n.to_string().as_bytes(), n));
            assert!(!matches_length(format!("0{n}").as_bytes(), n));
        }
        for input in [b"".as_slice(), b"+2", b"2 ", b"2,2", b"\xff"] {
            assert!(!matches_length(input, 2));
        }
    }

    #[test]
    fn bounded_read_requires_eof_even_at_limit() {
        for n in [8192, 8193] {
            let (s, mut peer) = UnixStream::pair().unwrap();
            peer.write_all(&vec![0; n]).unwrap();
            peer.shutdown(Shutdown::Write).unwrap();
            let mut buf = [0; 8193];
            assert_eq!(
                read(&s, Instant::now() + INPUT_BUDGET, &mut buf).map(<[u8]>::len),
                if n == 8192 { Ok(n) } else { Err(413) }
            );
        }
    }

    #[test]
    fn expired_queue_budget_denies_buffered_request() {
        let (s, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"GET /login HTTP/1.1\r\nHost: gateway.test\r\n\r\n")
            .unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(matches!(
            receive(&s, false, Instant::now(), None, &mut Vec::new()),
            Err(408)
        ));
    }
}
