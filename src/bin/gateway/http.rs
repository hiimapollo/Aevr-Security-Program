//! Narrow, single-message HTTP/1.1 profile over half-closed lab streams.
use super::*;
use std::net::IpAddr;
use std::net::Shutdown;

pub struct Request {
    pub route: &'static str,
    pub client: Option<IpAddr>,
    pub wire: Vec<u8>,
}

fn remaining(end: Instant) -> io::Result<Duration> {
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

fn read(mut s: &UnixStream, end: Instant) -> Result<Vec<u8>, u16> {
    let mut data = Vec::with_capacity(8192);
    let mut buf = [0; 1024];
    loop {
        s.set_read_timeout(Some(remaining(end).map_err(|_| 408u16)?))
            .map_err(|_| 400u16)?;
        let n = s.read(&mut buf).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => 408u16,
            _ => 400,
        })?;
        if n == 0 {
            return Ok(data);
        }
        if data.len() + n > 8192 {
            return Err(413);
        }
        data.extend_from_slice(&buf[..n]);
    }
}

fn write(mut s: &UnixStream, mut data: &[u8], end: Instant) -> io::Result<()> {
    while !data.is_empty() {
        s.set_write_timeout(Some(remaining(end)?))?;
        let n = s.write(data)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[n..];
    }
    s.shutdown(Shutdown::Write)
}

fn framing(data: &[u8]) -> Result<usize, u16> {
    let size = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(400u16)?
        + 4;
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

pub fn parse(data: &[u8], proxy: bool) -> Result<Request, u16> {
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
        match h.name.to_ascii_lowercase().as_str() {
            "host" if h.value == b"gateway.test" => host = true,
            "content-length" if h.value == body.len().to_string().as_bytes() => length = true,
            "connection" if h.value.eq_ignore_ascii_case(b"close") => (),
            "content-type" if h.value == b"application/octet-stream" => (),
            "x-forwarded-for" if proxy => {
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
    let mut wire=format!("{method} /{route} HTTP/1.1\r\nHost: origin.test\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
    wire.extend_from_slice(body);
    Ok(Request {
        route,
        client,
        wire,
    })
}

pub fn receive(s: &UnixStream, proxy: bool, end: Instant) -> Result<Request, u16> {
    parse(&read(s, end)?, proxy)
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
        match h.name.to_ascii_lowercase().as_str() {
            "content-length" if h.value == body.len().to_string().as_bytes() => length = true,
            "connection" if h.value.eq_ignore_ascii_case(b"close") => (),
            "content-type" if h.value == b"application/octet-stream" => (),
            _ => return None,
        }
    }
    match r.code? {
        code @ (200 | 404) if length => Some((code, body)),
        _ => None,
    }
}

pub fn forward(req: &Request, identity: (u64, u64)) -> Result<(u16, Vec<u8>), u16> {
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let end = Instant::now() + Duration::from_millis(350);
    let connect = || -> io::Result<UnixStream> {
        require(origin()? == identity)?;
        let fd = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        net::connect(&fd, &SocketAddrUnix::new(ORIGIN)?)?;
        let s = UnixStream::from(fd);
        require(net::sockopt::socket_peercred(&s)?.uid == geteuid() && origin()? == identity)?;
        s.set_nonblocking(false)?;
        Ok(s)
    };
    let s = connect().map_err(|_| 502u16)?;
    write(&s, &req.wire, end).map_err(|_| 502u16)?;
    let data = read(&s, end).map_err(|c| if c == 408 { 504u16 } else { 502 })?;
    let (code, body) = response(&data).ok_or(502u16)?;
    Ok((code, body.to_vec()))
}

pub fn reply(s: &UnixStream, code: u16, body: &[u8], id: &str) -> bool {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => return false,
    };
    let retry = if code == 429 {
        "Retry-After: 1\r\n"
    } else {
        ""
    };
    let mut data=format!("HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Request-ID: {id}\r\n{retry}Content-Length: {}\r\n\r\n",body.len()).into_bytes();
    data.extend_from_slice(body);
    write(s, &data, Instant::now() + Duration::from_millis(100)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn arbitrary_octets_cannot_change_destination() {
        let mut bytes = *b"GET /api HTTP/1.1\r\nHost: gateway.test\r\n\r\n";
        for i in 0..bytes.len() {
            let old = bytes[i];
            for v in 0..=255 {
                bytes[i] = v;
                if let Ok(r) = parse(&bytes, false) {
                    assert!(
                        r.wire
                            .starts_with(b"GET /api HTTP/1.1\r\nHost: origin.test\r\n")
                    );
                }
            }
            bytes[i] = old;
        }
    }
}
