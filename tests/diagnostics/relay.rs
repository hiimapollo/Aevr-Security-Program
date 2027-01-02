//! Fixed-byte timing control. No request bytes are forwarded.
#![forbid(unsafe_code)]
use std::{
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::unix::{
        fs::MetadataExt,
        net::{UnixListener, UnixStream},
    },
    sync::{Arc, Mutex, mpsc::sync_channel},
    time::{Duration, Instant},
};

const FRONT: &[u8] =
    b"GET /api HTTP/1.1\r\nHost: gateway.test\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n";
const WIRE: &[u8] = b"GET /api HTTP/1.1\r\nHost: origin.test\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
const OUT: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Request-ID: 00000000000000000000000000000000\r\nContent-Length: 2\r\n\r\nok";

fn check(s: &UnixStream) {
    let p = rustix::net::sockopt::socket_peercred(s).unwrap();
    assert_eq!(p.uid.as_raw(), 1000);
    assert_eq!(Some(p.pid), rustix::process::getppid());
    s.set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    s.set_write_timeout(Some(Duration::from_millis(400)))
        .unwrap();
}
fn exact(s: &UnixStream, expected: &[u8]) {
    let mut data = [0; 256];
    let mut used = 0;
    let mut reader = s;
    loop {
        let n = reader.read(&mut data[used..]).unwrap();
        if n == 0 {
            break;
        }
        used += n;
        assert!(used <= expected.len());
    }
    assert_eq!(&data[..used], expected);
}
fn sample(mut s: UnixStream, start: Instant, inode: u64) -> [u128; 4] {
    let handoff = start.elapsed().as_nanos();
    exact(&s, FRONT);
    let at = Instant::now();
    assert_eq!(fs::symlink_metadata("origin").unwrap().ino(), inode);
    let mut origin = UnixStream::connect("origin").unwrap();
    check(&origin);
    assert_eq!(fs::symlink_metadata("origin").unwrap().ino(), inode);
    let connect = at.elapsed().as_nanos();
    let sent = Instant::now();
    origin.write_all(WIRE).unwrap();
    origin.shutdown(Shutdown::Write).unwrap();
    exact(&origin, REPLY);
    let upstream = sent.elapsed().as_nanos();
    s.write_all(OUT).unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    [handoff, connect, upstream, start.elapsed().as_nanos()]
}
fn main() {
    assert_eq!(std::env::current_exe().unwrap().to_str(), Some("/relay"));
    assert_eq!(std::env::current_dir().unwrap().to_str(), Some("/tmp/work"));
    assert_eq!(rustix::process::geteuid().as_raw(), 1000);
    assert_eq!(fs::metadata(".").unwrap().mode() & 0o7777, 0o700);
    let inode = fs::symlink_metadata("origin").unwrap().ino();
    let listener = UnixListener::bind("front").unwrap();
    let (tx, rx) = sync_channel::<(usize, UnixStream, Instant)>(4);
    let queue = Arc::new(Mutex::new(rx));
    let mut workers = Vec::new();
    for _ in 0..4 {
        let jobs = queue.clone();
        workers.push(std::thread::spawn(move || {
            let mut results = Vec::new();
            loop {
                let next = jobs.lock().unwrap().recv();
                let Ok((n, s, at)) = next else { break };
                results.push((n, sample(s, at, inode)));
            }
            results
        }));
    }
    println!("READY");
    let mut results = Vec::new();
    for n in 0..140 {
        let (s, _) = listener.accept().unwrap();
        let at = Instant::now();
        check(&s);
        if n % 4 == 0 || n % 4 == 3 {
            results.push((n, sample(s, at, inode)));
        } else {
            tx.try_send((n, s, at)).unwrap();
        }
    }
    drop(tx);
    for worker in workers {
        results.extend(worker.join().unwrap());
    }
    results.sort_unstable();
    assert_eq!(results.len(), 140);
    for (n, [handoff, connect, upstream, total]) in results {
        println!("{n} {handoff} {connect} {upstream} {total}");
    }
}
