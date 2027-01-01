//! One explicit local file. Never follow links, remove or quarantine the target.
use super::*;
use sha2::{Digest, Sha256};
use std::io::Write;

#[derive(Clone, Copy, Default, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    #[default]
    Off,
    Unavailable,
    Match,
    Changed,
}
impl State {
    pub fn covered(self) -> bool {
        self != Self::Unavailable
    }
}
fn fingerprint() -> io::Result<Vec<u8>> {
    let start = Instant::now();
    let mut f = open_input("watched.bin")?;
    let meta = |m: fs::Metadata| {
        [
            m.dev(),
            m.ino(),
            m.len(),
            m.uid() as u64,
            m.gid() as u64,
            m.mode() as u64,
            m.mtime() as u64,
            m.mtime_nsec() as u64,
            m.ctime() as u64,
            m.ctime_nsec() as u64,
        ]
    };
    let initial = meta(f.metadata()?);
    let mut left = initial[2];
    require(left <= 1024 * 1024)?;
    let mut digest = Sha256::new();
    let mut buf = [0; 16384];
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        f.read_exact(&mut buf[..n])?;
        left -= n as u64;
        digest.update(&buf[..n]);
        require(start.elapsed() < Duration::from_millis(500))?;
    }
    require(
        initial == meta(f.metadata()?) && initial == meta(open_input("watched.bin")?.metadata()?),
    )?;
    let mut bytes = digest.finalize().to_vec();
    for field in initial {
        bytes.extend(field.to_be_bytes())
    }
    Ok(bytes)
}
pub fn baseline() -> io::Result<()> {
    let bytes = fingerprint()?;
    // Never create a named staging file. A crash before publication closes
    // the anonymous inode. Link creation is atomic and cannot replace a name.
    use rustix::fs::{AtFlags, CWD, Mode, OFlags, linkat, open};
    use std::os::fd::AsRawFd;
    let mut temp = File::from(open(
        ".",
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    temp.write_all(&bytes)?;
    temp.sync_all()?;
    let path = format!("/proc/self/fd/{}", temp.as_raw_fd());
    linkat(CWD, path, CWD, "baseline.bin", AtFlags::SYMLINK_FOLLOW)?;
    File::open(".")?.sync_all()
}
pub fn check() -> State {
    let compare = || -> io::Result<State> {
        let actual = fingerprint()?;
        let mut expected = Vec::new();
        open_input("baseline.bin")?
            .take(113)
            .read_to_end(&mut expected)?;
        require(expected.len() == actual.len())?;
        Ok(if expected == actual {
            State::Match
        } else {
            State::Changed
        })
    };
    compare().unwrap_or(State::Unavailable)
}
