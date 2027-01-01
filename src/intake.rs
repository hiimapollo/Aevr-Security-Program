//! Fixed-format, read-only synthetic input. No untrusted strings leave this module.
use super::*;
use std::os::unix::fs::FileExt;

const LINE: usize = 8192;
const WINDOW: usize = 64 * 1024;
const BATCH: usize = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    v: u8,
    kind: Kind,
    outcome: Outcome,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Auth,
    Service,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Success,
    Failure,
}

fn normalize(line: &[u8]) -> Option<u8> {
    // Flat v1 only. Bound nesting before invoking the general-purpose decoder.
    if line.iter().find(|x| !x.is_ascii_whitespace()) != Some(&b'{')
        || line.len() > LINE
        || line.iter().filter(|b| matches!(b, b'{' | b'[')).count() != 1
    {
        return None;
    }
    let e: Event = serde_json::from_slice(line).ok()?;
    if e.v != 1 {
        return None;
    }
    Some(match (e.kind, e.outcome) {
        (Kind::Auth, Outcome::Success) => 1,
        (Kind::Auth, Outcome::Failure) => 2,
        (Kind::Service, Outcome::Success) => 3,
        (Kind::Service, Outcome::Failure) => 4,
    })
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
    pub skipping: bool,
    pub mark: [u8; 32],
}

pub struct Batch {
    pub cursor: Cursor,
    pub codes: Vec<u8>,
    pub signals: Vec<rules::Signal>,
    pub journal_ids: Vec<u64>,
    pub invalid: u64,
    pub gap: bool,
    pub pending: u64,
    pub limited: bool,
}

fn checkpoint(f: &File, offset: u64) -> io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let len = offset.min(256);
    let mut tail = [0; 256];
    f.read_exact_at(&mut tail[..len as usize], offset - len)?;
    Ok(Sha256::digest(&tail[..len as usize]).into())
}
pub(super) fn collect(previous: Option<Cursor>, cfg: &Config, now: u64) -> io::Result<Batch> {
    // A trusted supervisor may hand over a separate producer's read-only file.
    // No path lookup or read permission to the producer directory is needed.
    let file = if let Some(uid) = cfg.producer_uid {
        use rustix::fs::{OFlags, fcntl_getfl};
        let f = File::from(rustix::io::dup(io::stdin())?);
        let m = f.metadata()?;
        require(
            m.uid() == uid
                && m.is_file()
                && m.nlink() == 1
                && m.mode() & 0o7777 == 0o600
                && !fcntl_getfl(&f)?.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::PATH),
        )?;
        f
    } else {
        open_input("events.jsonl")?
    };
    let m = file.metadata()?;
    if m.len() > 16 * 1024 * 1024 {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let mut c = previous.unwrap_or_default();
    let gap = previous.is_some()
        && (c.dev != m.dev()
            || c.ino != m.ino()
            || c.offset > m.len()
            || checkpoint(&file, c.offset)? != c.mark);
    if gap || previous.is_none() {
        c = Cursor {
            dev: m.dev(),
            ino: m.ino(),
            offset: if gap { 0 } else { m.len() },
            skipping: false,
            mark: [0; 32],
        };
        if c.offset != 0 {
            let mut last = [0];
            file.read_exact_at(&mut last, c.offset - 1)?;
            c.skipping = last[0] != b'\n';
        }
    }
    let mut bytes = [0; WINDOW];
    let n = file.read_at(&mut bytes, c.offset)?;
    let mut b = parse_batch(c, &bytes[..n], cfg, now);
    b.cursor.mark = checkpoint(&file, b.cursor.offset)?;
    let after = file.metadata()?;
    require(
        after.len() <= 16 * 1024 * 1024
            && after.nlink() == 1
            && after.mode() == m.mode()
            && after.uid() == m.uid()
            && (after.len() > m.len()
                || (after.len() == m.len()
                    && after.mtime_nsec() == m.mtime_nsec()
                    && after.mtime() == m.mtime())),
    )?;
    b.gap = gap;
    b.pending = after.len().saturating_sub(b.cursor.offset);
    b.limited |= b.pending > LINE as u64;
    Ok(b)
}

#[cfg(test)]
fn parse(cursor: Cursor, data: &[u8]) -> Batch {
    parse_batch(cursor, data, &Config::default(), 0)
}
pub(super) fn parse_batch(cursor: Cursor, mut data: &[u8], cfg: &Config, now: u64) -> Batch {
    let mut b = Batch {
        cursor,
        codes: Vec::with_capacity(BATCH),
        signals: Vec::new(),
        journal_ids: Vec::new(),
        invalid: 0,
        gap: false,
        pending: 0,
        limited: false,
    };
    for _ in 0..BATCH {
        let Some(end) = data.iter().position(|&x| x == b'\n') else {
            if b.cursor.skipping || data.len() > LINE {
                b.invalid += u64::from(!b.cursor.skipping);
                b.cursor.skipping = true;
                b.cursor.offset += data.len() as u64;
            }
            return b;
        };
        if !b.cursor.skipping {
            if cfg.journal() {
                let line = &data[..end];
                if end <= LINE
                    && let Some((code, signal, id)) = journal::decode(line, now)
                {
                    b.codes.push(code);
                    b.signals.push(signal);
                    b.journal_ids.push(id);
                } else {
                    b.invalid += 1;
                }
            } else if cfg.normalized() {
                let line = &data[..end];
                if end <= LINE
                    && line.first() == Some(&b'{')
                    && line.iter().filter(|b| matches!(b, b'{' | b'[')).count() == 1
                    && let Some((code, signal)) = rules::Signal::decode(line, now, cfg)
                {
                    b.codes.push(code);
                    b.signals.push(signal);
                } else {
                    b.invalid += 1
                }
            } else if let Some(code) = normalize(&data[..end]) {
                b.codes.push(code)
            } else {
                b.invalid += 1
            }
        }
        b.cursor.skipping = false;
        b.cursor.offset += (end + 1) as u64;
        data = &data[end + 1..];
    }
    b.limited = !data.is_empty();
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_arbitrary_bytes() {
        let mut seed = 42u32;
        for n in 0..1024 {
            let mut bytes = vec![0; n * 9];
            for byte in &mut bytes {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                *byte = (seed >> 24) as u8;
            }
            let b = parse(Cursor::default(), &bytes);
            assert!(
                b.codes.len() + b.invalid as usize <= BATCH
                    && b.cursor.offset <= bytes.len() as u64
            );
        }
    }
    #[test]
    fn backpressure_preserves_tail() {
        let b = parse(Cursor::default(), &[b'\n'; BATCH + 1]);
        assert!(b.limited && b.invalid == 128 && b.cursor.offset == 128)
    }
}
