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
    if line.len() > LINE || line.iter().filter(|b| matches!(b, b'{' | b'[')).count() != 1 {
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
}

pub struct Batch {
    pub cursor: Cursor,
    pub codes: Vec<u8>,
    pub invalid: u64,
    pub gap: bool,
    pub pending: u64,
    pub limited: bool,
}

pub fn collect(previous: Option<Cursor>) -> io::Result<Batch> {
    let file = open_input("events.jsonl")?;
    let m = file.metadata()?;
    let mut c = previous.unwrap_or_default();
    let gap = previous.is_some() && (c.dev != m.dev() || c.ino != m.ino() || c.offset > m.len());
    if gap || previous.is_none() {
        c = Cursor {
            dev: m.dev(),
            ino: m.ino(),
            offset: if gap { 0 } else { m.len() },
            skipping: false,
        };
        if c.offset != 0 {
            let mut last = [0];
            file.read_exact_at(&mut last, c.offset - 1)?;
            c.skipping = last[0] != b'\n';
        }
    }
    let mut bytes = [0; WINDOW];
    let n = file.read_at(&mut bytes, c.offset)?;
    let mut b = parse(c, &bytes[..n]);
    b.gap = gap;
    b.pending = m.len().saturating_sub(b.cursor.offset);
    b.limited |= b.pending > LINE as u64;
    Ok(b)
}

fn parse(cursor: Cursor, mut data: &[u8]) -> Batch {
    let mut b = Batch {
        cursor,
        codes: Vec::with_capacity(BATCH),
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
            if let Some(code) = normalize(&data[..end]) {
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
