#![forbid(unsafe_code)]
//! Process-wide startup policy shared by all Rust entry points.
use std::{fs::File, io::Read};

fn clear_status(s: &[u8]) -> bool {
    [b"CapEff:", b"CapPrm:", b"CapInh:", b"CapAmb:"]
        .iter()
        .all(|label| {
            let mut entries = s
                .split(|c| *c == b'\n')
                .filter_map(|line| line.strip_prefix(*label));
            entries
                .next()
                .is_some_and(|v| v.trim_ascii() == b"0000000000000000")
                && entries.next().is_none()
        })
}

/// Require zero effective, permitted, inheritable and ambient bits. Cross-check
/// initialized v3 capget output with the full raw masks from kernel procfs.
pub fn unprivileged() -> bool {
    use caps::CapSet;
    use rustix::fs::{PROC_SUPER_MAGIC, fstatfs};
    let Ok(f) = File::open("/proc/thread-self/status") else {
        return false;
    };
    let mut data = Vec::new();
    fstatfs(&f).is_ok_and(|fs| fs.f_type == PROC_SUPER_MAGIC)
        && f.take(16385).read_to_end(&mut data).is_ok()
        && data.len() <= 16384
        && clear_status(&data)
        && [CapSet::Effective, CapSet::Permitted, CapSet::Inheritable]
            .into_iter()
            .all(|s| caps::read(None, s).is_ok_and(|set| set.is_empty()))
}

#[test]
fn require_all_masks_once_including_high_bits() {
    let ok=b"CapEff: 0000000000000000\nCapPrm: 0000000000000000\nCapInh: 0000000000000000\nCapAmb: 0000000000000000";
    assert!(clear_status(ok));
    assert!(!clear_status(&ok[..ok.len() - 1]));
    assert!(!clear_status(
        &[&ok[..], b"\nCapEff: 0000000000000000"].concat()
    ));
    let mut high = *ok;
    high[7] = b'8';
    assert!(!clear_status(&high));
}
