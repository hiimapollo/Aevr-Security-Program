//! Curated journalctl JSON exports. Metadata checks require a trusted writer.
use crate::rules::{Signal, valid};
use serde::Deserialize;
use std::{
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::LazyLock,
};

static ALIASES: LazyLock<RandomState> = LazyLock::new(RandomState::new);
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<'a> {
    #[serde(rename = "_UID")]
    uid: &'a str,
    #[serde(rename = "_COMM")]
    comm: &'a str,
    #[serde(rename = "_SYSTEMD_UNIT")]
    unit: &'a str,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    time: &'a str,
    #[serde(rename = "__MONOTONIC_TIMESTAMP")]
    monotonic: &'a str,
    #[serde(rename = "__CURSOR")]
    cursor: &'a str,
    #[serde(rename = "_BOOT_ID")]
    boot: &'a str,
    #[serde(rename = "__SEQNUM")]
    sequence: Option<&'a str>,
    #[serde(rename = "__SEQNUM_ID")]
    sequence_id: Option<&'a str>,
    #[serde(rename = "MESSAGE")]
    message: &'a str,
}

fn number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}
pub fn decode(bytes: &[u8], now: u64) -> Option<(u8, Signal, u64)> {
    if bytes.first() != Some(&b'{')
        || bytes.iter().filter(|b| matches!(b, b'{' | b'[')).count() != 1
    {
        return None;
    }
    let r: Record = serde_json::from_slice(bytes).ok()?;
    match (r.sequence, r.sequence_id) {
        (None, None) => (),
        (Some(s), Some(id))
            if number(s)? > 0 && id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()) => {}
        _ => return None,
    }
    let at = number(r.time)? / 1_000_000;
    number(r.monotonic)?;
    if now.checked_sub(at)? > 30
        || r.uid != "0"
        || !matches!(r.comm, "sshd" | "sshd-session")
        || r.unit != "ssh.service"
        || r.cursor.is_empty()
        || r.cursor.len() > 512
        || r.boot.len() != 32
        || !r.boot.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let (success, body) = if let Some(s) = r.message.strip_prefix("Accepted password for ") {
        (true, s)
    } else {
        (false, r.message.strip_prefix("Failed password for ")?)
    };
    let (account, remote) = body.split_once(" from ")?;
    if account.is_empty()
        || account.len() > 64
        || !account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return None;
    }
    let (addr, port) = remote.strip_suffix(" ssh2")?.split_once(" port ")?;
    let peer: IpAddr = addr.parse().ok()?;
    if !valid(peer) || !(1..=65535).contains(&number(port)?) {
        return None;
    }
    // Random process-local key for correlation only. No username or alias in storage.
    Some((
        if success { 1 } else { 2 },
        Signal::Auth {
            v: 2,
            at,
            peer,
            account: ALIASES.hash_one(account),
            success,
        },
        ALIASES.hash_one(r.cursor),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> serde_json::Value {
        json!({"__REALTIME_TIMESTAMP":"100000000","__MONOTONIC_TIMESTAMP":"53","__CURSOR":"s=1",
   "_BOOT_ID":"11111111111111111111111111111111","_COMM":"sshd-session","_UID":"0",
   "_SYSTEMD_UNIT":"ssh.service","MESSAGE":"Accepted password for fixtureuser from 2001:db8::1 port 65535 ssh2"})
    }
    #[test]
    fn accepted_ipv6() {
        let (_, e, _) = decode(fixture().to_string().as_bytes(), 100).unwrap();
        assert!(matches!(e, Signal::Auth { success: true, .. }));
    }
    #[test]
    fn origin_fields() {
        for (key, value) in [
            ("_UID", "1001"),
            ("_COMM", "other"),
            ("_SYSTEMD_UNIT", "test.service"),
            ("_BOOT_ID", "0"),
            ("__CURSOR", ""),
            ("__SEQNUM", "1"),
        ] {
            let mut v = fixture();
            v[key] = json!(value);
            assert!(decode(v.to_string().as_bytes(), 100).is_none());
        }
    }
    #[test]
    fn clock_boundaries() {
        let line = fixture().to_string();
        assert!(decode(line.as_bytes(), 99).is_none());
        assert!(decode(line.as_bytes(), 130).is_some());
        assert!(decode(line.as_bytes(), 131).is_none());
    }
    #[test]
    fn reject_tail_and_non_password() {
        let mut v = fixture();
        for msg in [
            "Failed password for name from 192.0.2.1 port 65536 ssh2",
            "Accepted password for name from 192.0.2.1 port 22 ssh2 extra",
            "Accepted publickey for name from 192.0.2.1 port 22 ssh2",
            "Failed password for invalid user name from 192.0.2.1 port 22 ssh2",
        ] {
            v["MESSAGE"] = json!(msg);
            assert!(decode(v.to_string().as_bytes(), 100).is_none());
        }
    }
    #[test]
    fn key_fingerprint_is_out_of_profile() {
        let mut v = fixture();
        v["MESSAGE"] = json!(
            "Accepted publickey for fixture from 192.0.2.2 port 2222 ssh2: ED25519 SHA256:fixture"
        );
        assert!(decode(v.to_string().as_bytes(), 100).is_none());
    }
    #[test]
    fn invalid_user_is_not_an_account() {
        let mut v = fixture();
        v["MESSAGE"] = json!("Invalid user fixture from 192.0.2.2 port 22");
        assert!(decode(v.to_string().as_bytes(), 100).is_none());
    }
    #[test]
    fn arbitrary_truncations() {
        let text = fixture().to_string();
        for i in 0..text.len() {
            assert!(decode(&text.as_bytes()[..i], 100).is_none());
        }
    }
}
