//! Offline, owner-only evidence. No raw configuration or stored identifiers in output.
use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};

pub fn capabilities() {
    println!(
        "{}",
        json!({
            "schema":1,"version":env!("CARGO_PKG_VERSION"),"mode":"monitor-only",
            "remote_admin":false,"firewall":false,"telemetry":false,
            "inspection":"offline","automatic_repair":false,"scanner":"opt_in_printable_ascii",
            "limits":{"events":4096,"alerts":128,"audit":256,"source_bytes":16777216,
                "state_bytes":8388608,"line_bytes":8192,"batch":128,"retention_hours":24},
            "qualification":"held"
        })
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        use std::fmt::Write;
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn digest(path: &str, limit: u64) -> io::Result<String> {
    let f = open_input(path)?;
    let stamp = |m: fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.ctime(),
            m.ctime_nsec(),
            m.mode(),
        )
    };
    let before = stamp(f.metadata()?);
    require(before.2 <= limit)?;
    let mut hash = Sha256::new();
    let mut buf = [0; 16384];
    let mut n = 0;
    let mut input = f.take(limit + 1);
    loop {
        let got = input.read(&mut buf)?;
        if got == 0 {
            break;
        }
        hash.update(&buf[..got]);
        n += got as u64;
    }
    let f = input.into_inner();
    require(
        n == before.2
            && stamp(f.metadata()?) == before
            && stamp(open_input(path)?.metadata()?) == before,
    )?;
    Ok(hex(&hash.finalize()))
}

pub fn inspect(expected: Option<&str>) -> io::Result<u8> {
    let settings = digest("aevr.toml", 65536)?;
    let cfg = config()?;
    let state = digest("state.db", 8388608)?;
    let summary = store::inspect(cfg.retention()).map_err(|_| io::ErrorKind::InvalidData)?;
    require(state == digest("state.db", 8388608)? && settings == digest("aevr.toml", 65536)?)?;
    let seal = hex(&Sha256::digest(format!(
        "aevr-offline-v1\n{settings}\n{state}\n"
    )));
    let matches = expected.map(|v| v == seal);
    let review = matches == Some(false) || summary["review"] == true;
    println!(
        "{}",
        json!({"schema":1,"offline":true,"configured":{
        "source":match cfg.source{None=>"off",Some(Source::Fixture)=>"fixture",Some(Source::Normalized)=>"normalized",Some(Source::Journal)=>"journal"},
        "retention_hours":cfg.retention()/3600,"scanner":cfg.scanner,"integrity":cfg.integrity,
        "attribution":cfg.direct||cfg.proxy.is_some(),"handoff":cfg.producer_uid.is_some()},
        "state":summary,"config_sha256":settings,"database_sha256":state,"receipt":seal,
        "matches":matches,"next":if review {"Review drift, time and unresolved findings before reuse."} else {"Verify the receipt against independent records before recovery."}})
    );
    Ok(if review { 2 } else { 0 })
}
