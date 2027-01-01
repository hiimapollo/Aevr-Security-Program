//! One reviewed template. No expression evaluation, regex or dynamic destinations.
use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    version: u8,
    method: String,
    host: String,
    path: String,
    max_bytes: usize,
    max_units: u16,
    costly_from: u16,
    flag_priority: bool,
    #[serde(skip)]
    pub hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Order {
    item: u32,
    units: u16,
    priority: bool,
}

#[derive(Default)]
pub struct Assessment {
    pub subject: Option<u32>,
    pub finding: Option<&'static str>,
    pub costly: bool,
}

fn decode(data: &[u8]) -> io::Result<Contract> {
    let mut p: Contract = serde_json::from_slice(data)?;
    require(
        data.len() <= 1024
            && data.trim_ascii().starts_with(b"{")
            && p.version == 1
            && p.method == "POST"
            && p.host == "gateway.test"
            && p.path == "/api"
            && (64..=2048).contains(&p.max_bytes)
            && (2..=1000).contains(&p.max_units)
            && (2..=p.max_units).contains(&p.costly_from),
    )?;
    p.hash = Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(p)
}

pub fn load() -> io::Result<Contract> {
    use rustix::fs::{Mode, OFlags, open};
    use std::os::fd::AsRawFd;
    let pin = File::from(open(
        "contract.json",
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let m = pin.metadata()?;
    require(m.is_file() && m.nlink() == 1 && private(&m, 0o600) && m.len() <= 1024)?;
    let mut buf = Vec::new();
    File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?
        .take(1025)
        .read_to_end(&mut buf)?;
    let after = fs::symlink_metadata("contract.json")?;
    require(
        (m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len())
            == (
                after.dev(),
                after.ino(),
                after.ctime(),
                after.ctime_nsec(),
                buf.len() as u64,
            ),
    )?;
    decode(&buf)
}

impl Contract {
    fn evaluate(&self, order: &Order, size: usize) -> Assessment {
        let finding = if size > self.max_bytes {
            Some("body_budget")
        } else if order.item == 0 || order.units == 0 || order.units > self.max_units {
            Some("range")
        } else if self.flag_priority && order.priority {
            Some("priority")
        } else {
            None
        };
        Assessment {
            finding,
            costly: order.units >= self.costly_from,
            ..Default::default()
        }
    }

    pub fn inspect(&self, body: &[u8]) -> Result<Assessment, u16> {
        // A typed flat object rejects duplicate (including escaped) field names,
        // nested objects, unknown fields, nulls, floats and trailing documents.
        if !body.trim_ascii().starts_with(b"{") {
            return Err(400);
        }
        let order: Order = serde_json::from_slice(body).map_err(|_| 400u16)?;
        Ok(self.evaluate(&order, body.len()))
    }

    pub fn tool(&self, replay: bool) -> io::Result<()> {
        let mut result = json!({"contract_sha256":self.hash,"version":self.version,"endpoint":"POST gateway.test/api",
            "max_bytes":self.max_bytes,"max_units":self.max_units,"costly_from":self.costly_from,
            "flag_priority":self.flag_priority,"scope":"flat order JSON only"});
        if replay {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Row {
                units: u16,
                priority: bool,
                bytes: usize,
                legitimate: bool,
            }
            let mut buf = Vec::new();
            io::stdin().take(16385).read_to_end(&mut buf)?;
            // Serde can deserialize structs from positional arrays. The wire
            // profile permits only an outer array of named scalar records.
            require(
                buf.len() <= 16384
                    && buf.trim_ascii().starts_with(b"[")
                    && buf.iter().filter(|&&c| c == b'[').count() == 1
                    && buf.iter().filter(|&&c| c == b'{').count() <= 128,
            )?;
            let rows: Vec<Row> = serde_json::from_slice(&buf)?;
            require((1..=128).contains(&rows.len()))?;
            let (mut hits, mut fp, mut cost) = (0, 0, 0);
            for row in &rows {
                require((1..=4096).contains(&row.bytes))?;
                let a = self.evaluate(
                    &Order {
                        item: 1,
                        units: row.units,
                        priority: row.priority,
                    },
                    row.bytes,
                );
                hits += usize::from(a.finding.is_some());
                fp += usize::from(a.finding.is_some() && row.legitimate);
                cost += usize::from(a.costly);
            }
            result["preview"] = json!({"rows":rows.len(),"matches":hits,"labeled_false_positives":fp,"expensive":cost,
                "excludes":"framing, item identity, transport, rate and timing"});
        }
        println!("{result}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Contract {
        decode(include_bytes!("../../../tests/contract.json")).unwrap()
    }
    #[test]
    fn flat_shape() {
        let p = policy();
        for s in [
            r#"{"item":1,"units":1,"priority":true,"\u0069tem":2}"#,
            r#"{"item":1,"units":1,"priority":{}}"#,
            r#"[1,1,false]"#,
            r#"{"item":1,"units":1,"priority":false}{}"#,
        ] {
            assert!(p.inspect(s.as_bytes()).is_err());
        }
    }
    #[test]
    fn bounded_noise() {
        let p = policy();
        for n in 0..4097 {
            let mut b = vec![b'{'; n];
            if n > 1 {
                b[1] = (n % 256) as u8
            }
            assert!(p.inspect(&b).is_err());
        }
    }
    #[test]
    fn precedence() {
        let p = policy();
        let r = Order {
            item: 1,
            units: 101,
            priority: true,
        };
        assert_eq!(p.evaluate(&r, 257).finding, Some("body_budget"));
        assert_eq!(p.evaluate(&r, 256).finding, Some("range"));
    }
}
