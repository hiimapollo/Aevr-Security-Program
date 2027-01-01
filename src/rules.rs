//! Versioned monitor-only rules. Peer keys live only in bounded volatile state.
use super::*;
use std::{collections::HashMap, net::IpAddr};

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    Login,
    Api,
    Admin,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Signal {
    Auth {
        v: u8,
        at: u64,
        peer: IpAddr,
        account: u64,
        success: bool,
    },
    Listener {
        v: u8,
        at: u64,
        port: u16,
        public: bool,
    },
    Remote {
        v: u8,
        at: u64,
        peer: IpAddr,
        port: u16,
        denied: bool,
    },
    Request {
        v: u8,
        at: u64,
        peer: IpAddr,
        client: Option<IpAddr>,
        route: Route,
        status: u16,
        ms: u32,
    },
}
pub(super) fn valid(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()
}
// An explicit NGINX JSON log format. Never parse raw headers or a free-form URI.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nginx<'a> {
    v: u8,
    time: &'a str,
    duration: &'a str,
    route: Route,
    peer: IpAddr,
    client: Option<IpAddr>,
    status: u16,
}
fn millis(text: &str) -> Option<u64> {
    let (whole, frac) = text.split_once('.')?;
    if whole.len() > 12
        || frac.len() != 3
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(whole.parse::<u64>().ok()? * 1000 + frac.parse::<u64>().ok()?)
}
impl Signal {
    pub fn decode(line: &[u8], now: u64, cfg: &Config) -> Option<(u8, Self)> {
        let signal: Self = match serde_json::from_slice(line) {
            Ok(e) => e,
            Err(_) => {
                let n: Nginx = serde_json::from_slice(line).ok()?;
                if n.v != 3 {
                    return None;
                }
                Self::Request {
                    v: 2,
                    at: millis(n.time)? / 1000,
                    ms: millis(n.duration)?.try_into().ok()?,
                    peer: n.peer,
                    client: n.client,
                    route: n.route,
                    status: n.status,
                }
            }
        };
        let (version, time, code, ok) = match signal {
            Self::Auth {
                v,
                at,
                peer,
                account,
                success,
            } => (
                v,
                at,
                if success { 1 } else { 2 },
                valid(peer) && (1..=65535).contains(&account),
            ),
            Self::Listener { v, at, port, .. } => (v, at, 5, port != 0),
            Self::Remote {
                v, at, peer, port, ..
            } => (v, at, 6, port != 0 && valid(peer)),
            Self::Request {
                v,
                at,
                peer,
                client,
                status,
                ms,
                ..
            } => {
                let edge = cfg.proxy == Some(peer.to_canonical());
                let chain = match client {
                    Some(ip) => edge && valid(ip) && ip.to_canonical() != peer.to_canonical(),
                    None => !edge,
                };
                (
                    v,
                    at,
                    7,
                    chain
                        && (100..=599).contains(&status)
                        && ms <= 300_000
                        && (edge || valid(peer)),
                )
            }
        };
        (ok && version == 2 && time <= now && now - time <= 30).then_some((code, signal))
    }
}

#[derive(Serialize)]
pub struct Rule {
    pub id: &'static str,
    severity: &'static str,
    confidence: &'static str,
    reason: &'static str,
}
const fn rule(
    id: &'static str,
    severity: &'static str,
    confidence: &'static str,
    reason: &'static str,
) -> Rule {
    Rule {
        id,
        severity,
        confidence,
        reason,
    }
}
// Persisted by index. Append only, or explicitly migrate existing databases.
pub const ROUTE_CAPACITY: usize = 2;
pub const RULES: [Rule; 11] = [
    rule(
        "auth.fail.v1",
        "medium",
        "medium",
        "Failure threshold reached for one account and origin within 60 seconds.",
    ),
    rule(
        "auth.change.v1",
        "medium",
        "low",
        "Successful login from a different origin after two successes from one origin. Check travel or shared access.",
    ),
    rule(
        "auth.sequence.v1",
        "high",
        "medium",
        "Successful login after a failure burst for this account and origin. Verify with the operator.",
    ),
    rule(
        "listener.public.v1",
        "high",
        "high",
        "A previously private TCP listener was reported public. Confirm intended exposure.",
    ),
    rule(
        "remote.denied.v1",
        "medium",
        "medium",
        "Five denied connections from one peer to one port within 60 seconds.",
    ),
    rule(
        "login.burst.v1",
        "medium",
        "low",
        "At least 12 login requests from one attributed client in ten seconds. Check NAT before considering limits.",
    ),
    rule(
        "api.burst.v1",
        "medium",
        "low",
        "At least 40 API requests from one attributed client in ten seconds. Review normal bursts.",
    ),
    rule(
        "route.errors.v1",
        "high",
        "medium",
        "At least six failures and at least 60 percent HTTP errors among ten or more requests within ten seconds.",
    ),
    rule(
        "route.slow.v1",
        "medium",
        "medium",
        "At least half of ten or more requests took two seconds or longer in ten seconds.",
    ),
    rule(
        "file.change.v1",
        "high",
        "high",
        "Selected file digest or metadata differs from the approved baseline.",
    ),
    rule(
        "route.volume.v1",
        "medium",
        "low",
        "Ten-second route volume reached 100 login or 400 API requests. Check capacity and review native rate limits in dry run.",
    ),
];

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
enum Key {
    Auth(u64, IpAddr),
    Login(u64),
    Port(u16),
    Remote(IpAddr, u16),
    Client(Route, IpAddr),
    Total(Route),
}
#[derive(Clone, Default)]
struct Bucket {
    start: u64,
    count: u32,
    errors: u32,
    slow: u32,
    origin: Option<IpAddr>,
    public: bool,
}

#[derive(Default, Clone)]
pub struct Engine {
    // Hard partitions prevent attacker-controlled cardinality in one family
    // from suppressing route-wide or unrelated critical observations.
    keys: [HashMap<Key, Bucket>; 6],
    pub client_drops: u64,
    pub recent: std::collections::VecDeque<u64>,
    pub dropped: u64,
}
#[derive(Clone, Copy)]
pub struct Finding {
    pub rule: usize,
    pub evidence: u32,
    pub scope: u8,
}

impl Engine {
    pub fn clear(&mut self) {
        self.keys.iter_mut().for_each(HashMap::clear);
    }
    fn bucket(&mut self, key: Key, now: u64, ttl: u64) -> Option<&mut Bucket> {
        let (pool, limit) = match key {
            Key::Total(_) => (0, ROUTE_CAPACITY),
            Key::Client(..) => (1, 128),
            Key::Auth(..) => (2, 128),
            Key::Login(_) => (3, 64),
            Key::Port(_) => (4, 64),
            Key::Remote(..) => (5, 126),
        };
        let keys = &mut self.keys[pool];
        if keys.len() >= limit && !keys.contains_key(&key) {
            if matches!(key, Key::Client(..)) {
                self.client_drops = self.client_drops.saturating_add(1);
            }
            self.dropped = self.dropped.saturating_add(1);
            return None;
        }
        let b = keys.entry(key).or_insert_with(|| Bucket {
            start: now,
            ..Bucket::default()
        });
        if now.saturating_sub(b.start) >= ttl {
            *b = Bucket {
                start: now,
                ..Bucket::default()
            }
        }
        Some(b)
    }
    pub fn age(&mut self, now: u64) {
        for keys in &mut self.keys {
            keys.retain(|k, b| {
                now.saturating_sub(b.start)
                    < match k {
                        Key::Client(..) | Key::Total(_) => 10,
                        Key::Login(_) | Key::Port(_) => 3600,
                        _ => 60,
                    }
            });
        }
    }
    pub fn observe(&mut self, event: Signal, now: u64, cfg: &Config, out: &mut Vec<Finding>) {
        let mut hit = |rule, evidence, scope| {
            out.push(Finding {
                rule,
                evidence,
                scope,
            })
        };
        match event {
            Signal::Auth {
                peer,
                account,
                success,
                ..
            } => {
                let peer = peer.to_canonical();
                if let Some(b) = self.bucket(Key::Auth(account, peer), now, 60) {
                    if success {
                        if b.count >= cfg.threshold() {
                            hit(2, b.count, 0)
                        }
                        b.count = 0;
                    } else {
                        b.count += 1;
                        if b.count == cfg.threshold() {
                            hit(0, b.count, 0)
                        }
                    }
                }
                if success && let Some(b) = self.bucket(Key::Login(account), now, 3600) {
                    if b.origin != Some(peer) {
                        if b.count >= 2 {
                            hit(1, b.count, 0)
                        }
                        b.origin = Some(peer);
                        b.count = 0;
                    }
                    b.count += 1;
                }
            }
            Signal::Listener { port, public, .. } => {
                if let Some(b) = self.bucket(Key::Port(port), now, 3600) {
                    if b.count > 0 && public && !b.public {
                        hit(3, u32::from(port), 0)
                    }
                    b.public = public;
                    b.count += 1;
                }
            }
            Signal::Remote {
                peer, port, denied, ..
            } => {
                if denied
                    && let Some(b) = self.bucket(Key::Remote(peer.to_canonical(), port), now, 60)
                {
                    b.count += 1;
                    if b.count == 5 {
                        hit(4, b.count, 0)
                    }
                }
            }
            Signal::Request {
                peer,
                client,
                route,
                status,
                ms,
                ..
            } => {
                let (scope, limit, volume, rule) = match route {
                    Route::Admin => return,
                    Route::Login => (1, 12, 100, 5),
                    Route::Api => (2, 40, 400, 6),
                };
                let origin = client.or_else(|| cfg.direct.then_some(peer));
                if let Some(b) = self.bucket(Key::Total(route), now, 10) {
                    b.count += 1;
                    if b.count == volume {
                        hit(10, b.count, scope)
                    }
                    b.errors += u32::from(status >= 400);
                    b.slow += u32::from(ms >= 2000);
                    if b.count >= 10 {
                        if b.errors * 10 >= b.count * 6 {
                            hit(7, b.errors, scope)
                        }
                        if b.slow * 2 >= b.count {
                            hit(8, b.slow, scope)
                        }
                    }
                }
                if let Some(ip) = origin
                    && let Some(b) = self.bucket(Key::Client(route, ip.to_canonical()), now, 10)
                {
                    b.count += 1;
                    if b.count == limit {
                        hit(rule, b.count, scope)
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiration_is_relative_to_first_observation() {
        let cfg = Config::default();
        let mut engine = Engine::default();
        let e = Signal::Remote {
            v: 2,
            at: 1,
            peer: "192.0.2.1".parse().unwrap(),
            port: 22,
            denied: true,
        };
        let mut out = Vec::new();
        for now in [59, 60, 61, 62, 118] {
            engine.observe(e, now, &cfg, &mut out);
        }
        assert_eq!(out.len(), 1);
        engine.age(119);
        assert!(engine.keys.iter().all(HashMap::is_empty));
    }
    #[test]
    fn stale_health_is_never_green() {
        let health = Health {
            sources: 1,
            storage_ok: true,
            readable: true,
            stale: true,
            ..Health::default()
        };
        assert!(!health.healthy());
    }
    #[test]
    fn fixed_precision_time() {
        assert_eq!(millis("2.005"), Some(2005));
        for bad in [
            "1.0",
            "-1.000",
            "1e3.000",
            "0.0000",
            "999999999999999999999.100",
        ] {
            assert!(millis(bad).is_none());
        }
    }
    #[test]
    fn normalized_input_mutations() {
        let cfg = Config {
            source: Some(Source::Normalized),
            ..Config::default()
        };
        let line = br#"{"v":2,"kind":"listener","at":10,"public":true,"port":443}"#;
        for i in 0..line.len() {
            for c in [0, 255, b'[', b'{', b'"', b':', b' '] {
                let mut data = line.to_vec();
                data[i] = c;
                data.push(b'\n');
                let batch = crate::intake::parse_batch(Default::default(), &data, &cfg, 10);
                assert_eq!(batch.codes.len() + batch.invalid as usize, 1);
                assert_eq!(batch.codes.len(), batch.signals.len());
            }
        }
    }
}
