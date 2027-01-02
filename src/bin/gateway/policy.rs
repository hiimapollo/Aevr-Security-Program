use super::*;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
};

#[derive(Default)]
struct Bucket {
    credit: u64,
    last: u64,
}

type Client = (Option<IpAddr>, Option<u32>);

struct Window {
    route: &'static str,
    end: u64,
    affected: u64,
    incomplete: bool,
}

// Store typed completions in the bounded ring. JSON encoding belongs to
// explicit audit reads, not the per-request critical section.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum Event {
    Control(Value),
    Request {
        ms: u64,
        #[serde(serialize_with = "request_id")]
        id: u128,
        route: &'static str,
        reason: &'static str,
        code: u16,
        delivered: bool,
    },
}
fn request_id<S: serde::Serializer>(id: &u128, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&format_args!("{id:032x}"))
}

impl From<Value> for Event {
    fn from(value: Value) -> Self {
        Self::Control(value)
    }
}

#[derive(Default, serde::Serialize)]
struct RouteStats {
    attempted: u64,
    rejected: u64,
    succeeded: u64,
    client_limit: u64,
    route_limit: u64,
    shared_limit: u64,
    bypass: u64,
}

struct Reserve {
    credit: u64,
    last: u64,
    burst: u64,
    rate: u64,
}
impl Reserve {
    fn new(burst: u64, rate: u64) -> Self {
        Self {
            credit: burst * 1000,
            last: 0,
            burst: burst * 1000,
            rate,
        }
    }
    fn refill(&mut self, now: u64) {
        self.credit =
            (self.credit + now.saturating_sub(self.last).min(10000) * self.rate).min(self.burst);
        self.last = now;
    }
}

struct Edge {
    routes: [Reserve; 2],
    shared: Reserve,
    stats: [RouteStats; 3],
}

fn slot(route: &str) -> usize {
    match route {
        "login" => 0,
        "api" => 1,
        _ => 2,
    }
}

impl Edge {
    // Debit both or neither. A saturated client cannot drain the shared pool.
    fn check(&mut self, r: &http::Request, now: u64, reason: &'static str) -> &'static str {
        let i = slot(r.route);
        let stats = &mut self.stats[i];
        match reason {
            "excluded" => {
                stats.bypass += 1;
                return reason;
            }
            "would_limit" => {
                stats.client_limit += 1;
                return reason;
            }
            "within_budget" if i < 2 => {}
            _ => return reason,
        }
        let cost = if r.assessment.costly { 4000 } else { 1000 };
        let route = &mut self.routes[i];
        route.refill(now);
        self.shared.refill(now);
        if route.credit < cost {
            stats.route_limit += 1;
            "route_budget"
        } else if self.shared.credit < cost {
            stats.shared_limit += 1;
            "shared_budget"
        } else {
            route.credit -= cost;
            self.shared.credit -= cost;
            reason
        }
    }
}

#[derive(Default)]
pub struct Policy {
    edge: Option<Edge>,
    pending: VecDeque<Job>,
    pub waiting: [bool; WORKERS],
    pub stopping: bool,
    buckets: [HashMap<Client, Bucket>; 2],
    preview: Option<Window>,
    lease: Option<Window>,
    failures: u32,
    open_until: u64,
    probe: bool,
    generation: u64,
    events: VecDeque<Event>,
    evicted: u64,
    completed: u64,
    forwarded: u64,
    blocked: u64,
    limited: u64,
    pressure: u64,
    congested: u64,
    invalid: u64,
    unknown: u64,
    matches: u64,
    expensive: u64,
    origin_errors: u64,
    last_origin_success: Option<u64>,
    delivery_errors: u64,
    active: u32,
    peak: u32,
}

pub struct Decision {
    pub reason: &'static str,
    pub reject: Option<u16>,
    pub generation: u64,
}

impl Policy {
    pub fn new(edge: bool) -> Self {
        Self {
            edge: edge.then(|| Edge {
                routes: [Reserve::new(10, 4), Reserve::new(14, 5)],
                shared: Reserve::new(16, 6),
                stats: Default::default(),
            }),
            ..Self::default()
        }
    }

    fn log(&mut self, item: impl Into<Event>) {
        if self.events.len() == 64 {
            self.events.pop_front();
            self.evicted += 1;
        }
        self.events.push_back(item.into());
    }

    // Admission, claim, completion and control share the same mutex. There
    // is no instant when a claimed job is absent from both queue and active.
    pub fn admit(&mut self, job: Job) -> Result<Option<usize>, Job> {
        if self.stopping || self.pending.len() >= 4 {
            return Err(job);
        }
        self.pending.push_back(job);
        let wake = self.waiting.iter().position(|v| *v);
        if let Some(i) = wake {
            self.waiting[i] = false;
        }
        Ok(wake)
    }

    pub fn claim(&mut self) -> Option<Job> {
        let j = self.pending.pop_front()?;
        self.started();
        Some(j)
    }

    pub fn shutdown(&mut self, now: u64) {
        self.stopping = true;
        self.control("revoke", now, false);
    }

    fn idle(&self) -> bool {
        self.pending.is_empty() && self.active == 0 && !self.stopping
    }

    fn expire(&mut self, now: u64) {
        if self.lease.as_ref().is_some_and(|l| now >= l.end) {
            let route = self.lease.take().unwrap().route;
            self.log(json!({"ms":now,"event":"expired","route":route}));
        }
        if self.preview.as_ref().is_some_and(|l| now >= l.end) {
            self.preview = None;
            self.log(json!({"ms":now,"event":"preview_ended"}));
        }
    }

    pub fn control(&mut self, line: &str, now: u64, enabled: bool) -> Value {
        self.expire(now);
        let parts: Vec<_> = line.split(' ').collect();
        let route = match parts.get(1) {
            Some(&"login") => "login",
            Some(&"api") => "api",
            _ => "",
        };
        let previous = self
            .lease
            .as_ref()
            .or(self.preview.as_ref())
            .map(|w| w.route);
        let result = match parts.as_slice() {
            ["status"] => return self.status(now, enabled),
            ["audit"] => return json!({"evicted":self.evicted,"records":self.events}),
            ["preview", _] if !route.is_empty() && self.lease.is_none() && self.idle() => {
                self.preview = Some(Window {
                    route,
                    end: now + 15000,
                    affected: 0,
                    incomplete: false,
                });
                "preview"
            }
            ["lease", _, seconds]
                if enabled
                    && self.open_until == 0
                    && self.idle()
                    && !route.is_empty()
                    && self.lease.is_none()
                    && self
                        .preview
                        .as_ref()
                        .is_some_and(|p| p.route == route && p.affected > 0 && !p.incomplete)
                    && seconds
                        .parse::<u64>()
                        .is_ok_and(|v| (1..=30).contains(&v) && v.to_string() == *seconds) =>
            {
                self.preview = None;
                self.lease = Some(Window {
                    route,
                    end: now + 1000 * seconds.parse::<u64>().unwrap(),
                    affected: 0,
                    incomplete: false,
                });
                "leased"
            }
            ["revoke"] => {
                self.lease = None;
                self.preview = None;
                "revoked"
            }
            _ => "denied",
        };
        let route = if result == "revoked" {
            previous.unwrap_or("")
        } else {
            route
        };
        self.log(json!({"ms":now,"event":result,"route":route,"end_ms":self.lease.as_ref().map(|l|l.end)}));
        json!({"result":result})
    }

    fn status(&self, now: u64, enabled: bool) -> Value {
        let mut out = json!({"ms":now,"mode":if self.lease.is_some(){"lease"}else{"shadow"},
          "lease_gate_enabled":enabled,"last_origin_success_ms":self.last_origin_success,"lease":self.lease.as_ref().map(|l|l.route),
          "remaining_ms":self.lease.as_ref().map(|l|l.end-now),
          "preview":self.preview.as_ref().map(|p|p.route),"affected":self.preview.as_ref().map(|p|p.affected),
          "preview_incomplete":self.preview.as_ref().map(|p|p.incomplete),
          "completed":self.completed,"origin_attempts":self.forwarded,"would_limit":self.limited,
          "blocked":self.blocked,"key_pressure":self.pressure,"congested":self.congested,
          "invalid":self.invalid,"unknown_routes":self.unknown,"contract_matches":self.matches,"expensive":self.expensive,
          "behavior":if self.limited>0{"budget_exceeded"}else{"unknown"},"bot_confidence":"unknown","origin_errors":self.origin_errors,"delivery_errors":self.delivery_errors,
          "queued":self.pending.len(),"outstanding":self.pending.len()+self.active as usize,
          "active":self.active,"peak":self.peak,"keys":self.buckets.each_ref().map(HashMap::len),
          "circuit":if self.open_until>now{"open"}else if self.open_until>0{"probe"}else{"closed"},
          "audit_evicted":self.evicted});
        if let Some(edge) = &self.edge {
            out["edge"] = json!({"login":edge.stats[0],"api":edge.stats[1],"admin":edge.stats[2]});
        }
        out
    }

    fn take(&mut self, r: &http::Request, now: u64, allow: &[IpAddr]) -> &'static str {
        if r.route == "admin" || r.client.is_some_and(|ip| allow.contains(&ip)) {
            return "excluded";
        }
        let (index, burst, rate) = if r.route == "login" {
            (0, 4000, 1)
        } else {
            (1, 8000, 4)
        };
        let key = (r.client, r.assessment.subject);
        let cost = if r.assessment.costly { 4000 } else { 1000 };
        let map = &mut self.buckets[index];
        if !map.contains_key(&key) && map.len() >= 128 {
            map.retain(|_, b| now.saturating_sub(b.last) < 10000);
            if map.len() >= 128 {
                self.pressure += 1;
                if let Some(p) = &mut self.preview
                    && p.route == r.route
                {
                    p.incomplete = true;
                }
                return "key_pressure";
            }
        }
        let b = map.entry(key).or_insert(Bucket {
            credit: burst,
            last: now,
        });
        b.credit = (b.credit + now.saturating_sub(b.last).min(10000) * rate).min(burst);
        b.last = now;
        if b.credit < cost {
            self.limited += 1;
            if let Some(p) = &mut self.preview
                && p.route == r.route
            {
                p.affected += 1;
            }
            "would_limit"
        } else {
            b.credit -= cost;
            "within_budget"
        }
    }

    pub fn decide(&mut self, r: &http::Request, now: u64, allow: &[IpAddr]) -> Decision {
        self.expire(now);
        let mut reason = self.take(r, now, allow);
        if let Some(edge) = &mut self.edge {
            reason = edge.check(r, now, reason);
            if matches!(reason, "route_budget" | "shared_budget") {
                self.limited += 1;
                if let Some(p) = &mut self.preview
                    && p.route == r.route
                {
                    p.affected += 1;
                }
            }
        }
        let limited = matches!(reason, "route_budget" | "shared_budget" | "would_limit");
        let enforce = self.lease.as_ref().is_some_and(|l| l.route == r.route);
        self.expensive += u64::from(r.assessment.costly);
        if let Some(finding) = r.assessment.finding {
            self.matches += 1;
            if let Some(p) = &mut self.preview
                && p.route == r.route
                && !limited
            {
                p.affected += 1
            }
            if reason != "key_pressure" {
                reason = finding;
            }
        }
        let reject = if enforce && r.assessment.finding.is_some() {
            self.blocked += 1;
            Some(if r.assessment.finding == Some("body_budget") {
                413
            } else {
                422
            })
        } else if enforce && matches!(reason, "route_budget" | "shared_budget") {
            self.blocked += 1;
            Some(503)
        } else if enforce && reason == "would_limit" {
            self.blocked += 1;
            reason = "rate_limit";
            Some(429)
        } else if enforce && reason == "key_pressure" {
            Some(503)
        } else if self.open_until > now || self.probe {
            reason = "circuit_open";
            Some(503)
        } else {
            self.probe = self.open_until > 0;
            self.forwarded += 1;
            None
        };
        Decision {
            reason,
            reject,
            generation: self.generation,
        }
    }

    fn started(&mut self) {
        self.active += 1;
        self.peak = self.peak.max(self.active);
    }

    pub fn finish(
        &mut self,
        now: u64,
        id: u128,
        route: &'static str,
        d: &Decision,
        code: u16,
        delivered: bool,
    ) {
        if d.reason == "congested" {
            self.congested += 1;
        } else {
            self.active -= 1;
        }
        if d.reason == "unknown_route" {
            self.unknown += 1;
        }
        if matches!(d.reason, "invalid" | "unknown_route") {
            self.invalid += 1;
        }
        if (code >= 500 || !delivered)
            && let Some(p) = &mut self.preview
        {
            p.incomplete = true;
        }
        if !delivered {
            self.delivery_errors += 1;
        }
        if let Some(edge) = &mut self.edge
            && route != "none"
        {
            let m = &mut edge.stats[slot(route)];
            if d.reject.is_none() {
                m.attempted += 1;
                m.succeeded += u64::from(code == 200);
            } else {
                m.rejected += 1;
            }
        }
        if d.reject.is_none() {
            let failed = code >= 500;
            if failed {
                self.origin_errors += 1;
            }
            if d.generation == self.generation {
                if failed {
                    self.failures += 1;
                    if self.failures >= 3 || self.probe {
                        self.open_until = now + 1000;
                        self.generation += 1;
                        self.failures = 0;
                    }
                } else {
                    self.last_origin_success = Some(now);
                    self.failures = 0;
                    self.open_until = 0;
                }
                self.probe = false;
            }
        }
        self.completed += 1;
        self.log(Event::Request {
            ms: now,
            id,
            route,
            reason: d.reason,
            code,
            delivered,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn login() -> http::Request {
        http::Request {
            route: "login",
            client: None,
            assessment: Default::default(),
            wire: Vec::new(),
        }
    }
    #[test]
    fn route_denial_preserves_shared_capacity() {
        let mut p = Policy::new(true);
        let edge = p.edge.as_mut().unwrap();
        for _ in 0..10 {
            assert_eq!(edge.check(&login(), 0, "within_budget"), "within_budget");
        }
        assert_eq!(edge.check(&login(), 249, "within_budget"), "route_budget");
        assert_eq!(edge.shared.credit, 7494);
        assert_eq!(edge.check(&login(), 250, "within_budget"), "within_budget");
    }
    #[test]
    fn shared_denial_does_not_charge_other_route() {
        let mut p = Policy::new(true);
        let edge = p.edge.as_mut().unwrap();
        edge.shared.credit = 0;
        let mut r = login();
        r.route = "api";
        r.assessment.costly = true;
        assert_eq!(edge.check(&r, 666, "within_budget"), "shared_budget");
        assert_eq!(edge.routes[1].credit, 14000);
        assert_eq!(edge.check(&r, 667, "within_budget"), "within_budget");
        assert_eq!(edge.routes[1].credit, 10000);
    }
    #[test]
    fn exhausted_client_cannot_deplete_aggregate() {
        let mut p = Policy::new(true);
        for _ in 0..9 {
            p.decide(&login(), 0, &[]);
        }
        let e = p.edge.unwrap();
        assert_eq!((e.routes[0].credit, e.shared.credit), (6000, 12000));
        assert_eq!(e.stats[0].client_limit, 5);
    }
    #[test]
    fn shared_budget_is_not_a_cross_route_grant() {
        let mut p = Policy::new(true);
        p.control("preview login", 0, true);
        for _ in 0..5 {
            p.decide(&login(), 0, &[]);
        }
        assert_eq!(p.control("lease login 1", 0, true)["result"], "leased");
        p.edge.as_mut().unwrap().shared.credit = 0;
        let mut api = login();
        api.route = "api";
        let d = p.decide(&api, 1, &[]);
        assert_eq!((d.reason, d.reject), ("shared_budget", None));
    }
    #[test]
    fn preview_deadline_is_exclusive() {
        let mut p = Policy::default();
        p.control("preview login", 100, true);
        for _ in 0..5 {
            p.decide(&login(), 101, &[]);
        }
        assert_eq!(p.status(102, true)["affected"], 1);
        assert_eq!(p.control("lease login 10", 15100, true)["result"], "denied");
        assert!(p.preview.is_none());
    }
    #[test]
    fn fractional_credit_never_rounds_up() {
        let mut p = Policy::default();
        for _ in 0..4 {
            assert_eq!(p.take(&login(), 0, &[]), "within_budget");
        }
        for t in 1..1000 {
            assert_eq!(p.take(&login(), t, &[]), "would_limit");
        }
        assert_eq!(p.take(&login(), 1000, &[]), "within_budget");
    }
    #[test]
    fn old_success_cannot_clear_open_circuit() {
        let mut p = Policy::default();
        let d = p.decide(&login(), 0, &[]);
        for code in [502, 502, 504, 200] {
            p.started();
            p.finish(1, 1, "login", &d, code, true);
        }
        assert_eq!(p.decide(&login(), 1000, &[]).reason, "circuit_open");
        let probe = p.decide(&login(), 1001, &[]);
        assert!(probe.reject.is_none());
        assert_eq!(p.decide(&login(), 1001, &[]).reject, Some(503));
        p.started();
        p.finish(1002, 1, "login", &probe, 502, true);
        assert_eq!(p.decide(&login(), 1003, &[]).reason, "circuit_open");
    }
}

#[cfg(test)]
mod admission {
    use super::*;

    fn job(n: u8) -> Job {
        let (s, _peer) = UnixStream::pair().unwrap();
        Job {
            s,
            id: n.into(),
            end: Instant::now() + INPUT_BUDGET,
        }
    }
    fn preview() -> Policy {
        let mut p = Policy::default();
        assert_eq!(p.control("preview api", 0, true)["result"], "preview");
        let r = http::Request {
            route: "api",
            client: None,
            assessment: Default::default(),
            wire: vec![],
        };
        for _ in 0..9 {
            p.decide(&r, 0, &[]);
        }
        assert_eq!(p.status(0, true)["affected"], 1);
        p
    }

    #[test]
    fn queued_before_worker_runs_cannot_be_overtaken() {
        let mut p = preview();
        assert!(p.admit(job(1)).is_ok());
        assert_eq!(p.active, 0);
        assert_eq!(p.control("lease api 5", 1, true)["result"], "denied");
        assert_eq!(p.control("preview login", 1, true)["result"], "denied");
        let j = p.claim().unwrap();
        assert_eq!(p.status(2, true)["outstanding"], 1);
        assert_eq!(p.control("lease api 5", 2, true)["result"], "denied");
        p.finish(
            3,
            j.id,
            "api",
            &Decision {
                reason: "would_limit",
                reject: None,
                generation: 0,
            },
            200,
            true,
        );
        assert_eq!(p.control("lease api 5", 4, true)["result"], "leased");
    }

    #[test]
    fn bounded_fifo_and_shutdown_drain() {
        let mut p = Policy::default();
        for i in 0..4 {
            assert!(p.admit(job(i)).is_ok());
        }
        assert_eq!(p.admit(job(4)).unwrap_err().id, 4);
        p.stopping = true;
        for i in 0..4 {
            assert_eq!(p.claim().unwrap().id, i as u128);
        }
        assert!(p.admit(job(5)).is_err());
        assert!(p.claim().is_none());
    }

    #[test]
    fn lost_control_cancels_lease_before_drain() {
        let mut p = preview();
        assert_eq!(p.control("lease api 5", 1, true)["result"], "leased");
        assert!(p.admit(job(1)).is_ok());
        p.shutdown(2);
        assert!(p.admit(job(2)).is_err());
        assert!(p.claim().is_some());
        assert!(p.lease.is_none() && p.preview.is_none());
        assert_eq!(p.control("preview api", 3, true)["result"], "denied");
    }

    #[test]
    fn revocation_precedes_waiting_jobs() {
        let mut p = preview();
        assert_eq!(p.control("lease api 5", 1, true)["result"], "leased");
        assert!(p.admit(job(1)).is_ok());
        assert_eq!(p.control("revoke", 2, true)["result"], "revoked");
        let _j = p.claim().unwrap();
        let r = http::Request {
            route: "api",
            client: None,
            assessment: Default::default(),
            wire: vec![],
        };
        let d = p.decide(&r, 3, &[]);
        assert_eq!(d.reason, "would_limit");
        assert_eq!(d.reject, None);
    }

    #[test]
    fn failed_delivery_invalidates_preview_before_idle() {
        let mut p = preview();
        assert!(p.admit(job(1)).is_ok());
        let j = p.claim().unwrap();
        p.finish(
            1,
            j.id,
            "api",
            &Decision {
                reason: "within_budget",
                reject: None,
                generation: 0,
            },
            200,
            false,
        );
        assert!(p.idle());
        assert_eq!(p.control("lease api 5", 2, true)["result"], "denied");
        let log = p.control("audit", 3, true);
        assert_eq!(log["records"][1]["delivered"], false);
        assert_eq!(log["records"][1]["id"], "00000000000000000000000000000001");
    }
}
