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

struct Window {
    route: &'static str,
    end: u64,
    affected: u64,
    incomplete: bool,
}

#[derive(Default)]
pub struct Policy {
    buckets: [HashMap<Option<IpAddr>, Bucket>; 2],
    preview: Option<Window>,
    lease: Option<Window>,
    failures: u32,
    open_until: u64,
    probe: bool,
    generation: u64,
    events: VecDeque<Value>,
    evicted: u64,
    completed: u64,
    forwarded: u64,
    blocked: u64,
    limited: u64,
    pressure: u64,
    congested: u64,
    invalid: u64,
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
    fn log(&mut self, item: Value) {
        if self.events.len() == 64 {
            self.events.pop_front();
            self.evicted += 1;
        }
        self.events.push_back(item);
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
            ["preview", _] if !route.is_empty() && self.lease.is_none() => {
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
                    && self.active == 0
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
        json!({"ms":now,"mode":if self.lease.is_some(){"lease"}else{"shadow"},
          "lease_gate_enabled":enabled,"last_origin_success_ms":self.last_origin_success,"lease":self.lease.as_ref().map(|l|l.route),
          "remaining_ms":self.lease.as_ref().map(|l|l.end-now),
          "preview":self.preview.as_ref().map(|p|p.route),"affected":self.preview.as_ref().map(|p|p.affected),
          "preview_incomplete":self.preview.as_ref().map(|p|p.incomplete),
          "completed":self.completed,"origin_attempts":self.forwarded,"would_limit":self.limited,
          "blocked":self.blocked,"key_pressure":self.pressure,"congested":self.congested,
          "invalid":self.invalid,"origin_errors":self.origin_errors,"delivery_errors":self.delivery_errors,
          "active":self.active,"peak":self.peak,"keys":self.buckets.each_ref().map(HashMap::len),
          "circuit":if self.open_until>now{"open"}else if self.open_until>0{"probe"}else{"closed"},
          "audit_evicted":self.evicted})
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
        let map = &mut self.buckets[index];
        if !map.contains_key(&r.client) && map.len() >= 128 {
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
        let b = map.entry(r.client).or_insert(Bucket {
            credit: burst,
            last: now,
        });
        b.credit = (b.credit + now.saturating_sub(b.last).min(10000) * rate).min(burst);
        b.last = now;
        if b.credit < 1000 {
            self.limited += 1;
            if let Some(p) = &mut self.preview
                && p.route == r.route
            {
                p.affected += 1;
            }
            "would_limit"
        } else {
            b.credit -= 1000;
            "within_budget"
        }
    }

    pub fn decide(&mut self, r: &http::Request, now: u64, allow: &[IpAddr]) -> Decision {
        self.expire(now);
        let mut reason = self.take(r, now, allow);
        let enforce = self.lease.as_ref().is_some_and(|l| l.route == r.route);
        let reject = if enforce && reason == "would_limit" {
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

    pub fn started(&mut self) {
        self.active += 1;
        self.peak = self.peak.max(self.active);
    }

    pub fn finish(
        &mut self,
        now: u64,
        id: &str,
        route: &str,
        d: &Decision,
        code: u16,
        delivered: bool,
    ) {
        if d.reason == "congested" {
            self.congested += 1;
        } else {
            self.active -= 1;
        }
        if d.reason == "invalid" {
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
        self.log(json!({"ms":now,"id":id,"route":route,"reason":d.reason,"code":code,"delivered":delivered}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn login() -> http::Request {
        http::Request {
            route: "login",
            client: None,
            wire: Vec::new(),
        }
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
            p.finish(1, "fixture", "login", &d, code, true);
        }
        assert_eq!(p.decide(&login(), 1000, &[]).reason, "circuit_open");
        let probe = p.decide(&login(), 1001, &[]);
        assert!(probe.reject.is_none());
        assert_eq!(p.decide(&login(), 1001, &[]).reject, Some(503));
        p.started();
        p.finish(1002, "fixture", "login", &probe, 502, true);
        assert_eq!(p.decide(&login(), 1003, &[]).reason, "circuit_open");
    }
}
