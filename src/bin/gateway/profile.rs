//! Optional aggregate stage timers for the isolated qualification binary.
//! No per-request tracing or payloads. Normal builds compile out the timers.
#[cfg(feature = "gateway-profile")]
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

macro_rules! stages {
    ($($name:ident),+) => {
        $(pub const $name: Stage = Stage {
            #[cfg(feature="gateway-profile")]
            counters: {
                static COUNTS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
                &COUNTS
            },
        };)+
        #[cfg(feature="gateway-profile")]
        pub fn snapshot() -> serde_json::Value {
            serde_json::json!({$(stringify!($name): $name.snapshot()),+})
        }
    };
}
stages!(
    ADMISSION, HANDOFF, INPUT, PARSE, POLICY, CONNECT, PRECHECK, DIAL, POSTCHECK, UPSTREAM,
    VALIDATE, REPLY, AUDIT
);

pub struct Stage {
    #[cfg(feature = "gateway-profile")]
    counters: &'static [AtomicU64; 2],
}
impl Stage {
    #[inline(always)]
    pub fn handoff(&self, _deadline: std::time::Instant) {
        #[cfg(feature = "gateway-profile")]
        self.record(_deadline - super::INPUT_BUDGET);
    }

    #[inline(always)]
    pub fn measure<T>(&self, run: impl FnOnce() -> T) -> T {
        #[cfg(feature = "gateway-profile")]
        let start = Instant::now();
        let result = run();
        #[cfg(feature = "gateway-profile")]
        self.record(start);
        result
    }
    #[cfg(feature = "gateway-profile")]
    pub fn record(&self, start: Instant) {
        self.counters[1].fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.counters[0].fetch_add(1, Ordering::Relaxed);
    }
    #[cfg(feature = "gateway-profile")]
    fn snapshot(&self) -> [u64; 2] {
        self.counters.each_ref().map(|v| v.load(Ordering::Relaxed))
    }
}
