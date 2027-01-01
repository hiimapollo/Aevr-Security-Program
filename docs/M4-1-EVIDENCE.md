# M4.1 · Gateway admission and performance qualification

[Original M4](https://github.com/hiimapollo/Aevr-Security-Program/commit/f4cd9e16157b4c01a13ebf865c96f2e4616f8058) · [Tested source f03b219ab527472d2768538f9b6db2ee7cc1909b](https://github.com/hiimapollo/Aevr-Security-Program/commit/f03b219ab527472d2768538f9b6db2ee7cc1909b) · [Operating boundaries](GATEWAY.md)

**Decision — the original ≤5% p95 overhead gate failed.** M5 remains on hold. This evidence qualifies an isolated source branch for review only. Neither a gate waiver nor an alternative target has been approved.

## Verification matrix

| Cases | Defensive and resilience | Functional | Scanner controls |
| --- | ---: | ---: | ---: |
| [Retained M4 and earlier](M4-EVIDENCE.md) | 269 | 31 | 3 |
| Seven new Rust checks | 7 | 0 | 0 |
| [Q01–Q03](../tests/workload.py) | 1 | 2 | 0 |
| Total | 277 | 33 | 3 |

**313 distinct automated cases passed, 0 failed, 0 skipped within the matrix.** Q01 compares validated API results. Q02 checks operator visibility. Q03 checks fragmented requests during a policy transition. Repeated benchmarks, compiler gates and memory investigations are separate. The original 303 include the three harmless scanner verdicts, all 47 device checks and all 68 original gateway cases. No new scanner functionality or real malware. The failed latency gate and two unsuccessful diagnostic tools are reported separately below.

The locked offline debug build, release gateway build, formatting, Clippy with warnings denied for default and all features, and debug and optimized gateway unit tests passed. The retained run covered the [developer suites](DEVELOPMENT.md), UML with both export profiles, Debian and Ubuntu core userland smokes, device lab and all [scanner controls](SCANNER.md). No gateway listener outside the network-isolated lab.

Selected output from the final debug matrix and companion workload follows.

```text
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
test http::boundary::bounded_read_requires_eof_even_at_limit ... ok
test http::boundary::expired_queue_budget_denies_buffered_request ... ok
test policy::admission::bounded_fifo_and_shutdown_drain ... ok
test policy::admission::failed_delivery_invalidates_preview_before_idle ... ok
test policy::admission::revocation_precedes_waiting_jobs ... ok
test policy::admission::queued_before_worker_runs_cannot_be_overtaken ... ok
test http::boundary::exact_length_matches_canonical_decimal_only ... ok
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
{'S': 66, 'F': 9}
H10 dotted key depth rejected before decoding
D39 Duplicate key and malformed proxy duration rejected
P05 teardown and return to dry run
K06 authentication and listener reserves
J04 scanner configuration bounds
B03 publication collision cannot redirect write
JOURNAL=ok
REDACTED=ok
REPLAY=ok
QUALIFIED
T47 extending grant past original lifetime rejected
V12 clean text after failures
V14 clean JSON control
V04 standard harmless scanner test, original intact
RETAINED
G67 in-flight request prevents policy activation
G50 four active workers and bounded queue
G62 one hundred alternating address-family rollback cycles
G68 health distinguishes historical success from lost origin
G64 replacement survives cleanup
Q01 validated catalog responses match direct origin
Q02 supervisor observes four active and two queued jobs
Q03 fragmented backlog drains in shadow before activation
```

## Admission review and corrective changes

M4 published work to a channel before a worker incremented active. Under the old ordering, the supervisor could see zero active workers after enqueue or between dequeue and worker start. A lease could then change the treatment of an already admitted request. This conclusion follows from the code. No frequency or live incident is inferred.

- The four-entry FIFO and policy share a mutex. An admission is either queued or rejected. The worker removes the oldest job and increments active in one critical section. Preview and activation require both counters to be zero. Queue time consumes the same 400 ms input deadline. Revocation and expiry remain available while busy. Connections still in the kernel backlog are outside the admission boundary.
- An idle worker is signaled directly. Workers wait on individual condition variables and recheck the queue after waking. A failed pool startup wakes already-created workers for shutdown. The local response half-close and audit accounting are serialized with control decisions. Reads, writes and upstream I/O remain outside the policy lock.
- A deterministic unit fixture leaves work queued with active equal to zero. It verifies denial before claim and again after claim, then admission after completion. Separate tests cover four-slot FIFO saturation, shutdown, revoke with pending work and failed delivery. Q02 and Q03 exercise four active plus two waiting jobs through actual sockets. These checks do not exhaust every possible interleaving.
- Worker-local bounded buffers replace growing input vectors. The validated origin body is borrowed until reply. Header comparisons and decimal-length matching avoid temporary strings. Canonical lengths, the 8 KiB total boundary, EOF, absolute deadlines, peer checks, origin pins and HTTP validation remain mandatory. Nonblocking transfers wait on readiness only when necessary. The audit ring retains typed request records and converts them to JSON on explicit export. It still accounts for every completion and eviction.
- Review covered lock ordering, queue drain, wakeups, admission, resource limits, partial I/O, bounded decimal handling, profile isolation and audit schema. No dependency version changed. Independent review of this revision is pending.

## Frozen M4 benchmark

Linux 7.3.4+deb13-amd64, AMD Ryzen 5 3600, rustc 1.101.0. Baseline and candidate used the same host and locked default or release profiles. The [original fixture](../tests/gateway.py) and [original runner](../tests/gateway.sh) are unchanged. Fixture SHA-256 is 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019. Each run included the original 100 rollback cycles. The measurement used 10 warmups and 100 samples per path, alternating order, the original two-byte origin, fresh Unix streams, half-close, at least 23 ms between starts and the same timing boundaries. No instrumentation was enabled for these timings.

Each latency cell is p50 / p95 / max in microseconds. The delta is the difference of the two nearest-rank p95s. The percentage divides that delta by direct p95. This is not a percentile of paired differences.

| Revision and build | Direct µs | Shadow µs | Added p95 µs | Added p95 % |
| --- | ---: | ---: | ---: | ---: |
| M4 debug | 152.810 / 186.194 / 254.384 | 318.084 / 438.594 / 1473.351 | 252.400 | 135.6% |
| M4 release | 155.291 / 191.194 / 368.992 | 261.087 / 381.385 / 2475.778 | 190.191 | 99.5% |
| M4.1 debug | 151.218 / 199.620 / 239.686 | 274.543 / 355.275 / 490.674 | 155.655 | 78.0% |
| M4.1 release 1 | 151.093 / 189.300 / 273.249 | 225.278 / 298.478 / 367.839 | 109.178 | 57.7% |
| M4.1 release 2 | 151.894 / 200.681 / 280.324 | 226.450 / 293.108 / 369.272 | 92.427 | 46.1% |
| M4.1 release 3 | 145.713 / 190.041 / 252.661 | 212.790 / 310.180 / 553.844 | 120.139 | 63.2% |

The original independent debug observation supplied by Dot was 187.336 µs direct and 427.774 µs shadow at p95. It is separate from these reruns. The median of the three candidate release gateway p95s was 298.478 µs versus 381.385 µs in the M4 release comparison, about 21.7% lower. This short comparison is sensitive to scheduling. It does not isolate the causal effect of each code change.

| Gateway process | Idle median / peak KiB | Lease peak KiB | Matched peak KiB | Matched CPU |
| --- | ---: | ---: | ---: | ---: |
| M4 debug | 1736 / 1736 | 2260 | 2465 | 0.396% |
| M4 release | 945 / 945 | 1453 | 1641 | 0.198% |
| M4.1 debug | 1712 / 1712 | 1777 | 1749 | 0.198% |
| M4.1 release 1 | 985 / 985 | 1044 | 1005 | 0.198% |
| M4.1 release 2 | 949 / 949 | 994 | 970 | 0.000% |
| M4.1 release 3 | 936 / 936 | 1042 | 1021 | 0.198% |

PSS was sampled from smaps_rollup every 100 ms during ten seconds idle, then between cycles or requests in the relevant phase. Short peaks may be missed. Process CPU is a percentage of one logical CPU over the paced interval, including the direct path. All idle readings were zero ticks. Zero reflects sampling resolution. Release binary size changed from 1,092,264 to 1,057,112 bytes. Debug changed from 15,986,968 to 15,524,792 bytes.

## Supplemental catalog workload

The separate [catalog fixture](../tests/workload.py) runs a Python standard-library HTTP server in the isolated lab. It parses a JSON POST, projects 96 rows from 160 synthetic stock records, computes a sum and returns JSON. Four synthetic identities rotate. The client checks byte equality and validates the returned projection. There is no artificial service delay. The same alternating order, 10 warmups and 100 measured requests per path apply. This exercises an application with real parsing and response work. It does not represent a field distribution or replace the original gate.

| Build | Direct µs | Shadow µs | Added p95 µs | Added p95 % |
| --- | ---: | ---: | ---: | ---: |
| Debug | 401.659 / 509.288 / 787.558 | 516.261 / 725.770 / 764.855 | 216.482 | 42.5% |
| Debug repeat | 383.189 / 472.689 / 557.209 | 497.095 / 590.794 / 803.298 | 118.105 | 25.0% |
| Release 1 | 387.507 / 468.791 / 518.025 | 451.744 / 545.016 / 672.159 | 76.225 | 16.3% |
| Release 2 | 408.978 / 602.636 / 1514.090 | 471.707 / 672.288 / 2207.708 | 69.652 | 11.6% |
| Release 3 | 383.609 / 448.593 / 509.439 | 439.316 / 587.949 / 678.190 | 139.356 | 31.1% |

## Profiling and limitations

One additional catalog run per build used the opt-in [stage timers](../src/bin/gateway/profile.rs). These are means in microseconds across all 110 shadow requests including warmups. They are wall times, not additive p95s. They exclude the wait before accept, some lock and scheduler delays, final socket shutdown and client handling. The upstream phase includes work the direct path also performs.

| Stage | Debug | Release |
| --- | ---: | ---: |
| Acceptance, ID creation, scheduling and worker handoff | 32.530 | 22.795 |
| Bounded input | 7.530 | 4.022 |
| Request parsing and reconstruction | 32.481 | 5.740 |
| Policy decision including lock | 5.130 | 1.311 |
| Origin identity checks and connection | 33.229 | 25.540 |
| Upstream write, service and read | 293.375 | 292.657 |
| Response validation | 12.358 | 1.378 |
| Client response construction and write | 12.166 | 8.307 |
| Audit and completion accounting | 1.085 | 0.301 |

The original release fixture allowed about 9.5–10 µs of incremental p95 time under the 5% rule. In the separate catalog profile, handoff and origin setup alone averaged 48.335 µs combined. This suggests that the fixed extra connection and scheduling work dominate the remaining overhead for tiny replies. It is not a theoretical lower bound. Changing the single-message transport or introducing connection reuse would require a new framing and isolation review. No validation or audit was removed to meet a timing goal.

**Heap comparison.** The same 110 catalog requests per path ran under the Debian amd64 Heaptrack 1.5.0 profiler on both release binaries. The entire gateway process, including startup, status and shutdown, produced 3,240 allocation events requesting 2,634,899 bytes on M4 and 488 requesting 458,040 bytes on M4.1. This is about 85% fewer events and 83% fewer cumulative requested bytes. These totals are neither live heap nor PSS. The harness reads size fields using the [upstream allocation record format](https://github.com/KDE/heaptrack/blob/v1.5.0/src/interpret/heaptrack_interpret.cpp#L539). Only aggregate figures leave the guest. Instrumented latency is excluded.

**Diagnostic failures.** An initial glibc libmemusage experiment produced an unreadable result and a repeat aborted with an invalid-pointer diagnostic at teardown. Its figures were discarded. Valgrind 3.24.0 Memcheck reported an uninitialized-value condition at the initial rustix capget capability check on both M4 and M4.1. The instrumented service refused startup. No check was suppressed or disabled. All 13 M4.1 gateway unit tests passed separately under Memcheck. Summary mode reported zero errors and zero suppressions. Full leak checking reported one possible 64-byte loss with zero definitely lost bytes. Its stack ran through Rust test::console::run_tests_console and the standard thread and channel runtime. A separately compiled control with 13 tests that only slept three milliseconds each reproduced that same finding. A single empty test did not. This points to test-runner behavior, though it does not prove attribution. Neither test binary runs the gateway startup path. The cause of the tool failures remains unverified. Heaptrack completed both full comparisons but cannot establish memory safety. Recheck in a separate instrumented guest before promotion.

## Reproduction

Use an authorized disposable Debian amd64 guest with the [M4 prerequisites](GATEWAY.md), a populated locked Cargo cache and no external targets. Commands below are run from the checkout root. The [qualification wrapper](../tests/qualify.sh) mounts the selected binary read-only in Bubblewrap. The original runner remains usable for debug. Run without competing benchmarks.

```sh
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo test --locked --offline
cargo test --locked --offline --release --bin gateway
cargo build --locked --offline
sh tests/qualify.sh debug frozen
sh tests/qualify.sh debug workload
cargo build --locked --offline --release --bin gateway
for run in 1 2 3; do
  sh tests/qualify.sh release frozen || exit 1
  sh tests/qualify.sh release workload || exit 1
done
```

For stage timings rebuild the gateway with --features gateway-profile and run workload for each build. Rebuild without the feature before uninstrumented measurements. The wrapper checks the frozen fixture digest. Baseline comparisons used the original M4 binaries at the same read-only mount point. Keep clean builds in separate directories and use the M4.1 wrapper and workload with the corresponding binary in target/debug or target/release. For baseline heap comparison select allocations only, as M4 lacks queue telemetry.

For the optional heap run, verify the Debian package against a signed index before extracting with dpkg-deb -x in the workspace. The recorded libheaptrack_1.5.0+dfsg1-5_amd64.deb SHA-256 was bd01290ea9930b6f4f8de34bdbd8ef31cb25d09da12871abc44e4c613f9ac06e. Point AEVR_HEAPTRACK_ROOT to the trusted extraction root and run sh tests/qualify.sh release allocations. The wrapper verifies the library digest. The guest loader applies it only to that explicitly instrumented process. No host installation or host loader configuration. The separate Memcheck investigation used Debian valgrind 3.24.0-3 and matching libc6-dbg 2.41-12+deb13u6, also extracted without installation.

## Owner review only · no waiver

Retain the frozen benchmark and report the original percentage on every run. For future review, consider **at most 150 µs added p95 on the frozen fixture and at most 20% added p95 on the catalog fixture**, both on each of three independent optimized runs. The absolute allowance budgets the cost of an extra local hop for a tiny response. The relative allowance limits overhead on a service doing real application work. Require all security tests, bounded resources and transparent outlier reporting alongside those thresholds.

These criteria are proposals. The third catalog run at 31.1% would also fail that proposal. Prioritize tail variability, repeat on a second isolated host and investigate the outstanding diagnostic failures. The 5% requirement remains in force. No M5 work, activation or release is authorized by this report.
