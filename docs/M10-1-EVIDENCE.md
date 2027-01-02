# M10.1 · Corrective qualification

**V1 remains held.** This is an internal, local-only developer branch. See the [findings, responsible roles and disposition](M10-1-REVIEW.md). No independent certification or deployment approval. A private application gateway cannot restore a saturated upstream link.

[Parent 3789521067060ab277661a95522728570fed08dd](https://github.com/hiimapollo/Aevr-Security-Program/commit/3789521067060ab277661a95522728570fed08dd). [Verified source 329c969669f5b6b1743ef755608617163c60b234](https://github.com/hiimapollo/Aevr-Security-Program/commit/329c969669f5b6b1743ef755608617163c60b234) · [diff against M10](https://github.com/hiimapollo/Aevr-Security-Program/compare/3789521067060ab277661a95522728570fed08dd...329c969669f5b6b1743ef755608617163c60b234). Source tree ce7990bad7c53c14c9a4cc3ab993967c0347c6b9. The diff includes 24 files, including sanitized measurement samples.

## Acceptance results

**659 distinct developer cases passed, zero final failures or skips within that matrix.** Replayed [622 retained](M10-EVIDENCE.md) and added Y01–36 plus one Rust buffer regression. Y06, Y09 and Y36 are functional checks. The other 34 additions are defensive and correctness checks. Overall totals are 562 defensive and assurance cases, 93 functional and four harmless scanner controls. Repeated profiles, timing samples, extra diagnostic controls and corrected reruns are excluded from the count. Both Cargo test profiles passed 2 library, 16 core and 25 gateway tests. Formatting and both Clippy runs passed. Targeted suites affected by later edits were rerun.

**Outside the matrix, three of three latency trials failed and five of eight memory probes returned nonzero.** Long and external gates were not run. The relay initially failed to link because Cargo placed transitive artifacts in separate build directories. The wrapper now uses the locked build's reported dependency directories. No substitute libraries or benchmark adjustments.

- [Y01–06](../tests/inspection.py) use the actual core commands. Previously, the offline inspection command rejected some states that startup could prune or rewrite. The first rerun stopped at the old D20 setup because the fixture moved only the end of the incident to the past. D20 now ages both boundaries, still requiring normal expiration. X12 still rejects an inverted interval. L12–13 run before injecting the incompatible scope for L14 so they continue testing the intended time checks.
- [Y07–15](../tests/device.py) verify the device's bounded child output, deadline, projection and private file handling. T30–35 cover real CLI health and revocation. [Y16–23 and Y33–36](../tests/corrective.py) cover status, receipt shape, ordering, digest and operation binding. The real supervisor and rollback paths run in both build profiles.
- [Y24–26](../tests/reliability.py) exercise the status socket with impossible sample times or coverage. [Y27–32](../tests/edge.py) exclude truncated and malformed response receipts. Guest tests exercise the positive, denied and limited paths with real TLS and role separation.
- The new Rust reuse test checks a POST containing a canary followed by an empty GET, exact canonical output and a rejected partial message. The worker releases the prior contents before claiming another job. The code does not promise secure memory erasure.
- The bounded core trial accepted 4320 records and retained 4096 in 48.484 s. First / sampled peak / last PSS was 4641 / 4737 / 4737 KiB, CPU 0.536%, database 86016 bytes. Two opt-in clean scans took 12.778 and 12.545 s. Separate isolated worker sampled peak was 989233 KiB. MB includes cancellation, deadline, memory pressure and cleanup. The standard harmless test string was confined to the offline disposable scanner fixture. No live malware or host scan.

## Memory diagnostic

The running gateway catalog and queue Memcheck run showed zero errors. The separate [control script](../tests/diagnostics/run.sh) returned 1. All eight individual probes reported zero definitely lost. Five exited 42 with **64 bytes possibly lost in one block** each. The other three exited 0.

| Probe | Possible loss |
| --- | ---: |
| Empty standalone program | 0 |
| Main thread current lookup once | 64 |
| Same lookup 4096 times | 64 |
| One joined worker | 0 |
| Main thread current ID | 64 |
| 16 joined workers | 0 |
| New standalone rustc test harness with one empty test | 64 |
| Gateway test harness | 64 |

The symbolized allocation path includes std::thread::current::init_current at current.rs line 295. Both harness stacks include the standard test completion channel receive path. This reproduces without Aevr dependencies and without any TLS handshake. Here thread-local state and transport encryption are separate concerns. The attribution and allocation lifetime remain open. No suppression or waiver. Next, reproduce with another independently verified Rust standard library build and compare its main-thread teardown using the same eight controls.

## Frozen workload

Linux 7.3.4+deb13-amd64 x86-64, Ryzen 5 3600, rustc 1.101.0, locked offline release profile without instrumentation. Low priority, sequential, shared host scheduler. The [unchanged fixture](../tests/gateway.py) SHA-256 is 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019. Each run warms up ten pairs, then records 100 pairs in alternating order, with the same private origin and API request. Each timing cell below contains p50 / p95 / p99 / maximum in µs. The threshold compares p95 directly before rounding. CPU comes from sampled process ticks and a displayed zero may be below resolution.

[600 raw pairs](M10-1-PAIRS.csv) include 300 historical M10 pairs copied from the earlier archive and 300 fresh M10.1 pairs. SHA-256 95cca68eb6836fabc830a1d2668c00fd8636b5c830175fd1b9083fe90acdc1ef. All measured responses matched the expected body. Each run passed all 68 original assertions and retained the warmup, ordering, pacing and outliers. The acceptance reader exited 2.

| Run | Direct µs | Shadow µs | Added p95 µs | Added % | Idle → peak PSS KiB | CPU |
| --- | --- | --- | ---: | ---: | --- | ---: |
| 1 | 143.178 / 179.051 / 233.284 / 324.297 | 209.6345 / 259.314 / 294.621 / 305.742 | 80.263 | 44.83% | 1113 → 1125 | 0.0% |
| 2 | 142.361 / 180.945 / 301.655 / 1128.099 | 211.6335 / 274.473 / 297.587 / 343.224 | 93.528 | 51.69% | 1100 → 1112 | 0.198% |
| 3 | 146.82 / 194.911 / 225.95 / 240.057 | 224.102 / 342.102 / 721.915 / 3289.738 | 147.191 | 75.52% | 1140 → 1152 | 0.198% |

**FAIL against ≤5%.** Median added p95 across runs was 93.528 µs versus 134.206 µs in the earlier M10 series. Direct performance also varied and the worst relative result rose from 72.45% to 75.52%. These runs do not establish a repeatable latency improvement. The separate owner-side M10 measurement was +58.62%. It is not counted as a candidate run. The existing catalog allocation experiment recorded 215 events and 139161 bytes versus 321 and 187212 on M10. Reusing the worker buffer reduced observed allocations by 33.0%. The matched PSS growth remained 12 KiB in each frozen run.

## Separate diagnostics

The [fixed-byte control](../tests/diagnostics/relay.rs) runs under a 25 s private wrapper and has no destination, load or input options. Each arm runs ten warmups and sixty measured requests at 23 ms minimum spacing, one at a time. The Python parent supplies an isolated local origin. Rust checks peer UID and parent PID, compares fixed bytes and sends only constants. The pool uses four workers and a bounded channel, which differs from the gateway's waiter selection. The inline arm performs the same connect, write, half-close and reply in the accept thread. It does not exercise policy, cryptographic identity or full HTTP validation. Fixed dummy request IDs are diagnostic-only.

Raw timing output in microseconds, ordered p50 / p95 / maximum. Admission-to-start includes accepted socket checks and timeout setup. Connect includes origin inode and peer checks. Total starts after accept.

```text
direct p50/p95/max us 148.208 178.059 351.089
inline p50/p95/max us 186.455 291.505 325.771
pool p50/p95/max us 208.507 277.299 482.499
inline admission_to_start 5.441 6.863 7.995
inline connect 27.307 34.115 38.774
inline upstream 59.504 96.544 174.963
inline total 102.29 152.681 218.426
pool admission_to_start 27.122 34.596 65.395
pool connect 27.327 36.069 73.56
pool upstream 57.279 78.84 254.114
pool total 121.286 176.626 337.092
```

The pooled median admission-to-start was 21.681 µs above inline. Both connection medians exceeded 27 µs. Inline p95 was higher than pooled p95, so removing workers is not a demonstrated tail fix. In the separate instrumented catalog trial, direct and shadow p95 were 470.166 and 575.587 µs. Mean handoff was 17.050 µs, connect 26.519, input 4.850, parse 7.049, policy 1.721, upstream 287.323, validation 1.438, reply 8.400 and audit 0.509. Scheduling and origin setup deserve further review. No diagnostic was subtracted from the original gate. The next bounded experiment should isolate accept-to-worker wakeup under matched scheduling while retaining the four-worker limit, policy serialization, revocation and independent origin checks.

[Raw TLS samples](M10-1-TLS.csv) cover two four-role guest runs with 40 timed orders each after warmup. The complete private path includes fresh TLS, a fixed operation and receipt validation. Median / p95 / maximum in ms were 8.872 / 12.040 / 17.147 and 8.246 / 9.450 / 11.322. Combined PSS including the client was 40173 → 40177 KiB in both. CPU was 21.004% and 23.820% under fixture pacing. No throughput or public resilience inference.

## Provenance and reproduction

Both fresh path-remapped core builds matched byte for byte. The remapped binary passed the isolated signature, key retirement and non-executable slot checks. It uses different build flags from the ordinary release profile. Reproduction is on one machine with a shared compiler and offline cache. No public artifact, private key or production signing operation.

| Input or output | SHA-256 |
| --- | --- |
| Cargo.lock | 41b67e99807b087198eb4e4af377a08b6247a20f632f81beef6e439b748d5a2a |
| [Partial Rust inventory](M7-INVENTORY.json) | be5e6dd38f4967a98736d122f33b4f5169b20bc7104f9848b88f1c6e32593f10 |
| Default optimized core | c9574aeede2376caaac505010d0b725d3f2a1efee39f32e35f9a35cd3a52c0f2 |
| Both independent build directories | 550589c1ca48af95592ce9aeb85d9eb5001e68761bec6077ad563d2982143f31 |
| Default optimized gateway | 46867cfac3754d813d0c51dae3237525403b1807cd82b540e5f1e530cbd409f3 |
| Private origin example | 1d12cdd8fae6327091e035bda5d98d96320319cde8aa0627beeb18e8651d6684 |

Inventory regeneration matched, including archive checksums and license expressions. The offline source comparison matched 58 packages and 101179793 extracted bytes. The name comparison against the historical M5 advisory snapshot reproduced M10's 16 records. This cannot clear current Rust or native security advisories. No dependency or package version change. Debian 13 and Ubuntu 24.04 staging, recovery and simulated removal used extracted userlands on a common kernel.

Start with the [M10 reproducibility sequence](M10-EVIDENCE.md#reproduce-privately), including the retained suites, at this revision with the same preverified offline kits. Run one command at a time. Use only the outer shell wrappers on the approved local fixtures. Never run guest init directly. Set CARGO_HOME to the preconfigured project-private cache. Keep metadata and service logs private.

```sh
set -eu
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
cargo fmt --check
rustfmt --edition 2024 --check tests/diagnostics/relay.rs tests/diagnostics/thread.rs
nice -n 15 cargo clippy --locked --offline --all-targets --all-features -- -D warnings
nice -n 15 cargo build --offline --locked
nice -n 15 cargo test --offline --locked
nice -n 15 cargo test --offline --locked --release
nice -n 15 cargo build --offline --locked --release
nice -n 15 cargo build --offline --locked --release --bin gateway --example edge_origin
sh tests/qualification.sh inspection
sh tests/qualification.sh reliability
nice -n 15 sh tests/device.sh
for profile in debug release; do
  nice -n 15 sh tests/api.sh "$profile"
  nice -n 15 sh tests/corrective.sh "$profile"
done
sh tests/edge.sh tls
sh tests/edge.sh nodes
sh tests/uml/bridge.sh
nice -n 15 sh tests/qualify.sh release memcheck
nice -n 15 sh tests/qualify.sh release allocations
sh tests/sources.sh
sh tests/rebuild.sh attest
nice -n 15 sh tests/diagnostics/relay.sh
nice -n 15 sh tests/paired.sh
```

Run the following checks separately so a failing gate cannot obscure a second result. The timing reader validates the stored data and its M10 baseline. Compare the new PAIR lines from a rerun separately. The reader does not authenticate the acquisition process.

```sh
sh tests/measurements.sh --m10-1
nice -n 15 sh tests/diagnostics/run.sh
```

Long-duration fuzzing and soak, real package lifecycle, independent review, current native provenance, signing custody, licensing and owner release approval remain outstanding. See the [decision ledger](M10-1-REVIEW.md). No M11 work.
