# M8.1 · Integrated private edge

**Internal review only. Release remains on hold.** The disposable guest exercises a single fixed operation across mutually authenticated TLS, a separate policy gateway and an isolated origin. There is no Internet listener, public certificate issuance, live DNS, cache, generic forwarding, deployment or M9 implementation.

Parent [60108128e835bad00dd169d0c9831faa65daf52a](https://github.com/hiimapollo/Aevr-Security-Program/commit/60108128e835bad00dd169d0c9831faa65daf52a). Source [b17bc02a3b8d98a63f38f1b33e755128b357131f](https://github.com/hiimapollo/Aevr-Security-Program/commit/b17bc02a3b8d98a63f38f1b33e755128b357131f), tree b458634064dd36f1732a845837808f6ccf41066a. Locked release SHA-256 values on this machine follow.

| Build | SHA-256 |
| --- | --- |
| M8 gateway | fae3113b805c7fe801b79f6b9c635e15210e9b308d70cf4dcd9f7012e61724aa |
| M8.1 gateway | 2dce9e05c3d57987b25306bd820f978ecb9a21ceb4e7ab9cdfd2a4c24ddb7bd7 |
| Guest origin example | 49a19222eaff43acdadea27ab429258138db47c65ffd04e70a13307559c48200 |
| Unchanged Cargo.lock | 41b67e99807b087198eb4e4af377a08b6247a20f632f81beef6e439b748d5a2a |
| Unchanged frozen fixture | 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019 |

## What crossed the boundary

The [outer wrapper](../tests/uml/bridge.sh) supplies the existing Linux guest and verified local tools. The [guest supervisor](../tests/uml/bridge.py) assigns four unprivileged roles with cleared supplementary groups. Only the supervisor and guest init perform setup as guest root. Each connection starts with a new private socket pair. No IP socket or resolver is needed.

| Role | UID / GID | Acceptance condition |
| --- | --- | --- |
| Client | 1003 / 1003 | TLS 1.3, required peer certificate, gateway.test SAN, approved live server pin and local retirement check |
| [Adapter](../lab/edge.py) | 1000 / 1005 | Required client certificate, validity, leaf pin, revocation and explicit subject map. Only operation A constructs a synthetic order. Verify gateway PID, UID and GID before sending. |
| [Gateway](../src/bin/gateway/main.rs) | 1001 / 1004 | Expected adapter PID, UID and GID on the 0660 front socket. Integrated profile requires the contract, shared budgets, one synthetic address, subject 1 or 2 and the API route. No exemptions. |
| [Origin](../examples/edge_origin.rs) | 1002 / 1004 | Expected gateway PID, UID and GID before reading. Exactly one reconstructed request shape. Reject client address or subject leakage by matching the full approved bytes. |

The gateway checks both the pinned origin socket and peer UID on every connection. The private guest marker now prevents missing proxy approval from falling back to same-UID access. Separate 0710 and setgid 2710 directories restrict the origin and adapter handoffs. Keys are generated inside the guest under their respective owners and unlinked after loading contexts. The supervisor controls public anchors. The initial guest image omitted the Python pathlib package. Adding that standard library package fixed startup.

**New integrated checks.** I01–03 cover positive admission and two same-UID impostors. I04–06 refuse a valid but unassigned leaf, an expired client with verification error 10 and a wrong server pin. I07–09 cover rotation, rollback, retirement and repeated revoked-client denial. I10 checks continued revocation across gateway and origin restart while the adapter stays running. I11–14 check a hash-approved 429 with no origin receipt, expiry, revoke and lease loss on EOF and restart. I15 reconciles a redacted snapshot with origin observations. I16 keeps the other verified subject reachable behind the same address. I17 checks missing adapter consent. Each visit checks the change in the independently counted origin receipts.

[Prior checks](M8-EVIDENCE.md) still exercise route and shared saturation, queue pressure, malformed frames, circuit recovery and TLS negatives separately. The integrated path carries a single fixed order with one concurrent client. It does not demonstrate aggregate saturation, concurrent TLS backpressure or public HTTP compatibility in that same path. See the [trust limits](THREAT-MODEL.md) for compromised processes, PID reuse and in-memory revocation.

## Performance review

Measured on Linux 7.3.4+deb13-amd64, x86-64, rustc 1.101.0. Sequential jobs at reduced priority, one build job and one Rust test thread, normal host scheduling. The frozen fixture uses ten warmup pairs and 100 alternating pairs per run, 23 ms minimum pacing and fresh Unix streams. No profiling in timed runs. The [paired samples](M8-1-PAIRS.csv) include both discarded pilots. Index zero is shadow first. CSV SHA-256 160f783ab8f17ea757432f637269951c155001c266fcff88f0fd9f893b86d7cb. Times are median / nearest-rank p95 / nearest-rank p99 / maximum in µs. Delta compares the two p95 values. CPU is the matched gateway tick sample, so zero can reflect resolution.

| Build and run | Direct | Shadow | Added µs / % | Idle / matched peak KiB PSS | CPU |
| --- | --- | --- | --- | --- | --- |
| M8 1 | 105.12 / 157.129 / 163.792 / 168.14 | 164.763 / 225.479 / 244.846 / 252.451 | +68.350 / +43.50% | 1070 / 1090 | 0.198% |
| M8 2 | 118.706 / 167.95 / 190.683 / 208.056 | 189.5665 / 255.085 / 280.284 / 302.687 | +87.135 / +51.88% | 1067 / 1087 | 0.198% |
| M8 3 | 102.851 / 155.005 / 170.224 / 171.296 | 161.4175 / 238.204 / 268.952 / 1424.052 | +83.199 / +53.68% | 1058 / 1078 | 0.0% |
| reuse-a 1 | 110.5555 / 162.229 / 169.803 / 172.509 | 167.8245 / 241.199 / 256.538 / 266.939 | +78.970 / +48.68% | 1086 / 1106 | 0.198% |
| reuse-a 2 | 108.0705 / 156.107 / 189.571 / 200.532 | 179.7125 / 237.322 / 266.497 / 285.965 | +81.215 / +52.03% | 1095 / 1115 | 0.198% |
| reuse-a 3 | 110.866 / 167.559 / 179.622 / 198.388 | 185.313 / 249.585 / 323.446 / 341.661 | +82.026 / +48.95% | 1103 / 1123 | 0.0% |
| reuse-b 1 | 112.81 / 163.431 / 188.459 / 195.051 | 190.523 / 272.77 / 346.039 / 791.196 | +109.339 / +66.90% | 1110 / 1130 | 0.0% |
| reuse-b 2 | 107.1685 / 156.198 / 178.831 / 180.504 | 176.361 / 249.215 / 256.368 / 308.578 | +93.017 / +59.55% | 1073 / 1093 | 0.198% |
| reuse-b 3 | 118.5205 / 168.18 / 184.151 / 203.548 | 194.711 / 256.468 / 337.202 / 419.168 | +88.288 / +52.50% | 1080 / 1100 | 0.198% |
| M8.1 1 | 114.688 / 164.764 / 172.549 / 186.405 | 176.857 / 239.816 / 252.1 / 264.223 | +75.052 / +45.55% | 1086 / 1102 | 0.0% |
| M8.1 2 | 102.6955 / 148.683 / 176.877 / 180.975 | 167.429 / 219.989 / 232.994 / 268.401 | +71.306 / +47.96% | 1102 / 1118 | 0.0% |
| M8.1 3 | 118.1195 / 172.949 / 202.606 / 233.043 | 188.399 / 242.712 / 266.317 / 307.105 | +69.763 / +40.34% | 1090 / 1106 | 0.198% |

**All three final trials failed the original ≤5% requirement.** Median added p95 across runs fell from 83.199 to 71.306 µs. Median shadow p95 itself rose from 238.204 to 239.816 µs. Matched baselines varied, so these runs do not establish a reliable latency improvement. The final direct p95s permit only 7.43–8.65 µs of extra time. The separate profiles below suggest why the additional local connection and handoff are difficult to fit within that allowance. No alternative threshold is proposed or applied.

The separate instrumented catalog run recorded mean stage times in µs. Upstream includes the origin's work and scheduling and is not all added overhead. The frozen workload uses a much smaller response. These averages cannot attribute individual tail samples.

| Build | Handoff | Input | Parse | Policy | Connect | Upstream | Validate | Reply | Audit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| M8 | 18.299 | 4.676 | 5.656 | 1.332 | 24.293 | 238.580 | 1.792 | 8.173 | 0.315 |
| M8.1 | 18.321 | 4.712 | 5.801 | 1.371 | 24.440 | 242.822 | 1.423 | 8.058 | 0.445 |

The first two pilots reused a request allocation, before and after the missing-proxy fix. The catalog response outgrew that allocation. Heaptrack recorded 548 events and 490583 bytes versus 548 and 472855 on M8. That optimization was removed. The final [writer](../src/bin/gateway/http.rs) prepares a 320-byte stack header and sends two slices without copying the validated body. It advances partial writes under the existing absolute deadline. Three new tests cover short writes, expired output and header overflow. The gateway also builds its fixed socket address once and retains its startup UID. Peer credential and inode checks remain on the connection path.

Final catalog allocation totals were **438 events and 191772 bytes**, down 20.1% and 59.4%. These are cumulative allocation measurements from separate profiling runs. The authenticated origin hop and worker handoff remain meaningful costs. No direct request was delayed to compensate.

## Integrated timing

Two runs with 40 timed successful orders each after one warmup. Each timing includes socket-pair creation, descriptor handoff, a fresh TLS 1.3 handshake, policy, private origin, return status and both worker reports. It excludes the 25 ms pacing sleep and receipt-file checks. The two results are independent of the frozen gate. P99 here is the maximum because each run has only 40 samples.

| Run | Median / p95 / p99 / max µs | Combined baseline / sampled peak KiB PSS | CPU over paced interval |
| --- | --- | --- | --- |
| 1 | 6648.832 / 7102.720 / 7301.888 / 7301.888 | 39453 / 39461 | 17.222% over 1.394 s |
| 2 | 6511.744 / 6911.488 / 7280.128 / 7280.128 | 39453 / 39461 | 16.568% over 1.388 s |

Guest accounting sums the four role processes including the synthetic client. Guest supervisor, kernel and host costs are excluded. Sampling after operations misses transient peaks. These are small isolated guest results, not service capacity estimates.

## Verification and decisions

**526 distinct implementer cases passed, zero failed or skipped in the enumerated matrix.** Replayed all [506 retained](M8-EVIDENCE.md) and added 17 integrated and three Rust cases. Of the additions, I01, I07, I12, I13 and I15 are functional. The other 15 are defensive. Totals are 443 defensive, 79 functional and four harmless scanner verdicts. Repeated runs, timing pairs, builds and diagnostics are excluded. The three failed performance comparisons and three flagged diagnostic probes remain separate blockers.

Locked debug and optimized tests each passed 1 library, 16 core and 24 gateway cases. Formatting and Clippy with warnings denied passed. Replayed the two userland staging checks, isolated scanner controls, previous edge scenarios and short reliability trials. The 48.479-second soak retained the final 4096 of 4320 events in order, with 4667 KiB sampled peak core PSS. Two clean unsigned core builds reproduced SHA-256 b6b9e0824cd0929f67072968ed85b620eb19a328704cf1ae7a25cef64c037492. Ephemeral verification and tamper cases P02–08 passed. No independent M8.1 audit or release qualification is implied.

**Separate diagnostics.** Running gateway Memcheck on the catalog and queue reported zero errors and zero possibly lost. Valgrind 3.27.1 with full leak checks and no suppressions produced the following [standalone results](../tests/diagnostics/thread.rs).

| Probe | Possibly lost | Exit |
| --- | ---: | ---: |
| Empty | 0 | 0 |
| Main thread current once | 64 bytes in one block | 42 |
| Main thread current 4096 times | 64 bytes in one block | 42 |
| One joined worker calling current | 0 | 0 |
| Gateway test runner, all 24 assertions passed | 64 bytes in one block | 42 |

All reported zero definitely lost. The three flagged traces share Rust thread initialization. No growth with repeated calls was observed in this control. The joined-worker difference warrants toolchain and exit-lifetime investigation. The diagnostic command returned 1. No suppression, attribution to an application leak or closure.

## Reproduction

Use the [M8 prerequisites](M8-EVIDENCE.md), a verified UML kernel and the existing offline profiling kits. The integrated wrapper expects Debian-style Python 3.13 paths and OpenSSL 3.5 with explicit validity dates. Run from the repository root, never run guest init directly. Use the following sequence on the M8 parent and final revision for the timing comparison, omitting the bridge wrapper on M8. The two intermediate pilots are historical measurements.

```sh
set -eu
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
cargo fmt --check
rustfmt --edition 2024 --check tests/diagnostics/thread.rs
nice -n 15 cargo clippy --offline --locked --all-targets --all-features -- -D warnings
nice -n 15 cargo build --offline --locked --release --bin gateway --features gateway-profile
nice -n 15 sh tests/qualify.sh release workload
nice -n 15 cargo build --offline --locked --release --bin gateway --example edge_origin
sha256sum target/release/gateway target/release/examples/edge_origin tests/gateway.py
nice -n 15 sh tests/qualify.sh release allocations
sh tests/uml/bridge.sh
nice -n 15 sh tests/paired.sh
nice -n 15 cargo test --locked --offline
nice -n 15 cargo test --locked --offline --release
nice -n 15 sh tests/qualify.sh release memcheck
nice -n 15 sh tests/diagnostics/run.sh
```

Run the [M7 retained sequence](M7-EVIDENCE.md) and [M8 additional cases](M8-EVIDENCE.md) separately. The stored paired CSV contains four series of 300 pairs each. For each group of 100, sort each column separately and average elements 50 and 51 for the median. Use elements 95 and 99 for the upper percentiles. Preserve maxima including scheduler outliers. Each bridge run is limited to 55 seconds plus one second kill grace and a 256 MiB guest. Fixed visits sleep at least 25 ms between operations. The diagnostic command intentionally exits nonzero on findings. No new Cargo dependencies or license choice. A fresh external dependency audit and independent review remain pending.

**Recommendation before M9.** Independently replay the four-role path and frozen timing series. Keep the performance gate, memory finding, independent build, package lifecycle, long soak and external review holds. Resolve key custody, revocation after adapter restart and lifecycle-bound process identity before extending trust to multiple nodes. No claim of upstream network protection.
