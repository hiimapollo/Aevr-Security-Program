# M10.2 · Gateway scheduling and connection review

**V1 held.** Parent [34a13bc](https://github.com/hiimapollo/Aevr-Security-Program/commit/34a13bcf91c81088a4f903158471cbe459cf6a39). [Source e60d6ca66229bedfe08c3694e32248afbd9696fe](https://github.com/hiimapollo/Aevr-Security-Program/commit/e60d6ca66229bedfe08c3694e32248afbd9696fe) · tree 2dd313557b2599690cfd0792013c6949ed3fec70.

One diagnostic change separates admission and origin timing inside the existing gateway. Only the gateway-profile feature adds measurements. No runtime optimization was justified. Authentication, four-worker admission, queue accounting, rollback, receipt and origin validation are unchanged. See the [qualification commands and remaining gates](M10-2-QUALIFICATION.md).

## Original decision

Three sequential optimized trials per binary, shared Ryzen 5 3600, Linux x86-64, one job at reduced priority. Ten warmup pairs and 100 measured alternating pairs per trial. Original fixture SHA-256 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019. Times below are p50 / p95 / p99 / max in microseconds. Sort each column independently, average ranks 50 and 51, then use ranks 95, 99 and 100. PSS is idle median to matched sampled peak KiB. CPU uses ticks during paced requests and can round to zero.

[Parent reference pairs](M10-2-PAIRS.csv) were acquired first with gateway 46867cfac3754d813d0c51dae3237525403b1807cd82b540e5f1e530cbd409f3. [Candidate pairs](M10-2-CANDIDATE.csv) use rebuilt default gateway 06387914c865094fd8bfe65619290fd5780a51ea74d642f6fa563bddf38f5600. Only the candidate determines qualification.

| Run | Direct | Gateway | Added µs | Added % | PSS | CPU |
| --- | --- | --- | ---: | ---: | --- | ---: |
| Parent 1 | 152.486 / 188.039 / 229.588 / 262.19 | 218.9075 / 301.324 / 390.245 / 615.614 | 113.285 | 60.25% | 1108 → 1120 | 0.198% |
| Parent 2 | 154.355 / 205.803 / 228.946 / 275.465 | 225.951 / 295.674 / 373.803 / 572.032 | 89.871 | 43.67% | 1116 → 1128 | 0.198% |
| Parent 3 | 150.818 / 188.86 / 220.701 / 286.477 | 226.3215 / 318.487 / 398.55 / 408.339 | 129.627 | 68.64% | 1088 → 1100 | 0.0% |
| 1 | 143.759 / 210.511 / 264.845 / 301.846 | 213.372 / 316.093 / 338.506 / 385.024 | 105.582 | 50.16% | 1088 → 1100 | 0.0% |
| 2 | 145.5925 / 193.078 / 214.639 / 221.562 | 218.512 / 285.004 / 354.797 / 377.129 | 91.926 | 47.61% | 1132 → 1144 | 0.0% |
| 3 | 140.4575 / 180.815 / 230.499 / 254.706 | 208.713 / 313.948 / 619.331 / 2252.024 | 133.133 | 73.63% | 1093 → 1105 | 0.0% |

**FAIL in all three trials against ≤5%.** All 300 measured candidate pairs returned the expected body. All outliers remain. Median added p95 was 105.582 µs versus 113.285 µs on the reference binary. The variation does not support a speedup claim.

## Instrumented full-path catalog

[Aggregate output and private TLS times](M10-2-PROFILE.txt). Profile gateway SHA-256 f6a06acbdc3c74c28d1d37c3f7ae1b4a72f08305474aa54374907db23e065d76. Each profile observes 110 successful catalog operations with no queued or active work at snapshot. Each child interval must be contained in its enclosing aggregate. The selected values below are means in µs.

| Run | Before queue | Total handoff | Origin precheck | Socket + connect | Peer and path recheck | Total connect |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 3.401 | 17.530 | 6.077 | 17.610 | 3.135 | 26.961 |
| 2 | 3.439 | 19.217 | 6.191 | 18.513 | 3.236 | 28.086 |
| 3 | 3.382 | 18.846 | 6.201 | 18.846 | 3.169 | 28.360 |

The pre-queue interval includes peer credentials and request ID creation. The remaining 14.1–15.8 µs includes locking, publishing, notification, worker scheduling, claiming and timing overhead. This does not isolate kernel scheduler delay. The dial segment includes fresh nonblocking socket creation and connection. The guest protocol requires half-close and EOF, with an independent peer and path check per connection. Reuse would require a separately reviewed framing and revocation design. Removing those checks or bypassing the worker queue would change the tested guarantees. No catalog means were subtracted from the frozen percentiles.

Separately, the integrated private guest completed 40 timed TLS orders with median / p95 / maximum 9.159 / 13.394 / 17.510 ms. Combined sampled PSS including client rose from 40173 to 40177 KiB, CPU 23.083%. This single fixed operation does not demonstrate distributed or volumetric protection.

## Scope

227 distinct retained checks passed, zero failed within this subset, 432 of 659 not rerun. Totals include 43 optimized Rust tests, 68 frozen cases, 3 catalog and queue checks, 42 API cases, 18 corrective cases, 12 Y cases, 18 X cases, 17 integrated cases and 6 M9 bridge checks. Repeated profiles and timing assertions count once. Formatting and all-feature Clippy passed. The latency gate failed separately.

The M10.1 64-byte possible-loss finding remains open. No fresh memory attribution, scanner or dependency refresh, independent audit, production signing, package lifecycle or long trials in this pass. No public service or deployment. Next decision for owner review is whether to authorize a separately isolated connection lifecycle experiment with equivalent per-request identity and revocation evidence. No follow-on phase started.
