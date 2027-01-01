# M6.1 · Corrective qualification

**Hold promotion.** All three final frozen runs missed the original ≤5% added p95 gate. The alternative wakeup design was reverted. No replacement criterion, M7 work, release or deployment. This is the existing 0.6.0-dev.1 package on a separate developer branch.

Parent [M6 ce2e0ae834a1fd85931ad9468f57c16187fa7a81](https://github.com/hiimapollo/Aevr-Security-Program/commit/ce2e0ae834a1fd85931ad9468f57c16187fa7a81). Tested [source 29e58c11a2e28c89c16eecfc9a31cafa94b20004](https://github.com/hiimapollo/Aevr-Security-Program/commit/29e58c11a2e28c89c16eecfc9a31cafa94b20004), tree e6a435d8bd4f60cffa77d5f90ff4ba78c894c950. Cargo dependencies and the [frozen fixture](../tests/gateway.py) are unchanged.

## Decision and measurements

The [900 timing pairs](M6-1-PAIRS.csv) contain only variant, run, pair index, order and elapsed microseconds. CSV SHA-256 2bd887d602385be4674f29494424669ccfc190a083f8304dcb78c3082732d75e. Direct ran first on odd indices. Each row corresponds to one comparison after warmup. All maxima are included. Recomputing median, sorted element 95 of 100 and maximum from the CSV matched every fixture summary before rounding.

Linux 7.3.4+deb13-amd64, Ryzen 5 3600, rustc 1.101.0, optimized locked builds. Each variant ran three times consecutively in its own series, in the order below. The [wrapper](../tests/paired.sh) checks fixture SHA-256 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019 and reads the existing timing arrays only after all assertions finish. Same two-byte origin, authentication, fresh Unix streams, half-close, ten warmups, 100 alternating pairs, 23 ms minimum pacing and 100 rollback cycles per run. No delay added to direct requests. No profiling features in timed runs. Separate private guests isolate networking, not CPU scheduling. No CPU pinning. The full retained suite started after the comparisons. A short corrective pilot ran near the end of the token series.

- **base** is the unchanged M6 binary.
- **token** uses the corrected code with one wake token per worker. Register the waiting flag under the policy mutex, drop the guard, park, reacquire and recheck the same FIFO. The acceptor unparks the reserved worker through its join handle. Shutdown unparks each started worker. This replaces condition-variable wakeups without moving request I/O onto the control thread. Experimental main.rs SHA-256 da44a2bec4262928ce79d49ac2ed7e0a91f9ef7c54c29c1b6c03233854a32f5e. No experimental path remains enabled.
- **pool** is the final corrected branch with the original condition variables. Main.rs SHA-256 3946bcbb3f75d8bd3e1f3b8955eabaf025e35a43d268d55db841a909d07db79c. All variants retain four active slots and four queued slots, fixed origin, peer checks, queue deadlines, fair control polling, circuit breaker and revocable policy.

Times are p50 / p95 / max in µs. Added p95 is shadow p95 minus direct p95, normalized by direct p95 for the percentage. CPU is matched gateway CPU, tick sampled. Idle CPU rounded to zero in all runs.

| Run | Direct | Shadow | Added µs | Added % | Idle median / peak KiB PSS | Matched peak KiB PSS | CPU |
| --- | --- | --- | ---: | ---: | --- | ---: | ---: |
| base 1 | 156.694 / 207.666 / 655.268 | 239.396 / 336.802 / 446.831 | 129.136 | 62.18% | 1076 / 1076 | 1096 | 0.198% |
| base 2 | 153.643 / 202.125 / 279.523 | 229.457 / 290.954 / 358.082 | 88.829 | 43.95% | 1086 / 1086 | 1106 | 0.0% |
| base 3 | 138.194 / 202.836 / 2040.205 | 212.635 / 279.162 / 631.362 | 76.326 | 37.63% | 1036 / 1036 | 1120 | 0.198% |
| token 1 | 161.593 / 222.764 / 299.250 | 242.577 / 337.673 / 392.718 | 114.909 | 51.58% | 1084 / 1085 | 1105 | 0.198% |
| token 2 | 158.687 / 220.470 / 299.050 | 235.749 / 311.403 / 474.513 | 90.933 | 41.25% | 1088 / 1088 | 1108 | 0.198% |
| token 3 | 137.722 / 171.346 / 214.128 | 203.082 / 255.737 / 363.131 | 84.391 | 49.25% | 1089 / 1089 | 1109 | 0.198% |
| pool 1 | 147.881 / 191.525 / 1063.615 | 223.645 / 353.914 / 2420.589 | 162.389 | 84.79% | 1104 / 1104 | 1124 | 0.0% |
| pool 2 | 141.800 / 190.763 / 331.992 | 211.663 / 312.425 / 437.623 | 121.662 | 63.78% | 1048 / 1048 | 1068 | 0.198% |
| pool 3 | 142.551 / 179.131 / 354.675 | 204.324 / 249.325 / 356.649 | 70.194 | 39.19% | 1080 / 1080 | 1100 | 0.198% |

The median within-pair latency difference across 300 pairs was 75.864 µs for base, 74.256 µs for token and 69.467 µs for pool. These descriptive statistics do not replace the gate. Median shadow p95 was 290.954, 311.403 and 312.425 µs respectively. The experiment produced no consistent win over the M6 parent. Its extra wake-state protocol was removed. No speedup is claimed. The final pool's first run had a 2,420.589 µs shadow outlier.

**Observed cost floor on these runs.** The best final p95 delta was 70.194 µs with only 8.957 µs allowed. The worst was 162.389 µs. These are empirical observations, not a theoretical bound. Separate instrumented catalog means below show why changing worker wakeups alone was insufficient. Neither mean nor sum of means predicts p95.

| Stage µs | Token | Pool |
| --- | ---: | ---: |
| Handoff | 19.885 | 19.856 |
| Input | 4.733 | 4.820 |
| Parse | 6.639 | 6.836 |
| Policy | 1.372 | 1.374 |
| Connect including identity checks | 26.021 | 26.517 |
| Upstream | 270.332 | 277.002 |
| Validate | 1.478 | 1.519 |
| Reply | 8.282 | 9.031 |
| Audit | 0.321 | 0.310 |

The mean extra connection stage alone exceeded every final frozen allowance. Uninstrumented final catalog p95 was 466.598 µs direct, 534.828 µs shadow. The 68.230 µs difference is 14.62%. The separate enabled API series yielded 195.953 / 263.763 / 305.552 µs release and 272.729 / 365.035 / 469.765 µs debug. Gateway idle / peak PSS was 1,108 / 1,124 KiB release and 2,240 / 2,260 KiB debug. Sampled CPU was 0.000% and 0.390%. The supervisor alone used 6,280 / 6,296 KiB and 6,295 / 6,312 KiB respectively, with no ticks recorded over the short measurement. These are synthetic samples. A zero tick count does not establish zero CPU cost.

## Corrective findings

| Area | Finding and resolution | Residual boundary |
| --- | --- | --- |
| Approval | High priority. Legacy grants could ignore withdrawn settings. All routes now compare trusted proxy, consent, enabled state, exemptions and loaded contract hash at grant. Missing, malformed or changed settings close the gate. Status shows settings_current. | Files are read individually. No cross-file transaction or continuous reload. Revoke before editing. Same-UID attackers remain outside the trust guarantee. |
| Configuration | Pin regular private files before opening for data. Bound reads and compare owner, mode, links, inode, device, size and change time at completion. | Trusted local storage is required. Kernel stalls may still delay control. |
| Shutdown | Supervisor loss used to drain queued work under the existing lease. Shutdown now stops admission and clears preview and grant under the same mutex. | Requests already decided may finish. Revocation is effective when the gateway processes it. |
| Receipts | Separate gateway status and audit commands could straddle completions. The new snapshot takes both under one policy lock and one boot-time cutoff. An anonymous 0600 tmpfile and no-replace link remove the named staging substitution window. | The core observation follows separately. Directory fsync failure requires inspection. No automatic cleanup of unknown legacy files. |
| Supervisor | Revalidate the lock inode and workspace before commands and again before publishing. Refuse duplicate or oversized child frames, enforce an absolute read deadline and check child exit and reaping. | Only trusted immutable child executables, local UID and private pipes. No remote roles. |
| Host projection | Limit core output to 8 KiB and three seconds. Check protocol, exit/status agreement, integrity enum, strict counts and boolean types. Malformed coverage becomes unavailable. | No causal inference, raw identity or sample data. |
| Replay and audit | Retained named scalar summaries, byte-exact contract digest, mandatory preview, short lease, bounded 64-event ring and eviction count. | A digest identifies content, not an operator. Identical restored bytes can be approved again after a valid preview. No persistence of active grants. |

## Verification and diagnostics

Run the [M6 sequence](M6-EVIDENCE.md) including its [retained M5 checks](M5-EVIDENCE.md) with the same verified guest assets and still-fresh definitions. For matching comparisons run the following in separate checkouts of the compared source, with the same paired wrapper available. Run only one timing series at a time.

```sh
cargo build --locked --offline --release
sh tests/paired.sh
cargo build --locked --offline --release --bin gateway --features gateway-profile
sh tests/qualify.sh release workload
cargo build --locked --offline --release --bin gateway
sh tests/qualify.sh release memcheck
cargo build --locked --offline
sh tests/corrective.sh debug
sh tests/corrective.sh release
sh tests/diagnostics/run.sh
```

The [separate diagnostic](../tests/diagnostics/run.sh) deliberately returns nonzero on any Memcheck finding. With Valgrind 3.27.1, full leak checking and no suppressions, the empty control exited 0. The standalone [thread current control](../tests/diagnostics/thread.rs) and single-threaded Rust test runner both exited 42, each with one possibly lost 64-byte block and zero definitely lost. The runner's 17 assertions passed. The diagnostic script exited 1. The running gateway completed both catalog and backlog checks under Memcheck for token and pool with zero errors and zero definitely or possibly lost. The reproducer narrows the association to thread initialization. It does not settle attribution or justify a waiver.

### Matrix accounting

The retained baseline is the [421-case implementer matrix](M6-EVIDENCE.md). New cases are the Rust shutdown regression plus [C01–C18](../tests/corrective.py). C01–03 exercise child framing and deadlines. C04–07, C17 and C18 cover host projection, redaction and type limits. C08–11 cover consent, proxy settings, special files and revoke. C12–16 cover ring eviction, lock replacement, interrupted publication, missing core and partial CLI input. C15 is a functional check, the other additions are defensive. Repeats, individual samples and diagnostics do not inflate counts. Independent M6 review results are separate from this implementer run.

**440 passed, zero failed or skipped within the enumerated matrix.** This includes 382 defensive checks, 54 functional checks and four harmless scanner verdicts. Separately, the original performance gate failed and two of the three isolated runner probes returned Memcheck errors. No certification or independent M6.1 sign-off is implied.

Locked offline builds, formatting, Clippy with warnings denied in both configurations and 34 Rust cases passed. Both debug and release ran all 42 API and 18 corrective CLI cases. The frozen and catalog suites passed 68 and three cases. All five workspace cases passed across three cycles each on disposable Debian 13 and Ubuntu 24.04.5 userlands. Retained core, proxy, producer UML, device, host and scanner checks completed. The dedicated scanner guest recorded one intentional OOM kill, reaped the worker, then completed the clean control with 989,287 KiB sampled worker peak. Only synthetic fixtures and the standard harmless scanner control were used.

No full VM installation, long soak, external audit or production activation. Review the paired evidence and outstanding diagnostic independently before further qualification.

### Experiment record

For reproduction only, the following zero-context diff describes the discarded token implementation against the final pool. Both variant hashes are recorded above. Keep this comparison isolated from normal builds.

```diff
--- a/src/bin/gateway/main.rs
+++ b/src/bin/gateway/main.rs
@@ -22 +22 @@
-    sync::{Condvar, Mutex},
+    sync::Mutex,
@@ -163 +162,0 @@
-    ready: [Condvar; WORKERS],
@@ -207 +206,5 @@
-                p = self.ready[index].wait(p).unwrap();
+                // One wake token per worker. Register before unlocking and
+                // recheck the queue on every return, including spurious wakes.
+                drop(p);
+                std::thread::park();
+                p = self.policy.lock().unwrap();
@@ -255 +258,5 @@
-    fn accept(&self, listener: &UnixListener) -> io::Result<()> {
+    fn accept(
+        &self,
+        listener: &UnixListener,
+        workers: &[std::thread::JoinHandle<()>],
+    ) -> io::Result<()> {
@@ -345 +352 @@
-                    Ok(Some(i)) => self.ready[i].notify_one(),
+                    Ok(Some(i)) => workers[i].thread().unpark(),
@@ -375 +381,0 @@
-        ready: std::array::from_fn(|_| Condvar::new()),
@@ -393 +399 @@
-        .and_then(|()| lab.accept(&listener));
+        .and_then(|()| lab.accept(&listener, &workers));
@@ -399,2 +405,2 @@
-    for cv in &lab.ready {
-        cv.notify_one();
+    for handle in &workers {
+        handle.thread().unpark();
```
