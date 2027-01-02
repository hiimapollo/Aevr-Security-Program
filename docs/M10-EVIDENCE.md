# M10 · V1 qualification held

**Decision: fail.** All three matched candidate runs exceed the original 5% p95 overhead ceiling. The separate 64-byte diagnostic remains unresolved. This branch is for review only. No release, public listener, host installation, DNS or firewall change. Application-layer controls cannot restore saturated upstream capacity.

Parent [M9](https://github.com/hiimapollo/Aevr-Security-Program/commit/8d6388f325e161c06377d22e7c7f073cbfb479fb). [Source cdcb7d9e1aad06c59e3372652229fdb737bed651](https://github.com/hiimapollo/Aevr-Security-Program/commit/cdcb7d9e1aad06c59e3372652229fdb737bed651) · [source diff](https://github.com/hiimapollo/Aevr-Security-Program/compare/8d6388f325e161c06377d22e7c7f073cbfb479fb...cdcb7d9e1aad06c59e3372652229fdb737bed651). Source tree 6c91fd26ae1bbcd82d91dbb7d8ee6a7f217d0eb7. All 57 ledger entries map to this source commit. It includes the sanitized pairs and no raw service logs.

Read the [severity and change ledger](M10-REVIEW.md) and [operator recovery guide](M10-RECOVERY.md). The ledger records 57 changes including 25 runtime and laboratory additions, 31 boundary checks or hardening changes and one allocation optimization. These categories are a review index. Several changes share one implementation or test. They do not represent 57 confirmed vulnerabilities, independent products or production features.

## Frozen comparison

AMD Ryzen 5 3600, Linux 7.3.4+deb13-amd64 x86-64, rustc 1.101.0, optimized offline default features. Reduced priority, one build job and one test thread. Same machine, shared scheduler, sequential M9 then M10 series. The frozen [fixture](../tests/gateway.py) SHA-256 remains 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019. Ten warmup pairs then 100 alternating pairs per run using the same private API request. All 300 measured candidate pairs returned the expected body on both paths. No samples excluded. The fixed single-origin workload excludes TLS and separate guest roles.

[Raw pairs](M10-PAIRS.csv) · [Independent calculation](../tests/verify_pairs.py). Each timing cell lists p50 / p95 / p99 / maximum in µs. Sort each column separately, average ranks 50 and 51 for p50, use ranks 95 and 99. Compare p95 values before rounding. Memory is gateway idle median → matched sampled peak in KiB. CPU is process tick sampling during matched work. A displayed zero can fall below tick resolution.

| Series | Direct | Shadow | Δ p95 µs | Δ p95 | PSS | CPU |
| --- | --- | --- | ---: | ---: | --- | ---: |
| M9 1 | 158.1755 / 210.231 / 228.205 / 1417.480 | 232.338 / 326.202 / 390.313 / 634.468 | 115.971 | 55.16% | 1096 → 1111 | 0.000% |
| M9 2 | 158.1265 / 214.569 / 254.185 / 674.505 | 236.4755 / 352.561 / 406.504 / 434.207 | 137.992 | 64.31% | 1084 → 1100 | 0.000% |
| M9 3 | 141.8145 / 180.233 / 250.848 / 2137.450 | 210.7815 / 267.359 / 356.529 / 6428.855 | 87.126 | 48.34% | 1125 → 1141 | 0.000% |
| M10 1 | 138.013 / 170.565 / 190.954 / 220.359 | 196.008 / 280.865 / 309.760 / 397.537 | 110.300 | 64.67% | 1068 → 1080 | 0.000% |
| M10 2 | 152.1395 / 213.286 / 244.075 / 790.465 | 231.706 / 347.492 / 1323.230 / 2353.062 | 134.206 | 62.92% | 1096 → 1108 | 0.198% |
| M10 3 | 164.047 / 221.382 / 245.628 / 296.826 | 232.197 / 381.778 / 473.672 / 769.676 | 160.396 | 72.45% | 1089 → 1101 | 0.198% |

The existing allocation workload recorded 442 events / 191812 bytes before and 321 / 187212 after storing request IDs inline. Formatting remains fixed-width at the response and audit boundaries. This saves allocations. It did not produce a reliable latency improvement. Median added p95 rose from 115.971 to 134.206 µs. Allowed overhead was only 8.53–11.07 µs.

A separate 110-request instrumented catalog workload measured mean handoff 17.921 µs, input 5.110, parsing 7.744, policy 1.494, connection 27.288, upstream 289.641, validation 1.553, reply 8.579 and audit 0.416. The catalog p95 was 472.311 → 550.850 µs. Scheduling and connecting dominate policy execution in this workload. These means cannot be subtracted from frozen percentiles or establish a hard latency floor. A separate relay was deferred. Retain independent process, credential, deadline, origin and receipt checks during further investigation.

The four-role guest carried 40 successful timed orders after warmup per final run, with a fresh private TLS connection each time. P50 / p95 / max in ms were 8.026 / 9.046 / 11.161, 8.486 / 11.198 / 21.338 and 8.437 / 11.706 / 13.879. Combined sampled PSS including the test client was 40217 → 40221 KiB each time. Combined CPU under fixture pacing was 18.482%, 20.506% and 22.129%. This path covers a fixed operation and one client at a time. It is separate from the frozen benchmark.

## Developer matrix

**622 distinct passes, 0 final failures and 0 skips within the enumerated matrix.** [541 retained](M9-EVIDENCE.md) plus 81 new X cases. New functional cases are X01, X05, X06, X24, X46, X59, X64, X77 and X78. The other 72 cover defense, failure or evidence integrity. Totals are 528 defensive and assurance checks, 90 functional checks and four harmless scanner controls. Replays, timing samples, profile variants and repeated distro runs count once. Formatting, both Clippy profiles and 42 Rust tests in debug and optimized modes passed. This is developer evidence only. The three performance failures and four nonzero memory probes remain outside this matrix.

During development, initial digest code and a test-only gateway argument failed compilation, and Clippy identified a redundant borrow. The inspection fixture initially put a record before first tail initialization. It now appends after startup. A concurrent replica case exhausted the address-space budget while starting threads. The node wrapper now limits libc arenas to two without increasing the 256 MiB cap. Two reruns passed. One integrated repeat denied preview after a late policy mismatch left an empty front connection in flight. The adapter now rechecks before connecting as well as before forwarding. X67 requires no new completion or outstanding work. Three consecutive final guest runs passed. The full matrix was assembled from sequential runs with affected suites rerun after corrections.

- X01–24 and X41–43 use the real CLI against a stopped temporary workspace, including drift, corrupted state, history and restoration. X25–30 exercise status over a private socket. X31–40 cover operator projection and receipt consistency. X44–46 test supplied vendor revisions.
- X47–53 and X67 cover checksum, independent authority, mode, links, stale restore, interrupted staging and a policy swap during admission. Every integrated visit checks the change in origin receipts. X54–60 cover local replica setup, replacement and conflicting reads. Tests use fixed private sockets with fresh test identities.
- X61–66 and X78–81 exercise ephemeral signing windows, rotation, retirement and signed private staging. Synthetic verifier time, one process-local registry and an isolated non-executable slot. No package activation. X68–72 test timing evidence and exact threshold math. X73–77 check the project cache in a read-only isolated mount. Only the Cargo marker is exempt from archive comparison.
- A 48.496 s core trial accepted 4320 fixture events and retained 4096. First / peak / last PSS 4444 / 4604 / 4604 KiB, CPU 0.577%, database 86016 bytes. The separate scanner peaked at 989761 KiB across the ordinary clean runs (13.088 and 12.970 s). The isolated worker sampled 989233 KiB and recovered from its cgroup memory failure. Coverage remains opt-in printable ASCII up to 1 MiB. Unsupported files receive no clean claim. No real malware.
- Running-gateway Memcheck reported zero errors. Separate unsuppressed diagnostics reported 0 definitely lost in all seven runs. Empty, one joined worker and 16 sequential joined workers returned 0. Main-thread current lookup, 4096 lookups, current thread ID and the gateway test runner each returned 42 with one 64-byte possible loss through std::thread::current::init_current. The harness returned 1. Reproduction without application code and no observed scaling narrow the investigation. They do not establish a root cause or justify a waiver.

## Build evidence

| Artifact | SHA-256 |
| --- | --- |
| Default optimized core | a47c72c33f8e73d4f1d6373843c6ff1098eab596fe2e56e647a44d0132a5b911 |
| Two fresh remapped core builds | 1109d56aa4e708f4f4c16a72d6f256984c6643a2409480b0167e1c1a10e4ad73 |
| Parent gateway | 83d9b93b44bda8a83ce967727e5c4b365c0e50d3f86ecf58ae6166b60f59667a |
| Candidate gateway | 19c8490fb46aec45eb6a6eb510336656ea7b2293504f08ae04b3132649cc543b |
| Origin example | 1d12cdd8fae6327091e035bda5d98d96320319cde8aa0627beeb18e8651d6684 |

The remapped builds used a common local toolchain, separate clean directories and a single codegen unit. They matched byte for byte. The staged signature rehearsal used that remapped binary. No binary or key is published. The package version remains 0.7.0-dev.1. No Cargo dependency change. The [partial inventory](M7-INVENTORY.json) regenerated identically. The cache comparison matched 58 locked registry archives against 101179793 extracted bytes. It checks content and membership on a stable read-only mount, excluding Cargo's unpack marker. It does not cover compiler behavior, file modes, modifications during builds, native dependency completeness or independent vendor provenance. The historical M5 RustSec snapshot had 16 nonwithdrawn name matches whose patched ranges include the locked versions. No live advisory update or license approval.

## Reproduce privately

Use the [M7 retained sequence](M7-EVIDENCE.md), [M8 private kits](M8-EVIDENCE.md), [M8.1 controls](M8-1-EVIDENCE.md) and [M9 prerequisites](M9-EVIDENCE.md). Use only test identities, approved local dependency caches and existing disposable userlands. The source wrapper assumes a project-private Cargo home with the indicated registry index. Run from a trusted checkout with no concurrent writers. Never invoke guest init directly. No downloads or host package installation. Run baseline paired and allocation scripts on the exact parent before changing the source. Keep Cargo metadata and full logs private.

```sh
set -eu
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
cargo fmt --check
rustfmt --edition 2024 --check tests/diagnostics/thread.rs
nice -n 15 cargo clippy --locked --offline --all-targets -- -D warnings
nice -n 15 cargo clippy --locked --offline --all-targets --all-features -- -D warnings
nice -n 15 cargo build --locked --offline
nice -n 15 cargo test --locked --offline
nice -n 15 cargo build --locked --offline --release
nice -n 15 cargo test --locked --offline --release
nice -n 15 cargo build --locked --offline --release --bin gateway --example edge_origin
nice -n 15 sh tests/qualify.sh release allocations
nice -n 15 sh tests/paired.sh
for suite in smoke matrix hardening detection proxy pressure auth; do
  nice -n 15 sh tests/container.sh "$suite"
done
nice -n 15 sh tests/uml/run.sh
JOURNAL_KIT="$PWD/.local/journal/usr/lib" nice -n 15 sh tests/uml/run.sh
for profile in debug release; do
  nice -n 15 sh tests/api.sh "$profile"
  nice -n 15 sh tests/corrective.sh "$profile"
done
for os in debian ubuntu; do
  for fixture in userland recovery stage; do
    AEVR_ROOT="$PWD/.local/$os" nice -n 15 sh "tests/$fixture.sh"
  done
done
nice -n 15 sh tests/qualify.sh release workload
nice -n 15 sh tests/qualify.sh release memcheck
nice -n 15 sh tests/device.sh
nice -n 15 sh tests/host.sh
for mode in absent missing invalid controls; do nice -n 15 sh tests/av.sh "$mode"; done
# Supply the approved harmless test input exclusively over stdin per SCANNER.md.
nice -n 15 sh tests/av.sh sample
nice -n 15 sh tests/uml/scan.sh
for suite in inspection reliability sustain; do sh tests/qualification.sh "$suite"; done
nice -n 15 sh tests/uml/edge.sh
for suite in budgets tls nodes; do sh tests/edge.sh "$suite"; done
sh tests/uml/bridge.sh
nice -n 15 cargo metadata --locked --offline --format-version 1 >target/local-metadata.json
python3 -I -S tests/inventory.py <target/local-metadata.json >target/inventory.json
cmp target/inventory.json docs/M7-INVENTORY.json
sh tests/sources.sh
sh tests/rebuild.sh attest
nice -n 15 cargo build --locked --offline --release --bin gateway --features gateway-profile
nice -n 15 sh tests/qualify.sh release workload
nice -n 15 cargo build --locked --offline --release --bin gateway --example edge_origin
sh tests/uml/bridge.sh
```

Run these two gates separately. Both intentionally propagate a nonzero result on the observed findings.

```sh
sh tests/measurements.sh
nice -n 15 sh tests/diagnostics/run.sh
```

The measurement reader verifies the frozen file, sample layout and calculations. It cannot attest to the origin of the data. The full CSV SHA-256 is c7cfc4593c6a550b7b831d4292f16c0d8a401dd80b496e8523ec5a463bec4095. Do not replace the original benchmark with the instrumented workload.

## Remaining approval gates

Resolve latency and the memory diagnostic with independent evidence. Reproduce under controlled scheduling without changing the workload. Review complete dependency provenance, license obligations, native components and current advisories. Qualify real package installation, upgrade, recovery and uninstall on supported systems. Complete longer reliability and coverage-guided fuzzing, external security review, signing custody, independent build verification and explicit owner license and release approval. Debian 13 and Ubuntu 24.04 tests staged userland copies under a shared kernel. There is no production package, independent audit, cross-boot policy guarantee, distributed consensus, global DDoS mitigation or authorization to start another milestone.
