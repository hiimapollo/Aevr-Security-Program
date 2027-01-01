# M6 · Internal API defense and operator review

**Promotion remains blocked.** The original ≤5% overhead gate failed in all three optimized runs. No waiver or revised target was accepted. No production service, package, public listener, main merge or release. Read the [operating boundaries](API-LAB.md) before testing.

| Revision | Scope |
| --- | --- |
| [656cc4510219064b560d397af400e7a4d954cb62](https://github.com/hiimapollo/Aevr-Security-Program/commit/656cc4510219064b560d397af400e7a4d954cb62) | Preserved M5 parent |
| [b03bfa09f875405924f85eba5a6a225142a9edce](https://github.com/hiimapollo/Aevr-Security-Program/commit/b03bfa09f875405924f85eba5a6a225142a9edce) | Contract, HTTP and policy implementation |
| [427aabbea98a340a76a2386c7ecf3396c6433beb](https://github.com/hiimapollo/Aevr-Security-Program/commit/427aabbea98a340a76a2386c7ecf3396c6433beb) | Operator, API harness, measurements and recovery |

Source tree f35ad43b63cb6c427e615ca0a5570d2a4e81fee2. Eleven files, 841 insertions and 23 deletions before documentation. The Cargo.lock change only advances the local package version to 0.6.0-dev.1. No dependency was added. The M5 advisory review is historical, with no fresh external audit claimed.

## Verification

| Distinct implementer checks | Defensive | Functional | Scanner verdicts | Passed |
| --- | ---: | ---: | ---: | ---: |
| [Retained M5](M5-EVIDENCE.md) | 324 | 43 | 4 | 371 |
| Rust contract tests | 3 | 0 | 0 | 3 |
| [A01–A42](../tests/api.py) | 35 | 7 | 0 | 42 |
| [R01–R05](../tests/recovery.sh) | 2 | 3 | 0 | 5 |
| Total | 364 | 53 | 4 | 421 |

**421 passed, zero failed or skipped within the enumerated matrix.** The separate performance and diagnostic failures below are outside it. Functional additions are A07, A08, A12, A23, A31, A33, A35, R01, R03 and R05. Repeated cycles, timing samples, profile builds and repetitions count once. Independent pre-M6 verification covered 217 M5 cases. This M6 run is implementer evidence only.

- Rust fmt, locked offline builds and tests passed. Clippy passed with warnings denied for default and all features. Each debug and optimized run passed 1 library, 16 core and 16 gateway checks. New tests exercise flat shape, precedence and 4,097 bounded synthetic byte sequences. No coverage-guided fuzz campaign.
- A01–12 and A40 cover strict contract files, hash differences, sanitized replay and restoration. A13–23 cover read-only mode, missing coverage, attribution and structural refusal. A24–35 cover authorization, pricing, NAT isolation, expiry, privacy and actual collector and file observations. A36–39 and A41–42 cover supervisor exclusion, receipt protection, lock substitution, proxy opt-in and approval bypass refusal. Both profiles passed.
- Debian 13 and Ubuntu 24.04.5 each completed three isolated private workspace cycles. An early harness quoting error caused invalid TOML. Missing libcrypto in the partial Debian userland prevented running its sha256sum. The final simulation checks the restored gateway lint output against the original, including the contract SHA-256. This uses one implementation and in-memory trust. Keep independent package verification and full VM install, upgrade and uninstall gates open.
- Repeated retained core, NGINX, UML, device, host, scanner, gateway and catalog suites. One harmless EICAR positive and three clean controls. The UML run measured 989,287 KiB combined scan peak, 35 s cold job, one intentional scanner cgroup OOM kill and successful recovery. See [M5](M5-EVIDENCE.md) for time-limited pins, printable ASCII only and three advisory records. No broader scanner coverage.

## Reproduce

Use the [M5 isolated replay sequence and prerequisites](M5-EVIDENCE.md) and the [M6 guest](API-LAB.md). Use exact verified staged test inputs. No public target or service installation. Run these additional commands from the checkout.

```sh
cargo build --offline --locked
cargo build --offline --locked --release
sh tests/api.sh
sh tests/api.sh release
for os in debian ubuntu; do
  AEVR_ROOT="$PWD/.local/$os" sh tests/recovery.sh || exit 1
done
```

Run the baseline qualification with no profiling features first. For a separate instrumented run build the selected profile with --features gateway-profile --bin gateway, run tests/qualify.sh for that profile in workload mode and rebuild normally. Retain the frozen stimulus hash 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019. The [frozen harness](../tests/gateway.py) and [catalog harness](../tests/workload.py) were unchanged.

## Matched measurements

Linux 7.3.4+deb13-amd64, Ryzen 5 3600, Rust 1.101.0. Same [paired methodology](M4-1-EVIDENCE.md) with ten warmups, 100 samples per path, fresh private streams, alternating order and original pacing. Frozen runs include all 68 cases and 100 lease rollback cycles each. New endpoint profile off for this original comparison. Some builds and other isolated suites ran concurrently on the same physical machine. CPU was not pinned. Results include scheduling variability. Values are p50 / p95 / maximum in µs. Delta compares p95s.

| Workload | Direct | Shadow | Added µs | Added % |
| --- | --- | --- | ---: | ---: |
| Frozen debug | 154.179 / 211.031 / 492.458 | 291.851 / 410.401 / 588.741 | 199.370 | 94.47 |
| Frozen release 1 | 146.303 / 192.807 / 257.400 | 218.336 / 293.499 / 356.159 | 100.692 | 52.22 |
| Frozen release 2 | 147.176 / 180.624 / 272.940 | 215.225 / 276.257 / 335.330 | 95.633 | 52.95 |
| Frozen release 3 | 158.307 / 224.437 / 2363.805 | 230.966 / 312.836 / 510.162 | 88.399 | 39.39 |
| Catalog debug | 399.866 / 523.977 / 701.305 | 522.485 / 665.517 / 946.362 | 141.540 | 27.01 |
| Catalog release 1 | 405.588 / 601.575 / 877.671 | 479.193 / 703.910 / 825.852 | 102.335 | 17.01 |
| Catalog release 2 | 388.335 / 494.562 / 631.684 | 453.339 / 576.820 / 2258.394 | 82.258 | 16.63 |
| Catalog release 3 | 404.011 / 520.332 / 666.841 | 465.537 / 613.559 / 679.655 | 93.227 | 17.92 |

Median optimized frozen shadow p95 was 293.499 µs versus M5's 277.430 µs, about 5.8% higher. No speedup claimed. A 256-byte OS randomness buffer amortizes reads without reusing request IDs. Worker notification now follows mutex release while admission and waiter reservation remain atomic. Prior pilot optimized shadow p95s were 311.953, 501.465 and 310.210 µs. The change and scheduling effects are not isolated. No request validation was removed.

Separate optimized catalog stage means in µs were handoff 24.226, input 5.310, parse 8.144, policy 1.716, connect 35.286, upstream 319.791, validate 1.848, reply 9.711 and audit 0.425. Debug handoff and connect averaged 53.967 and 47.619. Heaptrack counted 518 allocation events and 466,305 bytes in the instrumented catalog run. Mean handoff and the extra connection each exceed the 9–11 µs frozen allowance. Next experiment should compare a bounded single-owner readiness loop with the pool while preserving worker deadlines, authenticated origin checks, control fairness and admission ordering. No connection reuse or worker bypass in these results.

| Process | Idle / peak PSS KiB | CPU | p50 / p95 / max µs |
| --- | --- | --- | --- |
| Frozen debug | 2156 / 2195 | 0.198% | See above |
| Frozen release 1, 2, 3 | 1080 / 1100, 673 / 1098, 1037 / 1121 | 0.198% each | See above |
| Enabled API debug | 2165 / 2185 | 0.780% | 275.419 / 380.334 / 671.058 |
| Enabled API release | 722 / 742 | 0.391% | 229.923 / 279.623 / 370.595 |
| Supervisor only, debug / release child | 6522 / 6522, 6518 / 6518 | 0.000% sampled | No HTTP handler |

Frozen idle is median and peak is matched load. API numbers come from a separate synthetic series of 100 valid shadow orders with 25 ms minimum spacing, one at a time, sampled after each exchange. No direct-origin comparison for that series. The supervisor is a separate process sampled over 20 status queries, with no child or on-demand core query cost included. Shared pages and sampling affect PSS. Zero ticks over a short run cannot establish zero CPU use. No operator service runs when absent.

## Diagnostics and review

Valgrind 3.27.1 running-gateway catalog and queue returned zero errors, zero definitely or possibly lost, no suppressions. The gateway test executable passed 16 tests but Memcheck exited 42 with 64 bytes possibly lost and zero definitely lost. A standalone Rust control without Aevr code compiled with rustc -g reproduced it. Run the following as a small executable in the same isolated Memcheck environment, once with no arguments and once with one inert argument.

```rust
fn main() {
    if std::env::args_os().len() > 1 {
        std::hint::black_box(std::thread::current());
    }
}
```

Without the call there were zero errors. With it there was one possible 64-byte loss through Thread::new_current. This narrows the reproducer without establishing cause or closing the diagnostic. No suppressions or gate exceptions.

Review caught a positional array interpretation in replay and a special-file risk on the operator lock. Named scalar rows are now required, and an existing lock is inspected through an O_PATH pin before reopening. Rechecked duplicate fields, header stripping, lease drift, queue accounting, child cleanup, export collisions, CLI bounds and partial restore. No independent security audit. The next internal review should test private role isolation beyond a single trusted UID, tamper-evident retention, sustained resource pressure and full guest recovery. General JWT, managed signatures, variable routes, broad schema support, browser UI and accessibility qualification remain open. M7–M10 are [future gates](NEXT-MILESTONES.md), with first V1 release conditional on independent review and owner approval.
