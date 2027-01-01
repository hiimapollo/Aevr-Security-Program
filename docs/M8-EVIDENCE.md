# M8 · Edge defense qualification record

**Internal review only. The gateway still fails the ≤5% p95 gate.** No release, deployment, distributed capacity claim or performance waiver. See the [edge guide](M8-EDGE.md) for the separate trust boundaries and operating limits.

Parent [cc38bf036b3b1a533dbb4e43b892cd08375d291d](https://github.com/hiimapollo/Aevr-Security-Program/commit/cc38bf036b3b1a533dbb4e43b892cd08375d291d). Source [d82307446817b39e6538ddbc293d53ec328a8414](https://github.com/hiimapollo/Aevr-Security-Program/commit/d82307446817b39e6538ddbc293d53ec328a8414), tree beedbeda04a723f3f42e6aba161d5b8e5dc57fae. No Cargo changes. The core package remains at 0.7.0-dev.1.

## Reproduce the lab

Use verified local kits from [M7](M7-EVIDENCE.md). The user-mode Linux test requires the existing trusted UML kernel, cpio, BusyBox, setpriv and socat. Never execute guest init on the host. For the TLS test use Python 3.13 with ssl and the OpenSSL 3.5 command-line tools. The recorded runtime reported OpenSSL 3.5.10. Nothing in this sequence downloads credentials, certificates or tools.

```sh
set -eu
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
cargo fmt --check
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo build --locked --offline
cargo build --locked --offline --release
cargo build --locked --offline --release --example edge_origin
cargo test --locked --offline
cargo test --locked --offline --release
sh tests/uml/edge.sh
sh tests/edge.sh budgets
sh tests/edge.sh tls
sh tests/qualify.sh release frozen
sh tests/qualify.sh release workload
sh tests/qualify.sh release memcheck
```

Use the [M7 sequence](M7-EVIDENCE.md) for retained controls. Run each job sequentially with reduced priority. Measured on Linux 7.3.4+deb13-amd64 x86-64, rustc 1.101.0. No CPU isolation. The regular release gateway SHA-256 was fae3113b805c7fe801b79f6b9c635e15210e9b308d70cf4dcd9f7012e61724aa. Rebuilding after adding test-only assertions left that digest unchanged.

## Evidence by boundary

| Cases | Observation |
| --- | --- |
| [E01–04](../tests/uml/edge-init) | Directory access denied to a foreign user. The shared-group user and a different process with gateway UID and GID each received zero response bytes and incremented the origin denial count. Foreign access to the front failed. |
| E05–07 | Five shadow admissions produced five independent origin observations. A leased 429 left five. Local revoke restored 200 and count six. Status reconciled six attempts. Stop removed the front socket. |
| [E08–11](../tests/edge.py) | The isolated path was unavailable outside the marked guest. Sixteen distinct login clients reached the recording origin in shadow. Changed settings prevented approval. After restoring settings and approving a lease, 11 of the next 12 synthetic burst requests got 503 with retry guidance in each run. No rejected request increased the origin receipt count. |
| E12–14 | Exempt login, management probe and other route all succeeded under the login lease. Refill admitted a new client. Revoke stopped shedding and six subsequent requests succeeded. |
| E15–18 | Shared pressure occurred while the API route still had credit. The one-second API lease expired. A client-specific 429 preserved a second client. The two measured shadow runs each preserved all 100 timed requests, with 101 active API identities including warmup. |
| E19–22 | Mutual TLS 1.3 delivered one fixed API operation. Host mismatch and expiry required verification errors 62 and 10 respectively. A valid but differently pinned server was refused. |
| E23–27 | A trusted but unapproved leaf, a revoked client and an unknown operation produced no order. Rotation and rollback to a still-trusted leaf worked. A locally revoked predecessor was rejected. |
| E28–29 | Two verified client leaves mapped to distinct subjects behind the same synthetic address. During a hash-approved lease the first received a 429 and the second a 200. Revocation restored the first. No subject or address was supplied by the TLS caller. |
| [Four Rust regressions](../src/bin/gateway/policy.rs) | Exact refill boundary, atomic weighted shared denial, exhausted client isolation and no cross-route grant. |

These are fixed controls. In particular, all requests are benign. The 11 shed requests model excess demand and demonstrate a real availability cost if legitimate traffic has that shape. In the five designated preservation checks (three E12 probes, the second E17 client and the second E28 subject), zero were denied in either run. This small fixture cannot estimate real false-positive rates, capacity or attack mitigation percentages.

The separate origin guest used 192 MiB and a 35-second outer deadline. Its boot log had the usual missing optional memory mapper and block device warnings. The initramfs reached EDGE_OK and powered down. The fixed Bubblewrap scenarios have a 58-second timeout, 8 MiB writable tmpfs, 64 descriptors, 256 MiB address space and 20 CPU seconds per process. They use one synchronous client operation at a time and at least 16 ms sleep per budget request or 25 ms per TLS visit. New harnesses have no external request target or rate parameter. TLS uses only ephemeral keys in private memory and tmpfs. No samples or secrets are committed.

The initial expiry test attempted an unsupported negative day count. Explicit past dates then exposed a chain-selection failure with identical issuer names. Unique test subjects and the same DNS SAN let the test require the specific expiry code. Both final runs passed without accepting a generic disconnect as proof of expiry.

## Timing and memory

One release replay of the original [frozen fixture](../tests/gateway.py), SHA-256 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019. Same legacy profile with the optional budgets off, ten warmups, 100 alternating pairs, 23 ms minimum pacing and 100 rollback cycles. All times are p50 / p95 / maximum in µs.

| Scenario | Direct | Shadow | Added p95 | Gateway PSS KiB baseline / peak | Sampled CPU |
| --- | --- | --- | --- | --- | --- |
| Frozen | 171.0355 / 241.220 / 1253.558 | 272.4695 / 380.004 / 737.876 | +138.784 µs / +57.53% | 1120 / 1140 | 0.0% |
| Edge budgets 1 | 178.2345 / 238.574 / 810.263 | 269.518 / 339.166 / 611.044 | +100.592 µs / +42.16% | 1090 / 1114 | 0.304% |
| Edge budgets 2 | 182.1925 / 245.488 / 285.694 | 278.2345 / 335.399 / 413.989 | +89.911 µs / +36.63% | 1123 / 1147 | 0.0% |

Frozen lease peak was 1160 KiB. Separate catalog direct 381.822 / 512.767 / 981.641 and shadow 443.064 / 583.242 / 980.829. The two enabled comparisons use six gateway warmups followed by 100 alternating pairs to the same recording origin. Direct uses its fixed host and shadow uses the trusted synthetic header. Sampling starts after warmup. This measures the extra local hop and gateway processing without TLS, with different pacing and attribution from the frozen fixture. No inference about the marginal cost of enabling budgets. PSS and CPU cover only the gateway. Tick sampling can round to zero. No TLS capacity, combined path measurement or long-run growth guarantee.

## Review and dependencies

| Priority | Reviewed behavior | Residual risk or disposition |
| --- | --- | --- |
| High | Origin directory and socket identity, pin-before-use, kernel credentials, process admission and guest cleanup | Independent PID checks are limited to the guest process lifetime. No generic origin sidecar, inherited-descriptor defense or integrated certificate-to-origin isolation. A compromised proxy UID is trusted by the gateway. |
| High | Admission order, budget arithmetic, queued jobs, approval checks, revoke and recovery | Bounded integer refills, same mutex for decisions and transitions, no cross-route grants. Exclusions, shared demand and shadow routes can still overload a service. Budget evaluation follows bounded parsing. A lease covers only its selected route. |
| High | TLS validation, name, key material, revocation and rotation | Explicit lab identity decisions, session tickets disabled, no remote controls or key export. No persisted revocation, handshake rate control, certificate authority lifecycle, TLS listener or production key storage. |
| Medium | Status fields, delivery and receipt counts, retention and errors | Three fixed route counters, no client labels in reports, bounded audit. Policy counters and origin attempts cannot prove final delivery. Shadow demand can differ from real enforcement. |
| Release blocker | Frozen latency, runner diagnostic and distribution | Preserve the M7 hold and original threshold. No suppressions, new benchmark criterion or production sign-off. |

Cargo.toml and Cargo.lock are unchanged. The [M7 inventory](M7-INVENTORY.json) covers the same Rust dependencies. The example uses existing rustix, the adapter uses Python's standard library and the fixture uses the available OpenSSL executable. The harness also trusts the local kernel, UML, toolchain, shell utilities and distribution libraries. No dependency downloads or new package sources. The historical RustSec snapshot and declared-license inventory cannot establish current advisory coverage or clear native components. A fresh independent dependency assessment remains open.

## Implementer matrix

| Group | Defensive | Functional | Harmless scanner verdicts | Passed |
| --- | ---: | ---: | ---: | ---: |
| [Retained M7](M7-EVIDENCE.md) | 403 | 66 | 4 | 473 |
| Added Rust budget checks | 4 | 0 | 0 | 4 |
| E01–29 | 21 | 8 | 0 | 29 |
| Total | 428 | 74 | 4 | 506 |

The eight functional edge cases are E05, E07, E13, E14, E18, E19, E26 and E29. Counts exclude repeated runs, timing pairs, individual messages, build tools and separate diagnostics. Independent M7 review covered 65 distinct cases. M8 results await independent verification.

- Locked debug and optimized tests returned 1 library, 16 core and 21 gateway checks. Formatting, default and all-feature Clippy with denied warnings passed. The four Rust additions are included once. The retained suite also covered both producer guest modes, device pairing, API approval, host and scanner cases, frozen and catalog fixtures, Debian 13 and Ubuntu 24.04 userland smoke and staging, M7 corpus, short soak and offline signing. No actual malware. Isolated scanner peak 990358 KiB across the measured direct controls and 989287 KiB in the separate worker guest.
- The 48.495 s core replay processed 4320 synthetic events and verified the final 4096 in order. Sampled first / peak / last core PSS 4547 / 4648 / 4648 KiB and CPU 0.66%. This remains a short regression check.
- The retained clean builds exercise only the unsigned core. Reproducing the gateway on independent machines, operational signing and service installation remain unqualified.
- Both clean directories produced core SHA-256 b6b9e0824cd0929f67072968ed85b620eb19a328704cf1ae7a25cef64c037492. The test signature, refusal and recovery controls P02–08 passed.

**506 passed, zero failed and zero skipped within the final case matrix.** Outside it the original latency criterion failed. Running gateway Memcheck reported zero errors, zero definitely lost and zero possibly lost. The separate diagnostic script exited 1. Empty control exited 0. Both thread-current and Rust runner probes exited 42 with one 64-byte possibly lost block each and zero definitely lost. No attribution or waiver.

## Review gate

Stop at M8. Independently replay the isolated guest, TLS negatives, preservation cases and timing evidence before any next decision. Carry forward the latency failure, diagnostic investigation, long soak and fuzz requirements, real package lifecycle, complete provenance, license decision, external security review and owner approval. Integrating the separate trust boundaries, real certificate lifecycle, synthetic DNS lifecycle and cache isolation remain open. No M9 work, public service or release is authorized here.
