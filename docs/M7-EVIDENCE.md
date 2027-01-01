# M7 · Internal core qualification

**Release on hold.** The frozen gateway test failed the original performance criterion. The Rust thread diagnostic remains open. No production support, installer, release signing authority, published binary or license decision. M8 has not started.

Parent [6057f5ac520bb0c953a852111e876143187233c0](https://github.com/hiimapollo/Aevr-Security-Program/commit/6057f5ac520bb0c953a852111e876143187233c0). Tested implementation [99f6f68420d02041b6dc7788feeb3f67343078eb](https://github.com/hiimapollo/Aevr-Security-Program/commit/99f6f68420d02041b6dc7788feeb3f67343078eb), tree 1c3c277e23a29259d779e23c19afa228245d9065. Aevr 0.7.0-dev.1 changes only the project's version in Cargo.lock.

## Review ledger

This is a developer review of the interactions below and their fixture results. It does not replace independent source review. Severity describes potential impact within the stated trust boundary.

| Area | Severity and finding | Disposition and residual risk |
| --- | --- | --- |
| Runtime, configuration and intake | High. A changed source selection previously set a warning while the old input could keep advancing. Restoring the old file cleared the warning. | Fixed for observed changes. A failed comparison latches the restart requirement and pauses collection, pruning and rule updates. L04–05. Polling has a detection window. Stop first for immediate withdrawal. |
| Status IPC and scanner | Medium. A well-framed reply from the trusted UID could include impossible activity or overflowing definition age. | Added cross-field checks and checked multiplication. L06–11. The two-second frame budget and kernel peer checks remain necessary. A compromised owner can still lie with plausible values. |
| State, integrity and stale health | Medium. Loss of freshness could leave an old integrity result and pending-byte count visible. | Stale snapshots drop pending bytes and invalidate enabled integrity. Storage failure, clock jump and observed drift do the same. A last-success timestamp remains historical. No injected kernel clock or power failure. |
| SQLite, rule catalog and operator actions | Medium. Offline acknowledgement accepted expired or future rows and inconsistent scopes. Noncanonical aliases obscured IDs. | Validate chronology, evidence range, hit count, rule scope and current retention inside the acknowledgement transaction. Reject aliases before opening the store. Export compatible scopes with historical and age fields. L12–17. No protection against owner rewriting local history. |
| Intake, journal, rules and data minimization | Medium residual. Input rotation, queue loss, malformed records and saturated identity buckets can reduce coverage. | L01–03 and retained pressure, journal and detector suites check bounded retention, synthetic redaction, loss reporting and independent aggregate capacity. No live journal or claim of complete attribution. |
| Gateway HTTP, contracts, policy and supervisor | High residual for promotion. Lease transitions, stale approvals and interrupted receipt publication depend on trusted local control. Latency gate failed. | Retained G, API, corrective and backlog cases exercise peer and origin identity, bounded admission, expiry, revoke, signals, EOF and partial publication. No gateway optimization or relaxed checks. Exclusive control of configuration is still required. |
| Device, host and scanner companions | High residual for deployment. Shared owner compromise, obsolete definitions or partial files can invalidate decisions. | Retained T, MH, V and MB suites exercise role denial, expiry, interruption, cancellation, invalidation and isolated worker failures. Only opted-in lab inputs. Legacy status.scanner says unavailable when disabled. Use antivirus.state for the precise state. |
| Scripts, documentation and supply chain | High residual for release. Local builds and deployment fixtures trust the operator and toolchain. | Inventory, offline comparison, signing tests and slot rehearsals below. No production root of trust or recovery key. [Threat boundaries](THREAT-MODEL.md) and [remaining requirements](NEXT-MILESTONES.md) govern promotion. |

## Reproduction

Linux 7.3.4+deb13-amd64, x86-64, rustc 1.101.0. Use the [developer prerequisites](DEVELOPMENT.md) and verified offline kits from the [retained sequence](M6-1-EVIDENCE.md). Use one job at a time at reduced priority. Keep failure logs private. Record the failing case, exit status and seed before retrying. Never substitute host services, real logs or live endpoints for missing kits.

```sh
set -eu
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
cargo fmt --check
cargo clippy --offline --locked --all-targets --all-features -- -D warnings
cargo build --offline --locked
cargo test --offline --locked
cargo build --offline --locked --release
cargo test --offline --locked --release
sh tests/qualification.sh sustain
sh tests/qualification.sh reliability
cargo metadata --locked --offline --format-version 1 >target/local-metadata.json
python3 -I -S tests/inventory.py <target/local-metadata.json >target/inventory.json
cmp target/inventory.json docs/M7-INVENTORY.json
sh tests/rebuild.sh attest
AEVR_ROOT="$DEBIAN13" sh tests/stage.sh
AEVR_ROOT="$UBUNTU2404" sh tests/stage.sh
sh tests/qualify.sh release frozen
sh tests/qualify.sh release memcheck
sh tests/diagnostics/run.sh
```

Set DEBIAN13 and UBUNTU2404 to the verified, extracted merged-usr test roots. Keep Cargo metadata private because it includes paths. Run the diagnostics last because findings produce a nonzero exit. Use the existing offline scanner procedure only with the approved harmless test input inside the isolated fixture.

## Bounded reliability trials

[Harness](../tests/qualification.sh), [hand-labelled corpus](../tests/labeled.json), [sustain](../tests/sustain.py) and [fault cases](../tests/reliability.py). Seed 70123. Network-isolated Bubblewrap, UID/GID 1000, capabilities dropped, 8 MiB writable tmpfs, 59 s timeout plus 2 s kill grace. Per process limits of 256 MiB address space, 15 CPU seconds, 64 descriptors, 8 MiB per file and no core dump. These limits do not establish a whole-service cgroup budget.

- L01 used the debug core and real status CLI. 48 batches of 90 events in 48.488 s. At batches 12, 24, 36 and 48 accepted totals were 1080, 2160, 3240 and 4320. No reported gaps or invalid events. Compared the exact final 4096 ordered codes in SQLite. Database 86016 bytes. Sampled first, peak and last core PSS 4565, 4662 and 4662 KiB. CPU 0.474% of one core from tick deltas. The separate smoke snapshot was 4371 KiB. Sampling can miss transient peaks.
- L02 shuffled valid and invalid labels, varied padding and write split points in six batches. Matched 140 accepted in order and 220 rejected. Two writes can coalesce. L03 checked a rejected canary against the database, audit and alert outputs. This is a deterministic property check, with no coverage-guided fuzz claim.
- L04–05 checked drift and explicit restart. L06–11 supplied bounded local replies with invalid age, future poll, inconsistent stale flag, impossible count, unsupported active rules and failed storage. L12–17 checked expired, future and incompatible findings, identifier normalization, uncertain historical age and legitimate commit after denials.
- Initial harness errors were corrected. Raw compiler flags split a workspace path at spaces, so the build now passes encoded arguments. The first L06 assertion expected empty stderr. It now requires exit 3, empty stdout and the precise structured unavailable error. L02–17 passed on rerun.

## Build and provenance rehearsal

- M7/P01. [Two clean directories](../tests/rebuild.sh) used one offline compiler and cache, a fixed epoch, path remapping and one codegen unit. Both unsigned core binaries matched byte for byte. SHA-256 b6b9e0824cd0929f67072968ed85b620eb19a328704cf1ae7a25cef64c037492. Only the remapped core is covered. Independent machines, different checkout paths, gateway and package reproducibility remain unverified.
- M7/P02–08. [Temporary Ed25519 test](../tests/attest.py) ran inside [private tmpfs](../tests/attest.sh). The signer removed the temporary key before a separate OpenSSL process verified exact canonical manifest bytes against the pinned public key. The manifest binds platform, schema, profile, version, sequence, core, lockfile and inventory. Accepted generation 7 over floor 6, rejected modified manifest, truncated and altered signatures, wrong pin and floor 8, then accepted same-generation recovery. No persisted floor, independent custodian or production keys. These labels are scoped to M7 and separate from the older proxy cases.
- [Lock inventory](M7-INVENTORY.json) SHA-256 be5e6dd38f4967a98736d122f33b4f5169b20bc7104f9848b88f1c6e32593f10. [Generator](../tests/inventory.py) checked the 58 registry archive hashes against the lockfile and compared Cargo metadata, including build and target-specific packages. Trust still depends on extracted sources and the build environment. This is a partial software bill of materials. It excludes nested native components, toolchains, OS libraries, companion runtimes, scanner assets and packaging. No added dependency. The [M5 advisory review](M5-EVIDENCE.md) is historical.
- Declared expressions include 43 MIT/Apache alternatives in either order, four legacy slash expressions, six MIT, two alternatives including the LLVM exception, one Zlib, one Unlicense or MIT and one requiring Unicode-3.0 alongside an MIT or Apache choice. Review upstream notices and bundled code before any distribution. This inventory makes no legal clearance or project license choice.

## Benchmark hold

One reduced-priority replay of [the frozen fixture](../tests/gateway.py), SHA-256 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019. Same ten warmups, 100 alternating pairs, fixed Unix origin, 23 ms minimum pacing, unchanged validation and 100 rollback cycles. No extra latency experiment. Times below are p50 / p95 / maximum in microseconds.

| Workload | Direct | Shadow |
| --- | --- | --- |
| Frozen | 144.9005 / 203.297 / 288.529 | 210.1245 / 260.766 / 6130.028 |
| Separate catalog | 384.822 / 496.445 / 561.709 | 448.108 / 549.105 / 6890.165 |

**Frozen added p95 +57.469 µs, +28.27%, failed ≤5%.** Idle median and peak PSS 1077 KiB, matched peak 1097 KiB, lease peak 1168 KiB. Idle CPU sampled 0%, matched 0.198%. Scheduling and timer granularity limit comparison. This single failing replay cannot supersede the [three failed M6.1 trials](M6-1-EVIDENCE.md). No waiver, alternate criterion or exemption. Keep architectural investigation separate.

Running gateway Memcheck on catalog and backlog had zero errors, zero definitely or possibly lost bytes and 8740 bytes still reachable. No suppressions applied.

The separate unsuppressed diagnostic returned 1. Empty control exited 0. Standalone thread-current control and the gateway Rust test runner each exited 42 with one 64-byte possibly lost block and zero definitely lost bytes. All 17 gateway assertions ran. The control reproduces the symptom independently of Aevr application logic. Attribution remains unresolved.

## Staging, isolation and recovery

[ST01–08](../tests/stage.sh) ran three times each in Debian GNU/Linux 13 (trixie) and Ubuntu 24.04.5 LTS extracted userlands on the same kernel. Six successful disposable cycles, eight unique cases. Each ran under a 35 s deadline, 32 MiB tmpfs, UID/GID 1000, no capabilities, read-only userland and isolated network. The two slots contain copies of the same release-profile executable. There is no distribution package. This script is test-only.

1. ST01–02 staged private directories (0700), binary (0500), configuration (0600) and no automatic service start. Explicit serve/status with zero sources returned degraded, scanner disabled, successful storage and no socket after TERM.
2. ST03–05 refused a symlink payload, a writable payload and malformed configuration. The selector remained on A. Restored the known private configuration backup before restart.
3. ST06–08 replaced a partial pending selector, reopened the same database in B, returned to compatible A, removed the staged executables and retained private configuration and state. Separate R01–05 gateway cycles checked contract recovery and backup corruption in both userlands.

For a future package, reserve non-login identities aevr-core (private database), aevr-source (only approved read access and bounded handoff) and aevr-scan (only the supervised exchange and read-only scanner assets). Keep executables and service definitions administrator-owned, services disabled, no extra capabilities, no public sockets, and no core access to scanner working files. Stop writers before backup. Validate the backup independently and restore only to a compatible schema with verified owner and modes. Retain data unless separately authorized to purge. The separate minimal UML guests exercised real kernel UID separation for producer and scanner, including denial, cancellation and cgroup OOM recovery. They did not install these identities through Debian or Ubuntu package managers.

Outstanding gates include power-loss durability, package scripts, service manager integration, cross-version migrations, signed package installation, account removal and full clean-VM cycles on both targets. No host installation or service changes.

## Implementer matrix and open decisions

| Group | Defensive | Functional | Harmless scanner verdicts | Passed |
| --- | ---: | ---: | ---: | ---: |
| [M6.1 retained](M6-1-EVIDENCE.md) | 382 | 54 | 4 | 440 |
| L01–17 | 13 | 4 | 0 | 17 |
| M7/P01–08 | 5 | 3 | 0 | 8 |
| ST01–08 | 3 | 5 | 0 | 8 |
| Total | 403 | 66 | 4 | 473 |

**473 passed, zero failed or skipped in the enumerated matrix.** Functional additions are L01, L05, L16, L17, M7/P01, P02, P08, ST01, ST02 and ST06–08. All other additions are defensive. Excludes repeated platform runs, individual events, build tooling, performance and memory diagnostics. These are implementer results pending independent review.

- Locked offline debug and release builds and tests (1 library, 16 core and 17 gateway), formatting and Clippy with warnings denied passed. Ran smoke, matrix, hardening, detection, proxy, pressure, auth, both collector guest modes, distro smokes, device, host, scanner, broker, frozen gateway, catalog, API, corrective and recovery suites. No production data or public service involved.
- V04 used the harmless standard EICAR control only in isolated temporary storage. Two V clean controls and MB02 isolated clean control complete the four verdicts. Observed clean peaks 989966 and 992803 KiB at 11.623 and 11.979 s. Detection peak 990755 KiB at 11.583 s. Separate worker peak 989295 KiB, one intentional guest cgroup OOM and successful recovery. No broad malware coverage. Retain the [scanner limitations](SCANNER.md).
- Rechecked the historical local RustSec snapshot for 58 locked third-party packages. Sixteen non-withdrawn name matches all had patched ranges covering the locked versions. No live advisory refresh, independent dependency audit or full native dependency assessment.
- Outside the case count, **one failed latency gate and two failed memory probes** remain. Deferred the 24-hour coverage-guided runs per parser, 48-hour mixed-load runs per platform, 30-minute idle drift qualification, full installation, independent build and audit, complete SBOM, operational key custody and public release. See [M8–M10 decisions](NEXT-MILESTONES.md). Stop at M7 review.
