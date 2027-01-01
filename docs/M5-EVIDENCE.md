# M5 · Host protection and threat intelligence review

**Hold promotion.** This is an offline source review, with no M6 activation, release or license decision. The original gateway target failed. No substitute was approved.

| Increment | Reviewed source |
| --- | --- |
| A · Runtime and gateway | [9490dca4bcc533e36676d7aa85a0cc3dc3244e05](https://github.com/hiimapollo/Aevr-Security-Program/commit/9490dca4bcc533e36676d7aa85a0cc3dc3244e05) |
| B · Host snapshots | [0918874bf4503b6074bd51b086686a2fc75e7640](https://github.com/hiimapollo/Aevr-Security-Program/commit/0918874bf4503b6074bd51b086686a2fc75e7640) |
| C · Broker and final mapping checks | [9ff4340b680334fab3da2386010cf9f548f22f88](https://github.com/hiimapollo/Aevr-Security-Program/commit/9ff4340b680334fab3da2386010cf9f548f22f88) |

The source tree at C is db5ea4cb51f0d2a2d70da3a23b377958d29a5547. Against b0bcd5f it changes 20 files, with 1,457 insertions and 136 deletions before documentation. A's gateway, library, build inputs and benchmark scripts remained byte-identical at C. C includes the final MH test names.

## Results

| Distinct automated cases | Defensive | Functional | Harmless scanner verdicts | Total |
| --- | ---: | ---: | ---: | ---: |
| [Retained](M4-1-EVIDENCE.md) | 277 | 33 | 3 | 313 |
| Additional Rust checks | 2 | 0 | 0 | 2 |
| [MH01–40](../tests/host.py) | 33 | 7 | 0 | 40 |
| [V18–21](../tests/av.py) | 1 | 3 | 0 | 4 |
| [MB01–12](../tests/uml/scan-init) | 11 | 0 | 1 | 12 |
| Passed | 324 | 43 | 4 | 371 |

Zero failed or skipped **inside this matrix**. Functional additions are MH06, 17, 24, 25, 27, 31, 35 and V18, 20, 21. Scanner controls are one standard EICAR detection and three clean observations, including MB02. Only the original isolated harness received EICAR. No sample is shipped. Counts exclude repeated profiles, reruns, build checks and open qualification gates. The separate latency failure and diagnostic warning below remain material.

Locked offline formatting, debug and optimized builds, Clippy default and all features with warnings denied, and debug and release tests passed. Each profile returned 1 library, 16 core and 13 gateway cases. Reproduced the earlier synthetic suites, both collector UML modes, Debian 13 and Ubuntu 24.04 userland smoke tests, private NGINX fixture, 47 device and 68 gateway cases plus Q01–03. Final output included:

```text
MB12 cgroup OOM reported and reaped
MB02 authenticated isolated control
SCANNER_OK
V19 interrupted publication blocks reuse until explicit recovery
V21 independent signed kit verification
MH39 conflicting binary and source revisions
MH40 unexpected binary name for a known source
ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## Frozen gateway gate

Linux 7.3.4+deb13-amd64, Ryzen 5 3600, rustc 1.101.0. Same [M4.1 timing protocol](M4-1-EVIDENCE.md), including ten warmups, 100 alternating samples per path, fresh Unix streams, 23 ms minimum pacing and 100 rollback cycles. Frozen SHA-256 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019. Catalog uses the original 96-item POST. Times in microseconds, p50 / p95 / maximum. Percent compares p95s. No profiling in these runs.

| Scenario | Direct | Shadow | Added p95 | Idle / matched peak KiB | Matched CPU |
| --- | --- | --- | --- | --- | --- |
| Frozen debug | 147.698 / 193.871 / 1233.997 | 271.654 / 390.446 / 522.869 | 101.4% | 1838 / 1874 | 0.198% |
| Frozen release 1 | 135.624 / 173.201 / 254.837 | 205.002 / 278.101 / 382.291 | 60.6% | 1005 / 1025 | 0.198% |
| Frozen release 2 | 141.796 / 192.267 / 248.494 | 208.964 / 261.469 / 317.015 | 36.0% | 1000 / 1020 | 0.000% |
| Frozen release 3 | 142.487 / 175.816 / 381.649 | 215.517 / 277.430 / 566.311 | 57.8% | 969 / 989 | 0.000% |
| Catalog debug | 437.906 / 562.915 / 700.698 | 570.029 / 738.771 / 965.123 | 31.2% | — | — |
| Catalog release 1 | 384.585 / 526.927 / 697.843 | 431.754 / 538.067 / 761.475 | 2.1% | — | — |
| Catalog release 2 | 393.426 / 540.592 / 599.275 | 468.910 / 557.194 / 605.917 | 3.1% | — | — |
| Catalog release 3 | 386.157 / 492.941 / 632.047 | 446.037 / 576.140 / 1121.541 | 16.9% | — | — |

Frozen optimized median shadow p95 fell from 298.478 to 277.430 µs, about 7%. Scheduling and load vary. The three incremental costs were 104.900, 69.202 and 101.614 µs against 8.660, 9.613 and 8.791 µs allowed. All three miss ≤5%. The earlier proposed absolute 150 µs frozen and 20% catalog thresholds held in these three runs only. They remain unapproved. Owner review or a separately qualified architecture change is required. No checks were removed. The host cannot repair upstream saturation.

Separate optimized stage means in µs were handoff 23.812, input 4.729, parse 8.070, policy 1.372, connect 26.461, upstream 295.207, validate 1.654, reply 9.689 and audit 0.343. Debug handoff/connect were 32.452/31.039. Even the mean handoff exceeds the frozen allowance. Means cannot explain individual tail samples. The extra authenticated hop remains a cost. Heaptrack recorded 497 allocation events and 463,115 bytes over the instrumented catalog process. Idle gateway CPU rounded to zero across all four runs. Short tick samples cannot prove zero cost.

### Memory diagnostics

Initial Memcheck runs reproduced uninitialized capability data, a file-limit failure and an invalid read while rustix initialized its vDSO path. Native corruption was not established. Use initialized capget data plus full kernel masks, rustix's libc backend and the same 64-descriptor hard limit inherited before instrumentation. Replacing scoped pool startup with explicit joins cleared a 64-byte possible loss in the running service. Valgrind 3.27.1 full leak checks over catalog and queue now report zero errors, zero definitely or possibly lost and 8,740 bytes reachable at exit. No suppressions.

The separate Rust test executable and an unrelated 13-test sleep control each reported 64 bytes possibly lost through the test console's thread initialization and zero definitely lost. That diagnostic remains open. The control supports a runner association without proving its cause. Run the gateway test executable under the same Valgrind flags with one test thread to investigate. The earlier failed libmemusage experiment remains excluded.

## Host and worker measurements

Debug core-only idle median/peak 4,325/4,325 KiB PSS, CPU 0.400%. Enabled 4,526/4,526 KiB, 0.566%. Twenty append-to-CLI observations had median 161.0 ms, nearest-rank p95 163.0 ms and max 163.9 ms. These short synthetic measurements meet the core memory target on this machine only. Release file sizes were 3,787,664 bytes for aevr and 1,092,976 for gateway.

Ordinary one-shot clean scans sampled 990,020 and 989,465 KiB peak PSS over 12.298 and 12.142 s with 11.35 and 11.18 CPU seconds. EICAR measured 988,644 KiB, 12.288 s and 11.32 CPU seconds. The separate UML broker sampled 2,429 KiB waiting and 989,287 KiB combined peak during a 28-byte control. Guest elapsed 32 s, cgroup CPU delta 27.69 s, approximately 0.031 cold jobs/s for that single observation. The cgroup memory peak was 1,005,514,752 bytes including file charges. A controlled 192 MiB guest-only reduction caused exactly one OOM kill, returned memory_exhausted and was followed by successful recovery. Leave scanning disabled on small hosts. No background scanner is required.

## Reproduction and recovery

Use [developer prerequisites](DEVELOPMENT.md), [M4.1 profiling tools](M4-1-EVIDENCE.md), [pairing](PAIRING.md) and [scanner staging](SCANNER.md). Use only disposable synthetic guests. The scanner guest requires the previously verified UML kernel with cgroup v2 CPU, memory and PID controllers, BusyBox, setpriv, socat, cpio and a trusted preverified kit. Allow at least 2 GiB guest memory. The script creates an ephemeral initramfs and stages only the verified kit and tools. Never run scan-init on a host. The outer Bubblewrap namespace has no external network. The PID 1 harness alone sets guest limits and credentials. Normal service operation never starts this guest.

```sh
cargo fmt --check
cargo build --locked --offline
cargo build --locked --offline --release
cargo clippy --locked --offline --all-targets -- -D warnings
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo test --locked --offline
cargo test --locked --offline --release
for suite in smoke matrix hardening detection proxy pressure auth metrics; do sh tests/container.sh "$suite" || exit 1; done
sh tests/uml/run.sh
JOURNAL_KIT="$PWD/.local/journal/usr/lib" sh tests/uml/run.sh
for os in debian ubuntu; do AEVR_ROOT="$PWD/.local/$os" sh tests/userland.sh || exit 1; done
sh tests/device.sh
sh tests/host.sh
for mode in absent missing invalid controls; do sh tests/av.sh "$mode" || exit 1; done
# Follow SCANNER.md for operator-supplied harmless V04 via isolated stdin.
sh tests/uml/scan.sh
for build in debug release release release; do
  sh tests/qualify.sh "$build" frozen || exit 1
  sh tests/qualify.sh "$build" workload || exit 1
done
sh tests/qualify.sh release allocations
sh tests/qualify.sh release memcheck
cargo build --locked --offline --release --bin gateway --features gateway-profile
sh tests/qualify.sh release workload
cargo build --locked --offline --release --bin gateway
```

Memcheck uses AEVR_VG_ROOT for extracted Debian Valgrind 3.27.1-0.2 amd64 (deb SHA-256 cf3a594ffd254a43934089bba36bdfc51026e0d7016a9bf1015d97cf91ce44c7) and AEVR_DBG_ROOT for matching libc6-dbg 2.41-12+deb13u6 (72164382f8dd9b662abf2152474330e84c84914f0e301123b81716ea4deba71a). Verify package provenance independently before staging. No tools or definitions are bundled.

### Operator workflow inside the guest

- [Host harness](../tests/host.sh) uses Python 3 isolated mode with site imports disabled. In its private 0700 directory provide 0600 manifest.json containing `{"v":1,"slots":["slot01","slot02"]}`. Only slot01.bin through slot16.bin are selectable. Use `python3 -I -S /host.py plan`, inspect each change and verify the underlying files independently. Only then pass the exact approval digest plus newline on stdin to `python3 -I -S /host.py approve`. Use inspect and history for redacted observations. An approval binds the complete snapshot and prior history. A digest cannot authenticate an operator. Trust the local UID.
- Use inventory or sbom with inventory.json, and hygiene with settings.json. [Synthetic examples](../tests/host.py) define the exact schemas. No system package database or live SSH configuration is read. Explicit sbom exports names, versions and architecture. Protect that output. Inventory uses zero-based indices. The CycloneDX 1.6 projection has no external schema certification.
- The reviewed [three-record projection](../tests/advisories.json) pins exact bytes from a manual selection of [Debian tracker](https://security-team.debian.org/security_tracker.html) facts. Source JSON SHA-256 0f196812f4a569c99f0d7834e0849a5aa2c3268b2c1828c7056b0a191dfe1216. The pin detects changes to this projection. It supplies no independent vendor signature or general CVE feed. Inventory expires at 24 hours, the projection seven days after 2027-01-01 02:00 UTC. Historical function tests use that fixed instant. Live stale or future inputs give unknown. [dpkg](https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html) compares source versions including epochs and vendor revisions. At or above one fix never means safe.
- [Scanner harness](../tests/uml/scan.sh) uses explicit scanner=true on both sides and a dedicated guest boot marker. UID 1001 submits a private scan.bin to UID 1003, shared transport GID 1004. Wire format is a four-byte big-endian length, version byte 1 and up to 1 MiB printable ASCII with tabs and line endings, followed by mandatory half-close. A single bounded reply carries typed metadata. One admission, zero user-space queue, eight-second accept window, two-second request budget and default 75-second scan deadline. Start a new worker after failure. No broker result is cached or inserted into the normal scan history.
- The immutable [ClamAV](https://docs.clamav.net/manual/Signatures.html) snapshot pins main 63 and daily 28227, built 2026-12-31 06:28:21 UTC for daily. The default age limit is 72 hours. Expired fixtures intentionally fail. Review and repin both CVDs and the expected version/time before repeating with later data. Staging and mount selection remain manual. A replayed older application build could restore old pins. General signed import, persistent high-water rollback protection and automatic interrupted-update recovery remain open.
- Back up private state offline with writers stopped. Preserve owner and mode. Restore only matching versions into an empty disposable workspace and verify independently before resuming. Pending files block reuse. Preserve them for investigation. Never silently remove them or roll back to gain a clean result. No automatic migrations, deletion, restoration or quarantine.

## Change ledger

Each numbered entry identifies one delivered behavior or control. A, B and C refer to the source commits above. This is a change inventory, not a vulnerability count. MH and MB identify the host and UML suites. V, G, Q and T retain their earlier namespaces.

| ID | Commit | Addition | Evidence |
| --- | --- | --- | --- |
| 01 | B | Explicit multi-slot selection | MH01–03 |
| 02 | B | Absent-file baselines | MH06 |
| 03 | B | Uninitialized coverage result | MH04 |
| 04 | B | Digest-bound preview | MH05 |
| 05 | B | Generation approval via stdin | MH06–07 |
| 06 | B | Addition observation | MH08 |
| 07 | B | Equal-length content comparison | MH09 |
| 08 | B | Mode drift | MH10 |
| 09 | B | Inode replacement classification | MH11 |
| 10 | B | Removed-file observation | MH12 |
| 11 | B | Incomplete coverage summary | MH13–16 |
| 12 | B | Four-generation history with change counts | MH17 |
| 13 | B | Owner drift classification | MH37, logic only |
| 14 | B | Authorized inventory snapshots | MH21–23 |
| 15 | B | Pinned local advisory projection | MH22 |
| 16 | B | Redacted indexed correlation | MH23 |
| 17 | B | Vendor source version comparisons | MH24–27 |
| 18 | B | Unknown distribution and mapping reasons | MH26,28 |
| 19 | B | Independent inventory and feed freshness | MH29–30 |
| 20 | B | Explicit component export | MH31 |
| 21 | B | SSH policy review | MH34–35 |
| 22 | B | Service isolation recommendations | MH34–35 |
| 23 | B | Signed-update policy warning | MH35 |
| 24 | A | Receipt scope and byte count | V18 |
| 25 | C | Historical scan export with 16-entry retention | V20 |
| 26 | C | Independent no-sample kit preflight | V21 |
| 27 | C | One-shot guest broker | MB02 |
| 28 | C | Snapshot submission CLI | MB02 |
| 29 | C | Visible cgroup OOM verdict | MB12 |
| 30 | C | Worker PSS and CPU accounting | MB02 |
| 31 | A | Running-gateway Memcheck scenario | Q01–03 |

| ID | Commit | Hardening or correction | Evidence |
| --- | --- | --- | --- |
| 32 | A | Initialized capability query with kernel mask cross-check | Rust mask regression |
| 33 | A | Reject missing, repeated and nonzero companion masks | device suite, source review |
| 34 | A | Pin regular files before data access | S matrix, V10 |
| 35 | A | Require a successful poll for readable coverage | core status suite |
| 36 | A | Reject unrecognized SQLite scope and invalid row bounds | store review, report smoke |
| 37 | A | Use libc backend for rustix timing | Memcheck |
| 38 | A | Bounded memmem delimiter search | G and framing tests |
| 39 | A | Explicitly join all started workers | Q and Memcheck |
| 40 | A | Pin CVD bytes before signature verification | V03, V21 |
| 41 | A/C | Require provenance on detected and clean results | Rust detection regression |
| 42 | A | Stable lock independent of receipt inode | V08 |
| 43 | A | Atomic synced receipt replacement | V19 |
| 44 | B | Strict JSON fields, duplicate and depth limits | MH02 |
| 45 | B | Refuse special files before reads | MH13–15 |
| 46 | B | Per-slot one MiB limit | MH16 |
| 47 | B | Directory writer exclusion | MH18 |
| 48 | B | Refuse stale staging and damaged state | MH19–20 |
| 49 | B | Prohibit duplicate package identities | MH32 |
| 50 | B | Reject option-shaped versions before dpkg | MH33 |
| 51 | C | Cross-check binary/source revisions and names | MH39–40 |
| 52 | C | Dedicated scanner account and mutually private paths | MB01 |
| 53 | C | Require cgroup budgets before admission | MB03 |
| 54 | C | Check both Unix peer credentials | MB02,04 |
| 55 | C | Bound framing, enforce EOF and protocol version | MB05–08 |
| 56 | C | Refuse a second active job | MB09 |
| 57 | C | Terminate worker process group on cancellation | MB10 |
| 58 | C | Deadline and reaping after timeout | MB11 |
| 59 | C | Require zero capabilities and no-new-privileges in worker | guest status |
| 60 | C | Deny guest execution outside the isolated boot profile | guest guard review |

## Repository review and remaining risks

This was an implementation review across the first-party tree, including scripts and error paths. It is not an independent audit or line-by-line certification of dependencies.

| Area | Severity and disposition |
| --- | --- |
| Core, IPC, integrity and storage | Medium, corrected pre-open special-file exposure, status prerequisites and invalid report projections. Existing SQLite strict schemas, bounded transactions and anonymous single-file baseline retained. Same-UID compromise can still replace state. New store rejection branches need targeted corruption tests. |
| Intake, journal and detection | Medium residual. Bounded checkpoints, cursor handling, aggregate capacity and clock protection retained. Concurrent rewrite plus append can exceed checkpoint coverage. Unsupported SSH formats and missed historical data remain gaps. |
| Scanner | High integrity concern addressed in the lab. In-place receipt writes and weaker detection checks replaced. Trusted mounts must remain immutable through all aliases. Broker and engine share the scanner UID, so a compromised engine can compromise that worker. Dedicated UID isolation applies only to UML. No binary or archive clean verdict, separate-account EICAR qualification or broad-format assurance. |
| Host companion | Medium, corrected inconsistent mappings. Administrator snapshots remain assertions. Metadata checks cannot provide atomic multi-file snapshots or detect full state rollback. Owner drift tested by classification only. Real race stress, general advisory authentication and independent SBOM validation remain open. |
| Gateway HTTP, policy, profiling and lifecycle | High availability gate open. Strict framing, origin identity, policy locking and backlog transition checks retained. Worker joins and runtime diagnostics improved. No high-load capacity, public TLS or distributed protection claim. |
| Device companion | Medium, hardened startup capability checks. Existing TLS, grant validation and audit tests retained. Physical endpoint custody, rollback resistance and network activation remain unqualified. |
| Build, scripts, tests and documentation | Reviewed explicit staging, ephemeral mounts, negative assertions, CLI errors and milestone conflicts. External tools and guest images remain trusted prerequisites. Local RustSec snapshot SHA-256 22aff8997d67c6e360b4850af6c9908b840d29b0af5d7c6623d589a88fa6db84 compared 58 locked external crates with non-withdrawn advisory ranges. No affected range identified in that snapshot. This manual review excludes OS dependencies and is not continuous monitoring. |

No long soak, coverage-guided fuzz campaign, independent assurance, installation, production traffic or release qualification was performed here. Require independent verification, a latency decision and a new coverage review before promotion.
