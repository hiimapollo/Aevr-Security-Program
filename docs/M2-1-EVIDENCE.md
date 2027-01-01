# M2.1 qualification record

[Base d94f712](https://github.com/hiimapollo/Aevr-Security-Program/commit/d94f712709fa1706b8e27d8958f6f76855166618) · [Tested source bb3ac0ba76af7446a0b829a4f34e82cba1956d19](https://github.com/hiimapollo/Aevr-Security-Program/commit/bb3ac0ba76af7446a0b829a4f34e82cba1956d19) · [Run instructions](DEVELOPMENT.md) · [Scanner controls](SCANNER.md)

The [original 142 cases](M2-EVIDENCE.md) passed before and after the changes. No repeated run, overlapping smoke, timing probe, userland smoke or build gate is counted again. Final matrix **180 passed, 0 failed, 0 skipped**. This is a monitor-only developer preview. No production qualification or independent external review.

| Suite | Defensive and resilience | Functional | Scanner verdicts |
| --- | ---: | ---: | ---: |
| Retained M1 and M2 | 128 | 14 | 0 |
| [Journal parser](../src/journal.rs) U09–U13 in output order below | 5 | 0 | 0 |
| [Pressure](../tests/pressure.py) K01–K06 | 6 | 0 | 0 |
| [Configuration and baselines](../tests/auth.py) J01–J04, B01–B03 | 6 | 1 | 0 |
| [Guest](../tests/uml/init) G06 journal finding, G07 redaction, G08 replay | 2 | 1 | 0 |
| [Offline scanner](../tests/av.py) V01–V17 | 14 | 0 | 3 |
| **Total** | **161** | **16** | **3** |

J02 and G06 check functional behavior. V04 is the only positive, the standard harmless EICAR test file. V12 and V14 are clean text and JSON controls. No real malware was used. This tiny control set does not measure detection or false-positive rates.

## Selected final output

Rust stable 1.101.0, locked offline debug build and tests, rustfmt and Clippy all targets with warnings denied passed. The CLI ran under Bubblewrap, including the private Unix-socket NGINX suite. The guest checks used User-Mode Linux 6.12.113. The following excerpts omit repeats and local paths.

```text
test journal::tests::accepted_ipv6 ... ok
test journal::tests::clock_boundaries ... ok
test journal::tests::reject_tail_and_non_password ... ok
test journal::tests::origin_fields ... ok
test journal::tests::arbitrary_truncations ... ok
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
{'S': 66, 'F': 9}
K01 pressure recorded without false finding
K02 aggregate below threshold
K03 login aggregate under saturated remote keys
K04 route health retained during client saturation
K05 independent API volume
K06 authentication and listener reserves
J01 no same-user journal fallback
J02 journal preview
J03 incompatible options rejected
J04 scanner configuration bounds
B01 orphan staging file preserved
B02 existing baseline cannot be replaced or staging link removed
B03 publication collision cannot redirect write
JOURNAL=ok
REDACTED=ok
REPLAY=ok
QUALIFIED
V01 unavailable
V02 definitions_missing
V03 definitions_invalid
V05 opt-in required
V06 stale definition policy
V07 hard deadline
V08 single worker lock
V09 cancellation
V10 symlink refusal
V11 oversized selection refused
AV clean PSS KiB 986186 elapsed 9.979 CPU seconds 9.07
V12 clean text after failures
V13 clean verdict invalidated
AV clean PSS KiB 986137 elapsed 9.848 CPU seconds 8.98
V14 clean JSON control
V15 oversize expansion withheld clean verdict
V16 ordinary ZIP also outside qualified scope
V17 report symlink cannot overwrite input
AV detected PSS KiB 988968 elapsed 9.87 CPU seconds 9.01
V04 standard harmless scanner test, original intact
PASSED
```

## Review findings and regression decisions

- K03 reproduced a missed aggregate login alert on the unmodified base. Remote keys exhausted the shared map. Reserving two route buckets and splitting the remaining capacity by family kept both routes observable under pressure. Smaller per-family budgets lose detail earlier. Review dropped_keys and client_drops. The proxy still relies on one configured immediate peer and a sanitized origin. Arbitrary forwarded chains are unsupported. Native limiting was exercised only in the isolated fixture.
- A named baseline staging entry could survive interruption. Publication now links an anonymous O_TMPFILE through the verified descriptor without replacing a destination. A crash before publication releases the anonymous inode. Never clean up a path supplied by a stale name. Unsupported filesystems fail the operation.
- The actual systemd export included sequence metadata. The narrow parser accepts the paired fields and rejects incompatible provenance, time and grammar. A separate producer wrote three records twice. The core detected the failures, counted three repeated cursors and kept raw identifiers out of the checked DB and report. Retained checkpoints cannot restore volatile rule windows or replay tokens. last_input_ms tracks accepted codes, including duplicates.
- During early scanner qualification a ZIP with an oversized expanded member returned OK despite the configured limit alert. The adapter now rejects archives and binary inputs before scanning. V15 and V16 verify that neither case receives a clean verdict. Initial 1.4.6 results were superseded after [Debian tracker review](https://security-tracker.debian.org/tracker/source-package/clamav). All V cases above ran against the 1.4.7 profile or deliberately incomplete kits.
- Source review covered configuration, intake, parsing, rule arithmetic and saturation, SQLite commits, IPC freshness, file publication, scanner state and test harnesses. Black-box CLI checks complement that review. No new Cargo dependencies. Manual comparison of 56 external locked entries with [RustSec](https://github.com/RustSec/advisory-db) found 16 non-withdrawn name matches, all within patched ranges. Snapshot tar SHA-256 58e22c6b3f1636c25ff5b6250e6ed623b42a07f9b28d4564e14cd46cd1ca611b. This review does not cover every native library or unknown issue.

## Matched measurements

Linux 7.3.4+deb13-amd64 on Ryzen 5 3600, same debug harness. [Metrics](../tests/metrics.py) sampled core PSS over 30 seconds per configuration and process CPU as a percentage of one logical CPU. Enabled means normalized input and integrity, scanner off. Latency includes CLI polling for 20 findings. Median averages the middle two values. P95 uses nearest rank. Short runs cannot establish a performance trend.

| Build | Binary bytes | Core median/peak KiB, CPU | Enabled median/peak KiB, CPU | Median / p95 ms |
| --- | ---: | --- | --- | --- |
| M2 | 24,584,968 | 4013/4013, 0.333% | 3991/3992, 0.500% | 158.15 / 168.5 |
| M2.1 | 25,915,496 | 4322/4322, 0.333% | 4321/4321, 0.466% | 157.95 / 169.5 |

[Bounded load](../tests/soak.py) exercised 50 synthetic events per second, including five repeated failures, before the last scanner-only pin change with scanning disabled. Observation includes polling.

```text
elapsed 180.0 processed 9000 retained 4096 db bytes 86016 PSS KiB first/peak/last 4483 4524 4524 CPU % 0.561 batch ms median/p95 125.51 215.02
```

The separate on-demand scan process tree peaked at **988,968 KiB PSS** in the sampled runs. Elapsed times were 9.848–9.979 seconds and observed CPU 8.98–9.07 seconds per verdict. Sampling every 50 ms can miss peaks and short-lived children. Do not size a scanning guest from idle core RAM.

## Reproduction and provenance

Follow [development](DEVELOPMENT.md) and [scanner setup](SCANNER.md). The additional guest commands use absolute directories containing verified extracted assets.

```sh
JOURNAL_KIT=/path/to/extracted/usr/lib UML_KERNEL=/path/to/linux.uml sh tests/uml/run.sh
AEVR_ROOT=/path/to/debian-root sh tests/userland.sh
AEVR_ROOT=/path/to/ubuntu-root sh tests/userland.sh
```

The SSH test imports only synthetic records using systemd-journal-remote 257.13-1~deb13u1 and libmicrohttpd12t64 1.0.1-4 from Debian, package SHA-256 b50f6c070723a4a9ba3a43163d08d3a63ce9ddd6465a5409bfba24ca80444bd8 and e4161f63d26b4835a79b936f50b4cc90fb10b718f3b6623ac609856adde4c76b respectively. The offline journalctl export crossed the guest UID 1002 to UID 1001 boundary via a read-only descriptor. No live host journal was accessed.

Debian 13 minimal libraries including libc6 2.41-12+deb13u5 and [Ubuntu Base 24.04.5 amd64](https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/) (archive SHA-256 e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86) passed startup, baseline, finding, acknowledgement and restart with isolated userlands sharing the host kernel. These were core smokes only.

Scanner tests ran in network-isolated Bubblewrap on the Debian-derived host. Package files were extracted locally without installation. Verified the [Debian forky InRelease](https://deb.debian.org/debian/dists/forky/InRelease) dated 31 December 2026 20:09 UTC with sqv and the Debian archive keyring, then Packages.xz SHA-256 6b7d17fc64e44c75dc00544261f2f09a0bfeeaf812937664940293f8875572d6 and the package digests below. The live index changes. Require a signed matching snapshot or requalify the pins.

```text
pool/main/c/clamav/clamav_1.4.7+dfsg-3_amd64.deb d5bf9583a7606837d6dc5e3d3e6426de53a9467143496e9762a6eb89f0a35b2e
pool/main/c/clamav/libclamav12_1.4.7+dfsg-3_amd64.deb 61633725dc64d6ed60bcb9b69d98d2609e51db203b78b16f8822f6202896a0f1
pool/main/libm/libmspack/libmspack0t64_0.12-1_amd64.deb d4baad7b909758be77ec80702391ff76b57233fda51ff8f8c163776d1c28a579
pool/main/p/pcre2/libpcre2-8-0_10.49-1_amd64.deb 854da48a72f55b3f6f20389b58a3e94bddd06dc02b2a9fadd006ccd0048d14ab
pool/main/libx/libxml2/libxml2-16_2.15.4+dfsg-1+b1_amd64.deb f2b4d9acff743ff71f5409ae301452ebbb37d0d8709cf46fc9ec755d7df803ff
```

FreshClam 1.4.6 was used only for staging official CVDs. The HTTPS fallback succeeded after DNS lookup failed. Both passed sigtool verification. Daily v28227 built 31 December 2026 06:28 UTC had SHA-256 26c87812416795d73f26f2c2b1ad4eaf4aba8c393de31ac489c30f254e43d6a6 and main v63 had 0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365. These are historical evidence. Use fresh signed definitions for new runs.

**Outside this matrix** are a dedicated scanner UID, scanner qualification on both distro roots, full systemd installation and live journal permissions, binary and archive scanning, long-duration soak, coverage-guided fuzzing, independent security audit and production enforcement. No remote management, device discovery or M3 implementation was attempted.
