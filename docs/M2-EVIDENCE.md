# M2 developer verification

[Base M1](https://github.com/hiimapollo/Aevr-Security-Program/commit/7171c21b86e3cea989f9bee2c46ef80d540bab4e) · [Hardening](https://github.com/hiimapollo/Aevr-Security-Program/commit/d3a680287f19512c0ee2c84d379f859396892e94) · [Tested source](https://github.com/hiimapollo/Aevr-Security-Program/commit/e832cf87ded34a109bad4e1e10a3ddc854700a82) · [Run instructions](DEVELOPMENT.md)

Monitor-only developer source. The original M1 run passed before changes. Both final integration runs completed with the same cases. Repetitions, the overlapping CLI smoke loop, tool checks and measurements are excluded from the case count.

| Suite | Defensive and resilience | Functional | Failed | Skipped in suite |
| --- | ---: | ---: | ---: | ---: |
| [M1 matrix](EVIDENCE.md), S01–S66 and F01–F09 | 66 | 9 | 0 | 0 |
| Rust U01–U08, including the four original checks | 8 | 0 | 0 | 0 |
| [Hardening](../tests/hardening.py), H01–H10 | 10 | 0 | 0 | 0 |
| [Detection](../tests/detection.py), D01–D39 | 36 | 3 | 0 | 0 |
| [NGINX](../tests/proxy.py), P01–P05 | 4 | 1 | 0 | 0 |
| [UID boundaries](../tests/uml/run.sh), G01–G05 | 4 | 1 | 0 | 0 |
| **Total** | **128** | **14** | **0** | **0** |

D02, D03, D19, P02 and G01 are the new functional cases. Numbering counts one assertion group per distinct behavior. The 142 checks include 79 retained and 63 additional cases. Zero scanner tests ran. Malware-specific verification is blocked by the missing scanner integration and definitions. The checkout has no clamscan executable. No malware or EICAR data was used.

## Review findings and residual risks

| Boundary | Finding and change | What remains |
| --- | --- | --- |
| main / ipc | M1 accepted a client synchronously before resuming ingestion. Two fixed responders now serve short snapshots outside database work. Added monotonic freshness, configuration drift, clock discontinuity and resource checks. | Two stalled peers can still delay another UI client. No hung-device injection or clock manipulation trial. |
| intake | M1 accepted positional arrays through struct decoding and could miss same-size replacements. Require object shape, bound keys and input size, compare a 256-byte tail checkpoint, and expose interruptions. | A sampled suffix cannot prove continuity. Rotation gaps and missed lines are possible. No proof against same-UID interference. |
| store | M1 had no disk reserve or incident history. Check free space, journal paths and schema, transact alert and cursor changes together, cap reports and use an offline lock for acknowledgement. | No migration of M1 data. Audit is local and mutable. Exports, journal and producer need independent storage controls. |
| rules | Review caught window starts aligned to service startup instead of first observation. Fixed bucket creation, limited attribution to explicit trust settings and grouped findings without persistent client identifiers. | Delayed input, benign shared egress, application failures and alias reuse can change findings. Burst estimates are arrival-based. |
| integrity | Require approved read-only descriptor, bounded stable reads, exclusive baseline creation and no overwrite. Unsafe or missing files become unavailable. | Single regular file only. Polling misses transient changes. No antivirus, quarantine, restore or trusted external baseline store. |
| tests | Rechecked existing smoke, matrix, idle and container assumptions. Added actual different UIDs, a positive socket control, bounded proxy traffic and matched idle samples. | Socket inventory is a snapshot. No syscall tracing. A minimal initramfs does not represent full systemd deployment. |

The Python harness independently observes the compiled binary, SQL state, filesystem and kernel credentials. This review was performed in the implementation session. No second-person audit or security certification. Initial guest setup failed because BusyBox could not install its applet links from a relative executable path. The corrected harness uses an absolute path and a dedicated guest tmpfs. A Clippy failure for items after the test module was fixed before final validation.

## Test environment and measurements

Linux x86_64 host kernel 7.3.4+deb13-amd64, AMD Ryzen 5 3600, stable Rust 1.101.0, locked debug build. Bubblewrap isolated network and filesystem fixtures. A Debian User-Mode Linux 6.12.113 kernel ran a minimal disposable initramfs inside an unprivileged sandbox. There was no system installation. The empty default guest block-device warning was expected because the guest uses an initramfs and tmpfs only.

| Single-process idle observation | Core only | Normalized input and 64 KiB integrity file |
| --- | ---: | ---: |
| Median PSS | 3,976 KiB | 4,020 KiB |
| Peak sampled PSS | 3,976 KiB | 4,020 KiB |
| Mean CPU, one core | 0.400% | 0.500% |

[Probe](../tests/metrics.py) used a one-second warm-up and 30 one-second samples in each mode, reading smaps_rollup and process CPU ticks. Runs were sequential. Enabled latency measures append through first CLI observation of the corresponding alert count, including polling and CLI overhead. Twenty distinct five-failure sequences gave median 158.05 ms and nearest-rank p95 170.2 ms. Disabled mode has no detection latency. Its empty query measures only command overhead. Short samples do not establish the longer performance gates.

```text
core idle PSS median / max KiB 3976.0 3976 CPU % 0.4
core disabled empty query ms [1.9, 1.9, 1.9, 1.9, 1.9, 1.9, 1.9, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.1, 2.2, 2.2, 2.3, 2.3]
enabled idle PSS median / max KiB 4020.0 4020 CPU % 0.5
enabled append to CLI observation ms [97.6, 156.5, 156.9, 157.1, 157.4, 157.6, 157.7, 157.8, 157.8, 158.0, 158.1, 158.1, 159.0, 159.5, 159.5, 169.4, 169.4, 169.8, 170.2, 170.2]
```

## Verification record

Format, locked build, all-target Clippy with warnings denied and locked Rust tests succeeded. The walkthrough produced auth.fail.v1 with evidence 3, then exactly one ack_alert_id entry. The original matrix trace is retained in [M1 evidence](EVIDENCE.md). U01–U04 cover the original tail bound, UID decision, transaction rollback and arbitrary-byte property. U05–U08 cover relative window expiry, decimal timestamp precision, stale health and deterministic mutations of normalized input.

G01 verified a read-only handoff from UID 1002 to UID 1001 and one accepted record. G02 rejected the foreign CLI in the private directory. G03 denied the writer access to the database. G04 denied the core permission to reopen the producer file. G05 compared the owner's nonempty response to a zero-byte response for a different kernel UID with guest directory privileges. Socket reset or broken pipe is expected on that refusal. Guest root existed only inside the disposable kernel.

The NGINX 1.26.3 test used 25 login and three admin requests over a private Unix socket. It verified the real log adapter and a temporary fixture configuration, including an allowed initial burst, HTTP 429 with Retry-After, and dry-run restoration by teardown. Aevr did not change proxy configuration. Live reload, automatic expiry, production enforcement and provider-side DDoS mitigation remain untested.

Selected final output follows. Each H, D and P line is emitted after the corresponding check.

```text
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
M1.1 smoke OK
{'S': 66, 'F': 9}
H01 handoff requires distinct UID
H02 slow peer leaves collection and status responsive
H03 monotonic freshness
H04 same-size rewrite detected
H05 JSON positional arrays rejected
H06 sparse source over budget
H07 interruption visible after recovery
H08 bounded service address space
H09 config drift requires restart and preserves active coverage
H10 dotted key depth rejected before decoding
D01 Unsafe configuration matrix refused
D02 Policy preview matches configuration
D03 No scanner or enforcement claimed
D04 Accounts isolated below threshold
D05 Mapped IPv4 canonicalized and evidence present
D06 Correlated successful login flagged for review
D07 Repeat origin avoids travel finding
D08 New IPv6 origin after history
D09 Repeated finding deduplicated
D10 First observed public service alone insufficient
D11 Private to public transition
D12 Remote attempts separate ports and permitted sessions
D13 Repeated denied remote connections
D14 Stale and future records excluded
D15 Unknown or malformed attributes discarded
D16 No literal origin or credential in export or state
D17 Offline mutation lock
D18 Acknowledgement audited exactly once
D19 Restart retains acknowledged state
D20 Alert and audit aging
D21 Forged forwarding and edge attribution rejected
D22 Administrative route excluded
D23 Fair client burst allowance
D24 Attributed login burst
D25 Independent API threshold
D26 API threshold reached
D27 Small sample suppression
D28 Error anomaly
D29 Latency anomaly
D30 Aggregate-only client privacy
D31 Distributed volume warning
D32 Cardinality pressure surfaced
D33 Missing baseline unavailable
D34 Baseline refuses symlink
D35 Oversized baseline refused
D36 Baseline protected against accidental replacement
D37 Equal-length edit detected without quarantine
D38 Replaced link no longer covered
D39 Duplicate key and malformed proxy duration rejected
P01 native dry run preserves requests
P02 NGINX adapter detects login burst
P03 fixture-only burst allowance and Retry-After
P04 administrator path remains available
P05 teardown and return to dry run
OWNER=0
FOREIGN=4
DB=1
INPUT=1
CONTROL=447
PEER_BYTES=0
STOP=0
COMPLETE
```

## Dependencies and remaining gates

Reviewed Cargo.lock's 56 external entries against the [RustSec database](https://github.com/RustSec/advisory-db) snapshot identified in [M1 evidence](EVIDENCE.md). The 16 non-withdrawn matching advisories listed the locked versions in patched ranges, including sha2 0.11.3. This manual range comparison excludes independent native-library review and future disclosures. Before releases repeat against fresh advisories, inspect build scripts and native SQLite, verify provenance and licenses, generate an SBOM, independently rebuild, sign and verify outside the repository and enforce the downgrade floor described in [milestones](MILESTONES.md). No updater or release signing is present.

Next gate is a separately sandboxed, maintained local scanner with administrator-selected inputs, official signed definitions, version and freshness reporting, CPU and memory limits, archive bounds, no hidden egress and explicit failure behavior. Test clean controls and the harmless standard EICAR fixture only inside a disposable offline guest after that integration exists. No autonomous deletion or quarantine.

Other outstanding work includes real authentication export qualification, end-to-end journal and producer isolation, full Debian and Ubuntu systemd guests, coverage-guided fuzzing, repeated matched load and long soak, service-wide cgroup and quota trials, independent review, package inventory and signed release procedures. No LAN discovery or remote management runs in M2.
