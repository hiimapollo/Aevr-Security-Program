# M1 developer evidence

[Verified source tree](https://github.com/hiimapollo/Aevr-Security-Program/commit/4b225870d1492270d096c0046baa4b41bd96bc13) · [M1 reproduction steps](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m1-core/docs/DEVELOPMENT.md) · [remaining gates](MILESTONES.md)

| Suite | Passed | Failed | Skipped within suite |
| --- | ---: | ---: | ---: |
| Security and resilience, Python S01–S66 | 66 | 0 | 0 |
| Functional, Python F01–F09 | 9 | 0 | 0 |
| Rust safety and property tests U01–U04 | 4 | 0 | 0 |

The smoke script repeats overlapping checks including 100 status calls and is excluded from totals. These are defensive software tests. Malware detection is absent, so virus tests are inapplicable and no malware or EICAR input was used.

## Run context

Linux x86_64 kernel 7.3.4+deb13-amd64, AMD Ryzen 5 3600, Rust 1.101.0 stable, locked debug build. CLI tests used unprivileged Bubblewrap namespaces, isolated networking, read-only binary and disposable 8 MiB tmpfs. Rust unit tests used synthetic bytes and in-memory SQLite. No host service, real source log or traffic modification. No target distro qualification.

Final format check, locked build and all-target Clippy with warnings denied exited successfully. Development iterations included a failed build due to missing fallible unsigned SQLite conversions and a lint failure for nested control flow. Both were corrected before rerunning. The CLI walkthrough returned configuration valid and healthy, then accepted=1, retained=1, invalid=0, gaps=0, pending_bytes=0.

Selected output from the final run follows.

```text
U01 test intake::tests::backpressure_preserves_tail ... ok
U02 test ipc::foreign_uid_denied ... ok
U03 test store::tests::rollback_after_insert ... ok
U04 test intake::tests::bounded_arbitrary_bytes ... ok
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
M1.1 smoke OK
PSS KiB median=3318.0 max=3318 CPU=0.250%
```

U01 checks that the 129th line remains unread. U02 injects a mismatched UID into the authorization decision. U03 forces a conversion error after row insertion and verifies rollback. U04 exercises 1,024 deterministic byte streams with work and offset assertions. This is a property smoke test, without coverage-guided fuzzing.

The idle probe starts with zero sources and SQLite enabled, warms for one second, samples process smaps_rollup once per second for 60 seconds and divides process CPU ticks by elapsed time and ticks per second. This one observation falls below the 32 MiB goal. It does not establish the longer matched-load performance gates.

## Targeted review

The separate Python harness checks the binary through the public CLI, raw socket frames, process metadata and independent SQLite queries. Review found stale storage identity could leave health optimistic, shutdown could remove a replacement file, and a caller could arrive with capabilities. Added repeated state identity checks, socket inode/type validation and capability checks. Regressions include S25 and S63–S65. S25 verifies the observed process privilege set only. S61–S62 exhaust the isolated tmpfs and check recovery. S66 exercises replacement timing without proving freedom from all races.

Compared locked crate names and versions with non-withdrawn entries in a [RustSec database](https://github.com/RustSec/advisory-db) main archive, SHA-256 d5bef23e78c880ac1495e360954db831dfdae4d85e71caca4a2a420772a5bf34. All 15 matching records were in patched ranges. This was a direct range review, without cargo-audit or an independent native SQLite audit.

## Open verification

- No independent second-person review or certification. Require external review before expanding trust. A single-UID test container cannot demonstrate actual cross-user denial. U02 exercises the policy and the smoke test exercises same-user kernel credentials. S26 checks the isolated socket inventory at one instant, without tracing transient calls.
- No dedicated collector UID, full systemd/VM lifecycle, physical disk fault, long soak, clock-skew campaign or coverage-guided fuzz run. The burst checks 10,000 alternating records via counters and retained suffix, without unique per-event IDs. No guarantee of exactly-once delivery.
- A future malware track requires a separately approved scanner in a disposable offline snapshot, benign clean controls, the official harmless EICAR fixture only after integration, false-positive measurement, alert attribution, restore and audit checks. Discard the guest afterward. No live malware.

## Numbered matrix

[Matrix source](../tests/matrix.py) emits a line only after its assertion succeeds. A failed assertion stops the run. Cases share a synthetic lifecycle, so later cases depend on prior state.

```text
S01 Missing configuration fails closed
S02 Required schema version cannot be omitted
S03 Unsupported schema generation
S04 Duplicate configuration key
S05 Unknown enforcement switch rejected before startup
S06 Source path outside fixed enum refused
S07 Wrong scalar type
S08 Nested TOML rejected before recursion
S09 Malformed configuration encoding
S10 Configuration read ceiling
F01 Exact 64 KiB configuration accepted offline
S11 Unknown CLI flag cannot select a file
S12 Readable-by-others config rejected
S13 Hard-linked input rejected
S14 Config symlink refused even with safe target
S15 FIFO cannot stall config validation
S16 Workspace accessible to group rejected
S17 Socket collision preserves unrelated file
S18 Database symlink refused
S19 Journal substitution refused
S20 Corrupt state preserved for recovery
S21 Oversized sparse database refused
S22 Disabled source never consumed
S23 Created state and socket are owner-only
S24 Second startup leaves original endpoint live
S25 Nonroot UID and no permitted or effective capabilities
S26 No additional open socket at idle in isolated namespace
S27 Oversize prefix alone rejected before payload
S28 Empty operation rejected
S29 Partial length header rejected
S30 Truncated frame rejected
S31 Unknown IPC operation denied
S32 Second operation rejected
S33 Non-UTF8 IPC rejected
S34 Missing half-close hits two-second deadline
F02 Health survives rejected traffic
S35 Client refuses unsafe endpoint mode
F03 Offline CLI reports unreachable
S36 Unsafe state permissions refused
S37 Future database version left untouched
S38 Undeclared schema object refused
S39 Source symlink produces degraded coverage
F04 First attachment starts at EOF
F05 Healthy empty tail has unknown freshness
S40 Partial record remains pending
F06 Completed auth and service rows normalized in order
S41 Collector leaves source intact
S42 Revoked permissions pause collection
F07 Recovery resumes at prior cursor
S43 Invalid event UTF-8
S44 Unknown event version
S45 Unknown kind cannot expand cardinality
S46 Arbitrary outcome cannot enter evidence
S47 Duplicate event key
S48 Unapproved credential field
S49 Nested JSON depth bounded
S50 Trailing event data rejected
S51 Secret canary absent from database and status
S52 Overlong record discarded across read windows
S53 Skip state survives restart until newline
S54 Rotation reports continuity gap
S55 Observed truncation resets cursor
S56 Stale socket recovery and no replay after kill
S57 Blocked writer never acknowledges uncommitted event
F08 Retry commits position with row
S58 Bounded intake exposes backlog
S59 Retention row cap holds after 10000 events
F09 Retained suffix preserves alternating event order
S60 Age pruning operates without new events
S61 Full tmpfs prevents false acknowledgement
S62 Space recovery retries once without cursor loss
S63 Renamed state invalidates live coverage
S64 Shutdown refuses to unlink substituted file
S65 Unrecognized server response never printed
S66 Live path replacement never ingests symlink target
{'S': 66, 'F': 9}
```
