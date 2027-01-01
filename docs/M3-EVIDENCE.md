# M3 · Offline device trust qualification

[Base e556617](https://github.com/hiimapollo/Aevr-Security-Program/commit/e5566170563446576687c4431242697cd82bbc94) · [Tested source 6da6dcad31cbd6f6d6bce431601b5dfc9eec7679](https://github.com/hiimapollo/Aevr-Security-Program/commit/6da6dcad31cbd6f6d6bce431601b5dfc9eec7679) · [Lab instructions and trust assumptions](PAIRING.md) · [Next gates](NEXT-MILESTONES.md)

## Outcome

**229 passed, 0 failed, 0 skipped within the final matrix.** The 180 [M2.1 checks](M2-1-EVIDENCE.md) ran again against this Rust build. The two new Rust checks and 47 [device checks](../tests/device.py) add 49. The device suite ran twice successfully. Repeats, build checks, userland smokes and performance probes are excluded from the count.

| Cases | Defensive or resilience | Functional | Scanner verdicts |
| --- | ---: | ---: | ---: |
| Retained M1–M2.1 | 161 | 16 | 3 |
| U14 and U15, journal exclusions | 2 | 0 | 0 |
| T01–T47, device lab | 41 | 6 | 0 |
| Total | 204 | 22 | 3 |

Functional groups are T07, T08, T31, T32, T36 and T41. Scanner controls remain one standard harmless EICAR detection and two clean text controls. No actual malware. No broader file coverage. The scanner remains a separate on-demand process. Tests establish behavior for fixtures only.

## Environment and reproduction

Linux 7.3.4+deb13-amd64, Ryzen 5 3600, Rust stable 1.101.0, Python 3.13.5 and OpenSSL 3.5.10. The locked Rust dependency set is unchanged. The companion depends on the trusted guest interpreter, OpenSSL CLI and linked libraries outside Cargo. No new third-party Python packages. A fresh audit of all system libraries is outstanding.

Follow [developer checks](DEVELOPMENT.md), [guest, distro and scanner provenance](M2-1-EVIDENCE.md) and [offline controls](SCANNER.md). Format, locked offline build, Clippy all targets with warnings denied and locked offline Rust tests passed. Bubblewrap covered smoke, matrix, hardening, detection, Unix-socket NGINX, pressure, configuration, device tests and scanner controls. UML exercised UID and journal boundaries with both curated and journalctl-generated synthetic inputs. Debian 13 and Ubuntu 24.04.5 userland core smokes passed. Device workers were tested only in the isolated Debian-derived environment.

For just the new checks use cargo test --locked --offline and sh tests/device.sh after the locked build. The supervisor supplies local invitations, simulated confirmations and anonymous socket pairs. No IP transport, discovery, router, host journal or firewall is involved. Approvals use ephemeral certificates created inside the guest.

## Selected output

```text
test journal::tests::invalid_user_is_not_an_account ... ok
test journal::tests::key_fingerprint_is_out_of_profile ... ok
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
{'S': 66, 'F': 9}
H10 dotted key depth rejected before decoding
D39 Duplicate key and malformed proxy duration rejected
P05 teardown and return to dry run
K06 authentication and listener reserves
J04 scanner configuration bounds
B03 publication collision cannot redirect write
JOURNAL=ok
REDACTED=ok
REPLAY=ok
QUALIFIED
AV clean PSS KiB 988979 elapsed 9.836 CPU seconds 8.91
V12 clean text after failures
AV clean PSS KiB 987266 elapsed 9.898 CPU seconds 9.05
V14 clean JSON control
AV detected PSS KiB 987085 elapsed 9.844 CPU seconds 8.92
V04 standard harmless scanner test, original intact
PASSED
T01 off creates no state
T02 local invitation binding
T03 fingerprint mismatch
T04 enrollment size limit
T05 unilateral approval cannot establish session
T06 replayed approval refused
T07 pinned identity survives process restart
T08 grants and last contact visible
T09 adjacent pair cannot impersonate peer
T10 role reversal denied
T11 source denies ungranted alert scope
T12 unknown operation denied
T13 oversized application record denied
T14 compound operation denied
T15 local scope drift rejected
T16 expired invitation
T17 cancellation clears pending key
T18 expired grant denies fresh connection
T19 inconsistent clock disables trust
T20 offline revocation denies former reader
T21 rotation replaces fingerprint
T22 one worker admitted
T23 silent peer times out
T24 disconnect and recovery
T25 repeated failures throttled
T26 revoke bypasses request throttle
T27 unsafe state permissions
T28 symlink substitution
T29 incomplete state publication stops access
T30 offline status never returns cached health
T31 live health projection
T32 alert count without evidence
T33 invalid input degrades projection
T34 audit excludes secrets and raw input
T35 local status survives revocation
T36 fragmented TLS header and payload
T37 emergency revoke preserves interrupted staging
T38 unknown state field rejected
T39 malformed audit withheld
T40 audit ring reports evictions
T41 rotated credentials require fresh approvals
T42 mismatched proposed scopes
T43 boot change invalidates trust
T44 oversized private state
T45 truncated frame denies identity
T46 duplicate state fields denied
T47 extending grant past original lifetime rejected
```

## Design and implementation review

Before lab execution the design treated the peer and byte stream as untrusted and restricted disclosure to a fresh pinned session, explicit source grant and bounded live projection. Review covered the pairing code, both sides of framing, state and audit publication, scope drift, revocation, subprocess handling, Rust profile output and the harness. This is implementer review. Independent reproduction of this revision is pending.

- The first harness stopped at T11 with BrokenPipeError on receive. A server closing after denial could produce a reset, broken pipe or EOF. The independent TLS client now requires no response bytes, the specific source exit 3 and generic rejection JSON, a final denied audit record, no authorized event, and an alerts scope_denied entry for T11. Child processes are reaped even on assertion failure. Timeouts are not accepted as successful denials.
- A stream read could return a partial record. Fixed widths, a two-byte size and exact reads now span TLS records. T36 fragments a valid request. During T45 development, calling shutdown on the Python SSL socket before reading exposed raw transport bytes to the assertion. The final test holds the TLS session open after just the header and requires source-side denial without decrypted output.
- An intermediate lifetime check rejected shortened grants as invalid state. The final check permits shortening, rejects extensions past the certificate-derived ceiling and blocks expired sessions. Expiry, clock and boot faults use private guest state injection. No host clock changes or hour-long waits.
- Atomic staging now preserves interrupted entries and blocks reuse. Separate revocation staging permits disabling a valid old grant while preserving an orphan for recovery. Audit and state fields are bounded and allowlisted. Unsupported SSH invalid-user and public-key records remain outside the password profile. U14 and U15 cover the standalone invalid-user line and a public-key line with a fingerprint suffix. The rules preview exposes exclusions.
- Replay coverage includes a consumed approval and local transaction binding. Each request uses a fresh full TLS handshake and one dispatch. The harness did not inject captured TLS ciphertext, test a real LAN, verify actual human consent or assess cryptographic primitives.

## Resource observations

The [core probe](../tests/metrics.py) sampled 30 seconds per configuration with 20 CLI observations on the enabled run. Enabled means normalized events and integrity. CPU is a percentage of one logical CPU. P95 is nearest rank. Debug binary size was 25,926,440 bytes.

| Run | Idle core PSS KiB / CPU | Enabled PSS KiB / CPU | Alert median / p95 ms |
| --- | --- | --- | --- |
| Prior M2.1 | 4322 / 0.333% | 4321 / 0.466% | 157.95 / 169.5 |
| M3 | 4171 / 0.300% | 4292 / 0.467% | 159.55 / 169.8 |

The separate identity probe starts both endpoint processes for each read, including fresh TLS. It samples summed PSS of both processes and visible direct children about every 2 ms. CPU seconds use completed child resource usage. Ten reads across two runs had a **56.35 ms median**, **23,732 KiB highest observed combined PSS** and **0.100–0.116 CPU seconds** per exchange. No companion process remains idle. The probe excludes enrollment, core status subprocesses and the scanner. Short-lived peaks can be missed. Scanner maximum observed separately was 988,979 KiB. These are short samples, not sizing guarantees.

```text
paired identity ms [55.4, 58.5, 62.0, 59.5, 55.8] combined sampled peak KiB [23454, 22862, 21913, 22876, 22761] CPU seconds [0.104, 0.108, 0.116, 0.11, 0.101]
paired identity ms [56.9, 54.3, 54.1, 52.1, 57.2] combined sampled peak KiB [21947, 23611, 23732, 23668, 22164] CPU seconds [0.104, 0.103, 0.102, 0.1, 0.103]
```

**Unqualified outside this matrix** are real cross-device and cross-operator custody, a transport broker, hostile local owner or kernel, snapshot rollback, independent review, live deployment, a dedicated scanner account, wider scanner formats and long-duration trials. No M4 adapter was implemented. No license selection or release.
