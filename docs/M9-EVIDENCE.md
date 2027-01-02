# M9 · Private resilience and assurance

**Release held.** Internal guest tests only. No public endpoint, discovery, remote commands or host installation. Parent [2aca989](https://github.com/hiimapollo/Aevr-Security-Program/commit/2aca98977a74a084a56885d3dc788ff1825d889f). [Source e70bd9fbcd6bbc03842255075ebb447902e854f4](https://github.com/hiimapollo/Aevr-Security-Program/commit/e70bd9fbcd6bbc03842255075ebb447902e854f4), tree 5739dfd356493c3d1796393c213299a890b3219a. [Source diff](https://github.com/hiimapollo/Aevr-Security-Program/compare/2aca98977a74a084a56885d3dc788ff1825d889f...e70bd9fbcd6bbc03842255075ebb447902e854f4) covers eight files, 267 insertions and 12 deletions.

## Boundaries reviewed

- **High, authorization.** M8.1 lost its deny set on adapter exit. The [guest supervisor](../tests/uml/bridge.py) now writes a fixed policy under guest root, flushes it, atomically replaces the file and syncs its directory. An independent epoch and monotonic deadline arrive through the existing private supervisor channel. [The adapter](../lab/edge.py) compares the exact version, epoch, deadline and expected revoked leaf against a bounded owner-only-writable regular file before each order. An invalid policy denies the operation. The epoch floor is held by the trusted supervisor. This survives adapter replacement only. A guest reboot or loss of the supervisor needs fresh authorization. No cross-boot rollback resistance or production policy store.
- **High, peer lifetime.** The gateway pins the adapter and the origin pins the gateway with Linux pidfds at startup. Each checks the expected kernel credentials and requires its handle to remain live. Missing support prevents startup. This assumes trusted init selects and retains the right child through pinning. Process injection, descriptor transfer and compromised guest root remain out of scope. The adapter's reverse check still relies on the supervisor's current gateway record and socket credentials.
- **High, custody.** The guest retains read-only descriptors to unlinked adapter test keys so it can restart the authorized adapter. Only that child receives them. It closes its copies after OpenSSL context load. The supervisor closes its copies at teardown. The TLS contexts still hold key material in memory. No production keys, hardware protection, memory erasure or persistent secret storage.
- **Medium, state availability.** M901–06 test real adapter restart, missing state, truncated publication, a prior grant, expiry and recovery. Every visit reconciles origin receipts. The original rotation, rollback, subject isolation and lease tests still run. Added an exit test for the kernel lifetime guard. The first extended replay exhausted the old 100-session fixture ceiling. A fixed 120-session ceiling accommodates the added cases without changing the 25 ms pacing, one-at-a-time execution or 55-second outer timeout.

## Two-node simulation

[Two status replicas](../lab/nodes.py) run in one disposable process. A paired reader uses fresh mutual TLS connections over private Unix socket pairs. Both ends verify configured leaf identities. Each replica holds a separate high-water mark and two successful status reads per epoch. Only operation 1 returns a positive readiness bit. Unknown operations, replayed sequence numbers, wrong epochs and stale policy deny. N01–08 include a trusted but unpaired leaf, scope, schema, epoch, simulated loss of reachability, explicit reader failover, rejoin, local cap isolation and stale denial.

The fixture changes a local reachable set to model partition. There is no network fault injection, distributed consensus, shared rate budget, cross-node replay guarantee or live failover controller. Counters survive simulated disconnection only. A replacement replica requires an independently advanced epoch. These controls are separate from the four-role application path.

## Reproduce

Use [M8.1 prerequisites and retained procedures](M8-1-EVIDENCE.md) with existing approved offline kits. Use the outer wrappers only. Never run guest init on the host.

```sh
set -eu
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
cargo fmt --check
nice -n 15 cargo clippy --locked --offline --all-targets --all-features -- -D warnings
nice -n 15 cargo test --offline --locked
nice -n 15 cargo build --release --offline --locked --bin gateway --example edge_origin
sh tests/uml/bridge.sh
nice -n 15 sh tests/paired.sh
sh tests/edge.sh nodes
```

## Frozen performance

Unchanged fixture SHA-256 161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019. Sequential optimized runs with ten warmup pairs then 100 measured pairs each. The single-origin frozen profile excludes TLS and the new guest-only pidfd checks. PSS delta compares gateway idle median to matched sampled peak. CPU uses sampled ticks. No alternative gate.

| Run | Direct p95 µs | Gateway p95 µs | Added µs | Added % | Idle → peak KiB | CPU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 208.146 | 291.465 | +83.319 | +40.03% | 1109 → 1125 | 0.198% |
| 2 | 164.143 | 257.801 | +93.658 | +57.06% | 1100 → 1116 | 0.198% |
| 3 | 179.743 | 290.954 | +111.211 | +61.87% | 1124 → 1140 | 0.0% |

**All three runs failed the ≤5% p95 requirement.** Matched sampled growth was 16 KiB each time. Gateway SHA-256 83d9b93b44bda8a83ce967727e5c4b365c0e50d3f86ecf58ae6166b60f59667a. Origin example SHA-256 1d12cdd8fae6327091e035bda5d98d96320319cde8aa0627beeb18e8651d6684. No dependency or lockfile changes.

## Final developer results

**541 passed, zero failed or skipped in the enumerated matrix.** Replayed [526 prior cases](M8-1-EVIDENCE.md). Added one Rust lifetime test, six bridge cases and eight replica cases. M906 and N05 are functional. The other 13 additions are defensive. Totals are 456 defensive, 81 functional and four harmless scanner verdicts. Samples and repeats count once. These are developer results pending independent verification.

Locked debug and release tests each passed 2 library, 16 core and 24 gateway cases. Formatting and Clippy passed. Both integrated runs reached BRIDGE_OK with 39913 KiB combined sampled peak including client. The short core trial ran 48.506 s with 4626 KiB sampled peak. Two clean unsigned core builds matched and the temporary signing checks passed. Earlier limits on soak duration, scanner coverage, package lifecycle and external audit remain.

Outside the matrix the frozen gate failed in all three runs. Running gateway Memcheck reported zero errors. The separate unsuppressed thread diagnostic again reported 64 bytes possibly lost in one block for single lookup, repeated lookup and the test runner. Empty and joined controls returned zero. Attribution remains unresolved. No waiver. Stop for owner review before M10.
