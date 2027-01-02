# M10.2 · Full qualification plan

V1 stays held. Use an isolated, owner-authorized lab with the previously verified kits. One low-priority job at a time. No public targets or external requests. Keep temporary material private. Never run a guest init directly. A missing kit is a skip and a failed check stops promotion. Do not count repeated measurements as new cases.

## Reproduce the focused pass

Run from the repository root. Keep the frozen reader and instrumentation separate. Check all three runs, including failed gates and outliers.

```sh
set -eu
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
cargo fmt --check
nice -n 15 cargo clippy --locked --offline --all-targets --all-features -- -D warnings
nice -n 15 cargo test --locked --offline --release -q
nice -n 15 cargo build --locked --offline --release --bin gateway --features gateway-profile
sha256sum target/release/gateway
for n in 1 2 3; do nice -n 15 sh tests/qualify.sh release workload; done
nice -n 15 cargo build --locked --offline --release --bin gateway --example edge_origin
sha256sum tests/gateway.py target/release/gateway target/release/examples/edge_origin
nice -n 15 sh tests/qualify.sh release workload
nice -n 15 sh tests/corrective.sh release
nice -n 15 sh tests/api.sh release
nice -n 15 sh tests/uml/bridge.sh
nice -n 15 sh tests/paired.sh
```

## Full pass before promotion

1. Replay the [M10 commands](M10-EVIDENCE.md#reproduce-privately) and [M10.1 additions](M10-1-EVIDENCE.md#provenance-and-reproduction) on this revision in a fresh guest. Deduplicate by suite and case. Reconcile 659 retained cases including 562 assurance, 93 functional and four harmless scanner controls. Verify no exposure or writes outside the fixture. Keep scanner tests offline with approved disposable inputs only. Require correct missing, stale, unsupported, cancellation and OOM outcomes.
2. Run the memory checks separately. Require zero unsuppressed errors and independent explanation or correction of the possible loss. Repeat PSS, CPU, latency and retention sampling for core, gateway, integrated roles and optional worker separately. Never subtract diagnostic costs from the ≤5% paired p95 limit.
3. Regenerate and compare inventory and verify extracted sources. Reproduce unsigned builds in independent environments. Review native dependencies and current advisories, signed artifact provenance, signing custody, key rotation and downgrade refusal.
4. Before claiming platform support, prepare reviewed packages and snapshot **disposable Debian 13 and Ubuntu 24.04 guests**. Disable networking. Verify owner, permissions, service identities and disabled defaults. Exercise actual install, upgrade from a prior version, interruption, rollback, restore, removal with user data retained and explicit purge on a separate copy. Compare file inventories and boot state. No install commands are authorized or available yet. Existing userland staging covers only a simulation.
5. Reserve isolated hosts and owner-approved time for 24 h coverage-guided parser fuzzing and 48 h reliability testing. Use fixed seeds, private benign corpora, bounded batches, automatic cleanup, disk ceilings and pressure stops. Keep each synthetic traffic scenario within 60 s, 100 requests/s and 16 simultaneous requests. Track elapsed coverage, failures, loss, resource growth, restart integrity and cleanup. Preserve failing seeds privately. Short trials do not qualify these gates.
6. Independent security and accessibility review, licensing, signing and explicit owner approval remain required before any distribution.

```sh
nice -n 15 sh tests/qualify.sh release memcheck
nice -n 15 sh tests/diagnostics/run.sh
sh tests/sources.sh
sh tests/rebuild.sh attest
sh tests/qualification.sh reliability
sh tests/qualification.sh sustain
AEVR_ROOT="$DEBIAN13" sh tests/stage.sh
AEVR_ROOT="$UBUNTU2404" sh tests/stage.sh
```

The last two commands stage only in extracted userlands. Record each exit individually. The historical measurement readers verify their own archives only.
