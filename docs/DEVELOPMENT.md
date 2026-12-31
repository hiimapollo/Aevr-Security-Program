# M1 developer preview

Use only disposable Linux fixtures. This program observes a local test file. It cannot detect compromise, stop traffic or scan for malware. No system service, privileged helper, remote API, telemetry, installer or update channel is included. License selection is pending.

## Reproduce

From the repository root use Rust stable with rustfmt and Clippy, a C compiler for bundled SQLite and a linker. The container tests use Python 3 with sqlite3, Bubblewrap, Linux user namespaces, procfs and a Debian-style merged /usr. They mount /usr read-only and use a private 8 MiB tmpfs and isolated network. Never run the Python matrix outside that harness. Build as a normal user.

```sh
cargo fmt --check
cargo build --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
sh tests/container.sh smoke
sh tests/container.sh matrix
sh tests/container.sh idle
```

The lockfile fixes the tested crate graph. Review updates before rebuilding. rustix provides kernel credentials and Unix interfaces, signal-hook sets shutdown flags, serde and its format libraries decode strict types, and rusqlite provides transactions. Bundling pins SQLite but requires tracking native patches separately. The application forbids unsafe Rust. Dependencies include native and unsafe code.

## Try the CLI

Inside an authorized disposable Linux guest with the build available, run this from the repository root. Use a trusted local filesystem. Keep the binary outside the state directory.

```sh
bin="$PWD/target/debug/aevr"
umask 077
work=$(mktemp -d) || exit 1
cd "$work" || exit 1
printf 'version=1\nsource="fixture"\n' > aevr.toml
: > events.jsonl
"$bin" check || exit 1
"$bin" serve &
job=$!
```

Wait for the first healthy status before appending. Initial attachment skips existing bytes.

```sh
"$bin" status
printf '%s\n' '{"v":1,"kind":"auth","outcome":"failure"}' >> events.jsonl
sleep 1
"$bin" status --json
kill -TERM "$job"
wait "$job"
```

Expect one accepted event. Stop before disposing of the guest. State persists between runs. Omit the source line for core-only operation. Then coverage is degraded by design.

## Contracts and limits

- The current directory must be private (0700) and owned by the caller. Use a dedicated trusted UID with no capabilities. Do not share this UID or grant another writer access. Refuse root, changed effective IDs and effective or permitted capabilities. Use fixed filenames only. Inputs are single-link regular files owned by the caller, mode 0600, opened read-only without following symlinks. No production data. Keep the directory and ancestors stable. SQLite opens filenames internally, so an adversary controlling the same UID or parent directory is outside this boundary.
- Config is a restricted flat TOML subset up to 65,536 bytes. Only version 1 and optional source "fixture" are supported. Brackets, braces and dots are rejected even in comments. Restart for changes. Check validates config offline. Exit codes are 0 for success, 2 for degraded status, 3 for unavailable service or state and 4 for invalid setup or usage. Errors are fixed JSON diagnostics on stderr.
- The only socket operation is the exact UTF-8 payload `{"v":1,"op":"status"}` with a four-byte big-endian length and write half-close. Both ends check kernel peer UID. Reply is flat health JSON up to 2 KiB. CLI adds version, mode and status. A serial responder uses a two-second read budget, bounded writes and listen backlog 16. Slow same-UID peers can delay polling. No arbitrary RPC, ingest endpoint or group access.
- One in-process reader polls events.jsonl roughly every 200 ms, faster during backlog. Each pass reads at most 64 KiB and handles up to 128 lines, each at most 8 KiB before newline. Extra work stays in the source file. The producer must bound that file. Only v=1, kind auth/service and outcome success/failure are accepted. Represent them by codes 1–4 in auth-success, auth-failure, service-success, service-failure order. No raw fields are stored. Oversize lines count once and are skipped through newline. Partial ordinary lines wait for completion.
- SQLite stores receipt seconds and codes with cursor and aggregate counters in one transaction. Keep up to 4,096 rows and prune records older than 24 hours at intake or roughly every 30 seconds while running. The 8 MiB page limit excludes rollback journal and input. Private storage needs extra room for both. Logical deletion does not securely erase pages. Counters and cursor persist beyond row retention.
- Readable means accessible on last poll. Last event is newest retained receipt time. Limited means work was deferred. Pending bytes include partial lines. Invalid input or observed gaps keep status degraded for that database. No source, unreadable source, backlog or storage error also degrades status. Startup refuses unexpected schema or corrupt state. Retain damaged state privately for diagnosis. After write failure, restore space or access and verify committed counters before trusting coverage.
- Rotation or observed shrink restarts at zero with a gap counter. Rapid truncate-and-regrow, inode reuse, outages and discarded old tails can hide loss. No exact loss estimate or replay-proof identity. Wall clock changes affect retention. Single-process polling and synchronous disk I/O can delay status or shutdown. There is no hard CPU or memory sandbox in the binary.

See [test evidence](EVIDENCE.md), [target architecture](DESIGN.md), [product decisions](PRODUCT-PLAN.md) and [threat model](THREAT-MODEL.md). The target design includes future components.
