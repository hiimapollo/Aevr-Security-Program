# M10.1 internal developer preview

See the [corrective qualification](M10-1-EVIDENCE.md) for current results and [recovery decisions](M10-1-REVIEW.md). Startup can now refuse unsupported journal formats and inconsistent records that older versions might have pruned. Keep an untouched backup and use the matching reader in a disposable copy.

Start with [M10 evidence](M10-EVIDENCE.md) and [offline inspection](M10-RECOVERY.md). The milestone number does not change the package version. No deployment is approved.

See [M9 private resilience](M9-EVIDENCE.md) for current guest commands and limits.

See [the integrated guest and measurement commands](M8-1-EVIDENCE.md). Use only the outer test wrappers.

For the separate gateway experiments use [the edge guide](M8-EDGE.md) and [isolated commands](M8-EVIDENCE.md). The core and Cargo package version remain at the M7 checkpoint.

See [M7 qualification](M7-EVIDENCE.md) for the bounded test commands, evidence and release blockers. Run the fixtures only in the indicated disposable environments. The staging script cannot install a service.

After an observed change or read failure in aevr.toml, stop the core, verify configuration with `aevr check` and restart explicitly. Restoring the file alone leaves intake paused. Historical alert rows now include age_seconds (null for future timestamps). Only a canonical positive decimal ID for a current, unacknowledged finding can be acknowledged offline.

Run the [corrective qualification sequence](M6-1-EVIDENCE.md) in addition to the retained M6 checks.

See the [API lab](API-LAB.md) and [M6 evidence](M6-EVIDENCE.md) for new entry points.

Start with the [M5 evidence and reproduction guide](M5-EVIDENCE.md). Host checks use a separate one-shot companion.

The core remains monitor-only. The [gateway](GATEWAY.md) is a separate offline lab. Its temporary rate policy can only be activated through local supervisor input. See [M4.1 results and replay instructions](M4-1-EVIDENCE.md).

The core can flag unusual patterns in one authorized input and changes to one selected file. Findings need operator review. The core has no public listener, automatic response, installer, remote management, telemetry or production support. License pending.

**Start in a new disposable directory.** M2 extends the SQLite schema and refuses an M1 database. It does not upgrade or erase existing state. Keep the [M1 branch](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m1-core) and its state separate.

## Build and verify

Use an ordinary Linux account, stable Rust with rustfmt and Clippy, a C compiler and a linker. Cargo.lock pins the build. The Bubblewrap harness requires Python 3 with sqlite3, enabled user namespaces, a merged /usr and procfs. It mounts /usr, tests and the binary read-only, isolates networking and creates a disposable 8 MiB tmpfs. Run the suites through the harness only.

```sh
cargo fmt --check
cargo build --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
sh tests/container.sh smoke
sh tests/container.sh matrix
sh tests/container.sh hardening
sh tests/container.sh detection
sh tests/container.sh pressure
sh tests/container.sh auth
sh tests/container.sh soak
sh tests/container.sh metrics
# Optional offline pairing suite, see PAIRING.md for prerequisites
sh tests/device.sh
sh tests/gateway.sh
```

For the optional integration checks, point the following variables at verified local executables. Neither harness installs software. Use a disposable test environment. The minimal User-Mode Linux harness also requires x86_64 glibc, cpio, BusyBox, setpriv and socat. It builds a temporary initramfs containing test binaries and their libraries. Never run its init script on the host.

```sh
NGINX=/usr/sbin/nginx sh tests/container.sh proxy
UML_KERNEL=/usr/bin/linux.uml sh tests/uml/run.sh
```

## Walk through a finding

In a disposable Linux guest, start at the repository root. Use a dedicated unprivileged UID, a trusted local filesystem and stable parents. No production logs or real credentials.

```sh
bin="$PWD/target/debug/aevr"
umask 077
work=$(mktemp -d) || exit 1
cd "$work" || exit 1
printf 'version=1\nsource="normalized"\nauth_threshold=3\nintegrity=true\n' > aevr.toml
: > events.jsonl
printf 'approved fixture\n' > watched.bin
"$bin" check || exit 1
"$bin" rules
"$bin" baseline || exit 1
"$bin" serve &
job=$!
sleep 1
"$bin" status --json
```

Wait for readable=true and integrity=match. First attachment starts at EOF. Append only after coverage starts.

```sh
for i in 1 2 3; do
  printf '{"v":2,"at":%s,"kind":"auth","peer":"192.0.2.7","account":12,"success":false}\n' "$(date +%s)" >> events.jsonl
done
sleep 1
"$bin" alerts
kill -TERM "$job"
wait "$job"
"$bin" ack 1
"$bin" audit
```

Expect auth.fail.v1 and a local acknowledgement. The example uses a fresh database whose first finding has ID 1. Review IDs before acknowledging. The owner can read alerts or audit as JSON during operation. Use a private output file and restrictive umask for deliberate exports. Acknowledgement requires the service to be stopped and never implies resolution. No background upload.

## Configuration and coverage

| Setting | Meaning |
| --- | --- |
| version | Required integer 1. Flat TOML up to 65,536 bytes. Unknown keys, dotted keys, braces and brackets rejected. |
| source | Omit for no event input. "fixture" accepts legacy v1 auth/service outcomes without threat rules. "normalized" accepts v2 and the v3 proxy format below. "journal" requires producer_uid and accepts the narrow export described below. |
| producer_uid | Optional different nonroot UID. A trusted supervisor must supply a read-only regular file on stdin owned by this UID, mode 0600, one link. No path access needed. Unlink degrades coverage. Restart with a fresh descriptor for rotation. |
| integrity | Default false. Selects only watched.bin. Run baseline once offline to approve content and metadata. |
| auth_threshold | Normalized mode only. 3–20, default 5. |
| retention_hours | 1–24, default 24. Applies to events, alerts and audit while running. |
| direct | Default false. Enable only for verified direct traffic with no CDN, shared edge or reverse proxy. |
| proxy | One canonical immediate proxy IP, mutually exclusive with direct. The trusted adapter must supply a validated client field for this peer. |

Use 0700 for the working directory and 0600 for individual inputs, all owned by the runtime UID except the explicit handoff. No symlinks or hard-linked inputs. The process checks actual descriptors and refuses root, mismatched effective IDs and permitted or effective capabilities. The default single-UID fixture mode does not isolate producers. Even in handoff mode parsing shares the core process. A same-UID adversary, compromised supervisor, root or kernel can tamper with state. An inherited descriptor remains readable after a path rename, so supervise rotations explicitly.

Check validates configuration offline. Rules previews compiled definitions and disk settings. Restart after edits. Observed drift sets restart_required and pauses intake until restart. A detected wall clock discontinuity over five seconds or backward movement pauses ingestion until restart. Exit 0 means successful operation or available coverage, 2 means degraded status, 3 means unavailable operation and 4 means invalid setup or usage. Errors use fixed JSON messages. Roll back by stopping the preview and returning to the untouched M1 workspace.

Read status --json for actual coverage. A healthy poll can coexist with open alerts. Check unacknowledged, rules_active, readable, integrity, limited, gaps, interruptions, dropped_keys, low_space, source_oversize and restart_required. The built-in rule revision appears in each rule ID. Use aevr rules for catalog 2.1.0 and configuration preview. Definitions are separately staged for [optional offline scanning](SCANNER.md). Check antivirus.state separately from core health. last_poll_ms and uptime_ms are monotonic since service start. snapshot_age_ms over 1,500 marks a snapshot stale. Last event time is receipt time of the newest retained event. A readable but quiet file alone cannot prove that an upstream writer is alive.

## Input contract

One UTF-8 JSON object per line in events.jsonl or the handed-off file. No extra fields. For v2, include v=2 and at as current Unix seconds in every record. Reject future records and records older than 30 seconds. Freshness is checked at intake. Signals use bounded, monotonic arrival windows. Delayed delivery can compress observations. Repeated lines count as distinct events.

| kind | Additional required fields | Review signal |
| --- | --- | --- |
| auth | peer IP, account integer alias 1–65535, success boolean | Repeated failures per origin/account in 60s, success following a burst, or changed origin after two successes within an hour |
| listener | port 1–65535, public boolean | Observed private to public TCP exposure within an hour |
| remote | peer IP, port 1–65535, denied boolean | Five denials for one origin and port in 60s |
| request | peer IP, route login/api/admin, status 100–599, ms 0–300000, optional validated client IP | Client bursts, aggregate volume, error ratio and latency |

No direct SSH journal or listener discovery is performed. Trust only a controlled writer. No passwords, usernames, bodies, cookies, URLs, free-form commands or raw headers. Legacy example for fixture mode only is `{"v":1,"kind":"service","outcome":"success"}`.

### NGINX log adapter

This v3 format represents direct transport metadata for a selected login location. Use a literal route label per selected location. Validate integration and rotation independently before any operational use.

```nginx
log_format aevr_login escape=json '{"v":3,"peer":"$remote_addr","time":"$msec","duration":"$request_time","route":"login","status":$status}';
```

Use the [NGINX access log variables](https://nginx.org/en/docs/http/ngx_http_log_module.html) only when their provenance is known. Rewritten remote addresses may conceal the edge. A single trusted proxy must supply the actual transport peer and an independently validated client. Never copy an untrusted forwarding header. Unknown chains and multi-edge deployments should remain aggregate-only. Without explicit attribution settings Aevr uses only route totals. IPv4-mapped IPv6 peers are canonicalized. Shared addresses can represent many legitimate clients.

Admin is excluded. The ten-second login/API thresholds are 12/40 attributed requests or 100/400 aggregate requests. At ten or more requests, 60% HTTP errors or 50% taking at least two seconds raise separate findings. These are fixed windows anchored on the first observation. Review route baselines, shared clients and service capacity before considering a native dry run. The [isolated test](../tests/proxy.py) exercises [NGINX request limits](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html) and [conditional response headers](https://nginx.org/en/docs/http/ngx_http_headers_module.html). Its synthetic peer and test rate are unsuitable for deployment. Aevr never applies a limit. Application observations cannot restore saturated upstream bandwidth.

## State, privacy and failure modes

- One writer and two fixed status responders. A 0600 Unix socket checks peer UID at both ends. The only request is the exact bytes of `{"v":1,"op":"status"}`, prefixed by a four-byte big-endian length and followed by write half-close. Two-second read budget, bounded writes, 16 backlog, 2 KiB maximum reply. Two stalled clients can still delay status. Blocking filesystem calls can delay shutdown.
- Poll every 200 ms normally, 25 ms during backlog and one second after storage errors. Read up to 64 KiB and 128 records per pass. Cap lines at 8 KiB. Partial lines wait. Oversize lines count once. Reject source files above 16 MiB. The producer must rotate them. Up to 512 in-memory keys. Counts of dropped key updates and interruptions cover this process lifetime. A restart loses correlation history.
- Device, inode, offset, discard state and a SHA-256 digest of up to 256 preceding bytes accompany the transactional checkpoint. A changed checkpoint restarts from zero and records a gap. Rotation can lose unread tail data. Identical suffixes, missed rotations and same-UID interference can hide replacement. The digest is sensitive and has no authentication guarantee.
- The database has a ceiling of 2,048 pages of 4 KiB. Journal storage is additional. Refuse writes during polling below 128 KiB available. SQLite journals, logs, input and exports require separate filesystem quotas. Address space is capped at 256 MiB, open descriptors at 64 and core dumps at zero. No cgroup CPU guarantee. Restore access or free space before relying on recovery. Do not delete a journal to recover.
- Retain at most 4,096 normalized codes, 128 alert groups and 256 audit rows. Prune on commit or approximately every 30 seconds. Aggregate checkpoint counts persist. Logical expiration cannot guarantee physical erasure. Alerts coalesce by rule and scope for five minutes across clients. Signals counts matching evaluations. Evidence is the latest triggering count, listener port or file-change indicator. First and last are receipt seconds. Audit stores local UID, time and numeric action values. Startup coverage flags use bits 0–7 for normalized, direct, proxy, integrity, handoff, event input, journal and scanner. Decision indices follow the compiled rules array.
- The integrity check reads one file of at most 1 MiB roughly each second. It compares SHA-256, device, inode, size, ownership, mode and modification/change times against a private baseline. Reads check elapsed time between chunks against 500 ms. Missing, unsafe, unstable or oversized files yield unavailable. A mismatch creates review evidence. No restore, deletion, automatic rebaseline or quarantine. A trusted offline operator must review changes before creating a fresh baseline.

See [M3 evidence](M3-EVIDENCE.md) and the [isolated pairing workflow](PAIRING.md) for limitations and [the roadmap](ROADMAP.md) for future work.

## SSH export and coverage

Use version=1, source="journal", producer_uid=1002 and auth_threshold=3 in the disposable guest, one setting per line. Pass the read-only file described above. Do not grant the core membership in a journal group. A trusted producer must restrict input to authorized records, protect the export and handle rotation. The raw export may contain identifiers. Never include it in diagnostics.

The [fixture](../tests/uml/export.sh) uses [journalctl JSON output](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) with _UID, _COMM, _SYSTEMD_UNIT and MESSAGE plus cursor, boot ID and realtime and monotonic timestamps. Sequence number and ID are paired when supplied. Accept only UID 0, ssh.service, sshd or sshd-session, whole-second ages 0–30 seconds and single-line Accepted or Failed password messages with an ASCII account, IP, port and ssh2 suffix. The rules preview lists exclusions. Public keys, invalid-user variants, localized messages, other units and delayed exports can increment invalid. This profile does not cover every login. Producer assertions are trusted, not independently authenticated by journal fields.

The core converts identifiers to process-local correlation keys. It counts repeated cursors among the last 256 distinct tokens in repeated_cursors. Repeats contribute to accepted event codes but skip rule evaluation. Restart clears this cache. Hash collisions and older duplicates remain possible. Keep a durable producer checkpoint.

Read coverage.last_input_ms relative to uptime_ms. input_idle after 60 seconds of inactivity is a cue to verify the producer. Quiet periods alone do not prove an outage. The 512 keys reserve 2 route totals, 128 client, 128 authentication, 64 login, 64 port and 126 remote entries. Check client_drops and dropped_keys for lost detail even if aggregate rules still work. attribution indicates configured client handling. An approved immediate proxy must replace untrusted forwarded values with one validated origin. Do not enable direct attribution behind a CDN. Multi-hop chains remain unsupported.

## Preserve state across versions

1. Stop input, scans and the core cleanly. Record the old binary, configuration, schema and pinned kit versions. If SQLite has a hot journal or pending WAL, recover with the original version in isolation before copying. Never discard sidecars.
2. Make a private, consistent snapshot of configuration, database, baseline, result and checkpoint dependencies in a new restricted location. Keep sensitive producer data separately protected. Verify hashes, permissions and SQLite quick_check on an offline copy. Preserve the untouched original.
3. Use a fresh working directory for qualification. M4.1 keeps core config version 1 and the M2 database layout. New audit bits and journal scope 3 can confuse older readers. Do not point an older binary at upgraded state. M1 needs a separate directory. No automatic migration or destructive fallback is provided.
4. Validate with aevr check, rules and a disposable startup. Confirm source identity, gaps and baseline before switching. Copied files can change inode or timestamps. Reapprove only after review. If validation fails, stop the new processes and restore the original binary and matching untouched state together. Reconcile missed input explicitly.
