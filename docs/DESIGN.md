# Architecture proposal v0.1

## Decisions and boundaries

Choose stable Rust for the resident service. Ownership and explicit allocation make small fixed buffers and predictable lifetimes practical without a tracing collector. Costs include build time, learning curve and review of native bindings. Go offers simpler concurrency, deployment and profiling, with garbage collection and heap headroom to measure under burst load. Both require bounded queues and dependency review. Rust lists the Linux GNU target in its [platform matrix](https://doc.rust-lang.org/rustc/platform-support.html). Go maintains a [rolling release window](https://go.dev/doc/devel/release). Pin a patched toolchain at implementation. Revisit the choice if the M1 memory or maintenance experiment fails.

Proposed repository layout is a Cargo workspace with crates/core, crates/collector, crates/protocol, crates/cli and later crates/helper and crates/dashboard. Keep deployment units under packaging, synthetic inputs under tests/fixtures and benchmark recipes under tests/bench. Build helper independently without web, log parser or database dependencies. Prefer synchronous bounded work and one state writer initially.

```text
untrusted selected file -> isolated collector -> ingest socket -> core -> private state
local operator -> CLI or optional dashboard -> query socket -> core
root-managed policy -> core preview + independent helper constraints
core -> action socket -> optional helper -> owned nftables objects
local administrator -> independent revoke socket -> helper
core -> sanitized outbox -> optional notifier -> approved destination
```

Only the first two paths with CLI exist in M1's design. No inline packet path. A single host is the trust domain. No TCP listener in core.

| Principal | Permitted resources | Explicit exclusions |
|---|---|---|
| Installer / administrator | Root-owned packages, units, config and policy, service lifecycle | No continuous root process |
| Per-source collector | Read one approved file via ACL, send normalized events | No state DB, control socket or general log group |
| Core | Dedicated UID, private state and local sockets | No log directory, network egress, capabilities or writable policy |
| Operator | Group-gated read API, separate administrator authorization for mutations | No direct DB access |
| Helper | Dedicated UID with CAP_NET_ADMIN only in target network namespace, private action journal | No generic netlink relay, shell, web or caller-selected objects |
| Dashboard / notifier | Separate UIDs with limited query / outbound rights respectively | No helper or policy access |

CAP_NET_ADMIN is broader than the desired objects. Application checks cannot contain a compromised helper. Keep it absent by default. Apply systemd hardening per role, including NoNewPrivileges, read-only system paths, private temporary directories, explicit writable directories, limited address families and tested capability bounding sets. Verify the effective sandbox on each target.

## Contracts v1

- Root-owned /etc/aevr config uses strict TOML with a 64 KiB limit, explicit schema version, enumerated source IDs and unique keys. Reject unknown fields, unsupported versions and unsafe ownership. Validate the full candidate before replacement. Keep the last valid monitoring snapshot on bad reload, suspend changes and report drift. Cold invalid config exits with a sanitized diagnostic.
- Use filesystem Unix stream sockets in protected /run/aevr subdirectories. Separate ingress, query, admin and helper endpoints. Require socket DAC and kernel peer credentials at accept, map dedicated UIDs to roles, verify administrator identity independently. Bind source ID to UID. Never trust an actor field. One operation per connection (helper challenge and response share the connection), 4-byte big-endian length then strict UTF-8 JSON, maximum 16 KiB before allocation, depth 8, 16 concurrent clients per endpoint, 2 s deadline. Reject duplicate keys, trailing bytes, unknown types and versions. Bound pages by count and bytes.
- Envelope contains version, kind, request ID and typed payload. Allow Ingest only from collectors, Health and List from readers, Acknowledge and Purge from admins, Apply from core and Revoke from authorized local admins. Return typed result or stable error code. No client-selected filesystem paths, expressions or executable strings from clients. Use single-use helper challenges bound to boot, peer, request, policy generation and monotonic deadline. Persist operation outcomes for bounded idempotent retries. Reject stale generations even after restart.
- M1 tails a dedicated regular JSONL file from an administrator-selected trusted directory. Open relative to pinned directory descriptors, disallow symlinks, traversal, devices and unapproved owners. Check the opened descriptor, track device, inode and offset, handle truncation and rotation with bounded draining. Start at end on first live attachment. Report gaps when continuity cannot be established. Never block the producer. Journal support needs an isolated filtered export or separately disclosed broad access because journal group membership can expose all system logs. [journalctl permissions](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- EventV1 carries source ID, bounded sequence, file cursor and epoch, observed UTC, kind, service ID, outcome and optional typed address or account alias. Core adds receipt time and monotonic ordering. Parse incrementally, discard oversized lines through newline, reject unknown fields in v1, emit only allowlisted values. Drop raw messages, headers, cookies, bodies, query strings and credentials before IPC. Exact addresses stay in bounded volatile counters unless needed for an approved temporary action. Persist masked evidence only. Commit cursor and accepted event together before acknowledgement. Deduplicate retries by source epoch and offset within retention. Report possible repeats after cursor loss.
- HealthV1 returns build, mode requested and effective, policy revision, per-source access, last read, last event, lag if known, received, invalid, dropped by reason, queue watermark, storage use and helper reconciliation time. Unknown remains unknown. Separate liveness from readiness. Use structured rate-limited diagnostics with fixed codes only.

## State and resource limits

Starting limits are hypotheses for testing. Cap raw lines at 8 KiB, normalized events at 1 KiB and the queue at 1,024 events plus a 1 MiB payload limit. Enforce per-source fairness, 16 sources, 4,096 active correlation keys globally, 64 rules and 64 predicates per rule. Reject excess new keys with counters. On saturation shed newest records, count gaps and suppress enforcement for affected windows until complete again. Bound parsing per tick and reserve time for health. Start core with a 96 MiB cgroup memory ceiling and 50% of one CPU, each collector with 32 MiB and 10%. Test restart backoff and aggregate impact before increasing source count.

Evaluate SQLite via a reviewed binding for transactional cursor updates and recovery. Use one writer, short transactions, rollback journal and bounded pages. Avoid unbounded reader lifetimes and [WAL checkpoint growth](https://www.sqlite.org/wal.html). Budget 256 MiB total managed state on a limited volume, including 96 MiB database, 96 MiB rollback space, 32 MiB audit/action space and 32 MiB scratch/reserve. Include sidecars in accounting. Cap batches, prohibit unbounded temporary files and test filesystem limits. Prune oldest events after 24 hours and alerts after 7 days or earlier under pressure. Rotate audit after 30 days or its byte cap with visible warnings. Keep active leases separate. On write failure stop acknowledgements, expose loss and refuse new actions. Never silently recreate corrupt state.

## Evidence and policy

M2 uses typed comparisons and fixed time windows only. Validate rule version, fields, cost, ranges and unique IDs offline. No scripts or dynamic regex. Example fixture rule auth.fail.v1 groups five distinct failures for one peer and service within 60 seconds into one suspicion. Success from a new origin raises a separate review signal only with adequate history. Use service manager status, selected file metadata and digest baselines, configured listeners versus observed local inventory and approved policy revisions for independent findings. Hash only approved regular files with a maintained SHA-256 implementation, bounded reads and before/after metadata checks. Flag unstable reads. Require admin approval to rebaseline.

AlertV1 holds ID, rule revision, first/last UTC, confidence and rationale, masked evidence, count, coverage gaps and disposition. Merge by rule, subject and service for five minutes. Limit new alerts to 60/minute globally and summarize overflow. Open → acknowledged → resolved, with explicit operator confirmation for incidents. Audit actor, time, reason, outcome and revision for transitions. Never turn suspicion into an incident automatically.

## Deferred temporary leases

1. Require local enablement, a reviewed preview for the exact revision, management exclusions for both families, verified recovery access and a healthy audit sink. Start with one directly exposed non-management TCP service. Exclude SSH, management peers, local addresses, trusted proxies, shared/NAT and uncertain attribution. Unknown topology blocks activation.
2. Helper checks its own root-owned policy and accepts only a single canonical unicast host, approved service ID, rule ID, evidence reference and bounded TTL. Never accept ranges, ports supplied by clients or commands. Initially cap at 10 additions/minute, 128 active, 5 minutes maximum with no automatic renewal. Reserve a separate revoke path. Record intent before mutation.
3. Use a reviewed netlink library and atomic changes in an exclusively owned inet table with scoped input chain and separate timed IPv4/IPv6 sets. Match only new connections to the approved service. Verify hook order, ownership, kernel timeout support and conflicts first. Never flush existing rules or override another manager. [nftables set semantics](https://www.netfilter.org/projects/nftables/manpage.html)
4. Read back membership and remaining lifetime before reporting active. On uncertainty stop additions and mark unknown. Reconcile live state against durable intents on restart, revoke identifiable orphaned entries, never extend or replay bans on reboot. Kernel expiry must work with both processes stopped. No persistent firewall restore files. Undo by opaque ID only. Remove verified owned objects during disable/uninstall. Preserve ambiguous objects and report manual recovery needs.

## M4 and later adapters

Start with NGINX native [dry-run request limits](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html) and verify the [real IP module](https://nginx.org/en/docs/http/ngx_http_realip_module.html) in each build. Authorize the immediate peer by explicit CIDR before walking a bounded canonical chain right to left to the first untrusted hop. Ignore untrusted headers. Ambiguity, malformed chains or unknown edges disable client attribution. Never feed proxy addresses into host bans. Use operator-reviewed route templates, finite key zones, per-route burst, body, timeout and concurrency limits. Preview and syntax-check before administrator reload. Return 429 with appropriate Retry-After for quota rejection. Keep last validated config for rollback. No synchronous core lookup. Defer verified identity keys and distributed counters.

Later compare installed source package, distro release and vendor revision against maintained distro advisories using native version semantics. Report unknown for stale feeds or unsupported origins. [Debian explains backports](https://www.debian.org/security/faq/). Keep audits read-only. Optional scanner isolation must precede quarantine with recorded provenance, restricted storage, restore checks and audit.
