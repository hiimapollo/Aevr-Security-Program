# Roadmap v0.1 and verification plan

Use the [current gates](NEXT-MILESTONES.md) for M3–M10. See [M6 lab results](M6-EVIDENCE.md) and the [M5 review](M5-EVIDENCE.md). See [M4.1 qualification](M4-1-EVIDENCE.md), [M4 evidence](M4-EVIDENCE.md), [M3 evidence](M3-EVIDENCE.md), [M2.1 evidence](M2-1-EVIDENCE.md), [M2 evidence](M2-EVIDENCE.md) and [M1 history](EVIDENCE.md). The targets below remain acceptance criteria. The current roadmap moves device pairing into M3 and defers privileged enforcement.
Versions below are internal targets, not released packages. Each gate requires a reproducible record of revision, environment, test inputs, expected and actual results, limitations, reviewer and unresolved risks. A skipped required check leaves the gate open. Owner approves scope and release. Implementer supplies evidence. An independent reviewer evaluates privileged paths before activation. No live service tests.

## M0 · design v0.1

Check all six documents and internal links. Review every trust crossing against a principal, denied operation and failure mode. Record owner decisions on scope, platform candidates, resource budgets and licensing. Assign security review and release responsibility. Drafting alone does not close M0.

## M1 · 0.1.0 local observation

**M1.1 scope.** Build the Rust CLI, unprivileged core and shared v1 schema only. Use a temporary private runtime directory, one synthetic config and no collectors. Run the built CLI against a real foreground process over a Unix socket. No installer, privileged helper, listener on IP or system log access.

- Validate a good config and reject unknown keys, duplicate fields, unsupported versions and oversize input before starting. Verify a 0600 test socket, unauthorized peer denial in an isolated UID test and clean shutdown.
- Freeze JSON output and exit codes for healthy (0), degraded (2), unreachable (3) and invalid config (4). With no sources, require degraded, zero configured sources, unknown freshness and monitor-only mode. After shutdown require unreachable. Run 100 status calls with no hangs and no secret canary in output or structured logs.
- Record first idle PSS and CPU baseline with the method below. Deliver a repeatable test entry point and example output captured from the run.

**M1.2** adds the dedicated JSONL collector, queue, SQLite writer and cursor recovery. Replay 10,000 numbered events below capacity with zero unexplained gaps or duplicates. Account separately for invalid, oversized, retried and dropped records. Test rotation, truncation, blocked reads, disk exhaustion, forced restart at commit boundaries and corruption. At saturation, stay within caps, report every known loss and mark unknowable gaps. No raw payload or secret canary in DB, journal, logs or IPC.

**M1.3** installs and removes a local test build on disposable snapshots of both target systems. Verify UIDs, ACLs, actual capabilities, socket access, reboot behavior, idle and load budgets. Diff filesystem and unit inventories against baseline. Require zero firewall changes and zero unexplained remnants.

## M2 · 0.2.0 explainable monitoring

Deliver authentication failures and login changes, selected file integrity, service state, local exposure and policy drift. Use curated auth export fixtures until a scoped real adapter passes permission and format checks. Mark unverified formats unsupported. For each rule test below, at and above threshold, time boundaries, duplicates, benign maintenance and missing data. Require exact expected alerts on labeled fixtures and zero incidents automatically confirmed. Publish fixture counts and false positives without extrapolating field accuracy.

Verify bounded deduplication, confidence explanations, resolution history, redacted diagnostics, explicit purge, rejected invalid rules and no privileged action path. Test harmless edits, renames, symlinks and unstable files. Run property tests and at least 30 minutes of bounded fuzzing per parser and IPC decoder with zero unresolved crashes, hangs or cap violations. Retain minimized synthetic regressions.

## M2.1 · 0.2.1-dev.1 qualification

Retain 142 checks. Demonstrate aggregate route findings under key saturation, atomic baseline creation without replacement, SSH export attribution across UIDs and replay suppression. Require scanner absence, invalid definitions, timeouts and cancellation to withhold a clean verdict. Record one harmless positive and two clean controls in isolation. Broader file formats, a dedicated scanner account, overnight soak and service-level distro tests remain outside the verified profile.

## M3 · device trust and pairing

Offline socket-pair lab only. Follow [device trust gates](PAIRING.md). No LAN interaction, automatic discovery, account changes or remote commands are part of M2.

## M4 · Independent Security Gateway

The [native gateway profile](GATEWAY.md) exercises local HTTP controls only. The remaining proxy, performance and privileged qualification gates below are independent.

### Deferred firewall prevention

Begin with a fake backend and preview. Require independent code and privilege review before enabling the real backend even in test VMs. Use disposable isolated VMs with console recovery and a separate management path. Never touch the developer firewall.

- For each address family verify allowed, excluded, NAT, unknown, conflicting owner, expired preview, replay, forged peer and rate-cap cases. Require zero changes in preview and rejected cases. Compare unrelated rules and effective traffic before and after, ignoring volatile counters.
- Over 100 short lease cycles require zero failed management probes including fresh connections, zero unintended blocks, revoke effective within 2 seconds and expiry within 2 seconds of requested lifetime even after killing helper and core. Verify actual benign connectivity independently of reported membership.
- Test reboot, wall-clock jumps, disk full, manager reload, crash between intent and commit, disable and uninstall. No resurrected lease, extended timeout or unrelated edits. Unknown state must be visible. Block promotion on any lockout or unresolved privileged finding.

### Proxy and API

Qualify one exact NGINX package per target, including compiled modules. Validate trusted and untrusted chains, mixed families, missing headers, shared clients, route isolation, normal bursts, request size, timeout and concurrency limits. Use a loopback fixture capped at 100 requests/s, 16 concurrent requests and 60 seconds per run. Replay a labeled abnormal-rate window and a benign burst through the read-only proxy collector. Require the expected finding only for the abnormal window. Require zero dry-run rejections, expected quota responses and retry guidance in enforced tests, no edge bans and successful rollback to the prior config. Document measured overhead and the upstream bandwidth limit.

## M5 · malware and host hygiene

See [scanner and inventory gates](NEXT-MILESTONES.md).

## M6 · operator experience

Require zero reachable dashboard listeners when disabled and loopback-only access when enabled. Run the [threat register](THREAT-MODEL.md) tests for every role and endpoint, including session expiry, CSRF, injection, secret rotation and webhook failure using isolated stubs. Require no unauthorized data, mutations or egress. Complete the ASVS evidence matrix with no unresolved applicable failures. Keyboard-test all workflows, focus order, zoom at 200%, non-color status cues and screen-reader names. Verify every value against its source and show stale state when disconnected.

## M7 · internal qualification

The [M7 results](M7-EVIDENCE.md) cover a limited laboratory subset. The [current sequence](NEXT-MILESTONES.md) reserves the first possible release decision for M10.

Qualify each advertised combination independently. Require two clean builds with matching unsigned payload digests, verified signatures and SBOM, successful clean install, upgrade, interrupted upgrade, rollback and removal. Complete a 48-hour soak per target and independent security review. Resolve all critical/high issues and document disposition for every remaining finding. Publish nothing without explicit owner approval. Decide on 1.0 only after support ownership and recovery instructions are verified.

Later work needs separate gates for container isolation, vendor advisory accuracy, scanner isolation and quarantine restore, and finally fleet enrollment, revocation and tenant isolation. No dates implied.

## Measurement protocol

All figures are proposed targets. A short diagnostic sample exists. Qualification measurements remain open. Start with a 1 vCPU, 1 GiB RAM VM and local disk. Record CPU model, virtualization, steal time, storage, image digest, kernel, package versions, build flags, cgroup settings, data seed and event distribution. Keep the load generator separate from service accounting.

| Metric | Candidate acceptance target |
|---|---|
| Core only, warm and idle | ≤32 MiB p95 PSS and ≤0.5% of one CPU averaged over 15 min |
| Core plus one collector | ≤64 MiB total idle p95 PSS, ≤25% of one CPU at 250 events/s |
| Storage | ≤256 MiB managed state including temporary files, report OS journal separately |
| Processing | 250 events/s of 512-byte records for 30 min without loss, p95 receipt to durable commit ≤250 ms |
| Update latency | p95 committed finding to local query visibility ≤1 s, validated policy reload ≤2 s |
| Proxy | At matched allowed load, ≤1 ms added p95 latency and ≤5% relative CPU increase versus identical proxy without adapter |
| Optional dashboard | Zero resident dashboard processes when stopped, server ≤64 MiB idle PSS when open, visible update within 5 s |

Warm up 5 minutes, then sample process smaps_rollup and cgroup CPU, memory, throttling and I/O every 5 seconds. Sum simultaneous PSS samples before calculating percentiles. Include all active services, report helper, UI, browser and notifier separately. Measure file high-water usage including sidecars. Timestamp stages with monotonic clocks on the same host. Run five matched baseline/enabled pairs in alternating order. Report p50/p95/p99, ranges, errors and losses, absolute CPU deltas when baseline approaches zero. Use proxy-only runs for baseline. Repeat with a 10-second 1,000-event/s synthetic burst and require health response within 2 seconds and recovery within 30 seconds. During soak require no OOM, unplanned restart, silent loss or sustained growth after retention stabilizes. Investigate misses before revising budgets.

## Dependency, installation and release workflow

1. Record each dependency's purpose, alternatives, license, upstream support, security history, transitive cost, unsafe code and build scripts. Prefer maintained system interfaces and small reviewed libraries. Pin compiler, build image and Cargo.lock. Verify checksums and build offline from reviewed inputs. Review advisory and license changes on each update and before release. Require an owner and expiry for exceptions.
2. Build in isolated clean workers without signing keys. Generate SPDX or CycloneDX SBOM including native components, checksums and provenance bound to revision and target. Compare independent builds. Sign packages and a versioned manifest through a separate restricted signing process with keys outside the repository. Document rotation, revocation and compromise recovery.
3. Independently authenticate the verification key fingerprint through a second trusted channel. Verify signature, target, digest, expiry and minimum safe version before installation. Test refusal of tampered, stale, unsigned and wrong-target packages. No downloaded shell pipelines or unattended updates. Require recorded administrator approval for supported rollback above the security floor.
4. Preflight OS, disk, ownership, conflicts and recovery access. Package manager creates locked service identities, protected directories and disabled optional units. Start only unprivileged observation after config validation. Grant only selected source access. Check actual mode and coverage via CLI. Leave all network policy untouched on installation.
5. Before upgrade suspend additions, reconcile and drain leases, snapshot compatible state and config privately, then migrate transactionally. Verify schema, health and permissions before resuming. On failure restore a compatible verified package and matching snapshot or stay degraded with enforcement disabled. Never silently downgrade.
6. On removal stop additions, revoke and verify owned leases, remove only verified owned hooks, stop units, revoke credentials and ACLs and report residual state. Preserve private data with protected ownership unless explicit purge is chosen. Test both paths, including cleanup of identities and prevention of UID reuse exposing retained files.
7. Before release add SECURITY.md with monitored private reporting route, supported versions, response ownership, disclosure process and mitigation guidance. Include approved license and notices, support matrix, measured results, limitations and tested recovery runbook. Track reports through root-cause review and regression tests.
