# M3–M10 decision gates

This sequence supersedes older numbering. M3 and M4 have isolated lab implementations. Future budgets are proposed acceptance thresholds. Test with synthetic data and consenting disposable guests. Record exact revision, package provenance, CPU, peak and idle PSS, latency distribution, duration, dropped work, failures and skips. Compare against the same hardware, OS and load. Retain all previous regression suites. A missing required result, unauthorized access, secret disclosure, unexplained loss, management lockout or unresolved high-impact finding blocks promotion. Keep the feature disabled until reviewed and retested. Owner approval is separate from test success.

## M3 · Device Trust

[Lab evidence](M3-EVIDENCE.md) covers one manually confirmed pair, fresh mutual TLS and three scoped projections over inherited private sockets. Require zero data returned to unauthorized peers, no IP sockets, durable intent before disclosure, expiry and offline revocation. Limit one worker per endpoint, one request per session, eight attempts per ten seconds, a four-second deadline and 64 audit records. Target ≤32 MiB combined sampled identity exchange PSS, no idle companion and ≤32 MiB idle core PSS.

Independent review, actual distinct-device custody, broker isolation, trusted time, backup rollback resistance and revocation across endpoints are open. No LAN activation, discovery, unattended service or remote commands. M4 has a separate local supervisor and no connection to paired devices.

## M4 · Independent Security Gateway and Defense Policy Lab

[Offline results](M4-EVIDENCE.md) cover temporary native HTTP rate policy only. The original 5% p95 overhead target remains mandatory. [M4.1 qualification](M4-1-EVIDENCE.md) did not meet it. The owner authorized parallel M5 lab work. The gate remains open and blocks promotion. See the [edge plan](EDGE-PLAN.md) for additional boundaries. No firewall adapter or public activation is approved.

Start with monitor-only, explainable recommendations and a simulator. Show affected route, trusted origin assumptions, exclusions, burst window, proposed lease and rollback. First qualify a native API rate limiter. Consider a separate minimal firewall helper only after independent privilege review. Use exclusively disposable owner-controlled VMs with console recovery, automatic expiration and explicit local approval per change. No remotely triggered changes or host activation.

- Replay benign traffic at ≤100 requests/s, ≤16 concurrent connections for ≤60 seconds. Compare p95 latency to baseline with a target of ≤5% additional latency. Require no dry-run rejection, correct 429 and Retry-After in the approved fixture, and no impact on allowlisted admin paths, shared NAT or CDN edges.
- Run 100 IPv4 and IPv6 lease cycles with fresh management probes. Require zero lockouts, unrelated rule changes or expired actions surviving restart. Verify revoke and expiry within two seconds. Stop on uncertain ownership, lost rollback or missing console access. Upstream link saturation requires provider mitigation.

## M5 · Malware and host hygiene

See [M5 implementation and outstanding gates](M5-EVIDENCE.md). Qualify the scanner UID and cgroup separately. Proposed starting limits are one job, 1.5 GiB aggregate memory, one CPU, 90 seconds elapsed and 64 MiB scratch. Require observable timeout, cancellation and OOM recovery with no stuck jobs or core outage. Requalify on small guests or disable the worker there.

For each candidate file format, require clean controls and harmless standard test fixtures offline, bounded parsing, accurate unsupported and incomplete outcomes, and zero sample egress or automatic deletion. Test signed definition freshness, invalid signatures and rollback refusal. No clean verdict after truncated or skipped work. Add read-only inventory, SBOM correlation, vendor backport and configuration drift fixtures. Require an unknown result for ambiguous package mappings. No actual malware or automatic remediation.

## M6 · API defense and operator experience

The owner authorized isolated M6 development while the M5 hold remains. The [local CLI and contract engine](API-LAB.md) are internal prototypes. [M6 measurements](M6-EVIDENCE.md) do not authorize deployment. Require independent replay, resolution of the original performance gate and approval before promotion. Workspace simulations do not close the package lifecycle gates below. [M6.1 corrective qualification](M6-1-EVIDENCE.md) retains the release hold.

Build an optional local native or authenticated local web dashboard. Show actual source freshness, redacted incidents, evidence limits, policy previews and recovery guidance. Target zero dashboard processes when disabled, ≤128 MiB idle backend PSS and ≤32 MiB rotating diagnostics. Exercise every action as each role and unauthenticated. Require zero unauthorized reads or writes, accessible keyboard navigation, screen-reader names, 200% zoom and non-color status cues. Validate origin, session and injection defenses for web delivery.

On clean Debian 13 and Ubuntu 24.04 guests each, perform three install, upgrade, interrupted recovery and removal cycles. Verify backup integrity, explicit retention choices, secure restored permissions and no unexpected units, credentials or firewall changes. Defer if recovery needs undocumented manual repair.

## M7 · Internal qualification

[Partial internal evidence](M7-EVIDENCE.md) leaves promotion blocked. Keep the original ≤5% frozen p95 test and separate memory diagnostic visible through M10. No substitute performance threshold is approved.

Run ≥24 hours of coverage-guided fuzzing per untrusted parser and ≥48 hours of mixed-load soak per supported platform. Require no unresolved crash, hang, unbounded growth, unexplained loss or breached documented cap. Compare after warmup, with ≤10% idle PSS drift and <1% core idle CPU over 30 minutes. Revisit the threat model, commission independent audit, triage dependencies and resolve critical/high findings before promotion.

Require two independent clean builds with identical unsigned payload digests, complete SBOM and provenance, offline-verifiable signatures, rejected tampering and unauthorized downgrades, documented key recovery and a vulnerability reporting channel. Block release without a license decision, support ownership and explicit owner approval. No public binary, installation or deployment is authorized by this plan.

## M8 · Edge lifecycle lab

[Limited evidence](M8-EVIDENCE.md) covers separate origin credentials, route and shared reserves and a fixed-operation TLS adapter. Public connectivity, integrated identity custody, certificate automation, DNS lifecycle and cache qualification remain outside the lab. The original latency gate and the Rust diagnostic still block promotion.

Test maintained TLS, synthetic DNS records and certificate rotation and opt-in caching in private namespaces. Require controlled expiry, renewal and rollback, zero cross-host cache reuse, authenticated-response bypass and bounded eviction. No public issuance or DNS changes.

The [M8.1 guest](M8-1-EVIDENCE.md) adds a narrow integrated test. The release hold and independent review requirements remain in effect.

## M9 · Resilience and independent assurance

[Private M9 tests](M9-EVIDENCE.md) cover supervised restart and a two-replica simulation. Independent assurance remains open.

Exercise partition, restart, key rotation, identity revocation and stale policy recovery across consenting isolated nodes. Require evidence of bounded resource use and zero unauthorized state transitions. Repeat independent review after fixes. No global network capacity claim.

## M10 · Conditional first V1 release target

**Decision held.** [M10.1 corrective review](M10-1-EVIDENCE.md) retains the original release gates. [M10 internal results](M10-EVIDENCE.md) leave the frozen performance limit, memory investigation, external audit and packaging gates open. No public version or follow-on milestone is authorized by these results.

Every fifth milestone gets an expanded review and evidence ledger. Plan more than 50 substantive changes for M10 only if justified by verified needs. Counts do not determine readiness. Reproduce earlier gates on all supported platforms, close the latency decision, complete independent security review, verify signed artifacts and rehearse recovery. Require license and release approval before distribution. A calendar target cannot override a failed gate.
