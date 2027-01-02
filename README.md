<div align="center">
  <img src="assets/aevr-banner.svg" alt="Aevr Security — Server protection, built to stay ahead." width="100%" />

  <p><strong>Self-hosted server protection, with security and privacy built in from the start.</strong></p>

  <p>
    <img alt="Development stage: M10.2 review" src="https://img.shields.io/badge/stage-M10.2%20review-4a78e5?style=flat-square" />
    <img alt="Target platform: Linux" src="https://img.shields.io/badge/target-Linux-293649?style=flat-square" />
    <img alt="Deployment: self-hosted" src="https://img.shields.io/badge/deployment-self--hosted-293649?style=flat-square" />
    <img alt="Release: not available" src="https://img.shields.io/badge/release-not%20available-64748b?style=flat-square" />
  </p>

  [Overview](#overview) · [Protection](#planned-protection) · [Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
</div>

> [!IMPORTANT]
> **Aevr M10.2 is an isolated developer review candidate, not a production release.** This default branch is a project overview. Implementation and evidence are available on [dev/m10-2-qualification](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m10-2-qualification). The independent local regression run reconciled all 659 retained functional and assurance cases; strict default-feature lint, latency, and memory assurance remain failed or unresolved. Do not deploy this preview as production defense.

## Independent M10.2 review (January 2)

The local reviewer replayed the existing offline matrix on unchanged review head `91ffec3`. Of 58 distinct command groups, 55 passed after correcting five test-invocation setup failures (four guest permissions, one harmless scanner input); three remained nonzero: default-feature lint, historical performance-gate reader, and memory diagnostic. The 659 retained case count excludes repeated profiles, tool/measurement gates, and timing samples. The running gateway Memcheck had zero errors; five separate runtime probes still reported a single 64-byte possible-loss block each. This does not establish an application leak or waive the finding. Real package lifecycle, long-duration fuzzing/soak, independent external audit, current native provenance, signing custody and licensing remain unqualified.

## Current development preview

| | M10.2 status |
| :--- | :--- |
| **Gateway** | Native Rust single-origin HTTP/1.1 gateway over private Unix sockets; shadow by default, scoped temporary lab policy, expiry and rollback; revalidate consent and settings at grant, revoke at shutdown; separate-UID origin isolation and one fixed TLS-authenticated operation proved together in a disposable guest; opt-in stage timing isolates scheduling and connection costs |
| **Web defense** | Narrow HTTP framing; versioned fixed-endpoint flat JSON policy, weighted client, route and aggregate request budgets, trusted local proxy, load shedding and circuit breaker; private lab only |
| **Operator tools** | Read-only local CLI by default; sanitized offline policy previews, hash-bound temporary lab approval, rollback and redacted host/gateway timeline with bounded projection and consistent gateway snapshot; atomic no-replace receipts; offline stopped-workspace inspection and drift comparison; bounded evidence projection and stricter acknowledgment/receipt validation; not a multi-role dashboard |
| **Host defense** | 11 detection rules; stricter startup and recovery database validation; explicitly selected multi-file integrity snapshots, baseline approval and history; local approved Debian inventory and hygiene projections |
| **Scanner** | Optional isolated lab scanner worker for one selected printable ASCII text file up to 1 MiB; pinned definitions, bounded admission, cancellation, OOM verdict and receipts; no automatic quarantine |
| **Advisories** | Three pinned Debian records; strict mapping and freshness, conservative backport and vendor revision handling, unknown results for uncertainty; not a comprehensive vulnerability feed |
| **Device trust** | Expiring mutual TLS grants for scoped read-only projections; supervised adapter-restart revocation with checksummed policy, peer and admission revalidation; paired replica simulation with serialized replay and bounded validity; bounded status projection and subprocess output; no real distributed failover |
| **Verification** | Implementer: 227/659 retained cases rerun in M10.2; independent local regression run: 659/659 retained cases passed (608 deduplicated numbered checks, eight producer guest cases, 43 Rust tests). Fresh three matched trials all failed the original ≤5% p95 gate (+36.48%, +46.79%, +60.77%); strict default-feature Clippy failed, separate 64-byte possible-loss diagnostic unresolved. |
| **Not available** | Production network/firewall activation, global DDoS capacity, integrated production TLS, CDN, DNS, caching, broad malware scanning, live device pairing or production deployment |

[Browse M10.2 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m10-2-qualification) · [M10.2 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/91ffec3b4be6f3731230420564273b1a2aa011c1/docs/M10-2-EVIDENCE.md) · [Full qualification plan](https://github.com/hiimapollo/Aevr-Security-Program/blob/91ffec3b4be6f3731230420564273b1a2aa011c1/docs/M10-2-QUALIFICATION.md) · [Browse M10.1 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m10-1-hardening) · [M10.1 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/34a13bcf91c81088a4f903158471cbe459cf6a39/docs/M10-1-EVIDENCE.md) · [M10.1 review](https://github.com/hiimapollo/Aevr-Security-Program/blob/34a13bcf91c81088a4f903158471cbe459cf6a39/docs/M10-1-REVIEW.md) · [Browse M10 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m10-qualification) · [M10 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/3789521067060ab277661a95522728570fed08dd/docs/M10-EVIDENCE.md) · [M10 review](https://github.com/hiimapollo/Aevr-Security-Program/blob/3789521067060ab277661a95522728570fed08dd/docs/M10-REVIEW.md) · [Browse M9 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m9-private-resilience) · [M9 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/8d6388f325e161c06377d22e7c7f073cbfb479fb/docs/M9-EVIDENCE.md) · [Browse M8.1 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m8-1-integrated-edge) · [M8.1 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/2aca98977a74a084a56885d3dc788ff1825d889f/docs/M8-1-EVIDENCE.md) · [Browse M8 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m8-edge-defense) · [M8 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/60108128e835bad00dd169d0c9831faa65daf52a/docs/M8-EVIDENCE.md) · [M7 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/cc38bf036b3b1a533dbb4e43b892cd08375d291d/docs/M7-EVIDENCE.md) · [Browse M6.1 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m6-1-qualification) · [M6.1 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/6057f5ac520bb0c953a852111e876143187233c0/docs/M6-1-EVIDENCE.md) · [M6 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/ce2e0ae834a1fd85931ad9468f57c16187fa7a81/docs/M6-EVIDENCE.md) · [M5 host protection evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/656cc4510219064b560d397af400e7a4d954cb62/docs/M5-EVIDENCE.md)

M10's independent frozen replay measured direct p95 189.040 µs versus shadow 299.851 µs (+58.62%, +110.811 µs), isolated gateway idle PSS 1,108 KiB and matched peak 1,120 KiB. The implementer's three trials measured +62.92–72.45% overhead; all fail the unchanged ≤5% gate. Developer changes: 57 ledger entries, including 25 runtime/lab additions, 31 tightened boundaries and one allocation optimization, not 57 independent production features. Independent read-only source checks matched all 58 locked registry archives against extracted cache content; signed artifact rehearsal uses disposable test keys, not production signing custody. The separate four-role guest passed 31 targeted cases; no production TLS, public deployment, or real distributed failover qualified. The 64-byte possible-loss Rust thread/test-runner diagnostic remains unresolved. No gate was waived.

Use disposable offline workspaces only. The optional scanner is a separate memory-intensive worker (about 966 MiB implementer-measured peak); harmless standard controls validate only the narrow text profile, not general malware detection. Broad format coverage, external audit, extended reliability qualification and production deployment remain outstanding.

## Overview

Aevr (pronounced *ever*) is a forthcoming defensive security platform from Orvyn Corporation. It is designed for developers, system administrators, independent hosting operators and self-hosters who need to understand what is happening on their infrastructure, identify suspicious activity, and respond without adding unnecessary overhead or complexity.

Aevr's long-term goal is a free, self-hostable alternative to hosted web security gateways, combining its own reverse proxy and application-layer defenses with host monitoring, explainable alerts and carefully controlled protective actions. Administrators will retain control of their infrastructure and data. Distributed edge capacity, production DNS and TLS lifecycle and caching remain future work; private TLS and origin isolation are integrated in one fixed lab operation; the software license is still pending. Self-hosting requires the operator's own computing and connectivity.

| Design principle | What it means |
| :--- | :--- |
| **Security first** | A small, least-privileged core and explicitly restricted enforcement. |
| **Local by default** | Administrator-controlled policies, local processing and minimal data collection. |
| **Lightweight by design** | Bounded memory, CPU, storage and background work, with measured results. |
| **Transparent protection** | Every alert and proposed action has a visible reason and supporting evidence. |
| **Safe to operate** | Monitor-only defaults, temporary enforcement, allowlists, recovery and rollback. |
| **Honest coverage** | Expose limitations, unavailable collectors and failed actions rather than hiding them. |

## Planned protection

The following table describes the intended full platform, including work not yet implemented. See the current preview above for verified scope.

| Area | Intended capabilities |
| :--- | :--- |
| Host monitoring | Authentication events, service activity, exposure changes and suspicious patterns. |
| Intrusion detection | Evidence-based rules, event correlation, deduplicated alerts and incident history. |
| Network protection | Scoped firewall integration, temporary blocking and safe policy rollback. |
| API and web security | Trusted-proxy awareness, targeted rate limiting and resource safeguards. |
| File integrity | Baseline selected critical files and report unexpected changes. |
| Vulnerability hygiene | Package inventory, security advisory matching and configuration audits. |
| Incident management | Explainable findings, operator actions, audit history and redacted notifications. |
| System administration | CLI, optional authenticated local dashboard and resource/coverage health. |

Aevr aims to offer an independent security gateway, but a single server cannot absorb traffic beyond its upstream link capacity. Large volumetric DDoS defense requires real distributed capacity or upstream mitigation. Aevr complements maintained operating systems, secure application architectures, backups and sound administrative practices. No retaliation or unauthorized testing.

## How Aevr is intended to work

```mermaid
flowchart LR
    A["Authorized host and service logs"] --> B["Read-only collectors"]
    B --> C["Unprivileged Aevr Core"]
    C --> D["Rules and evidence"]
    D --> E["Alerts and local audit"]
    E --> F["CLI / optional dashboard"]
    D --> G["Policy decision"]
    G --> H["Explicit enforcement gate"]
    H --> I["Restricted helper"]
    I --> J["Scoped defensive action"]
```

The diagram describes a proposed architecture, not a running deployment. Collection and analysis are separated from privileged enforcement. Defensive changes will require explicit enablement and must be reversible without disrupting unrelated services.

- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [Security design principles](docs/SECURITY-DESIGN.md)
- [Product and platform scope](docs/PRODUCT.md)
- [Development roadmap](docs/ROADMAP.md)

## Who Aevr is for

- Developers operating APIs, web applications and backend services.
- Administrators responsible for Linux VPSs and dedicated servers.
- Small teams that need practical, auditable protection without an unnecessary cloud dependency.
- Self-hosters who prefer control over their data and understandable local tooling.

Linux servers are the initial target. Debian 13 and Ubuntu 24.04 LTS are the first proposed test platforms; containers, other Linux distributions and PC-oriented protection require separate validation. No platform is currently supported for production use.

## Development roadmap

| Milestone | Focus | Status |
| :--- | :--- | :--- |
| M0 | Product specification, threat model, architecture and testing strategy | Draft complete; review pending |
| M1 | Minimal unprivileged core, configuration, CLI and local fixture intake | [Developer preview](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m1-core) |
| M2 | Explainable detection, alert lifecycle and file integrity | [Monitor-only preview](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m2-monitor); further qualification pending |
| M2.1 | Scanner coverage, collector qualification and reliability hardening | [Developer preview](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m2-1-hardening); wider scanner and production qualification pending |
| M3 | Authenticated device trust, scoped read-only projections | [Offline lab preview](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m3-device-trust) |
| M4 | Independent security gateway, reverse-proxy and API defense policy lab | [Offline prototype](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m4-security-gateway); performance gate open |
| M4.1 | Gateway admission, performance qualification and corrective hardening | [Review branch](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m4-1-gateway-qualification); original latency gate open |
| M5 | Major host protection, threat intelligence and full code review; M4.1 corrective work | [Review branch](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m5-host-protection); release gates open |
| M6 | Gateway and API security expansion, operator experience and recovery | [Review branch](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m6-api-defense); latency gate open |
| M6.1 | Corrective authorization, receipts, shutdown and performance review | [Review branch](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m6-1-qualification); latency gate remains open |
| M7 | Internal core qualification | [Review branch](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m7-core-qualification); release hold |
| M8 | Private edge request budgets, origin isolation and TLS proof | [Review branch](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m8-edge-defense); release hold; see M8.1 for integrated private proof |
| M8.1 | Private four-role TLS/origin integration and gateway allocation review | [Review branch](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m8-1-integrated-edge); original latency gate open |
| M9 | Multi-node resilience and independent assurance | Proposed |
| M10 | Final V1 release qualification | Proposed; release only after owner approval |

There is no announced release date. Each milestone must meet its verification criteria before being presented as complete. Later milestones are subject to change; see the [current preview roadmap](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m8-1-integrated-edge/docs/NEXT-MILESTONES.md).

## Project documentation

| Document | Purpose |
| :--- | :--- |
| [Product scope](docs/PRODUCT.md) | Target users, capabilities, limits and non-goals. |
| [Architecture](docs/ARCHITECTURE.md) | Proposed modules and trust boundaries. |
| [Security design](docs/SECURITY-DESIGN.md) | Security invariants, privacy and failure behavior. |
| [Roadmap](docs/ROADMAP.md) | Milestones and acceptance gates. |
| [Security policy](SECURITY.md) | Responsible vulnerability reporting. |
| [Contributing](CONTRIBUTING.md) | Development, test and review expectations. |
| [Frequently asked questions](docs/FAQ.md) | Practical answers about the project. |

## Get involved

Ideas, feedback and carefully scoped design discussions are welcome. Use the [issue tracker](https://github.com/hiimapollo/Aevr-Security-Program/issues) for non-sensitive bugs or proposals and read [CONTRIBUTING.md](CONTRIBUTING.md) first. Potential vulnerabilities belong in a private report, not a public issue.

The project intends to make its implementation available under an open-source license; the final license has not yet been selected. Publication of this documentation does not by itself grant a software license.

<div align="center">

**AEVR SECURITY** · A project by Orvyn Corporation

*Server protection. Built to stay ahead.*

</div>
