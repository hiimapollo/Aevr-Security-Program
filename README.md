<div align="center">
  <img src="assets/aevr-banner.svg" alt="Aevr Security — Server protection, built to stay ahead." width="100%" />

  <p><strong>Self-hosted server protection, with security and privacy built in from the start.</strong></p>

  <p>
    <img alt="Development stage: M6.1 review" src="https://img.shields.io/badge/stage-M6.1%20review-4a78e5?style=flat-square" />
    <img alt="Target platform: Linux" src="https://img.shields.io/badge/target-Linux-293649?style=flat-square" />
    <img alt="Deployment: self-hosted" src="https://img.shields.io/badge/deployment-self--hosted-293649?style=flat-square" />
    <img alt="Release: not available" src="https://img.shields.io/badge/release-not%20available-64748b?style=flat-square" />
  </p>

  [Overview](#overview) · [Protection](#planned-protection) · [Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
</div>

> [!IMPORTANT]
> **Aevr M6.1 is an isolated developer review candidate, not a production release.** This default branch is a project overview. Implementation and evidence are available on [dev/m6-1-qualification](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m6-1-qualification). The implementer reports 440 distinct automated cases passed; 167 targeted independent cases also passed in M6.1. The original gateway p95 overhead gate still fails. Do not deploy this preview as production defense.

## Current development preview

| | M6.1 status |
| :--- | :--- |
| **Gateway** | Native Rust single-origin HTTP/1.1 gateway over private Unix sockets; shadow by default, scoped temporary lab policy, expiry and rollback; revalidate consent and settings at grant, revoke at shutdown |
| **Web defense** | Narrow HTTP framing; versioned fixed-endpoint flat JSON policy, weighted request budgets, trusted local proxy and circuit breaker; private lab only |
| **Operator tools** | Read-only local CLI by default; sanitized offline policy previews, hash-bound temporary lab approval, rollback and redacted host/gateway timeline with bounded projection and consistent gateway snapshot; atomic no-replace receipts; not a multi-role dashboard |
| **Host defense** | 11 detection rules; explicitly selected multi-file integrity snapshots, baseline approval and history; local approved Debian inventory and hygiene projections |
| **Scanner** | Optional isolated lab scanner worker for one selected printable ASCII text file up to 1 MiB; pinned definitions, bounded admission, cancellation, OOM verdict and receipts; no automatic quarantine |
| **Advisories** | Three pinned Debian records; strict mapping and freshness, unknown results for uncertainty; not a comprehensive vulnerability feed |
| **Device trust** | Expiring mutual TLS grants for scoped read-only projections over simulated private endpoints |
| **Verification** | Implementer: 440 cases (421 retained, 19 new); 167 targeted independent unit/API/corrective/recovery/frozen gateway cases passed. Original ≤5% gateway p95 overhead gate **failed** |
| **Not available** | Production network/firewall activation, global DDoS capacity, CDN, DNS, broad malware scanning, live device pairing or production deployment |

[Browse M6.1 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m6-1-qualification) · [M6.1 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/6057f5ac520bb0c953a852111e876143187233c0/docs/M6-1-EVIDENCE.md) · [M6 evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/ce2e0ae834a1fd85931ad9468f57c16187fa7a81/docs/M6-EVIDENCE.md) · [M5 host protection evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/656cc4510219064b560d397af400e7a4d954cb62/docs/M5-EVIDENCE.md)

M6.1's three reported optimized frozen gateway runs added 39.19–84.79% p95 latency versus direct access. The worker-wakeup experiment was reverted; no consistent speedup claimed. Independent repeat: direct p95 168.080 µs; shadow 288.039 µs (+71.37%, +119.959 µs), isolated gateway idle PSS 1,080 KiB and matched peak 1,101 KiB. All 900 paired timings were independently recomputed and matched the report. Synthetic results are not production throughput or Internet latency. Running-gateway Memcheck was reported clean; a separate Rust test-runner 64-byte possible-loss warning was reproduced in a minimal Rust control and remains open. No gate was waived.

Use disposable offline workspaces only. The optional scanner is a separate memory-intensive worker (about 966 MiB implementer-measured peak); harmless standard controls validate only the narrow text profile, not general malware detection. Broad format coverage, external audit, extended reliability qualification and production deployment remain outstanding.

## Overview

Aevr (pronounced *ever*) is a forthcoming defensive security platform from Orvyn Corporation. It is designed for developers, system administrators, independent hosting operators and self-hosters who need to understand what is happening on their infrastructure, identify suspicious activity, and respond without adding unnecessary overhead or complexity.

Aevr's long-term goal is a free, self-hostable alternative to hosted web security gateways, combining its own reverse proxy and application-layer defenses with host monitoring, explainable alerts and carefully controlled protective actions. Administrators will retain control of their infrastructure and data. Distributed edge capacity, DNS, TLS lifecycle and caching are future research directions, not implemented features; the software license is still pending. Self-hosting requires the operator's own computing and connectivity.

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
| M7 | Internal core qualification | Planned |
| M8 | Secure edge fundamentals — TLS, DNS and caching | Proposed |
| M9 | Multi-node resilience and independent assurance | Proposed |
| M10 | Final V1 release qualification | Proposed; release only after owner approval |

There is no announced release date. Each milestone must meet its verification criteria before being presented as complete. Later milestones are subject to change; see the [current preview roadmap](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m6-1-qualification/docs/NEXT-MILESTONES.md).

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
