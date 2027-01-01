<div align="center">
  <img src="assets/aevr-banner.svg" alt="Aevr Security — Server protection, built to stay ahead." width="100%" />

  <p><strong>Self-hosted server protection, with security and privacy built in from the start.</strong></p>

  <p>
    <img alt="Development stage: M5 review" src="https://img.shields.io/badge/stage-M5%20review-4a78e5?style=flat-square" />
    <img alt="Target platform: Linux" src="https://img.shields.io/badge/target-Linux-293649?style=flat-square" />
    <img alt="Deployment: self-hosted" src="https://img.shields.io/badge/deployment-self--hosted-293649?style=flat-square" />
    <img alt="Release: not available" src="https://img.shields.io/badge/release-not%20available-64748b?style=flat-square" />
  </p>

  [Overview](#overview) · [Protection](#planned-protection) · [Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
</div>

> [!IMPORTANT]
> **Aevr M5 is an isolated developer review candidate, not a production release.** This default branch is a project overview. Implementation and evidence are available on [dev/m5-host-protection](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m5-host-protection). The implementer reports 371 distinct automated cases passed; 217 targeted independent cases also passed. The original gateway p95 overhead target and the separate test-runner memory diagnostic remain unresolved. Do not deploy this preview as a production defense layer.

## Current development preview

| | M5 status |
| :--- | :--- |
| **Gateway** | Native Rust single-origin HTTP/1.1 gateway over private Unix sockets; shadow by default, scoped temporary lab policy, expiry and rollback |
| **Web defense** | Narrow request framing, limits, rate policies, trusted local proxy, circuit breaker and redacted audit |
| **Host defense** | 11 detection rules; explicitly selected multi-file integrity snapshots, baseline approval and history; local approved Debian inventory and hygiene projections |
| **Scanner** | Optional isolated lab scanner worker for one selected printable ASCII text file up to 1 MiB; pinned definitions, bounded admission, cancellation, OOM verdict and receipts; no automatic quarantine |
| **Advisories** | Three pinned Debian records; strict mapping and freshness, unknown results for uncertainty; not a comprehensive vulnerability feed |
| **Device trust** | Expiring mutual TLS grants for scoped read-only projections over simulated private endpoints |
| **Verification** | Implementer: 371 distinct cases (313 retained, 58 new); 217 independent Rust, host, device, gateway and scanner/broker checks passed. Original ≤5% gateway p95 overhead gate **failed** |
| **Not available** | Production network/firewall activation, global DDoS capacity, CDN, DNS, broad malware scanning, live device pairing or production deployment |

[Browse M5 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m5-host-protection) · [M5 evidence and change ledger](https://github.com/hiimapollo/Aevr-Security-Program/blob/656cc4510219064b560d397af400e7a4d954cb62/docs/M5-EVIDENCE.md) · [Gateway lab](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m4-1-gateway-qualification/docs/GATEWAY.md)

M5's three reported optimized frozen gateway runs added 36.0–60.6% p95 latency versus direct access, missing the original target. Independent repeat: direct p95 204.880 µs; shadow 313.677 µs (+53.1%, +108.797 µs), isolated gateway idle PSS 1,004 KiB and matched peak 1,024 KiB. These synthetic results are not production throughput, Internet latency or volumetric DDoS capacity. The running-service Memcheck report is clean; a separate Rust test-runner 64-byte possible-loss finding remains open. No acceptance gate has been waived.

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
| M6 | Gateway and API security expansion, operator experience and recovery | In development; M5 release hold preserved |
| M7 | Internal core qualification | Planned |
| M8 | Secure edge fundamentals — TLS, DNS and caching | Proposed |
| M9 | Multi-node resilience and independent assurance | Proposed |
| M10 | Final V1 release qualification | Proposed; release only after owner approval |

There is no announced release date. Each milestone must meet its verification criteria before being presented as complete. Later milestones are subject to change; see the [current preview roadmap](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m5-host-protection/docs/NEXT-MILESTONES.md).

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
