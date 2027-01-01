<div align="center">
  <img src="assets/aevr-banner.svg" alt="Aevr Security — Server protection, built to stay ahead." width="100%" />

  <p><strong>Self-hosted server protection, with security and privacy built in from the start.</strong></p>

  <p>
    <img alt="Development stage: M4 preview" src="https://img.shields.io/badge/stage-M4%20preview-4a78e5?style=flat-square" />
    <img alt="Target platform: Linux" src="https://img.shields.io/badge/target-Linux-293649?style=flat-square" />
    <img alt="Deployment: self-hosted" src="https://img.shields.io/badge/deployment-self--hosted-293649?style=flat-square" />
    <img alt="Release: not available" src="https://img.shields.io/badge/release-not%20available-64748b?style=flat-square" />
  </p>

  [Overview](#overview) · [Protection](#planned-protection) · [Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
</div>

> [!IMPORTANT]
> **Aevr M4 is an isolated developer prototype.** The default branch is the project overview. Implementation is available on [dev/m4-security-gateway](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m4-security-gateway). All 303 automated cases passed independently, but the p95 overhead acceptance gate failed. Do not deploy this preview as a production defense layer.

## Current development preview

| | M4 status |
| :--- | :--- |
| **Gateway** | Native Rust single-origin HTTP/1.1 gateway over private local Unix sockets; dry-run by default, scoped lab-only enforcement, expiry and rollback |
| **Web defense** | Narrow request framing/size/concurrency limits, per-client and per-route rates, trusted local proxy mode, circuit breaker, redacted audit |
| **Host defense** | Retained 11 detection rules and one file-integrity baseline; narrow SSH export profile |
| **Antivirus** | Optional, on-demand ClamAV for one explicitly selected plain ASCII text file up to 1 MiB; signed definitions, no quarantine |
| **Device trust** | Expiring mutual TLS grants for three scoped read-only projections over private socket pairs, simulated endpoints only |
| **Verification** | 303/303 automated cases independently reproduced (269 defensive/resilience, 31 functional, 3 harmless scanner controls). Separate p95 overhead gate **failed**. |
| **Not available** | Production HTTP/TLS transport, network firewall activation, global DDoS capacity, CDN, DNS, whole-host antivirus, live device pairing |

[Browse M4 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m4-security-gateway) · [Implementer report](https://github.com/hiimapollo/Aevr-Security-Program/blob/f4cd9e16157b4c01a13ebf865c96f2e4616f8058/docs/M4-EVIDENCE.md) · [Gateway lab](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m4-security-gateway/docs/GATEWAY.md) · [Future edge plan](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m4-security-gateway/docs/EDGE-PLAN.md)

The independent repeat sampled 1.68 MiB gateway process idle PSS and 2.39 MiB peak (excluding host monitor, origin, scanner and supervisor). At matched fixture pacing, gateway CPU was 0.594% of one logical CPU. Direct p95 was 187.336 µs and shadow p95 was 427.774 µs: +128.3% (+240.438 µs), exceeding the 5% goal. These are disposable local debug-build observations, not production throughput, Internet latency or DDoS capacity. M4.1 is addressing the open performance gate.

Use disposable offline workspaces only. The optional scanner separately consumes roughly 965 MiB peak sampled PSS; harmless standard test and clean controls demonstrate only the narrow text profile. No deployment, external security audit, real LAN/device custody or extended reliability qualification has been performed.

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
| M4.1 | Gateway performance qualification and corrective hardening | In development |
| M5 | Malware and host hygiene | Planned |
| M6 | Operator experience, dashboard and recovery | Planned |
| M7 | Packaging, performance testing, security review and release qualification | Planned |

There is no announced release date. Each milestone must meet its verification criteria before being presented as complete. Later milestones are subject to change; see the [current preview roadmap](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m4-security-gateway/docs/NEXT-MILESTONES.md).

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
