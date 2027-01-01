<div align="center">
  <img src="assets/aevr-banner.svg" alt="Aevr Security — Server protection, built to stay ahead." width="100%" />

  <p><strong>Self-hosted server protection, with security and privacy built in from the start.</strong></p>

  <p>
    <img alt="Development stage: M3 preview" src="https://img.shields.io/badge/stage-M3%20preview-4a78e5?style=flat-square" />
    <img alt="Target platform: Linux" src="https://img.shields.io/badge/target-Linux-293649?style=flat-square" />
    <img alt="Deployment: self-hosted" src="https://img.shields.io/badge/deployment-self--hosted-293649?style=flat-square" />
    <img alt="Release: not available" src="https://img.shields.io/badge/release-not%20available-64748b?style=flat-square" />
  </p>

  [Overview](#overview) · [Protection](#planned-protection) · [Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
</div>

> [!IMPORTANT]
> **Aevr M3 is a monitor-only developer preview.** The default branch is the project overview; implementation is available on [dev/m3-device-trust](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m3-device-trust). No supported release or production protection guarantee exists.

## Current development preview

| | M3 status |
| :--- | :--- |
| **Detection** | 11 explainable rules for explicitly supplied authentication, connection, listener and HTTP observations; reserved aggregate capacity and narrow SSH journal export support |
| **File integrity** | One approved regular-file baseline; changes produce alerts, not quarantine |
| **Antivirus** | Optional, on-demand ClamAV check of one explicitly selected plain ASCII text file up to 1 MiB; signed definitions, alert-only |
| **Device trust** | One manually confirmed pair, pinned mutual TLS 1.3, expiring scoped read-only identity, health and alert-count responses; isolated socket-pair lab only |
| **Verification** | 229/229 distinct checks passed: 204 defensive/resilience, 22 functional and 3 scanner verdict controls; independently rerun in disposable offline fixtures on Dec 31, 2026 ET |
| **Not available** | Production gateway or automatic blocking, live LAN pairing, whole-host antivirus, upstream DDoS mitigation and remote management |

[Browse M3 source](https://github.com/hiimapollo/Aevr-Security-Program/tree/dev/m3-device-trust) · [Test evidence](https://github.com/hiimapollo/Aevr-Security-Program/blob/01a5bab15a9124ee7cc122ba511ad02a4118b3bd/docs/M3-EVIDENCE.md) · [Pairing lab](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m3-device-trust/docs/PAIRING.md) · [Developer instructions](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m3-device-trust/docs/DEVELOPMENT.md)

The separate optional scanner used roughly 966 MiB peak sampled PSS during qualification; it does not run continually. A harmless EICAR test and two clean controls verify only the narrow scanner profile, not real-world detection rates. Pairing was tested over private anonymous socket pairs in an isolated lab under one guest UID, not across independent physical devices. Use disposable workspaces; do not rely on this preview as an active defense layer. External audit, long-duration testing and real deployment remain outstanding.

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
| M4 | Independent security gateway, reverse-proxy and API defense policy lab | In development; no production activation |
| M5 | Malware and host hygiene | Planned |
| M6 | Operator experience, dashboard and recovery | Planned |
| M7 | Packaging, performance testing, security review and release qualification | Planned |

There is no announced release date. Each milestone must meet its verification criteria before being presented as complete. Later milestones are subject to change; see the [current preview roadmap](https://github.com/hiimapollo/Aevr-Security-Program/blob/dev/m3-device-trust/docs/NEXT-MILESTONES.md).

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
