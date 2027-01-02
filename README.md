<div align="center">
  <img src="assets/aevr-banner.svg" alt="Aevr Security — Server protection, built to stay ahead." width="100%" />

  <p><strong>Self-hosted server protection, with security and privacy built in from the start.</strong></p>

  <p>
    <img alt="Development stage: M10.2 internal" src="https://img.shields.io/badge/stage-M10.2%20internal-4a78e5?style=flat-square" />
    <img alt="Target platform: Linux" src="https://img.shields.io/badge/target-Linux-293649?style=flat-square" />
    <img alt="Deployment: self-hosted" src="https://img.shields.io/badge/deployment-self--hosted-293649?style=flat-square" />
    <img alt="Release: not available" src="https://img.shields.io/badge/release-not%20available-64748b?style=flat-square" />
  </p>

  [Overview](#overview) · [Protection](#planned-protection) · [Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/NEXT-MILESTONES.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
</div>

> [!IMPORTANT]
> **M10.2 · Private performance review.** [Evidence and failed latency gate](docs/M10-2-EVIDENCE.md) · [Full qualification plan](docs/M10-2-QUALIFICATION.md). V1 remains held.

> **M10.1 · Corrective review.** [Results and open gates](docs/M10-1-EVIDENCE.md) cover startup recovery, device status, private gateway receipts and performance. V1 remains held.

> **M10 · Internal qualification.** [Read the evidence and failed latency gate](docs/M10-EVIDENCE.md). The [recovery guide](docs/M10-RECOVERY.md) covers offline drift checks. V1 remains on hold.

> **M9 · Private resilience.** [Review the adapter restart and paired replica checks](docs/M9-EVIDENCE.md). The release hold remains.

> **M8.1 · Integrated private edge.** [Review the four-role path and measured performance](docs/M8-1-EVIDENCE.md). One certificate-authorized operation crosses a private TLS adapter, Rust gateway and isolated test origin. Release remains on hold.

> **M8 · Private edge defense.** [Explore the origin gate, request budgets and TLS fixture](docs/M8-EDGE.md) and [review measured results](docs/M8-EVIDENCE.md). Application-layer lab only. The release hold remains in effect.

> **M7 · Internal core qualification.** [Review the results and remaining gates](docs/M7-EVIDENCE.md). Detected configuration changes pause intake until restart. Offline acknowledgements require a valid, current finding. The original gateway latency test still fails. No installation or release is approved.

> **M6.1 · Corrective qualification.** [See the paired measurements and review](docs/M6-1-EVIDENCE.md). The original latency gate still fails. This internal branch tightens lease approval, shutdown and private receipt handling.

> **M6 · API defense and operator lab.** [Try the isolated API profile](docs/API-LAB.md) or [review the evidence](docs/M6-EVIDENCE.md). Preview policy matches, compare labeled summaries and inspect gateway and host observations through a local CLI. Enforcement requires an explicit short-lived lab lease. The original latency gate remains open.

> **M5 · Host protection developer lab.** [Review the isolated scanner, integrity snapshots and package checks](docs/M5-EVIDENCE.md). The gateway still fails its latency gate. Monitor-only by default. No deployment or release approval.

> **Gateway lab.** Test a native Rust gateway in a disposable, network-isolated guest. Rate decisions start in shadow mode. Local, time-limited approval is required for lab enforcement. No public listener, deployable package or production qualification. See the [gateway guide](docs/GATEWAY.md), [measured results](docs/M4-1-EVIDENCE.md) and [future edge plan](docs/EDGE-PLAN.md).

## Overview

Aevr (pronounced *ever*) is a forthcoming defensive security platform from Orvyn Corporation. It is designed for developers, system administrators, independent hosting operators and self-hosters who need to understand what is happening on their infrastructure, identify suspicious activity, and respond without adding unnecessary overhead or complexity.

Our goal is free, self-hostable application protection without a Cloudflare dependency. The M4 lab routes requests to one private origin and shows which requests a policy would limit. Operators can also use the local Rust core for server monitoring and explainable alerts. The license is pending. Hosting and upstream bandwidth still cost money. DNS hosting, public TLS and distributed traffic absorption remain outside this preview.

| Design principle | What it means |
| :--- | :--- |
| **Security first** | A small, least-privileged core and explicitly restricted enforcement. |
| **Local by default** | Administrator-controlled policies, local processing and minimal data collection. |
| **Lightweight by design** | Bounded memory, CPU, storage and background work, with measured results. |
| **Transparent protection** | Every alert and proposed action has a visible reason and supporting evidence. |
| **Safe to operate** | Monitor-only defaults, temporary enforcement, allowlists, recovery and rollback. |
| **Honest coverage** | Expose limitations, unavailable collectors and failed actions rather than hiding them. |

## Available for testing

- [Run the isolated gateway](docs/GATEWAY.md). Check host and framing validation, separate login and API budgets, exemptions, temporary 429 responses, local rollback and upstream recovery.
- Try [offline device status](docs/PAIRING.md) and [selected text scanning](docs/SCANNER.md) in their own disposable labs.
- Review unusual logins, repeated denials and public listener changes from explicitly supplied observations.
- Compare request volume, failures and latency by route. Client attribution requires an explicit trust setting.
- Verify a selected file against an approved SHA-256 and metadata baseline. Inspect coverage, acknowledge alerts offline and export redacted JSON locally.

[Try a three-event walkthrough](docs/DEVELOPMENT.md#walk-through-a-finding). Findings are prompts for investigation. The preview does not automatically observe a machine or diagnose an infection.

## Planned protection

The following capabilities are **planned**. They are not implemented or validated simply because they appear here.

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

Aevr is not a replacement for upstream DDoS mitigation, a maintained operating system, a secure application architecture, reliable backups, or sound administrative practices. An on-server agent cannot prevent a saturated upstream network link. Aevr does not intend to perform retaliation or unauthorized testing.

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
- [Development roadmap](docs/NEXT-MILESTONES.md)

## Who Aevr is for

- Developers operating APIs, web applications and backend services.
- Administrators responsible for Linux VPSs and dedicated servers.
- Small teams that need practical, auditable protection without an unnecessary cloud dependency.
- Self-hosters who prefer control over their data and understandable local tooling.

Linux servers are the initial target. Debian 13 and Ubuntu 24.04 LTS are the first proposed test platforms; containers, other Linux distributions and PC-oriented protection require separate validation. No platform is currently supported for production use.

## Development roadmap

| Milestone | Focus | Status |
| :--- | :--- | :--- |
| M0 | Product specification, threat model, architecture and testing strategy | Design complete |
| M1 | Minimal unprivileged core, configuration, CLI and local collectors | Core tested, platform qualification open |
| M2.1 | Detection under load, SSH exports, integrity and opt-in text scanning | Developer preview |
| M3 | Device trust and scoped read-only status | Offline lab |
| M4.1 | Gateway admission and performance qualification | Offline prototype, p95 gate failed |
| M5 | Malware and host hygiene | Isolated review branch, qualification open |
| M6 | API defense, local operator and workspace recovery | Internal lab only, promotion blocked |
| M6.1 | Corrective review | Performance gate failed, no promotion |
| M7 | Internal assurance and packaging | Partial · release on hold |
| M8 | Origin isolation, shared budgets and private TLS | [Lab only](docs/M8-EDGE.md) |
| M8.1 | Integrated guest and performance review | [Internal evidence](docs/M8-1-EVIDENCE.md) |
| M9 | Private resilience | [Lab only](docs/M9-EVIDENCE.md) |
| M10 | Conditional V1 review | [Held](docs/M10-EVIDENCE.md) |
| M10.1 | Corrective hardening | [Review only](docs/M10-1-REVIEW.md) |

There is no announced release date. Each milestone must meet its verification criteria before being presented as complete. See the [full roadmap](docs/ROADMAP.md).

## Project documentation

| Document | Purpose |
| :--- | :--- |
| [Product scope](docs/PRODUCT.md) | Target users, capabilities, limits and non-goals. |
| [Architecture](docs/ARCHITECTURE.md) | Proposed modules and trust boundaries. |
| [Security design](docs/SECURITY-DESIGN.md) | Security invariants, privacy and failure behavior. |
| [Roadmap](docs/NEXT-MILESTONES.md) | Milestones and acceptance gates. |
| [Security policy](SECURITY.md) | Responsible vulnerability reporting. |
| [Contributing](CONTRIBUTING.md) | Development, test and review expectations. |
| [Frequently asked questions](docs/FAQ.md) | Practical answers about the project. |

## Get involved

Ideas, feedback and carefully scoped design discussions are welcome. Use the [issue tracker](https://github.com/hiimapollo/Aevr-Security-Program/issues) for non-sensitive bugs or proposals and read [CONTRIBUTING.md](CONTRIBUTING.md) first. Potential vulnerabilities belong in a private report, not a public issue.

The project intends to make its implementation available under an open-source license; the final license has not yet been selected. Publication of this source and documentation does not by itself grant a software license.

<div align="center">

**AEVR SECURITY** · A project by Orvyn Corporation

*Server protection. Built to stay ahead.*

</div>
