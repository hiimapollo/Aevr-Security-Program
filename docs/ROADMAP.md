# Development roadmap

The [M4 gateway](GATEWAY.md) tests single-origin application defense without a cloud dependency. See [M4.1 qualification and the open latency gate](M4-1-EVIDENCE.md) and [longer-term edge decisions](EDGE-PLAN.md).

The [M2.1 preview](DEVELOPMENT.md) adds eleven local review rules and a separate producer UID option. The [test record](M2-1-EVIDENCE.md) covers synthetic events, a minimal Linux guest and an isolated NGINX fixture. Production collector packaging, general binary scanning, full resource trials and distro qualification remain open. See the [detailed gates](MILESTONES.md). Public releases require explicit project-owner approval.

| Stage | Work | Acceptance gate |
| --- | --- | --- |
| M0 · Foundation | Product scope, architecture, threat model, platform assumptions, language and dependency decisions | Reviewed design, scoped components and a concrete test plan |
| M1 · Core | Strict configuration, unprivileged runtime, bounded local storage, health and read-only collector | Unit and isolated deployment checks; documented permissions and resource measurements |
| M2 · Detection | Rules, authentication monitoring, integrity findings and alert lifecycle | Explainable results, malformed-input tests, false-positive tests and monitor-only defaults |
| M3 · Device Trust | Manual enrollment and read-only summaries | [Offline lab evidence](M3-EVIDENCE.md), independent activation review open |
| M4 · Defense Policy Lab | Independent gateway, shadow preview and temporary lab leases | No lockout, reversible leases and independent privilege review |
| M5 · Malware and host hygiene | Scanner isolation and vulnerability inventory | Proven coverage and bounded failure |
| M6 · API defense and operator experience | [CLI and policy lab](API-LAB.md), recovery and installation | Accessibility, authorization and clean recovery |
| M7 · Internal qualification | Long trials, security audit, provenance and signing | Independent evidence and explicit owner approval |

See the [current decision gates and resource budgets](NEXT-MILESTONES.md). M4.1 is laboratory-only. [M5](M5-EVIDENCE.md) is authorized for independent lab review. Promotion remains blocked. [M6 internal evidence](M6-EVIDENCE.md) records the ongoing hold. [M6.1](M6-1-EVIDENCE.md) keeps the latency gate open. [M7 internal checks](M7-EVIDENCE.md) cover short trials, offline signing and staged recovery. [M8](M8-EVIDENCE.md) tests three private edge fixtures. [M8.1](M8-1-EVIDENCE.md) connects the TLS and origin checks for a fixed test operation. [M9](M9-EVIDENCE.md) tests private resilience. [M10](M10-EVIDENCE.md) records an unsuccessful V1 qualification.

## Current work and next decision

- **M2-A** accepts bounded normalized inputs. A curated SSH journal export is available. Qualify live collectors and listener adapters before advertising OS-level coverage.
- **M2-B** observes routes and tests native NGINX behavior in isolation. Operator-approved production configuration, automatic expiry, rollback and independent availability checks are still required.
- **M2-C** checks a single baseline. An [offline scanner](SCANNER.md) was tested on selected text files. Binary, archive and production scanner isolation gates remain open. No removal or quarantine.
- **M2-D** provides CLI coverage, rule previews, redacted exports, audit and offline acknowledgement. The host lab reads supplied inventory snapshots. Live inventory, incident resolution, purge and dashboard remain future work.

[Device trust](PAIRING.md) is limited to an offline lab. The original temporary firewall helper proposal is deferred and requires independent review. No remote or privileged execution is authorized by this roadmap.

## Release philosophy

Developer builds are experimental. A beta requires a meaningful test suite and documented limitations. A stable release requires defined acceptance criteria, security review, supported deployment guidance, upgrade and rollback testing and approval. No stage will be labeled as supported merely because a file or prototype exists.

## Performance goals

The initial core should be small enough for modest server hardware. A planning target is at most 32 MiB idle proportional set size for the core alone, subject to architecture and measurement; it is **not a benchmark or a promise**. Measure the complete deployment, with and without dashboard/enforcement, using repeatable workloads, and record host conditions. Test detection latency, service overhead, bounded storage and failure behavior. Never weaken security to reach an arbitrary number.

## Future work

Other Linux distributions, container-aware collectors, optional fleet management, expanded vulnerability inventory and desktop-oriented protection are possible later tracks. Their implementation depends on local platform maturity, safe trust boundaries and verified demand.
