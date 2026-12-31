# Development roadmap

Aevr is in early planning. The initial M0 design draft is complete and awaits review. The proposed first implementation step (M1.1) is an unprivileged Rust core, strict configuration validation, restricted local Unix-socket communication and functional status/configuration-check commands. Milestones are gates, not dates, and may change after design review. Public releases require explicit project-owner approval.

| Stage | Work | Acceptance gate |
| --- | --- | --- |
| M0 · Foundation | Product scope, architecture, threat model, platform assumptions, language and dependency decisions | Reviewed design, scoped components and a concrete test plan |
| M1 · Core | Strict configuration, unprivileged runtime, bounded local storage, health and read-only collector | Unit and isolated deployment checks; documented permissions and resource measurements |
| M2 · Detection | Rules, authentication monitoring, integrity findings and alert lifecycle | Explainable results, malformed-input tests, false-positive tests and monitor-only defaults |
| M3 · Enforcement | Restricted helper, policy dry run, temporary defensive actions | Isolated firewall coexistence, expiry, rollback, restart and management-access checks |
| M4 · Web and API | Supported reverse-proxy adapters, resource and rate controls | Benign bounded local load tests, correct proxy identity and real availability measurements |
| M5 · Operator experience | CLI refinement, optional local dashboard and notifications | Authentication, authorization, privacy, keyboard accessibility and recovery checks |
| M6 · Release readiness | Packages, upgrade/uninstall, security review, SBOM, signing and docs | Repeatable evidence, published known limitations and verified platform support |

## Release philosophy

Developer builds will be clearly marked experimental when they exist. A beta requires a meaningful test suite and documented limitations. A stable release requires defined acceptance criteria, security review, supported deployment guidance, upgrade and rollback testing and approval. No stage will be labeled as supported merely because a file or prototype exists.

## Performance goals

The initial core should be small enough for modest server hardware. A planning target is at most 32 MiB idle proportional set size for the core alone, subject to architecture and measurement; it is **not a benchmark or a promise**. Measure the complete deployment, with and without dashboard/enforcement, using repeatable workloads, and record host conditions. Test detection latency, service overhead, bounded storage and failure behavior. Never weaken security to reach an arbitrary number.

## Future work

Other Linux distributions, container-aware collectors, optional fleet management, expanded vulnerability inventory and desktop-oriented protection are possible later tracks. Their implementation depends on local platform maturity, safe trust boundaries and verified demand.
