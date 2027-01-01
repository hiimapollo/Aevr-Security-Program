# Proposed architecture

**M4.1 developer preview.** The [independent gateway](GATEWAY.md) is an opt-in, unprivileged Rust binary with a fixed Unix origin, four workers and local operator pipes. It shares neither state nor authority with the monitoring core. The separate [device companion](PAIRING.md) consumes a live CLI projection over a fixed local invocation. It adds no pairing thread or listener to the core. An optional offline CLI runs a [sandboxed scanner](SCANNER.md) separately and exposes the latest assessment through a locked result file. The core owns storage and polling. Two bounded threads serve read-only health snapshots. A trusted supervisor may pass a read-only file from a separate producer. The CLI reads local SQLite reports and requires an exclusive offline lock for changes. The table below describes the target architecture. See [current boundaries](DEVELOPMENT.md) and [detailed design](DESIGN.md).

| Component | Responsibility | Privilege model |
| --- | --- | --- |
| Collectors | Read authorized host and service events; normalize and redact | Read-only, source-specific access |
| Core | Bounded ingestion, correlation, rule evaluation, retention and health | Unprivileged |
| Policy service | Explain proposed actions, validate scope, apply explicit policy and expiry | Unprivileged |
| Enforcement helper | Perform a limited, validated set of approved defensive actions | Separate minimal capabilities |
| CLI / local dashboard | Inspect coverage and events; authorized administration | Separate local identity and authorization |
| Audit and notifications | Record administrative actions and deliver opted-in redacted notices | Scoped access, bounded retry |

## Event lifecycle

1. Collect an event from an explicitly configured source and validate its size and schema.
2. Normalize fields, redact sensitive data before persistence and track source health.
3. Evaluate versioned rules; deduplicate and record evidence for explainable findings.
4. Default to alert-only behavior and expose proposed actions to the operator.
5. If enforcement has been expressly enabled, evaluate allowlists, action scope, expiry and resource limits before calling a restricted helper.
6. Verify the resulting state, document action outcome and support expiry or manual rollback.

## Trust boundaries

- Treat source records, headers, user-provided configuration and rule content as untrusted inputs.
- Restrict local interprocess communication by peer identity and validated message types. Do not accept arbitrary shell commands.
- Never trust forwarded client addresses unless received through a configured trusted proxy.
- Keep the privileged helper separate from parsing, web handling and external integrations.
- The optional dashboard is local by default, with authenticated, authorized actions and no exposed public administration endpoint.
- External notifications must be explicitly configured and must not include secrets or raw sensitive payloads by default.

## Operational model

Aevr's intended default is **monitor-only**, with visible coverage and failure states. Bounded queues, storage retention, limited retries and rate-limited defensive actions are required. Existing firewall configuration, administrator access and normal service availability must be preserved.

Proposed tests are isolated and repeatable: adversarial parser inputs, permissions, restart and expiry, conflicting firewall policies, outage handling, rollback and resource bounds. Public documentation will distinguish design targets from observed results.
