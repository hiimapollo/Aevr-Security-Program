# Security design

Aevr is intended to be a high-assurance defensive product; that does not mean it has been audited or proven secure today. The core security guarantees must be established through implementation, negative testing, independent review and release evidence.

## Security invariants

- **Least privilege:** minimize readable data and executable capabilities; do not run the core or UI as root.
- **Separation:** isolate privileged enforcement from input parsing and dashboard traffic.
- **Explicit enforcement:** monitoring is the default; approved actions have scope, limits, expiry, reason and recovery.
- **Input validation:** all logs, configuration, rules, IPC messages and HTTP input are untrusted; bound lengths and memory.
- **Safe storage:** restrictive permissions, atomic updates, secret redaction and controlled retention.
- **Authentication and authorization:** enforce authorization on administrative actions, rotate/revoke credentials and reject unauthorized local or remote peers.
- **Supply chain:** prefer maintained dependencies; plan reproducible builds, locked dependencies, SBOMs, signed releases and independent verification. Signing keys must remain outside the repository.
- **Availability:** preserve normal traffic and recovery access; bound queues, disk, retries, and action rate.
- **Privacy:** collect only what is necessary, process locally, disable telemetry by default and protect exported diagnostics.

## Threat model categories

| Risk category | Planned response |
| --- | --- |
| Malformed or hostile events | Validation, bounded parsers and negative testing |
| Compromised dashboard identity | Strong authentication, scoped authorization, session controls and audit |
| Privilege escalation | Separate helper, minimal capability set, restricted IPC |
| Incorrect or excessive blocks | Dry run, allowlists, explicit enablement, expiry, rollback |
| Resource exhaustion | Backpressure, retention, quotas, health visibility |
| Dependency and release compromise | Provenance review, locked builds, signature verification |
| Sensitive log exposure | Redaction, local processing, restricted storage and exports |
| Failure or partial shutdown | Tested restart/recovery semantics and transparent coverage reporting |

## Limits

No host agent can prove its own integrity after unrestricted compromise of the underlying root/kernel/hypervisor. Volumetric attacks that saturate connectivity require upstream mitigation. Aevr must not suggest otherwise. All future security claims require appropriate evidence and a clear statement of assumptions.

Implementation review will consider applicable requirements from the [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/) and [NIST Secure Software Development Framework](https://csrc.nist.gov/projects/ssdf). These are design references, not certifications or endorsements.
