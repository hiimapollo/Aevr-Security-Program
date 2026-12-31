# Security policy

## Current support status

| Version / stage | Support |
| --- | --- |
| Founding design and documentation | No installable or supported security release |

This repository does not currently contain an active protection engine. Design proposals and future experimental builds must not be relied upon to protect production systems.

## Reporting a security concern

Please report potential vulnerabilities privately. If GitHub's **Report a vulnerability** feature is available on the repository's [Security tab](https://github.com/hiimapollo/Aevr-Security-Program/security), use that private reporting route. If it is not available, open a non-sensitive issue requesting a private reporting channel; do not include the vulnerability details there.

Include, in a private report where appropriate:

- Affected version, commit or design document.
- A clear description of the potential impact and prerequisites.
- Minimal reproduction steps using a controlled, authorized environment.
- Relevant redacted evidence and a suggested mitigation, if you have one.

Never attach credentials, personal information, production logs, private keys or actual malware. Please allow the maintainers an opportunity to assess and remedy the issue before making technical details public. No response time or bug bounty is currently guaranteed.

## Testing boundaries

Only perform testing on systems you own or have explicit authorization to test. Do not scan or disrupt public services, access other users' data, attempt retaliation, or test on production infrastructure without authorization. Local fixtures and disposable isolated environments are preferred.

## Design and distribution

Aevr is designed around least privilege, local-first data handling, transparent decisions, explicit enforcement, rollback, bounded resource usage and a verifiable release process. These are goals, not an audit result. See [security design](docs/SECURITY-DESIGN.md) and [roadmap](docs/ROADMAP.md).
