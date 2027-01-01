# Product plan v0.1

## First customer and outcome

Start with the administrator of one modest VPS hosting SSH and an API. A burst of authentication failures should produce one understandable finding. The operator can see when observations began, whether records were lost, which rule fired and why a shared address might explain the burst. A successful login nearby warrants investigation. Neither signal proves compromise.

During setup, show the exact files readable by each service, the fields retained and the extra privileges any new adapter would require. Start with all sources disabled. A quiet source, an unreadable source and an empty installation must look different.

## Platform commitment

Initial qualification candidates are amd64 virtual machines with vendor kernels, systemd as PID 1, local persistent storage and vendor security updates. Debian 13 lists full support until August 9, 2028 and reduced LTS coverage through June 2030. Ubuntu 24.04 LTS lists standard maintenance through May 2029. [Debian lifecycle](https://www.debian.org/releases/trixie/) · [Ubuntu lifecycle](https://ubuntu.com/about/release-cycle)

These are upstream windows only. Publish an Aevr support row only after M7 with exact architecture, OS image, kernel, systemd, packages, tested adapters, exclusions and retest date. Recheck upstream package coverage before each release. Withdraw claims when coverage or tests lapse. No implicit support for derivatives, other architectures, containers, orchestrators or non-systemd hosts.

## Operator journey

Proposed CLI contracts follow. Commands are design examples only.

| Interface | Decision it supports | Earliest gate |
|---|---|---|
| `aevr check` | Validate local config offline and identify invalid fields without echoing values | M1 |
| `aevr status --json` | Inspect version, source access, freshness, loss, storage pressure and actual mode | M1 |
| `aevr alerts`, `aevr explain ID` | Review evidence, rule revision, uncertainty, affected scope and resolution history | M2 |
| `aevr policy preview` | Inspect affected service, exclusions, expiries and projected decisions against bounded recent observations | Deferred |
| `aevr actions`, `aevr revoke ID` | Compare live state to intent and undo one owned action | Deferred |
| `aevr diagnostics`, `aevr purge` | Preview a sanitized local export or confirm scoped deletion and see what remains | M2 |

Use stable versioned JSON and human-readable output. Separate unreachable, degraded and healthy exit states. Make absence of samples explicit. No automatic upload. Show export field names and time range before writing a private file. Explain backup retention and that logical deletion cannot promise physical erasure.

In M6, launch the local dashboard on demand. Lead with coverage gaps and expiring actions, then findings and policy previews. Link every number to a data source, time window and last refresh. Use text with icons, visible focus, keyboard navigation, readable type, restrained black and blue and the approved two-piece shield when available. Use bounded updates while visible, pause when hidden and avoid GPU dependencies. Keep fixtures visibly labeled and separate from live views.

## Boundaries and alternatives

- Keep existing protections. Inventory operator-declared Fail2ban jails, CrowdSec remediation and firewall managers for overlapping scope. Prefer read-only coexistence and decline conflicting writers. Sites already using Wazuh can keep their broader monitoring. Evaluate importing documented redacted findings before duplicating integrations. Imported judgments alone never authorize action.
- Use native proxy controls for request handling. Preserve access for API clients without browser challenges. No interception, hosting, offensive testing, upstream traffic scrubbing or guarantees of safety.
- Defer package advice, optional established malware scanners and reversible quarantine until provenance, restore and false-positive review exist. Defer container access and fleet control until single-host boundaries hold. Never require a container engine socket for basic monitoring.

## License decision pending owner approval

Recommend [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) for code and accompanying documentation. Permissive redistribution and an explicit contributor patent grant suit integration into managed services. Preserve required notices and mark modifications. Private forks can keep improvements private. [MPL-2.0](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) favors sharing changes to covered files on distribution while allowing a larger proprietary work, with more tracking for distributors. Neither choice guarantees contributions from hosted use. Keep brand assets separately identified. Resolve ownership, third-party notices and contribution terms before adding LICENSE or accepting contributions.
