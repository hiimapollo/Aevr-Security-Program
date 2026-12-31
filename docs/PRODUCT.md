# Product scope

Aevr Security is a proposed self-hosted defensive security platform owned and operated by the administrator of the protected infrastructure.

## Intended environment

Start with Linux servers running administrative services under systemd. Debian/Ubuntu-family systems are initial candidates, not yet validated platforms. Prioritize small virtual machines, dedicated servers, APIs and self-hosted web services. Explore container-specific telemetry and other operating systems after the Linux core is tested.

## Primary use cases

1. A server administrator sees repeated failed logins, understands the evidence and can decide whether a temporary defensive action is justified.
2. An application operator identifies unusually expensive or frequent requests through trusted reverse-proxy logs and deploys a measured, scoped policy.
3. An administrator receives an integrity alert when selected critical files unexpectedly change, with an intelligible comparison to their baseline.
4. A small team checks service health, configured protection coverage, local resource use and recent administrative actions without sending private logs to an external service.

## Product requirements

- Local-first, optional management interface; no required account or cloud dependency.
- Monitoring precedes enforcement. Clearly identify which protections are active, unavailable, disabled or merely planned.
- Explain decisions; preserve operator control, reversibility and emergency access.
- Bound the memory, CPU, disk and network resources used by Aevr itself.
- Supported source formats, deployment requirements, and verified results must be documented.
- New platform claims require repeatable tests. Deployment guidance must not expose administrator endpoints by default.

## Non-goals and limitations

- No offensive operations, unauthorized scans, attack retaliation or exploit execution.
- No promise of absolute security or immunity from all intrusion attempts.
- No guarantee that a host agent can survive an already compromised root account, kernel or hypervisor.
- No substitute for upstream volumetric DDoS mitigation, application security, patches or backups.
- No default interception of encrypted traffic, collection of credentials, or export of raw request bodies.
- No current production support. The monitor-only preview has been exercised with synthetic feeds and a local NGINX fixture.
