# M3 design only · local device trust

M2 does not enumerate devices, advertise a service, open a remote listener, enroll peers or run remote commands. Device administration is a new trust boundary and requires its own approval.

## Discovery is optional

An administrator selects the interface, authorized LAN scope, duration and visibility of each session. Prefer a manually shared address or an explicitly enabled, short-lived service announcement. Scope discovery to consenting endpoints, bound messages and candidate counts, and discard unpaired metadata at expiry. No general scan or automatic enrollment. A shared Wi-Fi network, IP, MAC address, hostname, service announcement or device label never authenticates a device.

## Enrollment and consent

1. Require a locally authenticated administrator at both endpoints. Show the requested capabilities, operator identity, expiration and a cancel option. Disable pairing by default.
2. Use reviewed standard pairing and certificate libraries, device-generated keys in protected storage, a single-use short-lived invitation, and independent verification of the presented identity on both devices. Rate-limit failures, bind approval to this device and transaction, and reject replay and substitution. Never place invitations in logs, arguments or URLs.
3. Issue unique, expiring credentials. Require mutually authenticated TLS with pinned trust, peer identity verification and per-request authorization. Deny requests when trust, time, revocation status or scope is uncertain. Rotate credentials with a short controlled overlap and invalidate old sessions. Local revocation and recovery must work without the other device.
4. Start with read-only, redacted status and explicitly scoped alert summaries. Separate per-device, per-operator and per-operation permissions. No shell, arbitrary commands, uploaded code, arbitrary file access or indirect relaying. No implicit administrator rights. Apply request budgets, freshness checks and replay resistance. Preserve local CLI access during network loss.
5. Audit enrollment attempts, approvals, granted scopes, requests, outcomes, rotations and revocations with actor, timestamp and device alias. Keep private keys, invitations and raw endpoint data out of the audit. Bound retention and expose audit gaps.

## Gates before implementation or activation

Document trusted ownership, credential recovery, revocation propagation and minimum supported TLS settings. Require an independent design review. In an authorized isolated lab, verify disabled-by-default behavior, cancellation, wrong-network and same-network impostors, replay, expired and revoked identities, role changes, tenant separation, certificate rotation, device loss, offline behavior, request limits and tamper evidence. Record zero unauthorized operations and zero loss of local access. No discovery beyond the selected scope. Stop and reassess if any workflow would require general command execution.
