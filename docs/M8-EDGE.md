# M8 · Private edge defense lab

**Internal review only.** This branch tests origin access, bounded application requests and a private TLS adapter. The monitoring core does not start any of them. No Internet listener, host firewall rule, DNS operation, general proxy, managed certificates or cache. See the [test evidence](M8-EVIDENCE.md) and [base gateway protocol](GATEWAY.md).

For the later combined path see [M8.1](M8-1-EVIDENCE.md). The following descriptions refer to the original M8 scenarios.

## Where the gate sits

Three independent rehearsals use the actual Rust gateway. Their trust boundaries differ. A successful TLS fixture and a successful isolated origin fixture do not establish an integrated production path.

| Fixture | Admission path | What is trusted |
| --- | --- | --- |
| Separate origin | Private guest client → gateway UID 1001 → pinned socket → origin UID 1002 | Guest kernel, init, gateway process and origin account. No TLS in this fixture. |
| Budget and recovery | Fixed client summaries → private gateway → recording origin | Same-UID supervisor supplies synthetic attribution. |
| TLS and identity | One ephemeral mutual TLS session → fixed operation adapter → private gateway → recording origin | Same-UID harness supplies test pins, revoked set and the synthetic client mapping. |

The [UML init](../tests/uml/edge-init) assigns the gateway process ID before opening the control pipe. Only the guest init can write the PID file. The [origin fixture](../examples/edge_origin.rs) checks kernel peer UID, GID and PID **before reading**. It accepts one exact reconstructed login message per connection. A process that can reach the socket still needs the right credentials. The origin has no TCP fallback. The gateway verifies the directory and socket owner, group, permissions and link count. It keeps an open reference to the inode, checks identity before and after connect and verifies the origin peer UID before writing.

The isolated path is fixed to /edge/origin.sock and requires the guest boot marker, UID 1001 and edge budgets. Directory /edge is 0710 and the socket 0660 under 1002:1004. The gateway owns a separate 0700 directory and 0600 front socket. The kernel check on the front admits the gateway UID. Do not run unrelated processes under this identity. Numeric PID reuse, compromised service accounts, inherited open descriptors, hostile guest root and persistence across boot are outside this short fixture. A production design needs lifecycle-bound service identities, supervised descriptors, no other origin listener and independent isolation review. Aevr does not close other ports on a user's server.

## Policy and operator response

Use only the supplied disposable harnesses. The [default profile](GATEWAY.md) stays off. Inside a private fixture, `edge_budgets=true` adds fixed reserves after framing and identity checks and before origin connection. It does not enable enforcement. Each valid request costs one unit or four for a costly contract operation.

| Budget | Burst units | Units per second |
| --- | ---: | ---: |
| Login per client | 4 | 1 |
| API per client | 8 | 4 |
| Login across clients | 10 | 4 |
| API across clients | 14 | 5 |
| Shared across both routes | 16 | 6 |

A client over its allowance cannot consume route or shared credit. The two aggregate pools are charged together only when both have capacity. Refills use integer thousandths and boot time. The client can spend its own allowance even if the aggregate check would shed the request. Shared capacity is finite. Busy traffic on one route can exhaust it for the other. A lease affects only its reviewed route, so shadow traffic can continue to reach the origin. Exemptions and the synthetic management probe bypass rate checks. All paths retain bounded parsing, admission and origin failure handling. These are fixture budgets, not capacity recommendations.

1. Read `status` on the private supervisor pipe. Check settings_current, origin_identity_ok, last_origin_success_ms, circuit, key_pressure, queued, active and delivery_errors. isolated_origin indicates the configured profile only. A historical success cannot establish current availability.
2. Use `preview login` or `preview api`. Review affected counts, preview_incomplete and `audit`. Compare the expected legitimate traffic with the actual fixture origin receipts. A limit match alone says nothing about intent.
3. Only a supervisor that explicitly enabled lab enforcement can request a 1–30 second lease after a complete affected preview. API contracts require the reviewed digest through [the existing approval flow](API-LAB.md). Never grant based solely on address. Changing the budget setting or origin prevents a fresh grant. Revoke before editing. A live lease does not continuously reload configuration.
4. A client limit returns 429. An enforced route or shared limit returns 503. Both include a one-second Retry-After in the edge profile. This is retry guidance without a guarantee of capacity. Overload, key pressure and the circuit can also return 503. The queued-work, input, response and circuit bounds from the base protocol still apply.
5. Use `revoke` for immediate rollback of subsequent decisions. Use `stop` or control EOF to drain and exit. Restart in shadow after verified recovery. Neither operation recalls forwarded work.

Status.edge groups completed attempts, policy rejections, origin 200 responses, bypasses and client, route and shared limit observations by login, api and admin. Limit observations include shadow and are counted during evaluation. Attempts can fail before origin receipt. Compare at idle. Invalid requests and pre-route congestion stay in global counters. No tracking of individual users or automatic false-positive scoring. The existing bounded audit ring retains reasons and generated request IDs.

## Private transport

[Adapter](../lab/edge.py) and [fixture](../tests/edge.py) use Python ssl and OpenSSL. One TLS 1.3 connection carries one fixed operation over a Unix socket pair. The server maps the verified client certificate to a small local subject at a shared synthetic address. It constructs the request and returns only the gateway status code. No caller provides a target, URL, header, subject or file. The host name gateway.test is a certificate name only. No DNS resolver runs. No address records are published.

Each run generates temporary self-signed Ed25519 leaves on isolated tmpfs. Contexts require peer certificates. The client checks the DNS name and both ends check explicit leaf fingerprints and local revocation before use. Private files are unlinked after loading the test contexts. Tests choose current and previous contexts explicitly. The harness owns the pins and revocation set. There is no trusted external enrollment, persisted revocation, session migration, CA renewal, general HTTP over TLS, TLS handshake flood protection or independent key custody. The underlying gateway still trusts its configured local proxy UID. A compromised UID could bypass the adapter.

## During saturation

Inspect origin errors, congestion, service latency and independent upstream telemetry before attributing a slowdown. Preserve management access. Revoke an overbroad lease, reduce expensive optional work and escalate upstream if ingress capacity is exhausted. Traffic already filling a link must be addressed before the bottleneck with provider filtering, scrubbing or separately provisioned network capacity. Local admission can bound some work after arrival. It cannot provide global or volumetric protection. Caching remains deferred because this lab has no qualified public representation or cache isolation policy.
