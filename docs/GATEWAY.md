# Independent Security Gateway · baseline lab guide

For the opt-in M6 contract, different API method and media restrictions, weighted charging and hash-bound approval, follow the [API lab guide](API-LAB.md). This page documents the default profile. [M8](M8-EDGE.md) separately tests cross-account origin access, shared budgets and a fixed TLS operation.

The goal is a free, self-hostable application security gateway. This branch demonstrates local origin protection without Cloudflare, another edge account, DNS or an Internet connection. Software licensing remains pending. Running a service still consumes computing resources and network capacity. This lab has no public endpoint, TLS terminator, cache, cross-site protection or volumetric mitigation. [Qualification results](M4-1-EVIDENCE.md) and [future edge work](EDGE-PLAN.md) are separate.

## Reproduce the disposable lab

Use an unprivileged Linux guest with the [developer prerequisites](DEVELOPMENT.md), an already populated Cargo cache and Bubblewrap user namespaces. Work at the repository root. The harness mounts the test and debug binary read-only, creates private temporary storage, drops capabilities and isolates networking. It generates synthetic data and a disposable origin. No host configuration, DNS lookup, credentials or live backend is needed.

```sh
cargo fmt --check
cargo build --locked --offline
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline
sh tests/gateway.sh
```

The [supervisor fixture](../tests/gateway.py) invokes the actual gateway binary using private stdin and stdout pipes. Do not launch the inner Python fixture on the host. The native Rust program is a separate foreground process. Starting aevr serve does not start it. The [device trust lab](PAIRING.md) cannot manage gateway policy.

## Configuration boundary

Inside the guest, use a dedicated directory owned by the unprivileged operator, mode 0700. The only config file is gateway.toml, a private regular file with one link and mode 0600. Use simple flat assignments with no comments or tables. This minimal configuration validates and stays off.

```toml
version=1
origin="origin.sock"
```

- **gateway check** validates the file without binding or contacting the origin. **gateway run-lab** exits disabled unless enabled=true. The enabled profile requires only the loopback interface visible, private supervisor pipes and an existing local origin socket. The interface check is only a guard. Network isolation is supplied by the harness.
- The frontend is gateway.sock. Both sockets must be mode 0600 under the working UID. The gateway accepts only that UID, validates kernel peer credentials at both ends and pins filesystem socket identities with open descriptors. No configurable URL, IP dialer, public bind, resolver, redirect traversal or dynamic backend selection exists.
- By default all direct requests share the one local UID budget. Forwarded identity headers are then rejected. The fixture can set trusted_proxy_uid=1000 to designate the guest's only admitted UID as its sole trusted proxy. The UID must match the runtime account. Only in that mode does each request require exactly one X-Forwarded-For IP literal. IPv4-mapped IPv6 is canonicalized. Lists, missing identity, loopback, unspecified, multicast and limited broadcast values are refused.
- This fixture models a fully trusted writer. Any process under that UID could forge attribution. Never expose this profile to arbitrary callers or assume a proxy has sanitized headers. A future separate proxy must remove incoming values, verify its immediate peer and supply one validated client identity. Never use a CDN edge address as the originator. Missing reliable identity blocks promotion.
- In proxy mode allow can contain up to 16 distinct canonical addresses, for example `allow=["192.0.2.7","2001:db8::7"]`. The exemption applies only to rate checks. Shared NAT clients consume a shared budget and can suffer false positives. Keep shared populations in shadow until identity and fairness are independently verified.

## HTTP profile

The [HTTP adapter](../src/bin/gateway/http.rs) uses the locked [httparse library](https://docs.rs/httparse/1.10.1/httparse/) for requests and responses. The lab intentionally accepts a narrow subset of [HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html). Each endpoint sends a single message then half-closes its write side. This extra transport condition makes trailing bytes detectable and rules out ordinary keep-alive clients. HTTP over private Unix sockets is the only transport. No claim of standard browser compatibility.

| Boundary | Accepted profile |
| --- | --- |
| Request | HTTP/1.1, Host gateway.test, exact GET /login, /api or /admin. POST only on /login and /api with a canonical Content-Length. No GET body. |
| Fields | Host, Content-Length, optional Connection close, optional application/octet-stream Content-Type and the one explicitly trusted proxy field. No duplicate or unknown fields, transfer coding, upgrade, cookies or authentication headers. |
| Framing | Printable ASCII headers with CRLF, up to 16 fields and 4 KiB including the start line. Up to 4 KiB body. No query, dynamic route, absolute URI or second message. |
| Origin | Rebuild method, fixed route, Host origin.test, fixed type, measured length and close. Only the authorized body crosses unchanged. No client metadata or original headers. Require a complete 200 or 404 with matching length and only supported fields. Other replies become gateway errors. |
| Response | Fresh 128-bit local request ID from OS randomness, no-store, nosniff, close and explicit length. Rate rejection uses [429](https://www.rfc-editor.org/rfc/rfc6585.html#section-4) with Retry-After of one second. No challenge or script. |

Shadow applies to **rate decisions**. Malformed, unsupported, overloaded or unsafe requests can still fail. This component does not inspect bodies for malware, authenticate application users or grant administrative access. The synthetic /admin route is a management reachability probe only.

## Operator session

Send one ASCII command per line on the private supervisor pipe. Drain the JSON reply before the next command. Commands over 64 bytes or outside this grammar cannot authorize an operation. The supervisor is trusted and must keep reading output. A stalled control consumer can stall admission. No remote control path exists.

| Command | Effect |
| --- | --- |
| status | Inspect mode, current lease, remaining milliseconds, preview, affected count, incomplete evidence, origin identity, last origin success, circuit, queued, active, outstanding and peak active counts, errors, pressure and exclusions count. |
| preview login or preview api | When idle, start a 15-second shadow observation for one route. Inspect status and audit after benign fixture requests. Affected counts requests over budget, not distinct users. |
| lease login 5 | At most one lease, 1–30 whole seconds. Requires lab_enforcement=true at startup, the matching unexpired preview with affected requests, a matching origin, no incomplete evidence, a closed circuit and no queued or active job. The same grammar applies to api. |
| revoke | Cancel the lease and preview locally. Counters remain to reveal continuing demand. A later lease needs new evidence. |
| audit | Read the last 64 in-memory records and eviction count. No body, address, supplied identifier, raw URL, credentials or raw command text. |
| stop or control EOF | Stop admission and drain bounded accepted work. Restart always begins in shadow with fresh counters and no previous approval. |

Token buckets start full. Login allows four requests then refills one per second. API allows eight then refills four per second. Each route has 128 identity slots. Inactive entries become reclaimable after ten seconds. A full table reports missing coverage in shadow. During a lease, an untracked identity on that route receives 503. Key pressure on the preview route, observed 5xx or failed delivery invalidates preview evidence. Exemptions bypass rate decisions only. Decisions take effect at worker evaluation. Revocation cannot recall already admitted work. Time uses Linux boot time including suspend. Expiry is evaluated on the next decision or control command.

## Limits and recovery

Four workers share a four-entry application queue. The requested kernel listen backlog is eight. Client input has 400 ms from acceptance, origin I/O 350 ms and client output 100 ms. Saturated admission attempts a 503. A disconnected peer can lose that response. Three consecutive observed origin failures in a generation open a one-second circuit. Only one recovery probe is allowed. Failed probes reopen the circuit and delayed older results cannot reset it. A closed circuit alone does not establish readiness. Check origin_identity_ok and last_origin_success_ms relative to ms. All timestamps in the local session are milliseconds since boot. An origin attempt does not prove receipt.

The process limits address space to 256 MiB, descriptors to 64 and core dumps to zero, preserving tighter limits. There is no cgroup CPU guarantee. The 64-record ring is volatile, mutable by the local owner and unsuitable for durable incident evidence. Inspect privately before stopping. Control input and audit export are trusted local operations. The guest bounds test load separately.

For a policy mistake use revoke and verify shadow with status. For an upstream failure restore the original listener before the next probe. A replaced socket requires a clean restart. Stop both processes, preserve only reviewed redacted diagnostics, discard the disposable guest and rerun the harness in a fresh workspace. Existing or replaced frontend paths are never automatically overwritten. A crash may leave a stale socket. Do not unlink an unknown path. No firewall, host proxy, account, route or persistent system configuration needs rollback.

## M4.1 admission and performance review

The single admission loop processes private control input before accepting another connection from the kernel backlog when both are ready. Admission begins when an authorized request enters the application queue. An unaccepted connection does not reserve a policy. The four-slot queue, active worker count and policy share one mutex. A worker removes the oldest job and increments active under that lock. At most four workers process jobs. Completions update counters and the audit ring before another control decision can observe the job as finished. Requests can complete in a different order from admission.

Check outstanding, which equals queued plus active. Both preview and lease require zero outstanding jobs. A denied change leaves any existing lease and its deadline unchanged. Retry after draining and inspecting evidence. Revocation and expiry do not wait for idle. A queued request checks the current state at evaluation time. Already decided responses cannot be recalled. The input deadline starts immediately after accept and includes the queue wait. Slow partial transfers do not renew it.

The opt-in gateway-profile Cargo feature adds process-local aggregate stage counts and nanosecond totals to status. It has no configuration effect. Read counters after draining because the individual atomic samples are not a transactional snapshot. Use [M4.1 evidence](M4-1-EVIDENCE.md) to reproduce profiling separately from latency tests. Keep using an ordinary uninstrumented build for the unchanged M4 benchmark.
