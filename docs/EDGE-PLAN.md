# Beyond the single-origin lab

Aevr aims to offer free self-hostable software for application-layer protection. Its [current gateway](GATEWAY.md) runs without Cloudflare integration, account enrollment or third-party inspection. This is an offline experiment. It cannot currently replace a public reverse proxy, authoritative DNS service or distributed edge network. No feature below is enabled, packaged or scheduled for deployment. A free license is a project goal pending owner decision. Compute, transit, upstream scrubbing, storage and operations have real costs.

The [M8 rehearsals](M8-EDGE.md) address limited parts of the following decisions. None authorize public use.

[M8.1](M8-1-EVIDENCE.md) integrates one private operation across four guest identities. The lifecycle decisions below remain open.

## Decisions required before a public gateway

1. **HTTP compatibility and client trust.** Qualify a maintained complete protocol stack for streaming, connection reuse, HTTP versions, backpressure, cancellation and safe upstream pooling. Define allowed routing and path normalization once. Test independent client and origin implementations for consistent framing. Separate privileged accounts. Prove spoof-resistant attribution with a sanitized immediate proxy and isolation from direct clients. Keep shared NAT and ambiguous attribution observational. Benchmark matched representative workloads against the existing proxy before considering activation.
2. **TLS lifecycle.** Evaluate a maintained TLS implementation and automated certificate management with narrowly scoped, revocable domain authorization. Require independent validation of names, trust roots, key permissions, renewal before expiration, rotation, rollback, revocation and clock failure. Test only in a private certificate lab first. Never silently downgrade on failure or intercept third-party TLS.
3. **DNS lifecycle.** Begin with operator-managed DNS and an explicit origin inventory. Any future DNS integration requires proof of zone control, least-privilege record permissions, change previews, TTL-aware cutover, independent verification and recovery. Authoritative hosting and DNSSEC need separate operational, availability and key-custody review. Never assume control from a hostname or accept request-driven backend names.
4. **Cache correctness and privacy.** Default off. Begin with explicitly public static assets. Partition by tenant, authority and representation. Exclude authenticated, personalized, private, cookie-bearing, uncacheable and uncertain responses. Require bounded disk use, eviction, invalidation, rollback and isolation tests with zero cross-user disclosure. Do not cache policy errors or replay credentials.
5. **Multiple nodes and capacity.** Independently authorize each node and tenant. Require mutually authenticated distribution, versioned policy, explicit handling of stale counters and partitions, revocation, failure-domain isolation and tested regional failover. Budget bandwidth, redundancy and incident response. M3 pairing provides no right to distribute policies or administer a fleet. No open relay or automatic discovery.

## Hard limits

A single gateway sees only traffic that reaches it. A saturated link or exhausted upstream network requires action before the bottleneck, such as provider mitigation or separately provisioned upstream capacity. Application request limits cannot restore that link. Do not advertise distributed protection, guaranteed uptime, attack immunity or comparative superiority without evidence from an independently reviewed, authorized environment.
