# M6 · API defense and operator lab

The reviewed boundary is a single gateway process, private Unix streams and a synthetic fixed origin. Read the [gateway protocol](GATEWAY.md), [measurements](M6-EVIDENCE.md) and [go/no-go criteria](NEXT-MILESTONES.md). Retain the M5 release hold. No public listener, account service, firewall control, credentials, automatic installation or real traffic.

## Capability map

The references describe product categories. Aevr has its own code and test rules. No competitor rules, feeds, performance comparisons or claims of feature exclusivity.

| Area | Aevr status | Product reference |
| --- | --- | --- |
| Explicit endpoint inventory | Limited. One administrator-enabled order profile in addition to the existing fixed gateway routes. No endpoint discovery. | [Cloudflare API Shield](https://developers.cloudflare.com/api-shield/get-started/) |
| Positive schema validation | Working lab. Typed flat JSON, strict media type and bounded integer fields. No general OpenAPI or variable path support. | [Cloudflare schema validation](https://developers.cloudflare.com/api-shield/security/schema-validation/) |
| Custom request rules | Limited. Fixed conditions with administrator-selected thresholds and priority handling. No SQL, script engine or managed WAF pack. | [Cloudflare WAF concepts](https://developers.cloudflare.com/waf/concepts/) |
| Weighted rate limits | Working lab. Local route and proxy-attributed subject buckets. No distributed counters or volume absorption. | [AWS rate-based rules](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based.html) |
| Observation and action separation | Working lab. Redacted audit, preview, digest-bound local approval and revocation. No network remediation or community feed. | [CrowdSec concepts](https://docs.crowdsec.net/docs/concepts/) |
| Token verification | Planned. No JWT parsing or authentication claims. | [Cloudflare JWT validation](https://developers.cloudflare.com/api-shield/security/jwt-validation/) |

Before a JWT pilot, review a locked maintained verifier, pinned keys, algorithm allowlists, issuer/audience/time validation, key identifiers, rotation overlaps, removal and negative fixtures. Deny network key lookup and token logging. Before importing a managed pack require redistribution rights, signed versions, operation and memory ceilings, bounded matching, negative controls, false-positive replay and rollback. No pack was imported.

## Try the isolated workflow

Follow [developer prerequisites](DEVELOPMENT.md). Run from this checkout as an ordinary user. Only the harness creates a disposable guest, owner-only working directory, synthetic origin and live core. It uses no IP listener. Cargo offline requires a prepopulated verified cache.

```sh
cargo build --locked --offline
cargo build --release --locked --offline
sh tests/api.sh
sh tests/api.sh release
```

Read [the exercised commands](../tests/api.py). Inside the guest the approved 0600 gateway.toml profile is:

```toml
version=1
origin="origin.sock"
enabled=true
api_profile=true
trusted_proxy_uid=1000
lab_enforcement=false
```

Without api_profile the old gateway contract applies. Without enabled the gateway does not bind. Use the exact [sample contract](../tests/contract.json) as contract.json in the 0700 workspace. The contract file must be a single-link private regular file. The stored SHA-256 covers exact bytes including whitespace. Compare gateway lint before and after an offline change. Preserve the approved file and digest independently. No signature or signer identity is inferred from the digest.

```sh
/gateway check
/gateway lint
printf '%s' '[{"units":101,"priority":false,"bytes":64,"legitimate":true}]' | /gateway replay
```

Replay accepts 1–128 named summaries in at most 16 KiB. It reports matches, matching operator-labeled legitimate rows and expensive rows. The example matches once and records one labeled false positive. Item identifiers, path and header checks, burst timing, identity, actual body lengths and concurrency are outside replay. Use synthetic data only. The CLI requires EOF. It never contacts the origin during replay.

### Decision order

1. Preserve single-message HTTP boundaries, canonical host gateway.test, fixed origin, 16 headers, 4 KiB header and body ceilings, duplicate header refusal, mandatory half-close and time budgets. Unknown paths give 404 and increment unknown_routes. Only exact POST /api is available on the API route in this profile. GET there gives 405. Login and management retain their old profiles. Parameters, alternate encodings and query strings are refused.
2. Require application/json for this endpoint. Missing or legacy octet-stream media gives 415. Unsupported header values can fail earlier with 400. A single flat object must contain exactly item (u32), units (u16) and priority (boolean). Duplicate, unknown, missing, nested, wrong-type and trailing values fail with 400 even in shadow. A hard parse failure is never proxied. No JSON canonicalization or user-selected target.
3. For structurally valid orders evaluate byte ceiling, then zero item or units and excessive units, then flagged priority. One finding per request. Threshold ranges are 64–2048 bytes, max_units 2–1000 and costly_from 2 through max_units. In shadow the origin still receives policy matches. With a lease the body policy yields 413, other findings 422. Allowlisting exempts rate charging only. Costs are charged before business rejection. A request counted by both rate and contract contributes once to preview impact.
4. In the trusted lab proxy profile only, a single canonical positive u32 X-Lab-Subject may separate clients sharing an address. The trusted fixture must erase caller-supplied headers and supply verified values itself. The gateway validates syntax and peer UID, not end-user identity. Same-account software can impersonate the proxy. Never use this as authentication. Missing subjects share the address budget. Without proxy mode, forwarded attribution is refused. No attribution, original host or subject is sent upstream.
5. API capacity is eight tokens with four per second replenishment. Expensive orders cost four tokens, ordinary orders one. The two route maps retain at most 128 keys each. Key pressure blocks safe activation during preview. Rate rejection returns 429 and one second Retry-After. The four-worker pool, four-entry pending queue, request deadlines and origin breaker remain active. No separate per-route concurrency guarantee. A budget-exceeded label reports a cumulative signal only. Bot confidence stays unknown. No fingerprinting or automated bans.

### Operator commands

Inside the guest, run /usr/bin/python3 -I -S /operator.py for observation. The operator starts a child gateway over inherited pipes and exits with it. No UI process starts by default. Line commands and one JSON response per command work without color or pointing devices. No HTTP dashboard or browser sessions are involved. The CLI provides a local operating mode, not independently authenticated multi-user roles. Owner UID, trusted workspace, binaries and supervisor pipes are the security boundary. Restrict access to the account.

| Command | Result |
| --- | --- |
| status | Loaded hash, version, mode, counters, pressure, outstanding work, breaker and origin identity |
| timeline | One gateway snapshot under the policy lock, up to 64 redacted events with eviction count, and an actual local core status query with file integrity and collector coverage |
| export | Same snapshot plus a single 0600 receipt.json, at most 32 KiB. Never overwrites. No automatic export. |
| preview api | Control-lab mode only. Observe affected requests for up to 15 seconds. |
| approve HASH SECONDS | Control-lab mode, lab_enforcement=true, healthy pinned origin, idle gateway, complete affected preview and matching on-disk settings required. Duration 1–30 seconds. |
| revoke | Return to shadow. Already decided requests cannot be recalled. |
| quit | Drain the supervisor and drop volatile approval. Restart begins in shadow. |

Control requires a separate explicit /operator.py control-lab invocation. Direct legacy lease api cannot bypass digest approval. The hash identifies contract bytes, while access and proxy settings are compared separately on approval. Editing files never hot-reloads a running policy. Revoke first, quit and restart after independently checking restored files. Active leases do not continuously recheck disk. An unavailable core remains visible. The timeline does not trigger enforcement. Gateway boot milliseconds and wall-clock snapshot seconds are distinct. No assertion of synchronized cross-layer incidents.

M6.1 adds settings_current to status. This reports a point-in-time comparison of loaded settings and contract digest with private files. All new grants recheck settings. The gateway does not hot-reload or automatically revoke an active lease on drift. Revoke remains available during configuration loss. Control shutdown discards a pending preview and revokes before draining the pool. Already decided requests may complete. Gateway status and audit now share one boot-time cutoff. The core query still runs separately.

The operator accepts at most 128 lines per invocation. Its lock prevents parallel supervisors in the workspace. Stop the supervisor before recovery. Preserve pending exports and receipts privately. Inspect interrupted artifacts and start clean instead of deleting unexplained files. Export requires O_TMPFILE and procfs. A successful export fsyncs the anonymous file, links its pinned inode without replacement, then fsyncs the directory. A directory sync failure can leave a visible but unconfirmed receipt. Inspect before retrying. There is no tamper-proof journal or automatic receipt for each decision. An owner can modify local records. Use [disposable recovery tests](../tests/recovery.sh) for partial-contract refusal and offline restoration. Keep installation, systemd and real upgrade tests gated.
