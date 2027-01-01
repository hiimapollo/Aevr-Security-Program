# M4 · Independent Security Gateway qualification

[Base 01a5bab](https://github.com/hiimapollo/Aevr-Security-Program/commit/01a5bab15a9124ee7cc122ba511ad02a4118b3bd) · [Tested source e4bbd93bd8af130f8ac603b052cb7c01de7bc5f6](https://github.com/hiimapollo/Aevr-Security-Program/commit/e4bbd93bd8af130f8ac603b052cb7c01de7bc5f6) · [Lab guide](GATEWAY.md) · [Future edge plan](EDGE-PLAN.md)

**303 distinct automated cases passed. Zero failed or skipped in this matrix. The separate p95 overhead gate failed.** The prototype remains limited to disposable offline fixtures. No production activation, privileged adapter or release.

| Suite | Defensive and resilience | Functional | Scanner controls |
| --- | ---: | ---: | ---: |
| [Retained M3 suite](M3-EVIDENCE.md) | 204 | 22 | 3 |
| [HTTP](../src/bin/gateway/http.rs) and [policy](../src/bin/gateway/policy.rs) Rust checks | 6 | 0 | 0 |
| [Gateway CLI and HTTP lab](../tests/gateway.py) G01–G68 | 59 | 9 | 0 |
| Total | 269 | 31 | 3 |

G02, G11, G29, G31, G45, G47, G54, G56 and G68 are classified as functional. The 100 lease cycles count once. Overlapping smokes, timing probes, build checks and repeated runs do not increase the count.

## Environment and verification

Linux 7.3.4+deb13-amd64 on AMD Ryzen 5 3600, Rust 1.101.0, debug binaries. Format, locked offline build, Clippy all targets with warnings denied and Rust tests passed. Follow [developer checks](DEVELOPMENT.md) and the [M2.1 guest and scanner instructions](M2-1-EVIDENCE.md). The retained run included local CLI tests, private Unix-socket NGINX, real UID boundaries in UML, curated journal exports, Debian 13 and Ubuntu 24.04.5 **core** userland smokes, T01–T47 device fixtures and V01–V17 scanner controls. Only one harmless EICAR positive and two clean scanner verdicts. No actual malware or new file coverage.

The M4 harness uses a private network namespace, disposable tmpfs and a synthetic Unix origin. Requests are paced at least 23 ms apart, under 44 starts/s, with nine simultaneous held connections in the congestion scenario. Each scenario enforces a 60-second ceiling. The harness starts the actual gateway check and run-lab commands. G62 used 100 alternating IPv4/IPv6 attributions, each with a scoped lease, fresh management request, revoke and verification within two seconds. G46 separately checked automatic expiry after a one-second lease. No real network, public IP listener, external request or firewall edit was involved.

## Review and fixes

- Reviewed config parsing, trusted peer selection, request and response framing, token arithmetic, timers, socket lifecycle, worker limits, admission, policy state, output and harness behavior. The program uses the maintained [httparse 1.10.1 parser](https://docs.rs/httparse/1.10.1/httparse/), pinned to registry SHA-256 6dbf3de79e51f3d586ab4cb9d5c3e2c14aa28ed23d180cf89b4df0454a69cc87. The only additional locked crate is httparse. A manual comparison of 57 external locked entries with the [RustSec advisory database](https://github.com/RustSec/advisory-db) produced 16 non-withdrawn name matches in patched ranges. Snapshot archive SHA-256 22aff8997d67c6e360b4850af6c9908b840d29b0af5d7c6623d589a88fa6db84. This is a limited dependency check, not independent audit.
- A numeric inode alone can be reused. Open O_PATH handles now retain the original identities. Changed origin paths fail validation before forwarding. Replacement frontend entries survive shutdown. A malicious same-UID process remains a trusted-boundary failure.
- Early previews could count over-budget traffic during failed delivery or missing attribution. Mark incomplete evidence explicitly and refuse activation until a fresh qualifying preview. Active processing also prevents a transition. Unknown operations cannot enlarge a grant. Old outcomes cannot close a newer circuit generation. Health separates last success from current origin identity.
- The framing tests cover incomplete messages, extra content, strict fields and single-byte mutations of a benign request. Shadow rate decisions still incur validation and overload protection. No blanket challenge, redirect, generic proxy, command forwarding or payload logging.
- Review was performed by the implementer. Independent verification remains open. The earlier firewall concept requires separate privilege review and disposable VM recovery gates. It was deliberately deferred. Broader HTTP interoperability, production TLS, DNS, CDN routing, address provenance across real proxies, shared NAT fairness in the field, long soak and public service availability were not tested.

## Selected test output

```text
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
test http::tests::response_framing_never_passes_extra_content ... ok
test http::tests::no_partial_post_is_forwardable ... ok
test policy::tests::old_success_cannot_clear_open_circuit ... ok
test policy::tests::preview_deadline_is_exclusive ... ok
test policy::tests::fractional_credit_never_rounds_up ... ok
test http::tests::arbitrary_octets_cannot_change_destination ... ok
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
{'S': 66, 'F': 9}
H10 dotted key depth rejected before decoding
D39 Duplicate key and malformed proxy duration rejected
P05 teardown and return to dry run
K06 authentication and listener reserves
J04 scanner configuration bounds
B03 publication collision cannot redirect write
JOURNAL=ok
REDACTED=ok
REPLAY=ok
QUALIFIED
T47 extending grant past original lifetime rejected
V12 clean text after failures
V14 clean JSON control
V04 standard harmless scanner test, original intact
RETAINED
G01 disabled without origin or socket
G02 check validates without binding
G03 origin substitution
G04 unknown configuration
G05 proxy UID mismatch
G06 direct IP exemption refused
G07 noncanonical exemption
G08 oversized configuration
G09 public config permissions
G10 config symlink refusal
G11 local direct peer
G12 forwarded identity refused in direct mode
G13 missing attribution
G14 chained attribution
G15 unspecified address
G16 strict authority
G17 duplicate authority
G18 unsupported route
G19 query outside profile
G20 management route method
G21 alternate framing refused
G22 repeated length
G23 absent body length
G24 incomplete body
G25 noncanonical line endings
G26 trailing second message
G27 header bound
G28 body bound
G29 body boundary and reconstructed origin request
G30 supplied request ID denied
G31 shadow reports potential denials without blocking
G32 explicit lab opt-in required
G33 missing preview
G34 no affected requests
G35 shared NAT burst at threshold
G36 mapped IPv4 shares canonical budget
G37 preview bound to route
G38 excessive lease duration
G39 scoped rejection and retry guidance
G40 separate client unaffected
G41 independent route
G42 IPv4 and IPv6 exemptions
G43 management path excluded
G44 lease cannot be extended
G45 rollback to shadow
G46 automatic expiry
G47 restart drops prior grants
G48 API refill after burst
G49 slow client deadline with independent progress
G50 four active workers and bounded queue
G51 upstream timeout
G52 incomplete origin response refused
G53 circuit stops forwarding
G54 successful recovery probe
G55 redacted audit
G56 fresh request identifier joins local evidence
G57 oversized control rejected and parser resynchronized
G58 saturated lease fails closed for unknown clients
G59 exemptions and second route survive pressure
G60 audit retention reports gaps
G61 shadow pressure is visible without policy denial
G62 one hundred alternating address-family rollback cycles
G63 origin replacement refused before connection
G64 replacement survives cleanup
G65 upstream failure invalidates approval evidence
G66 incomplete attribution prevents lease
G67 in-flight request prevents policy activation
G68 health distinguishes historical success from lost origin
```

## Matched measurements and promotion decision

The [gateway harness](../tests/gateway.py) alternated direct and shadow reads against the same synthetic two-byte origin. Both paths used fresh local connections and the same client bytes. Ten warmups per path preceded 100 measured observations each. The direct fixture returns its fixed response without parsing. The gateway path adds an extra Unix connection, validation, header reconstruction, policy and audit. Times include client connect through response EOF and exclude pacing. Median averages the two middle observations. P95 uses nearest rank.

| Run | Path | p50 µs | p95 µs | Maximum µs |
| --- | --- | ---: | ---: | ---: |
| Overlap with retained suites | Direct | 140.492 | 174.301 | 294.318 |
| Overlap with retained suites | Shadow | 308.716 | 429.265 | 1910.607 |
| Standalone repeat | Direct | 146.253 | 180.282 | 287.707 |
| Standalone repeat | Shadow | 322.693 | 446.408 | 792.295 |

**The [≤5% p95 overhead goal](NEXT-MILESTONES.md) failed in both runs.** Standalone p95 increased by 266.126 µs, about 148%. A tiny unparsed origin emphasizes the cost of the extra hop. These results cannot predict performance against a production reverse proxy. Keep the gate open. Profile connection setup, per-request allocation and IPC separately. Preserve validation and repeat the original comparison alongside representative workloads before any promotion.

| Gateway process only | Overlapping run | Standalone repeat |
| --- | ---: | ---: |
| Idle median / peak PSS, KiB | 1720 / 1720 | 1725 / 1725 |
| Idle CPU, % of one logical CPU | 0.000 | 0.000 |
| Lease-cycle peak sampled PSS, KiB | 2229 | 2230 |
| Matched probe peak sampled PSS, KiB | 2449 | 2449 |
| Matched probe CPU, % of one logical CPU | 0.594 | 0.396 |

Gateway debug binary size was 15,986,968 bytes. PSS came from smaps_rollup at 100 ms intervals for ten seconds idle and between requests or lease cycles during the probes. Peaks may be missed. CPU uses process user and system ticks over wall time. Zero idle ticks is a measurement floor. The matched interval includes pacing and direct requests during which the gateway is idle. These values exclude supervisor, origin, core, pairing and scanner processes. The retained scanner reached 988,843 KiB sampled PSS separately. No throughput or production sizing guarantee.
