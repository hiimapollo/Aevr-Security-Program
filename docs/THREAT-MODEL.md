# Threat model v0.1

Protect management access, service availability, host policy, evidence confidentiality, release authenticity and truthful coverage. Assume hostile event contents, local users, network clients and external destinations. Assume one collector, UI account or dependency may fail independently. Trust the administrator, OS enforcement, kernel, hypervisor and verified installation chain for their stated roles. Compromised root, kernel or hypervisor can forge observations, disable controls and erase local audit. Recovery then requires independent evidence and a trusted rebuild.

Read the [data flow](DESIGN.md) with this register. Each row names the regression evidence required before enabling that boundary.

| Boundary and abuse | Required control | Negative test and residual risk |
|---|---|---|
| Producer → collector, forged or malformed events | Allowlist typed fields, escape terminal controls, constrain size and rate, bind provenance to actual source | Invalid UTF-8, secret canaries, duplicate offsets and extreme nesting never escape. A valid lie still fits a valid schema |
| Local user → files, path substitution or policy tampering | Root-owned non-writable ancestors and code, no runtime plugins, descriptor-relative opens, validate owner/type after open | Swap symlinks during rotation and reload. Refuse unsafe files. A trusted writer can still omit events |
| Client → socket, impersonation or replay | Peer credentials, endpoint-specific authorization, bounded framing, one-time challenges and generation checks | Wrong UID, reused requests, partial frames and stale boot IDs produce zero mutations. A stolen UID retains its granted rights |
| Collector or core → helper, escalation or lockout | Independent policy ceiling, protected peers, scoped leases, rate caps, separate revoke and audited dry run | Simulate compromised core requesting protected targets and expiry extensions. A compromised core could still disrupt allowed peers within limits |
| Proxy → identity, forged headers or shared IP | Verify full trust path and distinguish client from transport peer. Uncertain cases remain observational | Mixed families, direct spoofed headers, shared egress and stale edge inventory yield no host actions. Trusted proxy compromise can misattribute |
| Input → resources, high cardinality or stalled consumers | Bounded queues, work quotas, cgroups, limited storage and visible loss | Saturate one source while querying health. Evidence may be incomplete and decisions must reflect that |
| Browser → UI, stolen session, CSRF or stored injection | Local authentication, short sessions, per-object authorization, output encoding and origin checks | Cross-origin writes, expired roles, hostile evidence and ID substitution denied or inert. Stolen active sessions retain limited rights |
| Notifier → destination, SSRF or secret leakage | Fixed approved HTTPS destinations, verified TLS, no redirects, egress filtering and payload minimization | Reject local, private, link-local, metadata and mixed DNS answers including mapped addresses. Recipient can retain delivered data |
| Builder → host, malicious package or downgrade | Locked reviewed dependencies, isolated builds, signed manifest, independent verification and rollback floor | Modified artifact, unknown key and expired metadata rejected. Compromised signing authority needs out-of-band revocation |

## Mandatory controls

Use umask 0077 for private writes, state directories 0700 and files 0600. Grant explicit group access only to selected sockets and read-only config. Write to exclusive temporary files in the same trusted directory, validate, sync, atomically rename and sync the directory. Never evaluate shell text or dynamically load writable code. No production secrets in arguments, URLs, diagnostics, fixtures or repository. Use OS credential delivery or protected files, distinct scopes and identities, explicit revocation and tested rotation. Disable secret-bearing core dumps.

For M6, serve only on loopback HTTPS with a validated local origin and administrator-provisioned trust. Disable UI if trust setup fails. Use mature authentication and session libraries, unique locally provisioned credentials, no shared defaults, bounded login attempts and server-side roles checked on every request. Keep browser sessions read-only initially. Attribute dashboard requests to the gateway and authenticated subject separately. Require independent admin CLI authorization for changes. Restrict Host and Origin, CSRF tokens for state changes including logout, Secure HttpOnly SameSite cookies, session rotation on login, 15-minute idle and 8-hour absolute expiry, immediate revocation, restrictive CSP without inline script, frame denial and no credentials in browser storage.

Notifier is disabled by default. Validate all resolved addresses on each delivery, connect only to a checked address while verifying the original hostname, apply egress restrictions independently. Use one scoped secret per endpoint in protected headers, a 3-second deadline, at most three attempts with jitter and a 100-item bounded outbox. Show delivery loss. Never forward raw evidence. Future remote control requires a separate threat review, explicit enrollment, unique rotatable device identities, mutually authenticated TLS, revocation, replay protection, per-action grants and cross-tenant denial tests.

## Failure decisions

| Fault | Traffic and control behavior | Recovery evidence |
|---|---|---|
| Missing source, parser crash, overload, clock jump | Preserve traffic. Suspend affected new actions because windows are unreliable | Mark blind interval, rebuild a complete window using monotonic time, report wall-clock uncertainty |
| Disk full, corruption or audit failure | Refuse new changes requiring durable intent. Permit emergency revoke even if recording fails | Surface audit gap, verify recovered store and reconcile before resuming |
| Helper unavailable, partial shutdown or ownership conflict | No new restrictions. Existing leases expire independently. Never report cached state as verified | Inspect kernel state on return, show unknown until verified, require operator review on conflicts |
| Invalid policy, UI auth failure or upgrade mismatch | Deny privileged operations. Keep independent services and existing proxy config running | Restore validated compatible snapshot, recheck generation and access before enabling |
| Proxy or notification adapter down | No new config pushes. Previously installed native limits may continue. Delivery failures cannot stall ingestion | Expose stale adapter and last success. Verify actual config or roll back explicitly |

Local audit is sensitive and mutable by its writer. Record actor, time, reason, target, revision, result and correlation ID without secret values. Separate helper records from core records. Show retention gaps and purge events. Do not promise tamper-proof history.

## Review basis

Use [NIST SSDF 1.1, final SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final) as a process baseline. Assign ownership and tools in M0 (PO), protect builds and releases (PS), review design, code and verification evidence each milestone (PW), then triage reports, remediate and record root causes (RV). Map applicable [OWASP ASVS 5.0.0](https://asvs.owasp.org/) Level 2 requirements to versioned IDs, tests, results and justified exclusions before M6 acceptance, especially validation, browser controls, APIs, authentication, session management, authorization, TLS and logging. These are review targets. No compliance claim. Reopen this register on any new privilege, source, transport, retention or distribution change.

## M2.1 residual risks

A writer can fabricate journal metadata or omit records. Cursor filtering is bounded and volatile. A noisy client can exhaust its rule family. Separate route capacity protects aggregate evaluation but cannot recover events lost before parsing. Baselines require anonymous temporary files and atomic no-replace publication. Unsupported filesystems fail creation. Leave old staging names untouched for offline review.

Treat the [scanner kit](SCANNER.md), runtime libraries and supervisor as trust dependencies. Verify immutable staging and definition age. Namespace isolation reduces worker access but shares the host kernel and launching UID. Reserve memory independently and require a dedicated account and aggregate resource controls before service deployment. A clean snapshot cannot rule out later replacement or missed content. Never act automatically on a match.

## M3 design review and residual risks

An untrusted stream can delay, replay, drop or substitute traffic. The [lab protocol](PAIRING.md) requires fresh mutual TLS, independently verified pins, distinct roles and an operation grant before disclosing a projection. Connection loss, policy drift and failed audit commits withhold new output. Identity is a certificate fingerprint, never a network attribute. Each endpoint operator must confirm. The harness simulates both under one UID and cannot prove the human comparison. A stolen credential can be used until source-side revocation or expiry. Restoring old private state can undo a local revoke. No trust in the presence of a compromised owner, broker executable, system runtime, clock or kernel. Activation beyond this lab remains blocked.

## M4 gateway review

Treat both HTTP directions as untrusted bytes. Enforce the narrow [wire profile](GATEWAY.md), bound each phase, validate the destination independently of input and return only reconstructed fields. Unknown syntax is refused even in shadow. Keep the supervisor on private pipes outside HTTP and outside M3. Missing approval, stale preview, incomplete evidence or an invalid transition never creates or extends a lease. No transition silently changes the configured origin.

The guest UID, runtime directory, origin implementation, proxy writer and local supervisor are trusted. A process holding that UID could supply false client attribution or tamper with endpoints. The lab checks socket identities and peer credentials but does not establish a production privilege boundary. Rate exclusions do not reserve queue or upstream capacity. Queue pressure and a failed origin can still deny service. A stalled supervisor can impede admission. Restart clears the policy and all in-memory evidence. Require independent protocol, privilege, availability and persistence review before considering wider exposure.

## M4.1 admission ordering

An admitted request must never be absent from both queue and active accounting before completion. Previously the channel and policy lock allowed a lease check between enqueue and worker start. The shared admission lock now covers queue insertion, the handoff to active, completion accounting and transition checks. A busy caller can delay new previews or leases. This availability cost is intentional. Local revoke stays available under load. Kernel backlog entries have no assigned policy until accepted. A stalled local supervisor, compromised runtime UID or storage stall remains outside this guarantee. See [qualification evidence](M4-1-EVIDENCE.md).

## M6 private operator and API boundaries

The authenticated Unix peer is a local fixture UID. A supplied numeric subject is usable only after an explicitly trusted proxy has replaced untrusted input. Same-UID compromise can forge attribution or operate the gateway. Never translate the label or a rate observation into authentication. Contract approval is local and time-limited. It compares reviewed bytes and live settings when granting a lease. An authorized writer must revoke before changing the files. The supervisor uses private pipes, fixed binaries and an owner-only directory. A status-only invocation does not grant isolation from another process running as that owner. Protect exported snapshots like audit records. No external browser, automatic correlation response or remote administration is permitted. See the [tested boundaries](API-LAB.md).

## M7 local trust and recovery review

An observed configuration mismatch or unreadable configuration now pauses intake until an explicit restart. This check samples about once per second when the worker can run. A transient change between polls can escape detection. For immediate withdrawal, stop the process and confirm exit before editing permissions or replacing files. A paused or stale snapshot cannot establish current integrity. Historical records can outlive coverage and do not prove ongoing compromise. An offline acknowledgement checks the current retention window, row chronology and rule scope inside the write transaction. Trusted time and operator control of the directory are still necessary. Neither database rows nor local status replies are authenticated against a compromised owner.

The [M7 signing rehearsal](M7-EVIDENCE.md) trusts the build machine, the temporary public-key pin and a supplied minimum sequence. An attacker controlling those inputs can substitute a key or roll back the floor. A real installer needs independently provisioned trust, durable version policy, separate signing authority, key revocation and tested recovery. The disposable slot selector assumes a sole writer and an intact namespace. It cannot guarantee persistence across power loss.

## M8 edge boundaries

[Private origin and transport exercises](M8-EDGE.md) cover different scenarios. The isolated guest checks origin access against guest init's expected gateway credentials, including PID, and rejects mismatched socket metadata. Trust the kernel and isolated service identities. An inherited connection, compromised gateway, reused PID, additional listener or untrusted supervisor can defeat those assumptions. Never infer end-to-end origin lockdown from socket permissions alone. The TLS test maps local leaf pins to subjects and makes no external trust or deployment decision. Co-resident code running as the proxy owner is trusted.

Even an approved lease can deny legitimate users. Shared credit exhaustion crosses routes and shared addresses can combine clients without verified subject separation. Keep preview and revocation local. Disclose incomplete evidence, key pressure and missed deliveries. Reject policies that lack a safe management path. The gateway cannot enforce a volumetric limit upstream or prevent all expensive work before admission.

## M8.1 combined private path

The [combined fixture](M8-1-EVIDENCE.md) trusts a disposable guest supervisor to assign UIDs, pass one connected Unix socket pair per TLS session, set root-owned process records and supply public test anchors. It cannot establish trust across real devices. The supervisor and guest root are inside the trust boundary. Each endpoint must deny a wrong pin or unauthorized leaf before submitting an order. The adapter is trusted to bind a verified leaf to its subject. The gateway checks the adapter credentials and restricts the integrated profile to one operation and two subject values. An attacker controlling the legitimate adapter process could impersonate either subject.

The marked guest must refuse the private origin configuration when its trusted adapter declaration is missing. Separate process checks reduce same-account bypass but do not address PID reuse, process injection or inherited descriptors. The guest replaces the origin and updates the expected gateway PID across controlled restarts. Adapter revocation persists only for the lifetime of that adapter. There is no durable key policy, remote enrollment or production service boundary.

## M9 process replacement

[Private resilience evidence](M9-EVIDENCE.md) supersedes the adapter-exit limit for one supervised guest. Trust the guest kernel and supervisor to select live processes, maintain the epoch, provide the policy deadline and protect unlinked key descriptors. Process handles detect exit after pinning. They do not establish initial trust or prevent injection. Rollback of the entire supervisor or guest is outside this guarantee. The separate two-replica simulation keeps replay windows per replica and requires fresh pairing after process loss.

## M10 recovery and evidence boundaries

The stopped-workspace reader takes an exclusive advisory lock and checks private file identity before and after bounded reads. It requires a trusted local filesystem, stable parent directories, a trustworthy owner and cooperating writers. A same-owner process can ignore a lock, replace a file between checks, forge a plausible database or replace a local receipt. Compare against an independently retained reference. Even hashes can reveal equality or help guess low-entropy settings. Keep them private. No secrets belong in configuration.

The operator validates the reviewed gateway schema before projection. This prevents accidental free-form fields from crossing into receipts. It cannot stop a compromised producer encoding data in valid counters or identifiers. The guest adapter compares the complete v2 policy, including its checksum, to independently supplied authority before reading the operation, before connecting and before forwarding. A final check cannot retract an already submitted operation. Production rollover needs synchronized admission and durable epoch custody. Replica permissions and test signing windows live only in their respective lab processes. Loss of the supervisor, clock trust or signing authority requires fresh independent approval. See [recovery](M10-RECOVERY.md).

## M10.1 status and recovery integrity

A success code alone cannot establish that a child acknowledged the right operation or the origin completed its work. The operator checks grant responses against the submitted contract digest. The private TLS adapter accepts only the fixed guest's complete gateway reply. These checks do not authenticate a compromised producer. The device child output limit now applies during capture. Projection fails closed on stale or inconsistent evidence. Status and audit reports remain sensitive local data.

Startup checks the supported SQLite header before opening existing state for writing. Reject contradictory histories before pruning. A legitimate hot rollback journal may still require SQLite recovery. Never force a damaged database into service. The [review ledger](M10-1-REVIEW.md) describes the role boundaries and remaining assumptions.
