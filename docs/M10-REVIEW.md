# M10 internal review ledger

[Qualification decision and revision references](M10-EVIDENCE.md) · [Recovery procedure](M10-RECOVERY.md)

This is a developer review of repository boundaries and changes. It is neither independent assurance nor an exhaustive line-by-line audit of dependencies, every historical script or every platform. Priority describes impact if deployed outside the lab. The results do not establish immunity.

| Priority | Boundary reviewed | Finding, action and residual risk |
| --- | --- | --- |
| High | Adapter, supervisor, gateway and private origin | M9 read the deny state before waiting for a TLS operation. A grant could become stale during that wait. X67 replaces the policy while admission is paused and checks denial and origin receipts. The adapter now rechecks before connecting and again after socket peer verification, before sending bytes. A change after this point cannot withdraw work. The guest root and supervisor remain trusted. |
| High | Replica admission | A nonfinite deadline could bypass expiry. Sequence and credit updates were separate from the replay decision. Validate setup and serialize the decision after the bounded read. X54–60. No replay floor across process loss. |
| High | Operator privacy | Status and audit objects previously flowed through almost unchanged. Restrict the standard API schema, counters and public vocabularies, reject mismatched receipts and project action results. X31–40. A malicious same-owner process could still encode information in plausible values. |
| High residual | Device, scanner, credentials | Reviewed fixed operations, boot and scope checks, status summary, subprocess boundaries, authenticated scanner IPC, cancellation, file stamps and cgroup failures. T, V and MB remain lab checks. Private keys exist in memory. Device summaries trust a fixed CLI whose output is captured before a size check. Never substitute an untrusted executable. No general malware or binary coverage. |
| Medium | Core configuration, IPC, intake, SSH and correlation | Reject a broadcast proxy and impossible source, restart, freshness and backlog combinations. X02, X25–34. Fixed flat records, redacted IDs and bounded correlation still lose coverage under pressure. A permitted producer can fabricate valid events. |
| Medium | SQLite, integrity, host history | Previously an action name could conceal an impossible value. Check domains and flags before output. Guard read-only openings against WAL side effects. Inspect logical consistency in addition to schema. X03–24, X41–43. Single-file hash comparison and host baselines still require trust in owner and storage. Inspection does not authorize edits or validate every historical inference. |
| Medium | Package mapping | A Debian origin label alone could admit a revision from another suite. Treat explicit backports and Ubuntu revision markers conservatively. X44–46. Three pinned advisories, no comprehensive classification. |
| Medium | Rust, HTTP, policy, profiles and origin | Reviewed bounded receive/response, exact origin, kernel peers, lease serialization, audit delivery, timeouts, pressure and health. Request identity remains 128 random bits and 32 hex characters. G56 and the Rust ring and response tests preserve representation and overflow behavior. Mutex poisoning can stop service. Availability and the performance gate remain open. |
| High residual | Build, native dependencies and signing | Library, core, gateway and example forbid unsafe Rust. No direct project FFI added. SQLite, OS wrappers, TLS, scanner and toolchain code stay trusted dependencies. The source comparison uses a read-only cache and a fixed lockfile. No live advisory refresh, toolchain attestation or independent key custodian. Signing tests use disposable keys and synthetic windows only. |
| High residual | Lifecycle and scripts | Reviewed disposable wrappers, role separation, fixed fixtures, bounded workload and cleanup. Use outer wrappers only. Staging and rollback in extracted userlands leave real package permissions, service installation, migrations and upgrade interruption on supported OS images unqualified. No host changes are part of the workflow. |

## Change accounting

Each numbered entry is one reviewable behavior or tool change. A denotes a new capability, including lab-only capabilities. H denotes a tightened boundary. C denotes other engineering work. Categories do not overlap. Test labels are evidence, never extra product changes.

| Changes | Evidence |
| --- | --- |
| 01 A offline capability manifest · 02 A stopped workspace inspection · 03 H exclusive inspection lock | X01, X03–04 |
| 04 A independent config fingerprint · 05 A database fingerprint · 06 A versioned joint receipt · 07 A trusted-reference comparison | X05–08, X24 |
| 08 H bounded double read and identity checks · 09 H refuse all pending inspection sidecars · 10 H reject foreign journal header before reporting | X22–24, X41 |
| 11 A state summary with configured scope · 12 A unresolved finding count offline · 13 A expired evidence review · 14 A clock-ahead review · 15 A historical ingestion loss and rejection review | X05, X17–21 |
| 16 H checkpoint identity and offset domain · 17 H reconcile event count to accepted count · 18 H enforce table capacities during inspection · 19 H alert time, scope and evidence consistency | X09–12, X15–16, X43 |
| 20 H validate audit values by action · 21 H reject impossible coverage flags · 22 H deny broadcast proxy | X02, X14, X42 |
| 23 H require authorized journal handoff · 24 H tie attribution to normalized inputs · 25 H latch clock loss in reported state · 26 H require viable poll and storage · 27 H bound pending bytes to readable source | X25–30 |
| 28 H operator freshness and open count · 29 H reconcile health with source loss · 30 H allowlisted gateway projection · 31 H lease and queue consistency · 32 H reconcile eviction counts · 33 H typed public audit vocabulary | X31–40, A33–35 |
| 34 A explicit unsupported backport result · 35 H conflicting vendor revision refusal | X44–46 |
| 36 A checksummed v2 snapshot · 37 H canonical reconstruction from supervisor trust · 38 H descriptor pinning and metadata stability · 39 A explicit restore rehearsal · 40 H admission-time revalidation | X47–53, X67, M901–06 |
| 41 H fixed peer pin and wire epoch domain · 42 H finite pairing lifetime ceiling · 43 H bind read deadline to grant · 44 H atomic sequence and credit decision | N01–08, X54–60 |
| 45 A signing validity windows · 46 A overlapping key rotation · 47 A retirement rehearsal · 48 H private signing input metadata | P02–08, X61–66 |
| 49 C inline gateway identity and deferred formatting · 50 A paired archive verifier · 51 A exact threshold decision with original fixture hash · 52 A extracted source comparison · 53 A extra source file detection | G56, allocation profiles, X68–77 |
| 54 A main-thread ID diagnostic · 55 A repeated worker teardown control | Separate Memcheck results |
| 56 A non-executable signed slot staging · 57 A revalidate staged bytes and authority before reuse | X78–81 |

These are changes to an internal qualification candidate. Source checks, rehearsal and diagnostic additions are developer tools. No new production service or privileged interface was added.
