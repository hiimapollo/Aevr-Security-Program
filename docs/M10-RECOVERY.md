# Inspect a stopped developer workspace

Use only the [disposable environment](DEVELOPMENT.md). Run as the dedicated owner in a trusted private directory with mode 0700 and private files with mode 0600. Use a previously verified executable outside the data directory. Leave the original evidence intact.

1. Run `aevr capabilities` to check the compiled scope and ceilings. This static manifest does not check service readiness or installed scanner assets.
2. Stop the fixture and all other writers. Preserve the complete workspace privately, including incomplete transaction files. Work on a separate copy. Keep the original binary, lockfile, configuration and database generation together.
3. Run `aevr check` then `aevr inspect`. Inspect reports configured scope, counters, open findings, expired or future records and separate configuration and database hashes. Its receipt covers exactly those two files. Store an approved reference independently at backup time. Never derive the expected value from the suspect copy.
4. Run `aevr inspect RECEIPT` with the previously approved 64 lowercase hexadecimal digits. Compare both component digests if it differs. Any byte change, including a config comment or ordinary SQLite maintenance, can cause drift. A match says nothing about earlier omitted events, current scanner coverage, the watched file, policy anchors or input contents.
5. Rehearse restoration of the approved pair in a fresh disposable directory. Check the expected receipt again before starting a private fixture. Reconcile source identities and gaps. Review alerts separately. No repair, implicit migration, source backfill or service activation occurs during inspection.

| Exit | Operator action |
| --- | --- |
| 0 | Review the reported scope. A null matches field means no comparison was requested. |
| 2 | Check drift, rejected events, gaps, open incidents, retention and clock history. Preserve the evidence. |
| 3 | Stop on busy state, missing files, unsafe metadata, sidecars, unsupported format or corruption. Do not remove a journal to force a pass. Rehearse recovery on a copy with the matching trusted version. |
| 4 | Check command syntax, workspace credentials and reference format. Check configuration separately. |

The schema-1 receipt is SHA-256 over ASCII `aevr-offline-v1`, the lowercase SHA-256 of the exact configuration and that of the exact database, each followed by one LF. This is an unsigned comparison aid. Expiry uses the current configured retention against event receipt, alert last observation and audit times. The reader hashes the bounded files twice and checks SQLite structure and selected semantic invariants. Slow or failing storage can still block filesystem calls. It does not establish a consistent snapshot against hostile writers.

## Separate authority recovery

- Recreate a guest only using the outer test wrappers. A v1 adapter policy is incompatible with v2. Use a fresh supervisor grant and a matching canonical snapshot. Preserve an interrupted staging file for review. The guest restore test refuses an earlier epoch even with a valid checksum.
- Rotate ephemeral signing pins through independent approval. Revalidate pinned artifacts before use. The signing laboratory uses synthetic times and a process-local generation floor. It cannot recover a compromised release authority.
- The operator receipt schema supports the standard API lab. Profile and edge extensions require separate review and fail closed here. Use the dedicated private edge wrapper for those measurements.
