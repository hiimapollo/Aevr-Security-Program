# M3 · Device trust in an offline lab

One consenting source and one reader can exchange three narrowly defined read-only results. The Rust core has no pairing service. The [one-shot companion](../lab/device.py) runs only on explicit invocation. It takes a connected, unnamed Unix stream on standard input. There is no address parser, listener, discovery, network polling or installed service. The harness uses two private directories under one guest UID. It exercises real TLS while simulating the devices and the two local approvals. It cannot establish independence of two humans or machines.

## Reproduce from the project root

Use a disposable environment with the [build prerequisites](DEVELOPMENT.md), Python 3.13, OpenSSL 3.5 and Bubblewrap. Build the locked core, then run the [guest harness](../tests/device.sh).

```sh
cargo build --locked --offline
sh tests/device.sh
```

The guest mounts the reviewed binary at /aevr and the companion at /device.py. It clears the environment, drops capabilities, uses a private tmpfs and unshares networking. No device files or secrets are needed as test inputs. Do not run the inner test script on a host. See [evidence](M3-EVIDENCE.md) for results.

## Administrator workflow inside the disposable lab

Each endpoint owns a private 0700 workspace. Only its unprivileged owner may act as local operator. The example commands below illustrate the calls made by the [supervisor fixture](../tests/device.py). Each command starts with /usr/bin/python3 -I -S /device.py. Use the isolated interpreter with site loading disabled. Never expose this CLI as a command service.

1. Use `list` locally. A new directory reports off. Agree on one source, one reader and the smallest necessary scope. Digit 0 selects the public certificate fingerprint, 1 selects live health and 2 selects the number of unacknowledged alert groups. Use ascending digits without duplicates.
2. Run `invite source 01` at the source and `invite reader 01` at the reader for identity and health. Each endpoint generates a fresh private key locally. Only a public certificate, full SHA-256 fingerprint, role, operations and expiration are shown. Keep offer output private and out of logs. A pending offer cannot serve requests.
3. Compare both full fingerprints, roles and operations through an independently authenticated channel. Cancel on any mismatch. At **each** endpoint, invoke `confirm` with one newline-terminated JSON object on stdin. Supply local from the local fingerprint, public from the peer's base64 certificate and verify from the independently checked peer fingerprint. Do not derive verify from an untrusted offer. No bearer codes, secrets in arguments or transferable approval tokens. The test harness simulates this step with its own generated offers. Human verification remains a deployment requirement.
4. Each side can consume its local invitation once within 120 seconds. A remaining unmatched approval grants no working session. Check `list` for pins, role, operations, active flag, expiry and last successful contact. Active describes the local grant only. A certificate binds role and scope. Mutual proof of private-key possession occurs at each request.
5. For each request the trusted lab supervisor supplies opposite ends of a new socket pair to `answer` and one of `identity`, `health` or `alerts`. Only the source reads local status through the fixed /aevr status --json command. Identity can work without the core. Health and alerts require a current readable status snapshot. Check health before interpreting a zero count. A degraded source can still report the number of known groups. No evidence, path, account, arbitrary argument, raw log or scanner sample crosses this interface.
6. Review `audit` locally. Use `revoke` to cancel or disable trust offline, then revoke on the other endpoint independently. Revocation serializes with any admitted operation. It cannot recall delivered data. The reader cannot remotely invalidate a stolen key at the source. Revoke there first on suspected loss. For rotation, revoke both sides and repeat with fresh invitations. Never restore an earlier grant from backup.

## Transport and failure rules

- [OpenSSL](https://docs.openssl.org/3.5/man1/openssl-req/) generates a unique Ed25519 X.509 leaf per invitation. [Python ssl](https://docs.python.org/3.13/library/ssl.html) uses only [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html), mandatory peer certificates, a private trust store with one approved certificate and an exact DER comparison. No system roots, hostname or IP trust, early data or resumed sessions. Each context is new, tickets are off and reused sessions are rejected. TLS protects records against replay. An authorized reader may repeat a read in a fresh session within the rate limit.
- Each socket handles one frame each way. Two bytes of big-endian length precede exactly one operation byte. The response is a fixed-width ASCII field of 64, 8 or 3 bytes, padded on the right. Read exactly the declared expected size across TLS boundaries. Reject other lengths before reading the body. No subsequent frame is dispatched.
- One job per workspace. At most eight confirmation or exchange attempts in ten seconds. Local revoke bypasses throttling. I/O timeout 1.5 seconds, command alarm four seconds or six for revoke. Per-process limits include 128 MiB address space, two CPU seconds, 32 descriptors and zero core dumps. No aggregate cgroup guarantee. A blocked kernel call may delay shutdown.
- Grant lifetime is at most one hour from the earlier certificate creation. Local boot changes, invalid age or divergence over two seconds between elapsed boot time and wall time disable use. A trusted clock is required. Expiry leaves protected files until revocation. Offline access never substitutes cached health.
- Private .device/state is mode 0600 and bounded to 64 KiB. It includes an **unencrypted private key** while pending or paired. Do not export it. Atomic replacement under a separate directory lock commits intent before requests and authorization before transmission. Audit retains 64 rows with eviction count, local UID, timestamp, role, grant, outcome and peer pin when known. Throttled runs coalesce. An unmatched attempt can indicate interruption. Lock conflicts, unreadable state or failed writes can leave audit gaps. Authorized means dispatch approved, not receipt confirmed.
- If pending staging survives a crash, ordinary access stops. Revoke uses separate staging and reports recovery_required. Leave unknown entries untouched. If revoking staging exists, state is corrupt, disk is full or revoke cannot complete, stop the supervisor, revoke at the opposite endpoint and retire the whole private workspace. Preserve it only as sensitive evidence. Rebuild in a fresh disposable workspace. Never reuse keys, delete a blocker to restore access or infer secure erasure.

## Activation gate

The administrator, supervisor, system binaries, interpreter, workspace owner, kernel and clock are trusted. A compromised UID can alter state and audit, read keys or bypass the intended ceremony. Independent review, separate device custody, authenticated manual comparison, recovery after disk failure and snapshot rollback protection remain open. Wi-Fi membership, MAC, IP and names convey no trust. No production activation, LAN scan, shell, remote configuration or automatic deployment.
