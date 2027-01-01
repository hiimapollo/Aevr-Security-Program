# Offline ClamAV qualification profile

This developer adapter checks **one opted-in regular file named scan.bin**, at most 1 MiB. Only printable ASCII and tab, CR and LF are accepted. It gives no assurance about binary files, archive members, scripts that generate content, memory or the rest of the host. It never removes, quarantines or submits a file. The resident core never launches ClamAV.

## Try it in a disposable guest

Use a new private workspace and the permissions in [development](DEVELOPMENT.md). Stage the exact read-only kit below before enabling scanning. Keep the runtime account unprivileged. Put the selected harmless test file at scan.bin with mode 0600, no symlink and no hard links. Use a trusted, stable local filesystem. These optional settings belong in aevr.toml.

```toml
version=1
scanner=true
scan_timeout=75
definition_hours=72
```

Run `aevr check`, then `aevr scan`. Read the latest outcome with `aevr scan-status` or the antivirus object in `aevr status --json` while the service is running. A separate scan requires a deliberate command. Stop with SIGINT or SIGTERM. The process deadline can be set to 1–90 seconds, definition age to 1–168 hours.

| Result | Action |
| --- | --- |
| disabled | Scanning was not requested. No file was read. |
| not_scanned / unavailable | No current result or the pinned kit is unavailable. Check mounts and dependencies. |
| definitions_missing / definitions_invalid / definitions_stale | Check the signed CVD pair, daily build timestamp, clock and offline update process. |
| running | One scan holds the workspace result lock. Wait for completion. |
| scan_failed / cancelled / timed_out | No verdict. Check the file, free space, sandbox and resource limits. |
| unsupported_input | Choose an authorized plain-text fixture. Do not rename an archive to bypass scope. |
| file_changed / expired | The previous result no longer describes the selected snapshot. Rescan after review. |
| clean | No match was reported for this snapshot and definition set. This cannot establish safety. |
| detected | Review the high-severity clamav.match.v1 incident. Avoid opening the file and request independent analysis. |

Scan commands return 0 for clean or disabled, 1 for detected and 2 for other reported states. Setup, lock or configuration errors return 3 or 4. Check the state even after exit 0. The legacy top-level scanner field reads unavailable for a disabled integration. Use antivirus.state to distinguish disabled. The current scan incident is separate from the event alert database. Preserve the redacted result privately before another scan if a history is needed.

## M5 review boundary

The original one-shot scan below remains separate from the [UML broker](M5-EVIDENCE.md). The latter has a dedicated guest account. Both pin the exact approved CVD pair in src/scanner.rs before signature checks. A newer pair requires deliberate code review and new evidence. Use a fresh workspace for M5. Keep older state separate. Run `aevr verify-kit` for a no-sample preflight and `aevr scan-history` for up to 16 historical local outcomes. The stable scan.lock file serializes local preflight and scans. scan.pending blocks reuse after interruption. Stop all writers, preserve the workspace and re-establish state from trusted inputs in a new private directory. Never remove an unexplained staging file automatically.

## Approved kit and trust boundary

The qualification kit is Debian amd64 ClamAV 1.4.7+dfsg-3 from the signed forky package index. This is a self-contained test selection, not approval to mix distribution repositories on a server. Keep packages outside the host installation. Verify the Debian InRelease signature and Packages digest, then verify each package hash in [the evidence](M2-1-EVIDENCE.md). Extract in an isolated workspace with dpkg-deb -x. No maintainer scripts are needed. Copy these regular files into a new private kit directory, dereferencing the verified package's SONAME symlinks at staging time.

| Kit entry | Origin |
| --- | --- |
| clamscan, sigtool | clamav, usr/bin |
| libclamav.so.12 | libclamav12 |
| libmspack.so.0 | libmspack0t64 |
| libpcre2-8.so.0 | libpcre2-8-0 |
| libxml2.so.16 | libxml2-16 |
| main.cvd, daily.cvd | Official signed definition files |

Libraries come from usr/lib/x86_64-linux-gnu. Mount individual kit files read-only at /opt/aevr-av inside the disposable guest. The [harness](../tests/av.sh) does this automatically from AEVR_KIT. Runtime prerequisites include trusted Bubblewrap, prlimit, system libraries, nested user namespaces and sufficient memory. These system components are outside the binary pins. A writable mount, non-regular asset, symlink or mismatched executable/library digest fails qualification. The supervisor and backing filesystem must also prevent changes through other writable aliases.

Use a **separate, explicitly network-enabled staging environment** and the official [FreshClam workflow](https://docs.clamav.net/manual/Usage/SignatureManagement.html) to obtain [signed CVDs](https://docs.clamav.net/manual/Signatures.html). Never give the scanning guest network access. Check both with sigtool --info, compare versions and build times against the last approved set and review [engine support](https://docs.clamav.net/faq/faq-eol.html) and [Debian security notices](https://security-tracker.debian.org/tracker/source-package/clamav). Stage the entire new set in a separate directory. Requalify controls, stop affected workers, switch the read-only mount and rescan. Reject unexpected downgrades. No background updater, bytecode database, unsigned local signatures or CLD update chain is enabled. The engine pins must be deliberately revised and tested for any package update. Check the daily build time, rather than the older main baseline, for freshness.

## Isolation, limits and recovery

The CLI checks the pinned tool digests, runs sigtool twice and then starts [clamscan](https://docs.clamav.net/manual/Usage/Scanning.html). Each subprocess has a new network, mount and PID namespace, dropped capabilities, an empty starting environment, read-only runtime assets, private devices and a 64 MiB temporary filesystem. A bounded anonymous copy is passed on stdin. The worker sees neither the state directory nor the original path. The child shares the launching account's underlying host UID. This is process isolation, not a dedicated system account.

Worker limits per invocation are 2 GiB virtual address space, 45 CPU seconds, 64 file descriptors, no core dumps and 64 MiB per output file. The overall deadline and cancellation are checked between child polls. A blocked kernel read may delay cancellation. Only one job is admitted per workspace. Budget separate cgroup limits across workspaces. Archive extraction is disabled. Additional engine limits of 32 embedded files, recursion depth 3, 4 MiB per internal file and 16 MiB of scan data are defense in depth. An engine skip cannot establish coverage.

The private scan.result file contains only bounded typed metadata. It excludes sample content, raw scanner output and signature names. A held lock signals an active job. An abandoned running result or malformed record cannot produce a clean verdict. If the record is unreadable, stop all jobs, preserve it privately for review and retry in a new workspace. A clean result is invalidated after 24 hours, stale daily definitions, changed CVD metadata or changed file identity. Status reports the last assessment, not a live test of scanner availability. Metadata and timestamps are not resistant to a compromised account or kernel.

## Reproduce controls

```sh
export AEVR_KIT=/absolute/path/to/verified/kit
for mode in absent missing invalid controls; do
  sh tests/av.sh "$mode" || exit 1
done
```

The recorded stale test requires a valid daily CVD older than one hour and newer than 72 hours. Use an isolated approved snapshot in that interval. Never alter the host clock. For the positive control only, inside an offline disposable environment, provide the exact 68-byte [standard harmless EICAR fixture](https://www.eicar.org/download-anti-malware-testfile/) on stdin to `sh tests/av.sh sample`. The harness checks its digest before use. No fixture, database, executable, package or raw scan output is distributed here.
