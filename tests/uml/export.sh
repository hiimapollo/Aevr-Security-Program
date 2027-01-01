#!/bin/sh
# Emit synthetic records only. No default journal is visible inside the namespace.
set -eu
kit=${JOURNAL_KIT:-$PWD/.local/journal/usr/lib}
exec bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 33554432 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$kit/systemd/systemd-journal-remote" /import \
 --ro-bind "$kit/x86_64-linux-gnu/libmicrohttpd.so.12" /kit/libmicrohttpd.so.12 \
 --chdir /tmp /usr/bin/sh -ec '
 export PATH=/usr/bin
 for i in 1 2 3; do
   printf "__REALTIME_TIMESTAMP=%s000000\n__MONOTONIC_TIMESTAMP=%s\n_BOOT_ID=11111111111111111111111111111111\n_UID=0\n_SYSTEMD_UNIT=ssh.service\n_COMM=sshd\nMESSAGE=Failed password for fixtureuser from 192.0.2.5 port 2172 ssh2\n\n" "$(date +%s)" "$i"
 done | LD_LIBRARY_PATH=/kit /import --output=/tmp/input.journal -
 journalctl --file=/tmp/input.journal --output=json --output-fields=_UID,_COMM,_SYSTEMD_UNIT,MESSAGE --no-pager
 '
