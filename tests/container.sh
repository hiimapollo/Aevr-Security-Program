#!/bin/sh
set -eu
exec bwrap --unshare-all --die-with-parent --new-session --clearenv \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 8388608 --tmpfs /tmp --uid 1000 --gid 1000 --cap-drop ALL \
 --ro-bind "$PWD/target/debug/aevr" /aevr --ro-bind "$PWD/tests" /tests \
 --chdir /tmp /usr/bin/sh -ec 'umask 077; mkdir work; cd work; exec /usr/bin/python3 -B "/tests/$1.py"' sh "${1:-smoke}"
