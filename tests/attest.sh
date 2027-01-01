#!/bin/sh
# Caller supplies a locally rebuilt core. Test-only signing inside an isolated tmpfs.
set -eu
test -f "$1" && test ! -L "$1"
exec nice -n 15 timeout -k 2 35 bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 16777216 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$1" /core --ro-bind "$PWD/Cargo.lock" /lock \
 --ro-bind "$PWD/docs/M7-INVENTORY.json" /inventory \
 --ro-bind "$PWD/tests/attest.py" /attest.py \
 --chdir /tmp /usr/bin/python3 -I -S /attest.py
