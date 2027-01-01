#!/bin/sh
set -eu
profile=${1:-debug}
case "$profile" in debug|release) ;; *) exit 2;; esac
# Intentionally omit the core to exercise unavailable coverage.
exec bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 8388608 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$PWD/target/$profile/gateway" /gateway --ro-bind "$PWD/lab/operator.py" /operator.py \
 --ro-bind "$PWD/tests/contract.json" /example --ro-bind "$PWD/tests/corrective.py" /test.py \
 --chdir /tmp /usr/bin/python3 -I -S /test.py
