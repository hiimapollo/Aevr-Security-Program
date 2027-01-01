#!/bin/sh
# No host networking or production inputs. Run only from the project root.
set -eu
exec bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 8388608 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$PWD/target/debug/gateway" /gateway --ro-bind "$PWD/tests/gateway.py" /test.py \
 --chdir /tmp /usr/bin/python3 -I -S /test.py
