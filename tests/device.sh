#!/bin/sh
set -eu
exec bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 16777216 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$PWD/target/debug/aevr" /aevr --ro-bind "$PWD/lab/device.py" /device.py \
 --ro-bind "$PWD/tests/device.py" /test.py --chdir /tmp \
 /usr/bin/python3 -I -S /test.py
