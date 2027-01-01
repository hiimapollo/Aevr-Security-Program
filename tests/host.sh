#!/bin/sh
set -eu
exec bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 25165824 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$PWD/lab/host.py" /host.py --ro-bind "$PWD/tests/advisories.json" /feed \
 --ro-bind "$PWD/tests/host.py" /test.py --chdir /tmp /usr/bin/python3 -I -S /test.py
