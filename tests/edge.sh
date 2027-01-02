#!/bin/sh
set -eu
case "${1:-}" in budgets|tls|nodes) ;; *) exit 2;; esac
suite=$1
set --
# Bound libc arenas for the two concurrent status reads under the same AS cap.
if [ "$suite" = nodes ]; then set -- --setenv MALLOC_ARENA_MAX 2; fi
exec nice -n 15 timeout -k 1 58 bwrap --unshare-all --die-with-parent --new-session --clearenv "$@" --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 8388608 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$PWD/lab/nodes.py" /nodes.py \
 --ro-bind "$PWD/target/release/gateway" /gateway --ro-bind "$PWD/lab/edge.py" /edge.py \
 --ro-bind "$PWD/tests/contract.json" /example --ro-bind "$PWD/tests/edge.py" /test.py \
 --chdir /tmp /usr/bin/prlimit --as=268435456 --nofile=64 --cpu=20 --core=0 --fsize=1048576 -- \
 /usr/bin/python3 -I -S /test.py "$suite"
