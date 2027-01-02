#!/bin/sh
set -eu
case "${1:-}" in reliability|sustain|inspection) ;; *) exit 2;; esac
exec nice -n 15 timeout -k 2 59 bwrap --unshare-all --die-with-parent --new-session --clearenv \
 --cap-drop ALL --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 8388608 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$PWD/target/debug/aevr" /aevr --ro-bind "$PWD/tests" /tests --chdir /tmp \
 /usr/bin/sh -ec 'umask 077; mkdir work; cd work; exec /usr/bin/prlimit --as=268435456 --nofile=64 --cpu=15 --core=0 --fsize=8388608 -- /usr/bin/python3 -u -B /tests/"$1".py' sh "$1"
