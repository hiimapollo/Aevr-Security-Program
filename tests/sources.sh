#!/bin/sh
# Read only the dedicated project cache. No registry resolution or extraction.
set -eu
case "${CARGO_HOME:-}" in "$PWD"/*) ;; *) exit 2;; esac
index=index.crates.io-1949cf8c6b5b557f
exec nice -n 15 timeout -k 1 40 bwrap --unshare-all --die-with-parent --new-session --clearenv \
 --cap-drop ALL --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --ro-bind "$CARGO_HOME/registry/src/$index" /src --ro-bind "$CARGO_HOME/registry/cache/$index" /cache \
 --ro-bind "$PWD/Cargo.lock" /lock --ro-bind "$PWD/tests/sources.py" /sources.py \
 --size 1048576 --tmpfs /tmp --chdir /tmp /usr/bin/prlimit --as=268435456 --nofile=32 --cpu=20 \
 --core=0 --fsize=1048576 -- /usr/bin/python3 -I -S /sources.py
