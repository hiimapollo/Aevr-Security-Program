#!/bin/sh
# Supply a verified amd64 userland with merged /usr. No host mounts in the guest.
set -eu
: "${AEVR_ROOT:?provide an extracted disposable test root}"
exec bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind "$AEVR_ROOT/usr" /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --symlink usr/bin /bin --proc /proc --dev /dev --size 8388608 --tmpfs /tmp \
 --uid 1000 --gid 1000 --ro-bind "$PWD/target/debug/aevr" /aevr --chdir /tmp \
 /bin/dash -ec '
    export PATH=/usr/bin
    . /usr/lib/os-release
    echo "$PRETTY_NAME"
    umask 077
    mkdir state
    cd state
    printf "version=1\nsource=\"normalized\"\nintegrity=true\nauth_threshold=3\n" > aevr.toml
    : >events.jsonl
    echo safe >watched.bin
    /aevr check
    /aevr baseline
    /aevr serve &
    pid=$!
    sleep 1
    /aevr status
    for i in 1 2 3; do
       printf "{\"v\":2,\"at\":%s,\"kind\":\"auth\",\"peer\":\"192.0.2.3\",\"account\":1,\"success\":false}\n" "$(date +%s)" >>events.jsonl
    done
    sleep 1
    case "$(/aevr alerts)" in *auth.fail.v1*) echo finding-ok ;; *) exit 1 ;; esac
    kill -TERM "$pid"
    wait "$pid"
    /aevr ack 1
    /aevr serve &
    pid=$!
    sleep 1
    case "$(/aevr alerts)" in *\"acknowledged\":true*) echo restart-ok ;; *) exit 1 ;; esac
    kill -TERM "$pid"
    wait "$pid"
 '
