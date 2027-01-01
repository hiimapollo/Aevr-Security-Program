#!/bin/sh
# Disposable A/B layout rehearsal. Both slots use the same trusted offline build.
set -eu
: "${AEVR_ROOT:?supply a verified merged-usr test root}"
exec nice -n 15 timeout -k 2 35 bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind "$AEVR_ROOT/usr" /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --symlink usr/bin /bin --proc /proc --dev /dev --size 33554432 --tmpfs /tmp \
 --uid 1000 --gid 1000 --ro-bind "$PWD/target/release/aevr" /candidate \
 --chdir /tmp /bin/dash -ec '
    export PATH=/usr/bin
    . /usr/lib/os-release
    echo "$PRETTY_NAME"
    umask 077
    mkdir A B state
    cd state
    printf "version=1\n" > aevr.toml
    check_file(){
        test -f "$1" && test ! -L "$1" && test "$(stat -c %u:%g:%a:%h "$1")" = "1000:1000:$2:1"
    }
    select_slot(){
        case "$1" in A|B) ;; *) return 1;; esac
        bin=../$1/aevr
        check_file "$bin" 500 && check_file aevr.toml 600 && "$bin" check &&
        printf "%s\n" "$1" > ../pending && mv ../pending ../active
    }
    cp /candidate ../A/aevr
    chmod 500 ../A/aevr
    test "$(stat -c %u:%g:%a .)" = 1000:1000:700
    select_slot A
    test ! -e status.sock && test ! -e state.db
    echo ST01-private-stage-no-autostart
    smoke(){
        ../$1/aevr serve &
        pid=$!
        trap "kill -TERM $pid 2>/dev/null || true; wait $pid || true" EXIT
        sleep 1
        rc=0
        status=$(../$1/aevr status) || rc=$?
        test "$rc" = 2
        case "$status" in "degraded | monitor-only | sources 0"*"storage_ok true"*"scan disabled") ;; *) exit 1;; esac
        kill -TERM "$pid"
        wait "$pid"
        trap - EXIT
        test ! -e status.sock
        check_file state.db 600
    }
    smoke A
    db=$(stat -c %i state.db)
    echo ST02-explicit-offline-smoke-no-coverage
    ln -s /candidate ../B/aevr
    if select_slot B; then exit 1; fi
    rm ../B/aevr
    echo ST03-linked-payload-refused
    cp /candidate ../B/aevr
    chmod 700 ../B/aevr
    if select_slot B; then exit 1; fi
    chmod 500 ../B/aevr
    echo ST04-writable-payload-refused
    cp aevr.toml backup
    printf "version=" > aevr.toml
    if select_slot B 2>/dev/null; then exit 1; fi
    test "$(cat ../active)" = A
    mv backup aevr.toml
    echo ST05-invalid-upgrade-keeps-selector
    printf "" > ../pending
    test "$(cat ../active)" = A
    select_slot B
    test "$(cat ../active)" = B
    smoke B
    test "$(stat -c %i state.db)" = "$db"
    echo ST06-recover-pending-and-reopen-state
    select_slot A
    test "$(cat ../active)" = A
    smoke A
    test "$(stat -c %i state.db)" = "$db"
    echo ST07-compatible-rollback
    rm ../A/aevr ../B/aevr ../active
    rmdir ../A ../B
    check_file state.db 600 && check_file aevr.toml 600 || exit 1
    test "$(cat aevr.toml)" = version=1
    echo ST08-remove-payload-retain-private-data
 '
