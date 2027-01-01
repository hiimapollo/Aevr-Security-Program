#!/bin/sh
# Simulate workspace upgrades only. The entire writable tree is private tmpfs.
set -eu
: "${AEVR_ROOT:?provide a verified disposable amd64 userland}"
exec bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind "$AEVR_ROOT/usr" /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --symlink usr/bin /bin --proc /proc --dev /dev --size 8388608 --tmpfs /tmp \
 --uid 1000 --gid 1000 --ro-bind "$PWD/target/release/gateway" /candidate \
 --ro-bind "$PWD/tests/contract.json" /example --chdir /tmp /bin/dash -ec '
    export PATH=/usr/bin
    . /usr/lib/os-release
    echo "$PRETTY_NAME"
    umask 077
    for cycle in 1 2 3; do
        mkdir private
        cd private
        cp /candidate ./gateway
        chmod 700 gateway
        printf "version=1\norigin=\"origin.sock\"\napi_profile=true\n" > gateway.toml
        cat /example > contract.json
        original=$(./gateway lint)
        test "$(./gateway run-lab)" = disabled
        test ! -e gateway.sock
        echo R01-private-stage-disabled
        mkdir backup
        cp contract.json gateway.toml backup/
        verify_backup(){ test "$(cd backup && ../gateway lint)" = "$original"; }
        verify_backup
        printf "{" > contract.pending
        test "$(./gateway lint)" = "$original"
        mv contract.pending contract.json
        if ./gateway lint 2>/dev/null; then exit 1; fi
        echo R02-partial-activation-refused
        verify_backup
        cp backup/contract.json restored
        chmod 600 restored
        mv restored contract.json
        test "$(stat -c %u:%a contract.json)" = 1000:600
        test "$(./gateway lint)" = "$original"
        echo R03-restored-digest-and-permissions
        echo >> backup/contract.json
        if verify_backup; then exit 1; fi
        echo R04-damaged-copy-rejected
        rm gateway gateway.toml contract.json backup/contract.json backup/gateway.toml
        rmdir backup
        cd ..
        rmdir private
        echo R05-workspace-removed
    done'
