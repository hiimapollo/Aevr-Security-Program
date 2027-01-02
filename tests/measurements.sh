#!/bin/sh
# Run the fixed evidence reader and boundary controls with no writable checkout.
set -eu
case "${1:-}" in ""|--m10-1) ;; *) exit 1;; esac
exec nice -n 15 timeout -k 1 12 bwrap --unshare-all --die-with-parent --new-session --clearenv \
 --cap-drop ALL --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --ro-bind "$PWD/tests/verify_pairs.py" /tests/verify_pairs.py \
 --ro-bind "$PWD/tests/measurement_checks.py" /tests/measurement_checks.py \
 --ro-bind "$PWD/tests/gateway.py" /tests/gateway.py \
 --ro-bind "$PWD/docs/M10-1-PAIRS.csv" /docs/M10-1-PAIRS.csv \
 --ro-bind "$PWD/docs/M10-PAIRS.csv" /docs/M10-PAIRS.csv --chdir / \
 /usr/bin/prlimit --as=134217728 --nofile=32 --cpu=5 --core=0 -- /usr/bin/sh -ec '
    /usr/bin/python3 -I -S tests/measurement_checks.py
    if [ "$1" = --m10-1 ]; then
        exec /usr/bin/python3 -I -S tests/verify_pairs.py --m10-1 <docs/M10-1-PAIRS.csv
    fi
    exec /usr/bin/python3 -I -S tests/verify_pairs.py <docs/M10-PAIRS.csv
 ' sh "${1:-}"
