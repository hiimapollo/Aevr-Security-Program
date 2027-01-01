#!/bin/sh
# Build the selected locked binary first. Keep the original M4 benchmark intact.
set -eu
case "${1:-}" in debug|release) profile=$1;; *) exit 2;; esac
mode=${2:-}
argument=
set -- --ro-bind /usr /usr
case "$mode" in
  frozen)
    test "$(sha256sum tests/gateway.py | cut -d' ' -f1)" = "161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019" || exit 3
    suite=gateway ;;
  workload) suite=workload ;;
  memcheck)
    suite=workload
    root=${AEVR_VG_ROOT:-$PWD/.local/m5/vg}
    dbg=${AEVR_DBG_ROOT:-$PWD/.local/vg41}
    set -- --ro-bind /usr/bin /usr/bin --ro-bind /usr/lib64 /usr/lib64 \
      --ro-bind /usr/lib/python3.13 /usr/lib/python3.13 \
      --ro-bind /usr/lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu \
      --ro-bind "$root/usr/bin/valgrind.bin" /valgrind \
      --ro-bind "$root/usr/libexec/valgrind" /usr/libexec/valgrind \
      --ro-bind "$dbg/usr/lib/debug" /usr/lib/debug
    argument=memcheck ;;
  allocations)
    suite=workload
    root=${AEVR_HEAPTRACK_ROOT:-$PWD/.local/heap41pkg}
    lib="$root/usr/lib/heaptrack/libheaptrack_preload.so"
    test -f "$lib" && test ! -L "$lib" || exit 3
    test "$(sha256sum < "$lib" | cut -d' ' -f1)" = "95b0264d0aac93f653883d812b0dbd6f195cf883e92ad276458a96d0194cf02e" || exit 3
    argument=allocations
    set -- "$@" --ro-bind "$lib" /profiler.so ;;
  *) exit 2 ;;
esac
exec bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL "$@" \
 --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 8388608 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$PWD/target/$profile/gateway" /gateway --ro-bind "$PWD/tests/$suite.py" /test.py \
 --chdir /tmp /usr/bin/python3 -I -S /test.py ${argument:+"$argument"}
