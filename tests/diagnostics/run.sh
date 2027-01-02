#!/bin/sh
# Use the same verified offline Memcheck kit as tests/qualify.sh.
set -eu
vg=${AEVR_VG_ROOT:-$PWD/.local/m5/vg}
dbg=${AEVR_DBG_ROOT:-$PWD/.local/vg41}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rustc --edition=2024 -g tests/diagnostics/thread.rs -o "$work/control"
rustc --edition=2024 -g --test tests/diagnostics/thread.rs -o "$work/minimal"
subject=$(cargo test --locked --offline --bin gateway --no-run --message-format=json |
  python3 -I -S -c 'import json,sys;print(next(x["executable"] for x in map(json.loads,sys.stdin) if x.get("executable")))')
probe(){
  label=$1
  binary=$2
  shift 2
  rc=0
  timeout -k 2 30 bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
    --ro-bind /usr/lib64 /usr/lib64 --ro-bind /usr/lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu \
    --ro-bind "$vg/usr/bin/valgrind.bin" /valgrind --ro-bind "$vg/usr/libexec/valgrind" /usr/libexec/valgrind \
    --ro-bind "$dbg/usr/lib/debug" /usr/lib/debug --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --proc /proc --dev /dev --size 8388608 --tmpfs /tmp --uid 1000 --gid 1000 \
    --ro-bind "$binary" /subject --chdir /tmp /valgrind --tool=memcheck --error-exitcode=42 \
    --leak-check=full /subject "$@" || rc=$?
  echo "$label exit $rc"
  if [ "$rc" != 0 ]; then failed=1; fi
}
failed=0
probe empty "$work/control"
probe current "$work/control" current
probe repeat "$work/control" repeat
probe joined "$work/control" joined
probe id "$work/control" id
probe workers "$work/control" workers
probe minimal "$work/minimal" --test-threads=1
probe runner "$subject" --test-threads=1
exit "$failed"
