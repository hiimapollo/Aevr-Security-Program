#!/bin/sh
# Dedicated offline guest. Mount only a preverified kit and synthetic fixtures.
set -eu
kit=${AEVR_KIT:-$PWD/.local/av147/kit}
mode=${1:-controls}
case "$mode" in
  controls|missing|invalid|absent|sample) ;;
  *) exit 2 ;;
esac
set --
if [ "$mode" != absent ]; then
  for asset in clamscan sigtool libclamav.so.12 libmspack.so.0 libpcre2-8.so.0 libxml2.so.16 main.cvd daily.cvd; do
    input="$kit/$asset"
    if [ "$asset" = daily.cvd ]; then
      case "$mode" in
        missing) continue ;;
        invalid) input="$PWD/Cargo.toml" ;;
      esac
    fi
    test -f "$input" && test ! -L "$input" || exit 2
    set -- "$@" --ro-bind "$input" "/opt/aevr-av/$asset"
  done
fi
exec bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --size 8388608 --tmpfs /tmp --uid 1000 --gid 1000 \
 --ro-bind "$PWD/target/debug/aevr" /aevr --ro-bind "$PWD/tests/av.py" /av.py \
 "$@" --chdir /tmp /usr/bin/sh -ec 'umask 077; mkdir work; cd work; exec /usr/bin/python3 -B /av.py "$1"' sh "$mode"
