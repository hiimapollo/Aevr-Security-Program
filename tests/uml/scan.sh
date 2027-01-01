#!/bin/sh
# Stage only a preverified kit, never any developer data or installation.
set -eu
root=$PWD
kit=${AEVR_KIT:-$PWD/.local/av147/kit}
kernel=${UML_KERNEL:-$root/.local/uml/usr/bin/linux.uml}
test -x "$kernel"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cd "$stage"
mkdir -p guest/bin guest/dev guest/proc guest/tmp guest/sys guest/lib64 guest/av guest/opt
ln -s /av guest/opt/aevr-av
for f in clamscan sigtool libclamav.so.12 libmspack.so.0 libpcre2-8.so.0 libxml2.so.16 main.cvd daily.cvd; do
  test -f "$kit/$f" && test ! -L "$kit/$f" || exit 2
  cp "$kit/$f" guest/av/
done
# Verify bytes before even asking the trusted loader for dependencies.
python3 - "$root/src/scanner.rs" <<'PY'
import hashlib, pathlib, re, sys
pins=dict(re.findall(r'"([\w.-]+)",\s*"([0-9a-f]{64})"',pathlib.Path(sys.argv[1]).read_text()))
for f in pathlib.Path("guest/av").iterdir():
    if hashlib.sha256(f.read_bytes()).hexdigest() != pins[f.name]:
        sys.exit(2)
PY
for f in /usr/bin/busybox /usr/bin/setpriv /usr/bin/socat "$root/target/release/aevr" guest/av/clamscan guest/av/sigtool; do
case "$f" in guest/av/*) ;; *) cp "$f" guest/bin/ ;; esac
LD_LIBRARY_PATH="$PWD/guest/av" ldd "$f" | awk '/=> \// {print $3}' | while read -r lib; do
case "$lib" in "$PWD"/guest/av/*) continue;; esac
mkdir -p "guest$(dirname "$lib")"; cp "$lib" "guest$lib"
done
done
cp /lib64/ld-linux-x86-64.so.2 guest/lib64/
cp "$root/tests/uml/scan-init" guest/init
chmod +x guest/init
(cd guest; find . |cpio -o -H newc --owner=0:0 > ../guest.img)
rc=0
timeout -k 2 140 bwrap --unshare-all --die-with-parent --new-session --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --dev /dev --proc /proc --tmpfs /tmp --setenv HOME /tmp --setenv TMPDIR /tmp --ro-bind "$kernel" /linux --ro-bind "$PWD/guest.img" /initrd --chdir /tmp /linux initrd=/initrd mem=2048M AevrScannerLab=1 con0=fd:0,fd:1 con=null ssl=null quiet panic=1 </dev/null >run.log 2>&1 || rc=$?
tr -d '\r' <run.log > result
tail -62 result
test "$rc" = 0
grep -qx 'SCANNER_OK' result
