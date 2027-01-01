#!/bin/sh
set -eu
root=$PWD
kernel=${UML_KERNEL:-$root/.local/uml/usr/bin/linux.uml}
test -x "$kernel"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cd "$stage"
mkdir -p guest/bin guest/dev guest/proc guest/tmp guest/state guest/lib64
for f in /usr/bin/busybox /usr/bin/setpriv /usr/bin/socat "$root/target/debug/aevr"; do
cp "$f" guest/bin/
ldd "$f" | awk '/=> \// {print $3}' | while read lib; do mkdir -p "guest$(dirname "$lib")"; cp "$lib" "guest$lib"; done
done
cp /lib64/ld-linux-x86-64.so.2 guest/lib64/
if [ -n "${JOURNAL_KIT:-}" ]; then
    sh "$root/tests/uml/export.sh" >guest/export
    test "$(wc -l <guest/export)" = 3
fi
cp "$root/tests/uml/init" guest/init; chmod +x guest/init
(cd guest; find . |cpio -o -H newc --owner=0:0 > ../guest.img)
timeout -k 2 35 bwrap --unshare-all --die-with-parent --new-session --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --dev /dev --proc /proc --tmpfs /tmp --setenv HOME /tmp --setenv TMPDIR /tmp --ro-bind "$kernel" /linux --ro-bind "$PWD/guest.img" /initrd --chdir /tmp /linux initrd=/initrd mem=192M AevrGuest=1 con0=fd:0,fd:1 con=null ssl=null quiet panic=1 </dev/null > run.log 2>&1
tr -d '\r' <run.log > result
cat result
for key in OWNER=0 FOREIGN=4 DB=1 INPUT=1 PEER_BYTES=0 STOP=0 JOURNAL=ok REDACTED=ok; do
    grep -qx "$key" result
done
grep -q '"accepted":1' result
grep -Eq '^CONTROL=[1-9][0-9]*$' result
if [ -n "${JOURNAL_KIT:-}" ]; then grep -qx REPLAY=ok result; fi
