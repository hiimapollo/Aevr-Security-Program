#!/bin/sh
set -eu
root=$PWD
kernel=${UML_KERNEL:-$root/.local/uml/usr/bin/linux.uml}
test -x "$kernel"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cd "$stage"
mkdir -p guest/bin guest/dev guest/proc guest/tmp guest/state guest/lib64
for f in /usr/bin/busybox /usr/bin/setpriv /usr/bin/socat "$root/target/release/gateway" "$root/target/release/examples/edge_origin"; do
cp "$f" guest/bin/
ldd "$f" | awk '/=> \// {print $3}' | while read lib; do mkdir -p "guest$(dirname "$lib")"; cp "$lib" "guest$lib"; done
done
cp /lib64/ld-linux-x86-64.so.2 guest/lib64/
cp "$root/tests/uml/edge-init" guest/init; chmod +x guest/init
(cd guest; find . |cpio -o -H newc --owner=0:0 > ../guest.img)
timeout -k 2 35 bwrap --unshare-all --die-with-parent --new-session --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --dev /dev --proc /proc --tmpfs /tmp --setenv HOME /tmp --setenv TMPDIR /tmp --ro-bind "$kernel" /linux --ro-bind "$PWD/guest.img" /initrd --chdir /tmp /linux initrd=/initrd mem=192M AevrEdgeLab=1 con0=fd:0,fd:1 con=null ssl=null quiet panic=1 </dev/null > run.log 2>&1
tr -d '\r' <run.log > result
cat result
grep -qx EDGE_OK result
