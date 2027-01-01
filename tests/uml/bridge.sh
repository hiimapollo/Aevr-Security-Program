#!/bin/sh
# Only a disposable initramfs. No credentials or host state in the staged tree.
set -eu
root=$PWD
kernel=${UML_KERNEL:-$root/.local/uml/usr/bin/linux.uml}
test -x "$kernel"
umask 077
stage=$(mktemp -d "$root/target/bridge.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
cd "$stage"
mkdir -p guest/bin guest/dev guest/proc guest/tmp guest/state guest/lib64 guest/usr/bin
py=/usr/lib/python3.13
mkdir -p "guest$py/lib-dynload"
cp "$py"/*.py "guest$py/"
for part in encodings collections re json importlib urllib pathlib; do
    mkdir "guest$py/$part"
    cp "$py/$part"/*.py "guest$py/$part/"
done
for f in "$py"/lib-dynload/_ssl.*so "$py"/lib-dynload/_hashlib.*so "$py"/lib-dynload/resource.*so \
    /usr/bin/python3.13 /usr/bin/openssl /usr/bin/busybox /usr/bin/setpriv \
    "$root/target/release/gateway" "$root/target/release/examples/edge_origin"; do
    case "$f" in
        "$py"/*|/usr/bin/python3.13) cp "$f" "guest$f" ;;
        *) cp "$f" guest/bin/ ;;
    esac
    ldd "$f" | awk '/=> \// {print $3}' | while read -r lib; do
        mkdir -p "guest$(dirname "$lib")"
        cp "$lib" "guest$lib"
    done
done
cp /lib64/ld-linux-x86-64.so.2 guest/lib64/
cp "$root/lab/edge.py" "$root/tests/uml/bridge.py" "$root/tests/contract.json" guest/
cp "$root/tests/uml/bridge-init" guest/init
chmod +x guest/init
# Archive only staged code. Directory permissions must allow guest traversal.
find guest -type d -exec chmod 755 {} +
find guest -type f -exec chmod a+r {} +
find guest -type f -perm -100 -exec chmod a+x {} +
(cd guest; find . | cpio -o -H newc --owner=0:0 > ../guest.img)
rc=0
nice -n 15 timeout -k 1 55 bwrap --unshare-all --die-with-parent --new-session --clearenv \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --dev /dev --proc /proc \
 --tmpfs /tmp --setenv HOME /tmp --setenv TMPDIR /tmp --ro-bind "$kernel" /linux \
 --ro-bind "$PWD/guest.img" /initrd --chdir /tmp /linux initrd=/initrd mem=256M \
 AevrEdgeLab=1 AevrBridge=1 con0=fd:0,fd:1 con=null ssl=null quiet panic=1 </dev/null >run.log 2>&1 || rc=$?
tr -d '\r' <run.log >result
tail -45 result
test "$rc" = 0
grep -qx BRIDGE_OK result
