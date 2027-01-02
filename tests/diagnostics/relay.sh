#!/bin/sh
set -eu
umask 077
stage=$(mktemp -d "$PWD/target/relay.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
cargo build --offline --locked --release --jobs 1 --bin gateway --message-format=json >"$stage/build"
python3 -I -S -c '
import json,os,subprocess,sys
libs=[(row["target"]["name"],file) for row in map(json.loads,sys.stdin)
      for file in row.get("filenames",[]) if file.endswith(".rlib")]
dep, = [file for name,file in libs if name=="rustix"]
paths = ["-Ldependency="+directory for directory in sorted({os.path.dirname(f) for _,f in libs})]
subprocess.run(["rustc","--edition=2024","-D","warnings","-O",*paths,"--extern","rustix="+dep,
                "tests/diagnostics/relay.rs","-o",sys.argv[1]],check=True)
' "$stage/control" <"$stage/build"
timeout -k 1 25 bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev \
 --size 1048576 --tmpfs /tmp --uid 1000 --gid 1000 --chdir /tmp \
 --ro-bind "$stage/control" /relay --ro-bind "$PWD/tests/diagnostics/relay.py" /test.py \
 --setenv MALLOC_ARENA_MAX 2 /usr/bin/prlimit --as=268435456 --nofile=48 --cpu=8 --core=0 \
 -- /usr/bin/python3 -I -S /test.py
