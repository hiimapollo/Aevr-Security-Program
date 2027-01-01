#!/bin/sh
# Read the frozen module's timing arrays only after all its assertions finish.
set -eu
test "$(sha256sum tests/gateway.py | cut -d' ' -f1)" = "161b8059abdfce6fbb635aef6af47ec6881b3f13330369d1b85996ac9d482019"
for run in 1 2 3; do
  echo "RUN $run"
  bwrap --unshare-all --die-with-parent --new-session --clearenv --cap-drop ALL \
    --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --proc /proc --dev /dev --size 8388608 --tmpfs /tmp --uid 1000 --gid 1000 \
    --ro-bind "$PWD/target/release/gateway" /gateway --ro-bind "$PWD/tests/gateway.py" /test.py \
    --chdir /tmp /usr/bin/python3 -I -S -c '
import runpy
samples = runpy.run_path("/test.py", run_name="__main__")["times"]
assert len(samples["direct"]) == len(samples["shadow"]) == 100
for i, (direct, shadow) in enumerate(zip(samples["direct"], samples["shadow"])):
    print("PAIR", i, direct, shadow)
'
done
