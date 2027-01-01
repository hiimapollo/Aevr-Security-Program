#!/bin/sh
# Two independent build directories, same offline toolchain and verified cache.
set -eu
umask 077
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 SOURCE_DATE_EPOCH=1704067200
stage=$(mktemp -d "$PWD/target/rebuild.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
for run in first second; do
  target="$stage/$run"
  CARGO_ENCODED_RUSTFLAGS="$(printf '%s\037%s\037%s' "--remap-path-prefix=$PWD=/src" "--remap-path-prefix=$target=/build" "-Ccodegen-units=1")" \
    nice -n 15 timeout -k 5 300 cargo build --locked --offline --release --jobs 1 --bin aevr --target-dir "$target"
  sha256sum <"$target/release/aevr"
done
cmp "$stage/first/release/aevr" "$stage/second/release/aevr"
echo 'P01 byte-identical unsigned core'
if test "${1:-}" = attest; then sh tests/attest.sh "$stage/first/release/aevr"; fi
