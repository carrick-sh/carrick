#!/bin/bash
# Builds each program against this tree's carrick-wire. A no_* must be refused, an ok_* must build and
# pass. Whatever doesn't do what its name says is marked "!!".
cd "$(dirname "$0")/../.." || exit 9
cargo build --locked -q -p carrick-wire || exit 9
T=${CARGO_TARGET_DIR:-target}/debug; out=$(mktemp -d)
for f in spikes/review-4430-round-2/records/*.rs; do
  n=$(basename "$f" .rs)
  if rustc --edition 2024 --extern carrick_wire="$T/libcarrick_wire.rlib" -L "$T/deps" -o "$out/x" "$f" 2>"$out/log" && "$out/x" >>"$out/log" 2>&1; then r=builds; else r=refused; fi
  case $n-$r in no_*-refused | ok_*-builds) m="  " ;; *) m="!!" ;; esac
  echo "$m $n: $r $(grep -m1 '^error' "$out/log")"
done
