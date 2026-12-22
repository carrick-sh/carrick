#!/bin/sh
# Builds each file, runs those that build, and says why the others don't.
cd "$(dirname "$0")"
for f in src/bin/*.rs; do
  n=$(basename "$f" .rs)
  if RUSTC_BOOTSTRAP=1 cargo build -q --bin "$n" 2>/tmp/err.txt; then
    printf '%-32s BUILDS  %s\n' "$n" "$(./target/debug/$n 2>&1 | head -3 | tr '\n' ' ')"
  else
    printf '%-32s refused %s\n' "$n" "$(grep -m1 '^error' /tmp/err.txt)"
  fi
done
