#!/bin/bash
# build the el1-linux unit tests and run the #4374 witnesses
cd /var/lib/carrick-conductor/repo; L=../lane/logs
cargo test --locked -p carrick-el1-linux --lib --no-run > $L/hw.log 2>&1 || { grep -E "^error" -A14 $L/hw.log | head -60; exit 1; }
B=$(grep -oE "target/[^)]*carrick_el1_linux-[0-9a-f]+" $L/hw.log | tail -1)
: > $L/hw2.log
for f in held_write taken_back protected_again "$@"; do timeout 60 $B --test-threads=1 $f >> $L/hw2.log 2>&1 </dev/null; done
grep -E "^test |panicked|left|right|^test result|assert" $L/hw2.log
