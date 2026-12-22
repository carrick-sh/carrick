#!/bin/bash
# t.sh <filter...>: build el1-linux unit tests once, then run the filters
cd /var/lib/carrick-conductor/repo; L=/var/lib/carrick-conductor/lane/logs
cargo test --locked -p carrick-el1-linux --lib --no-run > $L/build-t.log 2>&1 || { grep -E "^(error|warning: unused)" -A14 $L/build-t.log | head -120; exit 1; }
grep -E "^warning: (unused|field|method|function|variable)" -A6 $L/build-t.log | head -20
bin=$PWD/$(grep -oE "target/[^)]*carrick_el1_linux-[0-9a-f]+" $L/build-t.log | tail -1)
cd crates/carrick-el1-linux; $bin "$@" > $L/t-one.log 2>&1; rc=$?
grep -E "^test |panicked|assert|left:|right:|test result" -A1 $L/t-one.log | head -90; exit $rc
