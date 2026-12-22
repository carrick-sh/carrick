#!/bin/bash
# ring2.sh <tag> <filter...>: build el1-linux's unit tests in pr2-wt and run the filter
cd /var/lib/carrick-conductor/lane/pr2-wt; L=$PWD/../logs; tag=$1; shift
cargo test --locked -j ${J:-5} -p carrick-el1-linux --lib --no-run > $L/$tag-build.log 2>&1 || { grep -E "^error" -A14 $L/$tag-build.log | head -80; exit 1; }
b=$PWD/$(grep -oE "target/[^)]*carrick_el1_linux-[0-9a-f]+" $L/$tag-build.log | tail -1); cd crates/carrick-el1-linux
timeout 300 $b "$@" > $L/$tag.log 2>&1 </dev/null; echo "exit=$?"; grep -E "FAILED|panicked|^test result|left:|right:|warning: unused" -A1 $L/$tag.log
