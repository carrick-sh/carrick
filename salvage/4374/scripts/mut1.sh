#!/bin/bash
# PR 1 mutants: one build with a runtime switch, then every mutant's witnesses side by side
cd /var/lib/carrick-conductor/lane/main-wt; L=$PWD/../logs
cargo test --locked -j ${J:-4} -p carrick-el1-linux --lib --no-run > $L/mut1-build.log 2>&1 || { grep -E "^error" -A12 $L/mut1-build.log | head -60; exit 1; }
b=$PWD/$(grep -oE "target/[^)]*carrick_el1_linux-[0-9a-f]+" $L/mut1-build.log | tail -1); cd crates/carrick-el1-linux
for m in 0 1 2 3 4 5; do for f in held_write taken_back protected_again refused_midway; do echo "$m $f"; done; done | xargs -P 4 -L1 bash -c 'MUTANT=$0 timeout 60 '$b' --test-threads=1 $1 > '$L'/mut1-$0-$1.log 2>&1 </dev/null; echo "mutant $0 $1 exit=$? $(grep -E "^test .*(FAILED|ok)$" '$L'/mut1-$0-$1.log | grep -c FAILED) failed: $(grep -E "^test .*FAILED$" '$L'/mut1-$0-$1.log | sed "s/^test //;s/ \.\.\. FAILED//;s/.*:://" | tr "\n" " ")"' | sort
