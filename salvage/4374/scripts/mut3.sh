#!/bin/bash
# handoff mutants in main-wt: one build with a runtime switch, then each mutant against every witness
cd /var/lib/carrick-conductor/lane/wt3; L=$PWD/../logs; R=$PWD
cargo test --locked -j ${J:-4} -p carrick-sched-core -p carrick-el1-linux --lib --no-run > $L/mut3-build.log 2>&1 || { grep -E "^error" -A12 $L/mut3-build.log | head -60; exit 1; }
for m in 0 1 2 3 4 5 6 7 8 9 10; do for c in "carrick_sched_core spaces::" "carrick_el1_linux held_write_tests" "carrick_el1_linux copy_turn" "carrick_el1_linux el1_resumed_output"; do echo "$m $c"; done; done | R=$R L=$L xargs -P 4 -L1 bash -c 'b=$R/$(grep -oE "target/[^)]*/$1-[0-9a-f]+" $L/mut3-build.log | tail -1); cd $R/crates/$(echo $1 | tr _ -); f=$L/mut3-$0-$(echo $2 | tr -d :).log; MUTANT=$0 timeout 90 $b $2 > $f 2>&1 </dev/null; echo "mutant $0 $2 exit=$? failed: $(grep -E "^test .*FAILED$" $f | sed "s/^test //;s/ \.\.\. FAILED//;s/.*:://" | sort | tr "\n" " ")"' | sort -V
