#!/bin/bash
# PR 2 mutants in main-wt: one build of the four crates, then every mutant against every witness
cd /var/lib/carrick-conductor/lane/main-wt; L=$PWD/../logs; R=$PWD
cargo test --locked -j ${J:-4} -p carrick-hal -p carrick-x86-cpl0-host -p carrick-softcpu-aarch64-host -p carrick-el1-linux --lib --no-run > $L/mut2-build.log 2>&1 || { grep -E "^error" -A12 $L/mut2-build.log | head -60; exit 1; }
for m in 0 1 2 3 4 5 6 7 8; do for c in "carrick_hal fork_stock" "carrick_x86_cpl0_host vfork" "carrick_softcpu_aarch64_host fork_stock" "carrick_el1_linux vfork"; do echo "$m $c"; done; done | R=$R L=$L xargs -P 6 -L1 bash -c 'b=$R/$(grep -oE "target/[^)]*/$1-[0-9a-f]+" $L/mut2-build.log | tail -1); cd $R/crates/$(echo $1 | tr _ -); MUTANT=$0 timeout 120 $b $2 > $L/mut2-$0-$1.log 2>&1 </dev/null; echo "mutant $0 $1 exit=$? failed: $(grep -E "^test .*FAILED$" $L/mut2-$0-$1.log | sed "s/^test //;s/ \.\.\. FAILED//;s/.*:://" | sort | tr "\n" " ")"' | sort
