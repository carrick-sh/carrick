#!/bin/bash
# PR 2 unit tests: one build of the four crates, then their filtered tests side by side
# c2.sh <tag> [all]
cd /var/lib/carrick-conductor/lane/pr2-wt; L=$PWD/../logs; tag=$1; J=${J:-4}
P="-p carrick-hal -p carrick-x86-cpl0-host -p carrick-softcpu-aarch64-host -p carrick-el1-linux"
cargo test --locked -j $J $P --lib --no-run > $L/$tag-build.log 2>&1 || { grep -E "^error" -A14 $L/$tag-build.log | head -80; exit 1; }
one(){ c=$1; shift; b=$PWD/$(grep -oE "target/[^)]*/$c-[0-9a-f]+" $L/$tag-build.log | tail -1); (cd crates/$(echo $c | tr _ -) && timeout 300 $b "$@" > $L/$tag-$c.log 2>&1 </dev/null; echo "$c exit=$?"); }
one carrick_hal fork_stock & one carrick_x86_cpl0_host vfork & one carrick_softcpu_aarch64_host fork_stock &
one carrick_el1_linux vfork &
wait; grep -hE "FAILED|panicked|^test result|left:|right:" $L/$tag-carrick_*.log
