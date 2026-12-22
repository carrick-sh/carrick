#!/bin/bash
T=$1; LEAF=$2; CFG="$3"; export CFG; ./mk.sh $T link | grep -v "^ok"; O=$PWD/out/$T-link
F="rustc +1.96.0 $CFG --edition 2024 --target $T -L $O -C panic=abort -C opt-level=s -C overflow-checks=on -A warnings"
ex() { for c in "$@"; do echo -n "--extern carrick_$c=$O/libcarrick_$c.rlib "; done; }
CARGO_CRATE_NAME=$LEAF $F --crate-type rlib --crate-name $LEAF --cfg 'feature="programs"' --out-dir $O $(ex wire arch) crates/${LEAF//_/-}/src/lib.rs 2>&1 | grep -E '^error|^ +-->' | paste - - | head
$F --crate-type rlib --crate-name carrick_ladder --out-dir $O $(ex wire sync arch mem kernel) --extern $LEAF=$O/lib$LEAF.rlib crates/carrick-ladder/src/lib.rs 2>&1 | grep -E '^error|^ +-->' | paste - - | head
for k in $4; do $F -o out/$k-$T $(ex wire elf sync arch mem kernel ladder) --extern $LEAF=$O/lib$LEAF.rlib -C link-arg=-T$PWD/crates/${LEAF//_/-}/kernel.ld -C link-arg=--no-pie t/$k.rs 2>&1 | grep -E '^error|^ +-->|undefined' | head; ls -l out/$k-$T | awk '{print $5,$9}'; done
