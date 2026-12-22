#!/bin/bash
T=$1; LEAF=$2; ./mk.sh $T link | grep -v "^ok"; O=$PWD/out/$T-link
F="rustc +1.96.0 --edition 2024 --target $T -L $O -C panic=abort -C opt-level=s -C overflow-checks=on -A warnings"
ex() { for c in "$@"; do echo -n "--extern carrick_$c=$O/libcarrick_$c.rlib "; done; }
$F --crate-type rlib --crate-name $LEAF --cfg 'feature="programs"' --out-dir $O $(ex wire arch) crates/${LEAF//_/-}/src/lib.rs 2>&1 | grep -E '^error|^ +-->' | paste - - | head -20
$F -o out/kernel-$T $(ex wire elf sync arch mem kernel) --extern $LEAF=$O/lib$LEAF.rlib --cfg leaf_$LEAF -C link-arg=-T$PWD/crates/${LEAF//_/-}/kernel.ld -C link-arg=--no-pie t/kernel.rs 2>&1 | grep -E '^error|^ +-->|undefined|ld' | head -20
[ -e out/kernel-$T ] && readelf -lW out/kernel-$T | grep -E 'LOAD|NOTE' | awk '{print $1,$3,$5,$6}'
