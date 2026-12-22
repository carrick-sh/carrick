#!/bin/bash
# Type-checks the stub crates with rustc alone: no cargo, no tests, nothing run. mk.sh <target> <kind> [driver]
T=$1; K=${2:-metadata}; DRV=${3:-rustc +1.96.0}; O=$PWD/out/$T-$K; mkdir -p $O; shift 3 2>/dev/null
export CARGO_CRATE_NAME=x; R="$DRV $CFG --edition 2024 --target $T --crate-type lib --emit=$K --out-dir $O -L $O -C panic=abort -A unused -A dead_code"
[ "$T" = x86_64-unknown-linux-gnu ] && R="${R/-C panic=abort/}"
ex() { for c in "$@"; do f=$O/lib${c}.rmeta; [ $K = link ] && f=$O/lib${c}.rlib; echo -n "--extern $c=$f "; done; }
one() { local n=$1; shift; export CARGO_CRATE_NAME=$n; local p=crates/${n//_/-}/src/lib.rs; $R --crate-name $n $(ex "$@") $LINT $p 2>&1 | grep -E '^(error|warning)|^ +-->' | paste - - | head -${MAX:-25}; [ -e $O/lib$n.rmeta -o -e $O/lib$n.rlib ] && echo "ok $n ($T, $K)" || echo "FAILED $n ($T)"; }
rm -f $O/*
one carrick_wire
one carrick_elf carrick_wire
one carrick_sync carrick_wire
one carrick_arch carrick_wire
one carrick_mem carrick_wire carrick_sync carrick_arch
one carrick_kernel carrick_wire carrick_sync carrick_arch carrick_mem
one carrick_linux_abi carrick_wire carrick_elf carrick_arch
one carrick_guest_linux carrick_wire carrick_elf carrick_sync carrick_arch carrick_mem carrick_kernel carrick_linux_abi
if [ $T = x86_64-unknown-linux-gnu ] && [ $K = link ]; then
  R0="$R"; one2() { local n=$1; shift; $R0 --crate-name $n $(ex "$@") crates/${n//_/-}/src/lib.rs 2>&1 | grep -E '^(error|warning)|^ +-->' | paste - - | head -${MAX:-25}; [ -e $O/lib$n.rlib ] && echo "ok $n" || echo "FAILED $n"; }
  cp libs/liblibc.rlib $O/
  one2 carrick_machine carrick_wire carrick_elf libc
  one2 carrick carrick_wire carrick_elf carrick_machine libc
  one2 carrick_ladder carrick_wire carrick_sync carrick_arch carrick_mem carrick_kernel carrick_machine
fi
