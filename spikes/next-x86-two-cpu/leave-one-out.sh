#!/bin/bash
# loo.sh DIR LOADPERLANE REPS : all fixes, then all but one, on the rows that one covers
D=$1; L=$2; R=$3; mkdir -p $D; rm -f $D/*
r() { local lane=$1 mask=$2 reps=$3; shift 3; timeout 100 ${BIN:-target/release/next-x86-two-cpu} --load $L --reps $reps --limit 2 --fixes $mask "$@" | sed "s/^soft\t/f$mask\t/" >> $D/$lane; }
( r a 127 $R smc_self smc_ipi first_run; r a 126 $R smc_self smc_ipi first_run; r a 125 $R first_run; r a 123 $R smc_self smc_ipi first_run ) &
( r b 127 $((R*3)) code_remap; r b 63 $((R*3)) code_remap; r b 127 $((R*3)) turns_stos turns_pop;  r b 95 $((R*3)) turns_stos turns_pop ) &
( r c 127 $R split_vs_lock split_vs_store xchg_split; r c 119 3 xchg_split;  r c 111 $R split_vs_lock split_vs_store; r c 111 3 xchg_split ) &
wait; cat $D/a $D/b $D/c > $D/all.tsv
