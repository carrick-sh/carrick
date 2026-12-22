#!/bin/bash
# a64loop.sh <carrick binary> <elf path file tag> <fixture> <secs> <n>: n parallel runs; prints one line each
Q=/var/lib/carrick-conductor/tmp/qemu-pkg/x/usr/bin/qemu-aarch64; E=$(cat /tmp/w/a64logs-$2/elf.path); T=/var/lib/carrick-conductor/tmp
cp -n $E $T/el1-$2.elf 2>/dev/null
for i in $(seq 1 $5); do ( O=/tmp/w/a64r/L-$2-$3.$i; R=$T/a64root-L-$2-$3-$i; mkdir -p $R; cp /tmp/w/a64r/$3 $R/; rm -f $O.*; s=$(date +%s)
 CARRICK_RUN_ID=L-$2-$3-$i CARRICK_HOME=$T/a64home-$i timeout $4 $Q -L /usr/aarch64-linux-gnu $1 debug soft-run --rootfs $R --el1-elf $T/el1-$2.elf --summary-out $O.json --stall-report $O.stall -- /$3 > $O.out 2> $O.err < /dev/null; r=$?
 echo "$2 $3 #$i rc=$r $(( $(date +%s)-s ))s cases=$(wc -l < $O.out) last=$(tail -1 $O.out)" ) & done; wait
