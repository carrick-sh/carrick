#!/bin/bash
# a64run.sh <worktree> <tag> <fixture binary> <secs> [stdin: pipe|null]  -> /tmp/w/a64r/<tag>-<fixture>.{out,err,json,stall,rc}
Q=/var/lib/carrick-conductor/tmp/qemu-pkg/x/usr/bin/qemu-aarch64; B=$1/target/aarch64-unknown-linux-gnu/release/carrick
E=$(cat /tmp/w/a64logs-$2/elf.path); O=/tmp/w/a64r/$2-$3; R=/var/lib/carrick-conductor/tmp/a64root-$2-$3; mkdir -p $R; cp /tmp/w/a64r/$3 $R/; rm -f $O.*
s=$(date +%s)
run() { timeout $4 $Q -L /usr/aarch64-linux-gnu $B debug soft-run --rootfs $R --el1-elf $E --summary-out $O.json --stall-report $O.stall -- /$3 > $O.out 2> $O.err; }
export CARRICK_RUN_ID=q-$2-$3 CARRICK_HOME=/var/lib/carrick-conductor/tmp/a64home
if [ "${5:-null}" = pipe ]; then sleep $(( $4 + 5 )) | run "$@"; else run "$@" < /dev/null; fi
echo "rc=${PIPESTATUS[1]:-$?} $(( $(date +%s)-s ))s" > $O.rc
