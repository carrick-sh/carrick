#!/bin/bash
# coreloop.sh BIN TAG COPIES SECONDS : plain serial full-suite runs, one cwd each, cores kept
B=$1; T=$2; O=/var/tmp/4372/core-$T; mkdir -p $O; ulimit -c 4000000; END=$((SECONDS+$4))
for c in $(seq $3); do ( n=0; W=$O/w$c; mkdir -p $W; cp -r /var/lib/carrick-conductor/base/crates/carrick-runtime $W/ 2>/dev/null; cd $W/carrick-runtime
 while [ $SECONDS -lt $END ]; do n=$((n+1)); RUST_TEST_THREADS=1 timeout 200 $B > $O/$c-$n.log 2>&1; rc=$?
  if [ $rc = 0 ]; then rm $O/$c-$n.log; else for k in core*; do [ -f $k ] && mv $k $O/core-$c-$n; done; fi
  echo "$c-$n rc $rc" >> $O/summary; done ) & done; wait; echo finished >> $O/summary
