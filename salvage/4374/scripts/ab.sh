#!/bin/bash
# ab.sh <label> <pairs> <parallel> <binA> <binB> <fixture args...>: interleaved A/B, one summary line per run
L=/var/lib/carrick-conductor/lane; label=$1; n=$2; par=$3; A=$4; B=$5; shift 5
out=$L/logs/ab-$label; mkdir -p $out; export L out label; export args="$*"
one(){ side=$1; i=$2; bin=$3; set -- $args; fx=$1; shift; s=$(date +%s.%N)
 CARRICK_ALLOW_LOAD=1 CARRICK_RUN_ID=ab-$label-$side-$i timeout -k 5 ${T:-180} $bin run --platform linux/amd64 --volume $L/fx/$fx:/hello:ro busybox /hello "$@" > $out/$side-$i.log 2>&1 </dev/null
 rc=$?; echo "$side $i $rc $(awk "BEGIN{print $(date +%s.%N)-$s}")"; }
export -f one
for i in $(seq 1 $n); do echo "base $i $L/bin/$A"; echo "head $i $L/bin/$B"; done | xargs -P $par -L1 bash -c 'one $0 $1 $2' > $out/summary.txt
awk '{k=$1" exit="$3; c[k]++; t[$1]+=$4; m[$1]++} END{for(k in c) print k, "n="c[k]; for(s in t) printf "%s mean=%.1fs\n",s,t[s]/m[s]}' $out/summary.txt | sort
