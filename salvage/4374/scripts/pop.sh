#!/bin/bash
# pop.sh <binary> <label> <runs> <parallel> <fixture> <args...>: one line per run: label idx exit secs
bin=$1; label=$2; runs=$3; par=$4; fx=$5; shift 5
L=/var/lib/carrick-conductor/lane; out=$L/logs/pop-$label; mkdir -p $out
export bin label fx out L; export args="$*"
one(){ i=$1; s=$(date +%s.%N)
 CARRICK_ALLOW_LOAD=1 CARRICK_RUN_ID=a4374-$label-$i timeout -k 5 ${T:-180} $bin run --platform linux/amd64 --volume $L/fx/$fx:/hello:ro ${IMG:-busybox} /hello $args > $out/$i.log 2>&1
 rc=$?; e=$(date +%s.%N); echo "$label $i $rc $(awk "BEGIN{print $e-$s}")"; }
export -f one
seq 1 $runs | xargs -P $par -I{} bash -c 'one {}' > $out/summary.txt
awk '{c[$3]++; t+=$4} END{for(k in c) printf "exit=%s n=%d  ",k,c[k]; printf "mean=%.1fs\n",t/NR}' $out/summary.txt
