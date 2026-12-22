#!/bin/bash
# cost.sh <carrick binary> <out dir> [repeats]: links_written per soft cost row
bin=$1; out=$2; reps=${3:-1}; F=/var/lib/carrick-conductor/repo/crates/carrick-cli/tests/fixtures/x86_soft_cost_rows.c
mkdir -p $out/img; cd $out
printf '{"architecture":"amd64","os":"linux","config":{"Cmd":["/hello"]}}' > img/config.json
printf '[{"Config":"config.json","RepoTags":["x86-soft-hello:latest"],"Layers":["layer.tar"]}]' > img/manifest.json
: > img/.keep; tar -C img -cf img/layer.tar .keep; tar -C img -cf image.tar manifest.json config.json layer.tar
export CARRICK_HOME=$out/home; $bin load --input image.tar > load.log 2>&1 || { cat load.log; exit 1; }
row() { # name defines...
  n=$1; shift
  cc -nostdlib -static -no-pie -O1 -fno-stack-protector -fno-asynchronous-unwind-tables "$@" -o $n $F
  for r in $(seq $reps); do
    CARRICK_RUN_ID=cost-$n-$r CARRICK_SOFT_CENSUS=$out/$n.$r.rec $bin run --platform linux/amd64 --vcpu soft --pull never --volume $out/$n:/hello:ro x86-soft-hello:latest > $n.$r.log 2>&1; rc=$?
    $bin debug soft-census --report-only $out/$n.$r.rec > $n.$r.json 2>/dev/null
    echo "$n rc=$rc links=$(grep -o '"links_written": [0-9]*' $n.$r.json | head -1 | cut -d' ' -f2) blocks=$(grep -o '"blocks": [0-9]*' $n.$r.json | head -1 | cut -d' ' -f2)"
  done
}
(row fib-switch -DROW_FIB_SWITCH) & (row syscall-loop -DROW_SYSCALL -DN=100000) & (row fault-loop -DROW_FAULT -DN=10000 -DREQUIRE_RF) & (row timer-loop -DROW_TIMER -DN=10000) & wait
