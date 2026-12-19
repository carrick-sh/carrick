#!/bin/bash
# loop.sh <binary> <outdir> <runs> <parallel> <hogs> [taskset-cpus] [test-filter-mode]
# mode: exact (default) runs the one test; full runs the whole binary.
BIN=$1; OUT=$2; RUNS=$3; PAR=$4; HOGS=$5; CPUS=${6:-}; MODE=${7:-exact}
WATCH=${WATCH:-30}
mkdir -p "$OUT"
export CARRICK_ALLOW_LOAD=1 CARRICK_SOFT_SIBLING_DIAG=1
hogpids=()
for ((h=0; h<HOGS; h++)); do
  if [ -n "$CPUS" ]; then taskset -c "$CPUS" sh -c 'while :; do :; done' & else sh -c 'while :; do :; done' & fi
  hogpids+=($!)
done
trap 'kill ${hogpids[@]} 2>/dev/null' EXIT
one() {
  local i=$1 log="$OUT/run-$1.log" args
  if [ "$MODE" = full ]; then args=(); else args=(--exact guest_simd_state_crosses_every_boundary_in_one_process --nocapture); fi
  if [ -n "$CPUS" ]; then taskset -c "$CPUS" "$BIN" "${args[@]}" >"$log" 2>&1 & else "$BIN" "${args[@]}" >"$log" 2>&1 & fi
  local pid=$!
  local t=0
  while kill -0 $pid 2>/dev/null; do
    sleep 0.2; t=$((t+1))
    if [ $t -ge $((WATCH*5)) ]; then
      echo "HANG run $i pid $pid" >> "$OUT/summary.txt"
      # Capture every thread (including test-harness children) of the hung process.
      for p in $pid $(pgrep -P $pid); do
        gdb -p $p -batch -x "$(dirname "$0")/hang.gdb" > "$OUT/hang-$i-$p.bt" 2>&1
        if [ ! -e "$OUT/core.taken" ]; then touch "$OUT/core.taken"; gcore -o "$OUT/core-$i" $p > /dev/null 2>&1; fi
      done
      kill -KILL $pid; wait $pid
      return
    fi
  done
  wait $pid; local rc=$?
  echo "run $i rc $rc" >> "$OUT/summary.txt"
}
for ((i=0; i<RUNS; i+=PAR)); do
  wave=()
  for ((j=0; j<PAR && i+j<RUNS; j++)); do one $((i+j)) & wave+=($!); done
  wait "${wave[@]}"
done
kill ${hogpids[@]} 2>/dev/null
echo "DONE runs=$(grep -c '^run\|^HANG' $OUT/summary.txt) hangs=$(grep -c '^HANG' $OUT/summary.txt) fails=$(grep -c 'rc [1-9]' $OUT/summary.txt)" | tee -a "$OUT/summary.txt"
