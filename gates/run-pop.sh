#!/usr/bin/env bash
set -u
for n in 09 10 11 12 13 14; do
  run_id="ev3623-8-${n}"
  mkdir -p "gates/census-${n}"
  CARRICK_RUN_ID="$run_id" CARRICK_EXPOSED_CPUS=8 CARRICK_ALLOW_LOAD=1 CARRICK_EL1_CENSUS="/var/tmp/3623-evidence/gates/census-${n}" CARRICK_HOME=/var/tmp/3623-evidence/gates/home CARRICK_XTASK_BIN=/var/tmp/3623-evidence/target/debug/carrick-xtask timeout -k 5 20 just lease gate target/debug/carrick run --json --platform linux/amd64 --pull never --volume /var/tmp/3623-evidence/gates/x86_threads_vfork_exec_readers:/hello:ro x86-kvm-hello:latest > "gates/run8-${n}.log" 2>&1
  rc=$?
  echo "$rc" > "gates/run8-${n}.rc"
  scripts/sudo/kill.sh "$run_id" > "gates/run8-${n}-reap.log" 2>&1
  reap_rc=$?
  printf 'run=%s exit=%s reap=%s\n' "$run_id" "$rc" "$reap_rc"
  if [ "$reap_rc" -ne 0 ]; then exit "$reap_rc"; fi
done
