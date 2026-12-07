#!/usr/bin/env bash
# Mutants of #3631 layer 1: the soft A64 root loop split into the shared
# lane's three steps (`SoftRootLane::prepare_entry`, `enter_soft_root`,
# `SoftRootLane::service_stop`). Each step is deleted or broken alone, and
# the production-entry `soft_zone` population (the ignored witnesses that
# boot the production EL1 image through `run_single_process`) must go red.
#
#   M1 prepare_entry: drop the pre-entry host-signal publication. A host
#      SIGTERM aimed at a spinning root is never published to the ring.
#   M2 enter_soft_root: ignore the zone's settled exit and report every
#      exit as the root's own. EL1's idle exit with the root parked is no
#      longer served, so a ring futex wait never reaches its timer.
#   M3 service_stop: the native root exit reports its status off by one.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Finds the
# production EL1 ELF built by the workflow unless CARRICK_A64_ELF is set.
# Refuses a dirty tree and restores `runner.rs` on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
runner=crates/carrick-softcpu-aarch64-host/src/runner.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$runner")" ]; then
    echo "refusing to mutate a dirty tree: $runner is modified" >&2
    exit 2
fi
if [ -z "${CARRICK_A64_ELF:-}" ]; then
    elf=$(find "${CARGO_TARGET_DIR:-target}/debug/build" \
        -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
        -type f -print -quit 2>/dev/null || true)
    [ -n "$elf" ] || { echo "NOT RUN: no production EL1 ELF; set CARRICK_A64_ELF" >&2; exit 1; }
    case $elf in /*) ;; *) elf="$repo/$elf" ;; esac
    export CARRICK_A64_ELF=$elf
fi
witness="cargo test --release -p carrick-softcpu-aarch64-host --test soft_zone -- --ignored --nocapture --test-threads=1"

restore() { git checkout -- "$runner"; }
trap restore EXIT

replace() {
    local count
    count=$(FROM=$1 perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$3")
    if [ "$count" != 1 ]; then
        echo "mutant pattern matched $count times in $3: $1" >&2
        return 2
    fi
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

m1_from='        (self.signal_publish_hook)(SoftSignalPublishSite::PreEntry, &pre_ctx, &mut || {
            publish_soft_host_signals(engine, dispatcher, &pre_ctx, &mut self.external_signals)
        })?;
'
m1_to=''
m2_from='            let exit = zone.settle_exit()?;
'
m2_to='            let _ = zone.settle_exit()?;
            let exit = SoftZoneExit::Root;
'
m3_from='                    self.finished(engine, dispatcher, exit_code, None),'
m3_to='                    self.finished(engine, dispatcher, exit_code + 1, None),'

run() {
    local log="$logs/$1.log"
    if $witness > "$log" 2>&1; then
        echo pass
    elif grep -q '^test result: FAILED' "$log"; then
        echo fail
    else
        echo norun
    fi
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
case $(run baseline) in
pass) echo "baseline green: $witness" ;;
*) echo "baseline NOT GREEN (see $logs/baseline.log)"; tail -40 "$logs/baseline.log"; exit 1 ;;
esac
grep -h '^test result' "$logs/baseline.log" || true

status=0
mutant() {
    local name=$1 from=$2 to=$3
    replace "$from" "$to" "$runner"
    case $(run "$name") in
    pass) echo "$name SURVIVED (see $logs/$name.log)"; status=1 ;;
    fail) echo "$name killed (exit non-zero, test result FAILED):"
        grep -h -E '^test .* FAILED$|^test result' "$logs/$name.log" || true
        grep -h -E 'panicked at|assertion|left:|right:' "$logs/$name.log" | head -8 || true ;;
    norun) echo "$name NOT RUN: no failing test result (see $logs/$name.log)"; tail -20 "$logs/$name.log"; status=1 ;;
    esac
    restore
}
mutant M1 "$m1_from" "$m1_to"
mutant M2 "$m2_from" "$m2_to"
mutant M3 "$m3_from" "$m3_to"
exit "$status"
