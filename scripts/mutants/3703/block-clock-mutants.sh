#!/usr/bin/env bash
# #3703 block-clock mutants: each one removes one property of the batched
# per-vCPU block accounting and must turn its witness red for the stated
# reason. Runs on Linux x86_64.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

DIR="scripts/mutants/3703"
LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/3703-block-clock-mutants}"
mkdir -p "$LOG_DIR"
trap 'git checkout HEAD -- crates/' EXIT

BATCH=running_vcpu_folds_block_ticks_into_the_shared_floor_in_batches
MONO=guest_tsc_reads_stay_monotonic_across_two_running_vcpus
SKEW=sibling_read_trails_a_running_vcpu_by_at_most_the_skew_budget
TIMER=timer_fires_on_unpublished_blocks_and_publishes_the_deadline
PARK=parking_in_hlt_publishes_the_blocks_the_vcpu_holds

witness() {
    cargo test --locked --release -p carrick-softcpu-x86 --test softcpu_apic_timer -- --exact "$1"
}

for t in "$BATCH" "$MONO" "$SKEW" "$TIMER" "$PARK"; do
    log="$LOG_DIR/baseline-$t.log"
    witness "$t" > "$log" 2>&1 || {
        echo "BASELINE-FAILED $t (log: $log)" >&2
        exit 1
    }
    # A cfg-disabled binary or an unmatched filter runs no test and exits 0.
    grep -F -q "test result: ok. 1 passed" "$log" || {
        echo "BASELINE-RAN-NOTHING $t (log: $log)" >&2
        exit 1
    }
    echo "PASS baseline $t"
done

run_mutant() {
    local name="$1" test="$2" expected="$3" log="$LOG_DIR/$1.log" rc=0
    python3 "$DIR/mutate.py" "$name"
    witness "$test" > "$log" 2>&1 || rc=$?
    git checkout HEAD -- crates/
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($test passed; log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name ($test exited $rc without '$expected'; log: $log)" >&2
        exit 1
    fi
    echo "KILLED $name rc=$rc ($test: $expected)"
}

run_mutant M1-fold-every-block "$BATCH" "a running vCPU wrote the shared floor inside its batch"
run_mutant M2-read-unpublished "$MONO" "after vCPU"
run_mutant M3-double-batch "$SKEW" "by more than the budget"
run_mutant M4-poll-ignores-own-blocks "$TIMER" "assertion failed: matches!"
run_mutant M5-fire-unpublished "$TIMER" "but a sibling still reads"
run_mutant M6-no-settle-on-exit "$BATCH" "leaving the block loop must publish the 22 blocks still held"
run_mutant M7-poll-publishes "$TIMER" "polling an unexpired timer published the batch"
run_mutant M8-park-unpublished "$PARK" "the parked vCPU still holds blocks its siblings cannot see"
