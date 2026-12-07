#!/usr/bin/env bash
# #3703 block-clock mutants: each one removes one property, or one production
# site, of the batched per-vCPU block accounting and must turn its witness red
# for the stated reason. Runs on Linux x86_64.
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
ORDER=a_counter_read_is_never_below_a_siblings_earlier_read
SKEW=sibling_read_trails_a_vcpu_mid_chain_by_at_most_the_skew_budget
CHAIN=chained_launch_keeps_the_shared_floor_inside_the_registry_budgets
INCHAIN=counter_read_inside_a_chain_includes_the_blocks_the_chain_retired
TIMER=timer_fires_on_unpublished_blocks_and_publishes_the_deadline
PARK=parking_in_hlt_publishes_the_blocks_the_vcpu_holds
LANELESS=a_block_floor_clock_attached_without_a_lane_still_counts_blocks
# The soft carrier's witness, through SoftRunner::run.
RUNNER=soft_runner_counter_reads_include_chained_and_sibling_blocks

# Two live vCPUs on the production worker path.
LIVE=two_live_vcpus_never_read_the_counter_below_a_siblings_earlier_read

witness() {
    if [ "$1" = "$RUNNER" ] || [ "$1" = "$LIVE" ]; then
        cargo test --locked -p carrick-vmm-soft --test soft_siblings -- --exact "$1"
    else
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer -- --exact "$1"
    fi
}

for t in "$BATCH" "$MONO" "$ORDER" "$SKEW" "$CHAIN" "$INCHAIN" "$TIMER" "$PARK" "$LANELESS" "$RUNNER" "$LIVE"; do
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
    local name="$1" test="$2" expected="$3" log="$LOG_DIR/$1-$2.log" rc=0
    python3 -I "$DIR/mutate.py" "$name"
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
run_mutant M1-fold-every-block "$CHAIN" "metric: SoftcpuBlockClockSharedWritesPerQuantum"
run_mutant M2-read-unpublished "$ORDER" "vCPU read"
run_mutant M2-read-unpublished "$MONO" "after vCPU"
# Guest exit 98: a read below the sibling's earlier read.
run_mutant M2-read-unpublished "$LIVE" "left: Some(98)"
run_mutant M3-double-batch "$SKEW" "by more than the budget"
run_mutant M3-double-batch "$CHAIN" "metric: SoftcpuBlockClockHeldBlocks"
run_mutant M4-poll-ignores-own-blocks "$TIMER" "assertion failed: matches!"
run_mutant M5-fire-unpublished "$TIMER" "but a sibling still reads"
run_mutant M6-no-settle-on-exit "$BATCH" "leaving the block loop must publish the blocks still held"
run_mutant M6-no-settle-on-exit "$RUNNER" "the read misses blocks the sibling or its own chain retired"
run_mutant M7-poll-publishes "$TIMER" "polling an unexpired timer published the batch"
run_mutant M8-park-unpublished "$PARK" "the parked halted vCPU still holds blocks its siblings cannot see"
run_mutant M12-unparked-hlt-unpublished "$PARK" "the unparked halted vCPU still holds blocks its siblings cannot see"
run_mutant M13-laneless-clock-counts-nothing "$LANELESS" "attached without a lane dropped its vCPU's blocks"
run_mutant M9-account-at-chain-exit "$INCHAIN" "misses blocks its own chain retired"
run_mutant M9-account-at-chain-exit "$SKEW" "lost the vCPU's own"
run_mutant M9-account-at-chain-exit "$CHAIN" "metric: SoftcpuBlockClockHeldBlocks"
# The floor has none of the chain's blocks, so the read is host time.
run_mutant M9-account-at-chain-exit "$RUNNER" "cpu 0 read host time, not the floor"
run_mutant M10-never-fold-on-batch "$CHAIN" "never reached the shared floor"
run_mutant M11-peer-off-the-shared-clock "$RUNNER" "cpu 1 read host time, not the floor"
# Guest exit 98: the peer reads another counter, below its sibling's.
run_mutant M11-peer-off-the-shared-clock "$LIVE" "left: Some(98)"
run_mutant M14-slot0-off-the-shared-clock "$RUNNER" "cpu 0 read host time, not the floor"
