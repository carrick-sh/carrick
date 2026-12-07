#!/usr/bin/env bash
# #3703 block-clock mutants: each one deletes or weakens one fold site of the
# flush-before-read block accounting and must turn its witness red for the
# stated reason. Runs on Linux x86_64.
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
ORDER=a_counter_read_is_never_below_a_siblings_earlier_read
SKEW=sibling_read_trails_a_vcpu_mid_chain_by_at_most_the_skew_budget
CHAIN=chained_launch_keeps_the_shared_floor_inside_the_registry_budgets
INCHAIN=counter_read_inside_a_chain_includes_the_blocks_the_chain_retired
MSRREAD=ia32_tsc_msr_read_inside_a_chain_includes_the_blocks_the_chain_retired
LAPICREAD=lapic_timer_count_read_inside_a_chain_includes_the_blocks_the_chain_retired
ARMED=timer_armed_on_unpublished_blocks_expires_a_full_count_later
TSCWRITE=ia32_tsc_write_does_not_gain_the_blocks_retired_before_it
TIMER=timer_fires_on_unpublished_blocks_and_publishes_the_deadline
FALLBACK=timer_poll_publishes_to_a_clock_that_cannot_count_unpublished_blocks
PARK=parking_in_hlt_publishes_the_blocks_the_vcpu_holds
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

for t in "$BATCH" "$ORDER" "$SKEW" "$CHAIN" "$INCHAIN" "$MSRREAD" "$LAPICREAD" "$ARMED" \
    "$TSCWRITE" "$TIMER" "$FALLBACK" "$PARK" "$RUNNER" "$LIVE"; do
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

# MsrFile::retire_block: the 64-block batch.
run_mutant M1-fold-every-block "$BATCH" "a running vCPU wrote the shared floor inside its batch"
run_mutant M1-fold-every-block "$CHAIN" "metric: SoftcpuBlockClockSharedWritesPerQuantum"
run_mutant M3-double-batch "$SKEW" "by more than the budget"
run_mutant M3-double-batch "$CHAIN" "metric: SoftcpuBlockClockHeldBlocks"
run_mutant M10-never-fold-on-batch "$CHAIN" "never reached the shared floor"
# MsrFile::read_tsc: RDTSC, RDMSR(IA32_TSC), LAPIC access and the deadline set there.
run_mutant M2-read-unpublished "$INCHAIN" "misses blocks its own chain retired"
run_mutant M2-read-unpublished "$MSRREAD" "the second IA32_TSC read"
run_mutant M2-read-unpublished "$LAPICREAD" "it misses blocks the chain retired"
run_mutant M2-read-unpublished "$ARMED" "its deadline was computed without the blocks the vCPU held"
run_mutant M2-read-unpublished "$SKEW" "lost the vCPU's own"
run_mutant M2-read-unpublished "$RUNNER" "cpu 0 read host time, not the floor"
# WRMSR(IA32_TSC).
run_mutant M15-tsc-write-unpublished "$TSCWRITE" "those the vCPU retired before the write"
# The timer poll: MsrFile::poll_tsc, MonotonicTscClock::peek_tsc, the fallback.
run_mutant M4-poll-ignores-own-blocks "$TIMER" "assertion failed: matches!"
run_mutant M4-poll-ignores-own-blocks "$ARMED" "the timer fired late"
run_mutant M16-peek-ignores-own-blocks "$TIMER" "assertion failed: matches!"
run_mutant M16-peek-ignores-own-blocks "$ARMED" "the timer fired late"
run_mutant M17-peek-declines "$TIMER" "polling an unexpired timer published the batch"
run_mutant M7-poll-publishes "$TIMER" "polling an unexpired timer published the batch"
run_mutant M18-poll-fallback-unpublished "$FALLBACK" "the poll read a clock that had not been given the vCPU's blocks"
# poll_apic_timer: publish when the timer fires.
run_mutant M5-fire-unpublished "$TIMER" "but a sibling still reads"
# RunningMachine::drop and wait_for_apic_event.
run_mutant M6-no-publish-on-exit "$BATCH" "leaving the block loop must publish the blocks still held"
run_mutant M6-no-publish-on-exit "$RUNNER" "the read misses blocks the sibling or its own chain retired"
run_mutant M8-halt-unpublished "$PARK" "the parked halted vCPU still holds blocks its siblings cannot see"
# run_chain: count each block as it retires (#3709 counted at chain exit).
run_mutant M9-account-at-chain-exit "$INCHAIN" "misses blocks its own chain retired"
run_mutant M9-account-at-chain-exit "$SKEW" "lost the vCPU's own"
run_mutant M9-account-at-chain-exit "$CHAIN" "metric: SoftcpuBlockClockHeldBlocks"
run_mutant M9-account-at-chain-exit "$RUNNER" "cpu 0 read host time, not the floor"
# MonotonicTscClock::account_blocks: the shared floor's add.
run_mutant M13-floor-drops-publication "$CHAIN" "never reached the shared floor"
# Guest exit 90: host time, not the block floor, decided the reads.
run_mutant M13-floor-drops-publication "$LIVE" "left: Some(90)"
# SoftCarrier::set_execution_clock (test-support): both vCPUs on one counter.
run_mutant M11-peer-off-the-shared-clock "$RUNNER" "cpu 1 read host time, not the floor"
# Guest exit 98: the peer reads another counter, below its sibling's.
run_mutant M11-peer-off-the-shared-clock "$LIVE" "left: Some(98)"
run_mutant M14-slot0-off-the-shared-clock "$RUNNER" "cpu 0 read host time, not the floor"
