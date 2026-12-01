#!/usr/bin/env bash
# #3368 S1 mutants: each must make its witness fail for the stated reason.
# LOG_DIR (default: $TMPDIR or /tmp, under 3368-s1-mutants) gets one log per run.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

DIR="scripts/mutants/3368-s1"
LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/3368-s1-mutants}"
mkdir -p "$LOG_DIR"

restore() {
    git checkout HEAD -- crates/ scripts/dtrace/soft-handoff-forced.d
}
trap restore EXIT

witness() {
    case "$1" in
    arbiter::*) cargo test --locked -p carrick-softmmu --lib -- --exact "$1" ;;
    dispatch::*) cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact "$1" ;;
    *) cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact "$1" ;;
    esac
}

run_baseline() {
    local name="$1"
    local test="$2"
    local log="$LOG_DIR/$name.log"
    echo "=== Baseline: $name ($test) ==="
    local rc=0
    witness "$test" > "$log" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "BASELINE-FAILED $name ($test exited $rc; log: $log)" >&2
        exit 1
    fi
    echo "PASS $name ($test)"
}

run_mutant() {
    local name="$1"
    local test="$2"
    local expected="$3"
    local log="$LOG_DIR/$name.log"
    echo "=== Mutant: $name -> expected red on $test ==="
    python3 "$DIR/mutate.py" "$name"
    local rc=0
    witness "$test" > "$log" 2>&1 || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($test passed; log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name ($test exited $rc without '$expected'; log: $log)" >&2
        exit 1
    fi
    echo "KILLED $name ($expected)"
}

W1=two_soft_seats_are_kicked_independently
W2=a_spinning_seat_hands_the_stage2_borrow_to_a_waiting_seat
W3=a_store_exclusive_after_a_hand_off_fails
W3R=a_store_exclusive_across_a_kicked_return_fails
W3P=a_store_exclusive_across_a_wfi_park_fails
W4=each_soft_seat_reads_its_own_affinity
W4B=a_soft_seat_past_slot_15_reads_the_shared_affinity_layout
W5=a_host_borrow_kicks_the_seat_that_holds_the_run
W6=a_host_stage2_write_kicks_the_running_seat_and_then_succeeds
W7=an_sgi_to_the_sibling_wakes_only_the_sibling
W8=two_spinning_seats_keep_handing_the_borrow_to_each_other
W9=two_soft_seats_finish_their_ll_sc_increments_with_no_failed_store_exclusive
D1=dispatch::tests::a_requested_hand_off_waits_for_the_quantum
U1=arbiter::tests::a_host_borrower_asks_the_running_holder_and_then_borrows
U2=arbiter::tests::a_run_that_takes_the_borrow_while_another_waits_asks_itself
U3=arbiter::tests::runs_take_the_borrow_in_ticket_order
U4=arbiter::tests::one_thread_may_hold_two_arbiters_borrows
U5=arbiter::tests::a_held_borrow_stays_nested_after_another_arbiters_release
U6=arbiter::tests::a_run_that_hands_off_and_retakes_queues_behind_a_waiting_host
U7=arbiter::tests::a_host_fast_path_never_takes_a_borrow_a_queued_run_is_owed
W10=a_cross_seat_sgi_reaches_its_target_before_the_writers_next_block
W11=a_cross_seat_sgi_keeps_the_writers_exclusive_monitor
W12=a_guest_sending_sgis_without_end_still_meets_its_block_bound
W13=a_host_borrow_waits_at_most_quantum_plus_cap_blocks
W14=a_seat_gets_a_fresh_tenure_quantum_after_a_hand_off
W15=a_seat_gets_a_fresh_tenure_quantum_after_a_wfi_park
W16=soft_handoff_forced_probe_and_dtrace_script_are_wired

for w in W1 W2 W3 W3R W3P W4 W4B W5 W6 W7 W8 W9 W10 W11 W12 W13 W14 W15 W16 D1 U1 U2 U3 U4 U5 U6 U7; do
    run_baseline "baseline-$w" "${!w}"
done

run_mutant M1 "$W1" "left on another seat's kick before its WFI"
run_mutant M2 "$W2" "the spinning seat kept the stage-2 borrow"
run_mutant M3R "$W3R" "vCPU 0's store-exclusive across the kicked return fails"
run_mutant M3P "$W3P" "vCPU 0's store-exclusive across the WFI park fails"
run_mutant M4 "$W4" "left: 2147483648"
run_mutant M5 "$W5" "its holder, vCPU 1, was not kicked"
run_mutant M6 "$W6" "the write is not now, never refused"
run_mutant M7 "$W7" "the SGI never woke vCPU 1"
run_mutant M8 "$W4B" "left: (2147483663, 2147483664)"
run_mutant M9 "$W2" "the spinning seat kept the stage-2 borrow"
run_mutant M10 "$W8" "both spinning seats keep getting the borrow back"
run_mutant M11 "$W7" "the SGI is not pending on its writer, before or after delivery"
run_mutant M5 "$U1" "running holder never saw request_handoff"
run_mutant M12 "$U5" "re-borrowing the held arbiter waited for itself"
run_mutant M13 "$W2" "a nested seat borrow on one thread"
run_mutant M14 "$U4" "type annotations needed"
run_mutant M3B "$W3" "vCPU 0's store-exclusive after the hand-off fails"
run_mutant M15 "$W2" "only the final kick ended vCPU 0's run, never the hand-off"
run_mutant M16 "$U7" "the host's fast path took the borrow the queued run was owed"
run_mutant M17 "$U6" "the re-entering run took the borrow ahead of the waiting host borrower"
run_mutant M18 "$W3" "round 1: each open window withheld the hand-off CAP times"
run_mutant M19 "$W3" "the spinning seat kept the stage-2 borrow"
run_mutant M20 "$W3" "the spinning seat kept the stage-2 borrow"
run_mutant M21 "$D1" "the hand-off waits for the run's quantum of blocks"
run_mutant M22 "$W3" "round 2: each open window withheld the hand-off CAP times"
run_mutant M25 "$W9" "handed the borrow on at most once per 256 blocks"
run_mutant M26 "$W10" "vCPU 0's next block ran only after its SGI reached vCPU 1's seat"
run_mutant M27 "$W10" "vCPU 0's next block ran only after its SGI reached vCPU 1's seat"
run_mutant M28 "$W11" "store-exclusive succeeded across its SGI stop"
run_mutant M29 "$W12" "the SGI loop outran its run's block bound"
run_mutant M30 "$W12" "the run met its bound after exactly 16 blocks"
run_mutant M31 "$W14" "every hand-off must grant a fresh"
run_mutant M32 "$W15" "waking from WFI must grant a fresh"
run_mutant M33 "$W14" "hand-offs must not end run() via budget"
run_mutant M34 "$W16" "facade.rs must emit carrick_kernel::probes::soft_handoff_forced"
run_mutant M35 "$W14" "post-handoff epoch 2 ran"
run_mutant M36 "$W16" "soft-handoff-forced.d must count carrick*:::soft-handoff-forced"
run_mutant M37 "$W16" "compiled test binary must embed the real carrick:soft-handoff-forced USDT probe descriptor"
run_mutant M38 "$W16" "soft-handoff-forced.d BEGIN clause must only initialize started = 1"
# M23 and M24 die only on boot_probe's native-chain witnesses, which need
# the aarch64 Linux host JIT: run them there with native-mutants.sh.
