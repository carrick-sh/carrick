#!/usr/bin/env bash
# #3918 single-site mutants for soft A64's NativeFatal IPC owner-wait cancel
# (`SoftA64ExitService::settle_ipc_drive_outcome` ->
# `cancel_native_owner_wait` -> shared `owner_wait::transfer_native_fatal`).
# Linux arm64 only (the soft-a64-dispatch workflow's host). Each mutant
# breaks one production site; the named carrick-runtime lib row must turn
# red for it.
#   M1 the seat-holds-the-task check is deleted.
#   M2 a HostTrap cancel without its frame is not refused.
#   M3 a HostTrap frame is not checked against the engine's pending syscall.
#   M4 a HostEl0 cancel naming a forward is not refused.
#   M5 the idle park is left before the fallible transfer.
#   M6 the arm is reverted to main's thread exit with status 0.
#   M7 transfer_native_fatal skips the host-signal ingress publish.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/3918-soft-native-owner-cancel-mutants}"
mkdir -p "$LOG_DIR"
trap 'git checkout HEAD -- crates/' EXIT

SOFT=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
SHARED=crates/carrick-runtime/src/vcpu_loop/owner_wait.rs
FILTER=soft_a64_native_fatal_owner_cancel
ROWS=6
PREFIX="test vcpu_loop::executor::carrier::soft_a64::tests::soft_a64_native_fatal_owner_cancel"

venue() {
    local log="$1"
    CARRICK_SOFT_A64_TESTS=lib CARRICK_SOFT_A64_LOG_DIR="$LOG_DIR/venue-$(basename "$log" .log)" \
        just test-soft-a64-runtime "$FILTER" > "$log" 2>&1
}

mutate() {
    local file="$1" from="$2" to="$3"
    grep -F -q -- "${from%%$'\n'*}" "$file" || { echo "MUTANT-SITE-MISSING $file: $from" >&2; exit 1; }
    FROM="$from" TO="$to" perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$file"
    ! git diff --quiet -- "$file" || { echo "MUTANT-NO-CHANGE $file: $from" >&2; exit 1; }
}

log="$LOG_DIR/baseline.log"
venue "$log" || { echo "BASELINE-FAILED (log: $log)" >&2; cat "$log"; exit 1; }
grep -F -q "test result: ok. $ROWS passed" "$log" || { echo "BASELINE-RAN-WRONG-COUNT (log: $log)" >&2; cat "$log"; exit 1; }
grep -F "$PREFIX" "$log"
echo "PASS baseline ($ROWS rows)"

run_mutant() {
    local name="$1" row="$2" log="$LOG_DIR/$1.log" rc=0
    venue "$log" || rc=$?
    git checkout HEAD -- crates/
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name (log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q -- "${PREFIX}_${row} ... FAILED" "$log"; then
        echo "WRONG-REASON $name (exit $rc without ${row} FAILED; log: $log)" >&2
        grep -E "FAILED|error(\[|:)" "$log" | head -20 >&2 || true
        exit 1
    fi
    echo "KILLED $name rc=$rc: $(grep -F -- "${PREFIX}_" "$log" | grep FAILED | tr '\n' ';')"
    grep -h -E "panicked at|refused|assertion" "$log" | head -4 || true
}

mutate "$SOFT" '        seat.holding(task, "a native owner cancel")?;
' ''
run_mutant M1 refuses_a_task_it_does_not_hold

mutate "$SOFT" 'return Err(TrapError::Hypervisor(
                    "soft A64 HostTrap native owner cancel lost' 'let _ = (TrapError::Hypervisor(
                    "soft A64 HostTrap native owner cancel lost'
run_mutant M2 refuses_a_host_trap_without_its_frame

mutate "$SOFT" '(NativeOwnerWaitOrigin::HostTrap, Some(frame)) => frame.check_pending(seat)?,' \
    '(NativeOwnerWaitOrigin::HostTrap, Some(_frame)) => {}'
run_mutant M3 refuses_a_host_trap_frame_that_is_not_pending

mutate "$SOFT" 'return Err(TrapError::Hypervisor(format!(
                    "soft A64 HostEl0 native owner cancel names forward' 'let _ = (TrapError::Hypervisor(format!(
                    "soft A64 HostEl0 native owner cancel names forward'
run_mutant M4 refuses_a_host_el0_cancel_naming_a_forward

mutate "$SOFT" '        crate::vcpu_loop::owner_wait::transfer_native_fatal(
            seat.engine_mut()?,' '        seat.idle_parked = false;
        crate::vcpu_loop::owner_wait::transfer_native_fatal(
            seat.engine_mut()?,'
run_mutant M5 keeps_the_idle_park_when_the_engine_refuses

mutate "$SOFT" 'self.cancel_native_owner_wait(lane.seat_mut(), task, context, origin, frame)' \
    'Self::settle_thread_exit(lane, binding, context, GuestExitStatus::from_linux_code(0))'
run_mutant M6 transfers_to_native_custody

mutate "$SHARED" '    super::signal_ingress_producer::publish_loaded_ingress(ingress, context, host_signal)?;' \
    '    let _ = (ingress, context, host_signal);'
run_mutant M7 transfers_to_native_custody

echo "ALL 7 MUTANTS KILLED"
