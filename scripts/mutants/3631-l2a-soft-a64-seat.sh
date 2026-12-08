#!/usr/bin/env bash
# Mutants of #3631 L2a: the soft A64 carrier seat and task binding
# (carrick-runtime executor/carrier/soft_a64.rs) and the armed engine entry
# (carrick-aarch64 Aarch64EngineCore::next_syscall_armed). Each production
# site is broken alone, and its seat witness must go red for its own reason.
#
#   M1 next_syscall_armed enters the bare vCPU, not through the token.
#   M2 load_image never writes the image onto the engine.
#   M3 load_image skips the binding's MM/ASID generation check.
#   M4 the seat's task-custody check accepts any task.
#   M5 a forward frame is accepted without being the engine's pending call:
#      the completion witness sees the engine's own refusal, not the seat's.
#   M5b the same mutant, through a retained forward: its service runs.
#   M6 the factory hands out any slot.
#   M7 restore_aarch64_task_state skips the destination EL1-control check.
#   M10 a non-mailbox backend refuses to install an absent continuation.
#   M11 a soft binding derives its generation from the state alone.
#   M12 a non-mailbox backend refuses to detach an absent continuation, so
#       the seat's save fails.
#   M8 finalize_soft_root_image skips the EL1 vectors (VBAR_EL1 unseeded),
#      so a production-seeded seat no longer passes that check.
#   M9 the seat serves a memory-model edit for a task it does not hold.
#   M9b the same deletion, with no task loaded at all.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Refuses a
# dirty tree and restores the mutated files on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
seat=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
engine=crates/carrick-aarch64/src/engine.rs
runner=crates/carrick-softcpu-aarch64-host/src/runner.rs
vmm=crates/carrick-aarch64/src/vmm.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$seat" "$engine" "$runner" "$vmm")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$seat" "$engine" "$runner" "$vmm"; }
trap restore EXIT

features=platform-linux,syscall-shim,test-support,carrier-pool-test-control
prefix=vcpu_loop::executor::carrier::soft_a64::tests::
witness() {
    cargo test --locked -p carrick-runtime --lib --no-default-features --features "$features" \
        -- --exact "$prefix$1" --nocapture --test-threads=1
}

replace() {
    local count
    count=$(FROM=$1 perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$3")
    if [ "$count" != 1 ]; then
        echo "mutant pattern matched $count times in $3: $1" >&2
        return 2
    fi
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

T1=soft_a64_seat_refuses_an_entry_armed_on_another_cpu
T2=soft_a64_binding_loads_and_saves_its_image_through_the_engine
T3=soft_a64_binding_refuses_a_stale_generation_and_leaves_the_seat_empty
T4=soft_a64_seat_refuses_a_task_it_does_not_hold
T5=soft_a64_seat_refuses_a_forward_frame_that_is_not_pending
T5b=soft_a64_seat_refuses_a_retained_forward_that_is_not_pending
T6=soft_a64_seat_factory_claims_slot_zero_once
T7=soft_a64_binding_refuses_a_destination_without_el1_controls
T8=soft_a64_seat_serves_the_memory_model_only_for_the_task_it_holds
T8b=soft_a64_seat_refuses_the_memory_model_with_no_task_loaded

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
for t in "$T1" "$T2" "$T3" "$T4" "$T5" "$T5b" "$T6" "$T7" "$T8" "$T8b"; do
    log="$logs/baseline-$t.log"
    if ! witness "$t" > "$log" 2>&1; then
        echo "BASELINE-FAILED $t (log: $log)"; tail -40 "$log"; exit 1
    fi
    grep -F -q "test result: ok. 1 passed" "$log" || {
        echo "BASELINE-RAN-NOTHING $t (log: $log)"; tail -40 "$log"; exit 1
    }
    echo "PASS baseline $t"
done

failed=0
mutant() {
    local name=$1 test=$2 expected=$3 file=$4 from=$5 to=$6 log="$logs/$1.log" rc=0
    replace "$from" "$to" "$file"
    witness "$test" > "$log" 2>&1 || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($test passed; log: $log)"; failed=1; return
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name ($test exited $rc without '$expected')"; tail -30 "$log"; failed=1; return
    fi
    echo "KILLED $name: $test exited $rc with '$expected'"
}

mutant M1 "$T1" "an entry armed on another CPU ran" "$engine" \
    'self.next_syscall_entering(&mut |vcpu| armed.run(vcpu))' \
    'self.next_syscall_entering(&mut |vcpu| { let _ = armed; crate::vmm::Aarch64Vcpu::run(vcpu) })'
mutant M2 "$T2" "the load left the engine's X19" "$seat" \
    '        seat.engine
            .overlay_task_state_on_live_executor(&state.cpu)?;
' ''
mutant M3 "$T3" "a stale image loaded" "$seat" \
    '        self.load.validate_state(state)?;
        seat.engine
' \
    '        seat.engine
'
mutant M4 "$T4" "an arm with no task loaded" "$seat" \
    '        if self.loaded == Some(task) {' \
    '        if self.loaded == Some(task) || task == task {'
mutant M5 "$T5" "the seat did not refuse a frame with no pending syscall" "$seat" \
    '        if owed && pending == Some(self.number) {' \
    '        if owed || pending.is_none() || pending == Some(self.number) {'
mutant M5b "$T5b" "a retained forward was served for a frame that is not pending" "$seat" \
    '        if owed && pending == Some(self.number) {' \
    '        if owed || pending.is_none() || pending == Some(self.number) {'
mutant M6 "$T6" "slot 1 is refused" "$seat" \
    '        if slot != SOFT_A64_SEAT_SLOT {' \
    '        if slot != SOFT_A64_SEAT_SLOT && slot > 1 {'
mutant M7 "$T7" "a destination without EL1 controls loaded" "$engine" \
    '        || destination.cpacr != boot.cpacr_el1
    {' \
    '        || destination.cpacr != boot.cpacr_el1
    {
    } else if false {'
mutant M8 "$T2" "destination executor invariant mismatch" "$runner" \
    '        .and_then(|img| img.with_el1_vectors_mailbox_clock(true, true, El1IrqMode::Gic))
        .and_then(AddressSpace::with_identity_page)' \
    '        .and_then(AddressSpace::with_identity_page)'
mutant M10 "$T2" "persistent executor mailbox attach" "$vmm" \
    '            None => Ok(()),' \
    '            None => Err(TrapError::Hypervisor("aarch64 backend does not support persistent executor mailbox attach".to_owned())),'
mutant M11 "$T3" "a binding over a stale ASID generation was issued" "$seat" \
    '        if state.cpu.task_identity() != (identity.mm.raw(), identity.asid_generation) {' \
    '        if false {'
mutant M9 "$T8" "a foreign task's memory-model edit was served" "$seat" \
    '        self.holding(task, "a memory-model edit")?;' \
    '        let _ = task;'
mutant M9b "$T8b" "a memory-model edit with no task loaded was served" "$seat" \
    '        self.holding(task, "a memory-model edit")?;' \
    '        let _ = task;'
mutant M12 "$T2" "persistent executor mailbox detach" "$vmm" \
    '            None => Ok(None),' \
    '            None => Err(TrapError::Hypervisor("aarch64 backend does not support persistent executor mailbox detach".to_owned())),'
exit "$failed"
