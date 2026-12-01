#!/usr/bin/env bash
# #3398 claim -> witness -> mutant runner. Each mutant edits one production
# site, runs the witnesses that claim it, and must make at least one fail.
# Prints "KILLED <name>" or "SURVIVED <name>"; exits non-zero on a survivor.
# Run from the repository root on a clean tree; restores every file it edits.
set -u
cd "$(git rev-parse --show-toplevel)"
LOG=${MUTANT_LOG:-/tmp/3398-mutants.log}
: > "$LOG"
survivors=0

mutate() {
  local name=$1 file=$2 test_crate=$3 filter=$4 old=$5 new=$6
  mutate_target "$name" "$file" "$test_crate" --lib "$filter" "$old" "$new"
}

# As `mutate`, with the Cargo test target named (`--lib` or `--test <name>`).
mutate_target() {
  local name=$1 file=$2 test_crate=$3 target=$4 filter=$5 old=$6 new=$7
  python3 - "$file" "$old" "$new" <<'EOF' || { echo "APPLY-FAILED $name"; survivors=$((survivors+1)); return; }
import sys
path, old, new = sys.argv[1:4]
s = open(path).read()
if s.count(old) != 1:
    sys.exit(f"{path}: {s.count(old)} matches")
open(path, 'w').write(s.replace(old, new))
EOF
  echo "=== $name" >> "$LOG"
  local tmp_out
  tmp_out=$(mktemp)
  if ! cargo test --no-run -q -p "$test_crate" $target >> "$LOG" 2>&1; then
    echo "COMPILE-FAILED $name"; survivors=$((survivors+1))
  elif cargo test -q -p "$test_crate" $target -- --test-threads=1 $filter > "$tmp_out" 2>&1; then
    cat "$tmp_out" >> "$LOG"
    echo "SURVIVED $name"; survivors=$((survivors+1))
  elif ! grep -qE "test result: FAILED\.|error: test failed" "$tmp_out"; then
    cat "$tmp_out" >> "$LOG"
    echo "NO-TEST-FAILED $name"; survivors=$((survivors+1))
  else
    cat "$tmp_out" >> "$LOG"
    echo "KILLED $name"
  fi
  rm -f "$tmp_out"
  git checkout -- "$file"
}

SVC=crates/carrick-el1-linux/src/native_process_runtime/service.rs
NPR=crates/carrick-el1-linux/src/native_process_runtime.rs
FAULT=crates/carrick-el1/src/fault.rs
P03="ipc_copy_selection_contention_withdraws_and_reselects"

# P0-3: the adapter's contention keeps its selection on the lane.
mutate KeepOnBusy $SVC carrick-el1-linux "$P03" \
'            Err(error) => {
                self.cancel_unpublished_fault(operation, fault_sequence);
                return Err(error);
            }' \
'            Err(error) => {
                if !matches!(error, NativeProcessError::Busy) {
                    self.cancel_unpublished_fault(operation, fault_sequence);
                }
                return Err(error);
            }'

# P0-3: the contended drain keeps the old sequence owed.
mutate RetryOldSequence $NPR carrick-el1-linux "$P03" \
'        let preparation = *preparation;
        match self.begin_adapter_service(' \
'        let preparation = *preparation;
        let kept = (preparation.service, preparation.sequence, preparation.identity);
        self.adapter_ready = Some(Box::new(service::AdapterPreparation {
            service: kept.0,
            sequence: kept.1,
            identity: kept.2,
            reply: None,
        }));
        match self.begin_adapter_service('

# P0-3: the copy does not reserve its reply before it selects.
mutate ReplyNotReserved $NPR carrick-el1-linux "$P03" \
'            Some(sequence),
            Some(reply.zeroed()),
        );' \
'            Some(sequence),
            None,
        );'

# P0-4: a broken invariant is forwarded instead of ending the run.
mutate ForwardBroken $FAULT carrick-el1 "unselected_cow_supply" \
'                                ServiceRefusal::Broken(reason) => fault_supply_broken(reason),' \
'                                ServiceRefusal::Broken(_) => {}'

# P0-4: an occupied lane is treated as contention.
mutate OccupiedLaneNotNow $FAULT carrick-el1 "unselected_cow_supply cow_supply_steps_answer_by_type" \
'            Self::Publish { .. } => broken(Broken::FaultSupplyLaneOccupied),' \
'            Self::Publish { .. } => ServiceRefusal::Rerun,'

# P0-4: the window's Linux cause is the syndrome's, not the root's.
mutate WindowCauseSwapped $FAULT carrick-el1 "cow_supply_steps_answer_by_type" \
'            MmError::Fault if mapped => Self::Access,
            MmError::Fault => Self::Unmapped,' \
'            MmError::Fault => Self::Access,'

FORK=crates/carrick-el1-linux/src/mm_portal/fork.rs
X86SVC=crates/carrick-x86-cpl0-host/src/cpl0_native_service.rs
GATE="owner_fork_waits_for_a_bound_fault_selection_then_publishes"
DROP="fatal_cancellation_during_signal_frame_supply_clears_retained_delivery"

# #3422: the fork gate reads lanes only (the model's ForkSeesLanesOnly).
mutate ForkSeesLanesOnly $FORK carrick-el1-linux "$GATE" \
'        if self.spaces.bound_selections(index) != 0 {' \
'        if false && self.spaces.bound_selections(index) != 0 {'
mutate_target ForkSeesLanesOnlyX86 $FORK carrick-core "--test x86_acceleration" \
"compact_native_fork_waits_for_a_bound_fault_selection_then_publishes" \
'        if self.spaces.bound_selections(index) != 0 {' \
'        if false && self.spaces.bound_selections(index) != 0 {'

# P0-1: the fault policy exposes an uncounted selection on the CPU lane.
mutate SelectNotCounted "$FAULT" carrick-el1-linux "arm_fork_waits_for_unbound_fault_selection" \
'            editor
                .publish_selection(|| {
                    slot.publish_fault_selection(window.operation.sequence.get(), window)
                })' \
'            slot.publish_fault_selection(window.operation.sequence.get(), window)'

# #3422: the reply receives the selection without its count.
mutate BindNotCounted "$SVC" carrick-el1-linux "$DROP" \
'            reply.bound = Some((counted, sequence));' \
'            reply.release.release_selection(counted);
            reply.bound = Some((counted, sequence));'

# #3422: the reply's drop withdraws without releasing (TakeWithoutRelease's
# ring-side twin): the count stays and a waiting fork is never woken.
mutate DropWithoutRelease $SVC carrick-el1-linux "$DROP" \
'            self.release.release_selection(mm);
        }
    }
}' \
'            let _ = mm;
        }
    }
}'

# #3422: the host's take does not give the selection back (TakeWithoutRelease).
mutate TakeWithoutRelease $X86SVC carrick-x86-cpl0-host \
"service_native_notice_treats_raced_window_publication_as_supplied" \
'                if selected.is_some() {
                    self.release_taken_selection(' \
'                if false {
                    self.release_taken_selection('

# P0-3 (review P2): a re-dispatched adapter keeps its preparation with the
# sequence cleared, and publishes a fault request carrying no selection.
mutate RerunWithNoSelection $NPR carrick-el1-linux "$P03" \
'        let preparation = *preparation;
        match self.begin_adapter_service(' \
'        let preparation = *preparation;
        self.adapter_ready = Some(Box::new(service::AdapterPreparation {
            service: preparation.service,
            sequence: None,
            identity: preparation.identity,
            reply: None,
        }));
        match self.begin_adapter_service('

# Review P2: a terminal adapter failure abandons a live lane selection.
mutate AbandonWithoutWithdraw "$SVC" carrick-el1-linux "ipc_copy_selection_abandon_withdraws" \
'            self.cancel_unpublished_fault(preparation.service, preparation.sequence);' ''

# P0-2: an owner fork wait is turned into -EAGAIN instead of parking.
mutate_target OwnerForkWaitAsErrno crates/carrick-runtime/src/vcpu_loop/binding.rs carrick-runtime \
"--no-default-features --features platform-linux --lib" \
"serial_host_owner_fork_wait_parks_until_selection_release_and_redispatches" \
'            (quiesce::PreparedInProcessFork::ParkOnOwner(wait), Some(frame)) => self
                .owner_memory_park(
                    engine,
                    control,
                    frame,
                    wait,
                    OwnedSyscallResume::CopyoutRedispatch,
                ),' \
'            (quiesce::PreparedInProcessFork::ParkOnOwner(_), Some(_)) => {
                self.state.complete_returned(
                    engine,
                    &self.kernel,
                    crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                )?;
                Ok(executor::ExecutorExit::Syscall)
            }'

# P0-A: CPL0 ignores inherited-prepared fault selections (state 5), stranding lane + count.
mutate PreparedSelectionStrandedInCpl0 crates/carrick-x86-cpl0/src/lib.rs carrick-x86-cpl0 \
"inherited_prepared_fault_selection_clears_lane_and_bound_count" \
'    let Some((sequence, _)) = grant_slot
        .pending_fault_selection(mm_key, fault_va)
        .or_else(|| grant_slot.pending_prepared_fault_selection(mm_key, fault_va))' \
'    let Some((sequence, _)) = grant_slot
        .pending_fault_selection(mm_key, fault_va)'

# P0-B: OwnerForkWait skips physical.settle(false) in Aarch64EngineCore.
mutate OwnerForkWaitSkipsPhysicalSettle crates/carrick-aarch64/src/engine.rs carrick-aarch64 \
"serial_host_owner_fork_wait_settles_physical_retention_false" \
'            Err(error @ TrapError::OwnerForkWait(_)) => {
                physical.settle(false)?;
                return Err(error);
            }' \
'            Err(error @ TrapError::OwnerForkWait(_)) => {
                return Err(error);
            }'

# rv3398r3 P0-A: cpl0_anonymous host ignores state-5 prepared selection, settling COW instead.
mutate HostIgnoresPreparedSelection crates/carrick-x86-cpl0-host/src/cpl0_anonymous.rs carrick-x86-cpl0-host \
"prepared_fault_selection_serves_and_cancels_through_host_crossing" \
'        let (is_prepared, generation, window) =
            if let Some((generation, window)) = grant_slot.pending_fault_selection(mm.get(), far) {
                (false, generation, window)
            } else if let Some((generation, window)) =
                grant_slot.pending_prepared_fault_selection(mm.get(), far)
            {
                (true, generation, window)
            } else {' \
'        let (is_prepared, generation, window) =
            if let Some((generation, window)) = grant_slot.pending_fault_selection(mm.get(), far) {
                (false, generation, window)
            } else {'

echo "survivors: $survivors (log $LOG)"
exit $survivors
