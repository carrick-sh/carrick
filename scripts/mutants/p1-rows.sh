#!/bin/bash
# #3368 P1, the model-row mutants of the link-only service park: each row is
# one exact replace on P1's head, run against its named witnesses, and
# counted KILLED only when a named witness fails AND the log matches the
# row's expected message. A mutant that doesn't compile is INVALID. Witness
# prefixes: none = carrick-el1-linux lib test, `s:` = carrick-sched-core,
# `c:` = carrick-core (an empty name after `c:` runs the whole crate). A
# witness `L:<substr>` expands to every el1 test whose name contains <substr>.
#   P1_ROWS_MUTANT_DIR=/var/tmp/p1-rows scripts/mutants/p1-rows.sh
set -u
cd "$(git rev-parse --show-toplevel)"
D=${P1_ROWS_MUTANT_DIR:-${TMPDIR:-/tmp}/p1-rows}
# P1_ROWS_ONLY=<regex> runs just the matching rows (and skips the base run
# unless P1_ROWS_BASE=1), so a long run can be split into bounded chunks;
# P1_ROWS_KEEP=1 keeps an existing mutant dir and appends to its summary.
[ "${P1_ROWS_KEEP:-0}" = 1 ] || rm -rf "$D"
mkdir -p "$D"; S=$D/summary
if ! git diff --quiet; then echo "dirty tree: commit first" > "$S"; cat "$S"; exit 2; fi

build() { # log, package, target name -> prints the lib test binary
  cargo test --locked -p "$2" --lib --no-run --message-format=json > "$1" 2> "$1.err" || return 1
  python3 - "$1" "$3" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    try:
        j = json.loads(line)
    except ValueError:
        continue
    if j.get("reason") == "compiler-artifact" and j.get("executable") and j["target"]["name"] == sys.argv[2] and j["profile"]["test"]:
        print(j["executable"])
PY
}

run1() { # bin, log, test (empty = all)
  echo "=== $3" >> "$2"
  local out rc=0
  out=$("$1" $3 --test-threads=1 2>&1) || rc=1
  printf '%s\n' "$out" >> "$2"
  printf '%s' "$out" | grep -q "running 0 tests" && { echo "NO-TEST $3" >> "$2"; rc=2; }
  return $rc
}

# witnesses, log, then the three binaries are in EL1_BIN SCHED_BIN CORE_BIN
run() { # log, names...
  local log=$1; shift
  : > "$log"
  local rc=0 t r
  for t in "$@"; do
    case "$t" in
      s:*) run1 "$SCHED_BIN" "$log" "${t#s:}"; r=$? ;;
      c:*) run1 "$CORE_BIN" "$log" "${t#c:}"; r=$? ;;
      L:*) r=0
           local n
           for n in $("$EL1_BIN" --list 2>/dev/null | sed -n 's/: test$//p' | grep -- "${t#L:}"); do
             run1 "$EL1_BIN" "$log" "$n"; [ $? -eq 1 ] && r=1
           done ;;
      *) run1 "$EL1_BIN" "$log" "$t"; r=$? ;;
    esac
    [ "$r" -gt "$rc" ] && rc=$r
  done
  return $rc
}

build_all() { # prefix
  EL1_BIN=$(build "$1-el1.json" carrick-el1-linux carrick_el1_linux | tail -1) || return 1
  SCHED_BIN=$(build "$1-sched.json" carrick-sched-core carrick_sched_core | tail -1) || return 1
  CORE_BIN=$(build "$1-core.json" carrick-core carrick_core | tail -1) || return 1
  [ -n "$EL1_BIN" ] && [ -n "$SCHED_BIN" ] && [ -n "$CORE_BIN" ]
}

OW=crates/carrick-sched-core/src/object_wait.rs
SV=crates/carrick-el1-linux/src/native_process_runtime/service.rs
CW=crates/carrick-core/src/wait.rs
LIB=crates/carrick-sched-core/src/lib.rs

if ! build_all "$D/base"; then echo "base build FAILED" >> "$S"; cat "$S"; exit 1; fi

# Row witness sets (name = the row's tests).
W1="arm_irq_service_before_a_parked_anonymous_edit_keeps_the_edit irq_service_before_a_parked_anonymous_edit_keeps_the_edit native_exec_drains_a_sibling_parked_in_an_owned_read"
W3="host_request_during_service_park_yields_then_reparks portal_wait_terminal_cancellation_resumes_exact_native_service_waiter"
W4="exec_settlement_retires_retained_ipc_operation_and_pin_once serial_host_irq_service_before_an_interrupted_pipe_read_keeps_its_eintr"
W5="native_exec_drains_a_sibling_parked_in_an_owned_read serial_host_irq_service_before_an_interrupted_pipe_read_keeps_its_eintr"
W7="exec_settlement_retires_retained_ipc_operation_and_pin_once"
W8="exit_group_wins_over_an_in_progress_native_exec_drain post_arm_exec_adoption_failure_is_sigsegv"
W10="refused_exec_preparation_is_cancelled_exactly_once"
W13="ipc_already_ready_refusal_retires_at_the_checkpoint"
W14="host_request_during_fault_service_park_yields_as_exception ipc_already_ready_refusal_retires_at_the_checkpoint"
W15="ipc_backing_refusal_retires_the_operation_and_pin"
W17="arm_terminal_entries_release_parked_anonymous_edit"
W18="host_request_during_service_park_yields_then_reparks ipc_already_ready_refusal_retires_at_the_checkpoint"
W21="native_exec_drains_a_spinning_sibling_without_reentering_el0"
W23="sigkill_wins_over_an_in_progress_native_exec_drain sibling_exit_group_retires_an_entryless_leader_in_the_ring"
W25="arm_irq_service_before_a_parked_anonymous_edit_keeps_the_edit irq_service_before_a_parked_anonymous_edit_keeps_the_edit exec_entry_cancels_parked_anonymous_edit_without_effects s:a_cancelled_service_park_keeps_its_owners_anonymous_edit"
W28="L:anonymous_edit"
WP15A="s:owner_operation_wake_refuses_a_service_parked_record"
WP15="c:"
WY1="contended_service_yield_keeps_an_interrupted_polls_signal serial_host_contended_irq_service_before_an_interrupted_pipe_read_keeps_its_eintr"
WY2="portal_wait_terminal_cancellation_resumes_exact_native_service_waiter arm_woken_sigsuspend_inline_carrier_ack_preserves_eintr"

# The unmutated head: every named witness green.
if [ -z "${P1_ROWS_ONLY:-}" ] || [ "${P1_ROWS_BASE:-0}" = 1 ]; then
  # shellcheck disable=SC2086
  run "$D/base.log" $W1 $W3 $W4 $W5 $W7 $W8 $W10 $W13 $W14 $W15 $W17 $W18 $W21 $W23 $W25 $W28 $WP15A $WP15 $WY1 $WY2
  echo "base $?" >> "$S"
fi

mutant() { # name, file, from, to, expected message (grep -E), tests...
  local name=$1 file=$2 from=$3 to=$4 expect=$5; shift 5
  if [ -n "${P1_ROWS_ONLY:-}" ] && ! [[ $name =~ $P1_ROWS_ONLY ]]; then return; fi
  cp "$file" "$D/backup"
  # shellcheck disable=SC2064
  trap "cp '$D/backup' '$file'" EXIT INT TERM
  if ! python3 - "$file" "$from" "$to" <<'PY'
import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert s.count(a) == 1, a
open(p, "w").write(s.replace(a, b))
PY
  then
    cp "$D/backup" "$file"; trap - EXIT INT TERM
    echo "mutant $name INVALID (anchor not unique)" >> "$S"; return
  fi
  if ! build_all "$D/mutant-$name"; then
    cp "$D/backup" "$file"; trap - EXIT INT TERM
    echo "mutant $name INVALID (no build)" >> "$S"
    return
  fi
  run "$D/mutant-$name.log" "$@"
  local rc=$?
  cp "$D/backup" "$file"
  trap - EXIT INT TERM
  if [ $rc -eq 1 ] && grep -Eq "$expect" "$D/mutant-$name.log"; then
    echo "mutant $name KILLED: $(grep -Em1 "$expect" "$D/mutant-$name.log" | cut -c1-200)" >> "$S"
  else
    echo "mutant $name SURVIVED-or-INVALID rc=$rc" >> "$S"
  fi
}
# shellcheck disable=SC2086
blocked() { # name, reason
  if [ -n "${P1_ROWS_ONLY:-}" ] && ! [[ $1 =~ $P1_ROWS_ONLY ]]; then return; fi
  echo "mutant $1 BLOCKED: $2" >> "$S"
}
# shellcheck disable=SC2086

mutant R1-ParkTakesOwnerSlot $OW '        rec.object
            .generation
            .store(self.key.generation, Ordering::Relaxed);
        // The service'"'"'s own owner continuation' '        let _ = unsafe { rec.take_object_operation() };
        rec.object
            .generation
            .store(self.key.generation, Ordering::Relaxed);
        // The service'"'"'s own owner continuation' 'the IRQ service must leave the anonymous edit'"'"'s operation installed' $W1

mutant R3-WakerReadsOwnerSlot $OW '            || !rec.service_parked()' '            || rec.installed_identity().is_none()' 'service cancellation must detach the enrolled portal waiter' $W3

mutant R4-ResumeConsumesOwner $OW '        self.end_link_flag(SERVICE_PARK);
        Ok(ServiceObligation { link })' '        self.end_link_flag(SERVICE_PARK);
        let _ = unsafe { self.take_object_operation() };
        Ok(ServiceObligation { link })' 'the pipe operation stays for its owner' $W4

mutant R5-DischargeAuthenticatesOwner $SV '        let discharged = obligation.discharge(|record, sequence| {
            self.runtime' '        let discharged = obligation.discharge(|record, sequence| {
            if self.source.zone.record(record.id).has_object_operation() {
                return false;
            }
            self.runtime' 'the IRQ service'"'"'s resume failed' $W5

# SURVIVED: every named witness passes: the SignalWaitAdapter arm is not reached by exec_settlement_retires_retained_ipc_operation_and_pin_once
mutant R7a-ExecSkipsSettle-signal-wait $SV '                    self.settle_closing_slot(
                        Closing::ForbidInstalled(NativeServiceQuarantine::SignalWaitAdapter),
                        proof,
                    )?;' '                    let _ = proof;
                    Ok::<(), NativeProcessError>(())?;' 'panicked at' $W7

mutant R7b-ExecSkipsSettle-cancel-installed $SV '                    self.settle_closing_slot(Closing::CancelInstalled, proof)?;' '                    let _ = proof;
                    Ok::<(), NativeProcessError>(())?;' 'called .Result::unwrap\(\). on an .Err. value: Quarantined' $W7

# SURVIVED: every named witness passes with the finish_owner_wait removal skipped
mutant R8a-PreparedSurvivesExit-finish-owner-wait $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::Stale)?;
        drop(queue);' '            .service_wait(&self.record)
            .and_then(|_| None)
            .ok_or(NativeProcessError::Stale)?;
        drop(queue);' 'panicked at' $W8

# SURVIVED: every named witness passes with the abort_unpublished_service removal skipped
mutant R8b-PreparedSurvivesExit-abort-unpublished $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' '            .service_wait(&self.record)
            .and_then(|_| None::<Box<PendingService<'"'"'a>>>)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' 'panicked at' $W8

# SURVIVED: every named witness passes with the cancel_unpublished_service removal skipped
mutant R8c-PreparedSurvivesExit-cancel-unpublished $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::Stale)?;
        drop(guard);
        self.finish_service(' '            .service_wait(&self.record)
            .and_then(|_| None)
            .ok_or(NativeProcessError::Stale)?;
        drop(guard);
        self.finish_service(' 'panicked at' $W8

# R10 CancelledExecNeverDischarges, BLOCKED
blocked R10-CancelledExecNeverDischarges "cancel_refused_exec never discharges a ServiceObligation (it calls cancel_exec_successor and release_service_claim only), so there is no discharge to drop"

# R13 FollowOnBeforeDischarge, BLOCKED
blocked R13-FollowOnBeforeDischarge "resume_service already runs the follow-on (park_service / finish_owner_wait / the notice branches) into \`result\` before its one discharge, so moving the discharge after it is the existing order, not a mutation"

# (R14 is KILLED on hold_service's write, not repark's:)
# R14 ReparkWithoutRow: repark_pending_service holds no record_service_link(Some(link));
# the link's row entry is written by hold_service, the repark's follow-on, so that is the site.
mutant R14-ReparkWithoutRow $SV '        self.record_service_link(Some(link));' '' 'called .Option::unwrap\(\). on a .None. value' $W14

# SURVIVED: every named witness passes when an error result returns before the discharge
mutant R15-ErrorDropsObligation $SV '        // Discharge the resumed row'"'"'s obligation once, on every branch: the' '        let result = match result {
            Err(error) => return Some(Err(error)),
            ok => ok,
        };
        // Discharge the resumed row'"'"'s obligation once, on every branch: the' 'panicked at' $W15

# R17 ClosedGateKeepsReceipt, BLOCKED
blocked R17-ClosedGateKeepsReceipt "settle_closing_slot has only the ForbidInstalled and CancelInstalled arms and no replay/metadata receipt drop arm to make a no-op"

# SURVIVED: every named witness passes when repark_pending_service keeps the link in the row
mutant R18-ReparkKeepsLink $SV '        self.record_service_link(None);
        obligation
            .discharge(|record, sequence| {
                self.runtime' '        obligation
            .discharge(|record, sequence| {
                self.runtime' 'panicked at' $W18

# R19: the error arm that removes the row is abort_unpublished_service (its
# removal is followed by `Err(error)`); the same site as R8b with R19's witness.
# SURVIVED: every named witness passes (same site as R8b, with ipc_backing_refusal_retires_the_operation_and_pin)
mutant R19-ErrorLeavesRow $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' '            .service_wait(&self.record)
            .and_then(|_| None::<Box<PendingService<'"'"'a>>>)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' 'panicked at' $W15

mutant R21-RetainedWakeEndsService $OW 'self.end_link_flag(RETAINED_WAIT)' 'self.end_link_flag(RETAINED_WAIT | SERVICE_PARK)' 'assertion failed: matches!\(entry.resume_checkpoint' $W21

# SURVIVED: every named witness passes without closing_proof's require_service_park_ended
mutant R23-SettleUnderLiveService $SV '        self.require_service_park_ended(NativeServiceQuarantine::TerminalServiceParked)?;
        if self
            .runtime' '        if self
            .runtime' 'panicked at' $W23

mutant R25-FlagClearKeepsParkGeneration $OW 'if self.object_operation_kind() == Some(OperationKind::AnonymousEdit)' 'if flag != SERVICE_PARK && self.object_operation_kind() == Some(OperationKind::AnonymousEdit)' 'the IRQ service must leave the anonymous edit'"'"'s operation installed' $W25

# SURVIVED: all ten anonymous_edit tests pass with cancel_service's service_parked pairing deleted
mutant R28-CancelPairsOwnerTokenWithLink $SV '        if !member.service_parked()
            && let Some(census) = member.object_wait_census()' '        if let Some(census) = member.object_wait_census()' 'panicked at' $W28

mutant P15a-OwnerWakeIgnoresServicePark $OW '            || rec.service_parked()
            || rec.installed_identity() != Some(operation)' '            || rec.installed_identity() != Some(operation)' 'an owner-operation wake took a service-parked record' $WP15A

# SURVIVED: the whole carrick-core lib passes without take_object_operation's service_parked refusal
mutant P15b-TakeIgnoresServicePark $CW '    if rec.service_parked() {
        return Err(ObjectWaitError::Occupied);
    }
' '' 'panicked at' $WP15

# SURVIVED: the whole carrick-core lib passes without restore_object_operation's service_parked refusal
mutant P15c-RestoreIgnoresServicePark $CW '    if rec.service_parked() {
        return Err((ObjectWaitError::Occupied, operation));
    }
' '' 'panicked at' $WP15

mutant Y1-YieldWritesOwnerHandback $LIB '        // reads no handback (`switch_in_full` hands it `None`).
        if !rec.service_parked() {' '        // reads no handback (`switch_in_full` hands it `None`).
        if true {' 'the service'"'"'s yield overwrote the interrupted poll'"'"'s handback' $WY1

mutant Y2-StealHandsOwnerResult $LIB '            _ if self.service_parked() => None,
' '' 'the retained service owns its result' $WY2

git diff --stat >> "$S"
cat "$S"
if grep -q "SURVIVED\|INVALID\|BLOCKED\|^base [1-9]" "$S"; then echo "MUTANTS FAIL"; exit 1; fi
echo "MUTANTS PASS"
