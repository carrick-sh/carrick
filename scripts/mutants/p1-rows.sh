#!/bin/bash
# #3368 P1, the model-row mutants of the link-only service park: each row is
# one exact replace on P1's head, run against its named witnesses, and
# counted KILLED only when a named witness fails AND the log matches the
# row's expected message. A mutant that doesn't compile is INVALID. Witness
# prefixes: none = carrick-el1-linux lib test, `s:` = carrick-sched-core,
# `c:` = carrick-core (an empty name after `c:` runs the whole crate), `ci:` =
# carrick-core's `entry_completion` integration test. A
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

build() { # log, package, target name[, cargo target selector] -> prints the test binary
  cargo test --locked -p "$2" ${4:---lib} --no-run --message-format=json > "$1" 2> "$1.err" || return 1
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
      ci:*) run1 "$CORE_IT_BIN" "$log" "${t#ci:}"; r=$? ;;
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
  CORE_IT_BIN=$(build "$1-core-it.json" carrick-core entry_completion "--test entry_completion" | tail -1) || return 1
  [ -n "$EL1_BIN" ] && [ -n "$SCHED_BIN" ] && [ -n "$CORE_BIN" ] && [ -n "$CORE_IT_BIN" ]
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
W28="L:anonymous_edit portal_wait_cancellation_leaves_the_owners_anonymous_edit"
# R8a: finish_owner_wait's row removal; a futex owner wait on two live threads
# resumes through it.
W8A="futex_relative_deadline_survives_owner_wait_with_two_live_threads"
# R8b and R19: abort_unpublished_service's row removal (one site).
W8B="native_service_duplicate_custody_is_an_invariant_at_bridge_settlement"
# R8c: cancel_unpublished_service's row removal, on both ISAs.
W8C="L:busy_service_notice_cancellation_wakes_and_retires"
# R15: a resumed service's failed follow-on.
W15B="portal_wait_failed_follow_on_discharges_its_obligation"
WP15A="s:owner_operation_wake_refuses_a_service_parked_record"
# P15b/c: the shared wrappers' refusals, on their own witness.
WP15="ci:service_park_refuses_owner_slot_take_and_restore"
# R7a: the closing entry's retained signal-wait arm (the SignalWait
# ForbidInstalled settle), on both ISAs.
W7A="L:terminal_close_with_signal_wait_rejects_installed_adapter_operation"
WY1="contended_service_yield_keeps_an_interrupted_polls_signal serial_host_contended_irq_service_before_an_interrupted_pipe_read_keeps_its_eintr"
WY2="portal_wait_terminal_cancellation_resumes_exact_native_service_waiter arm_woken_sigsuspend_inline_carrier_ack_preserves_eintr"

# The unmutated head: every named witness green.
if [ -z "${P1_ROWS_ONLY:-}" ] || [ "${P1_ROWS_BASE:-0}" = 1 ]; then
  # shellcheck disable=SC2086
  run "$D/base.log" $W1 $W3 $W4 $W5 $W7 $W8 $W10 $W13 $W14 $W15 $W17 $W18 $W21 $W23 $W25 $W28 $WP15A $WP15 $W7A $W8A $W8B $W8C $W15B $WY1 $WY2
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
# A row with no mutable site at this head: a structural change removed it,
# and the named type or single site is the replacement guarantee.
structural() { # name, ruling
  if [ -n "${P1_ROWS_ONLY:-}" ] && ! [[ $1 =~ $P1_ROWS_ONLY ]]; then return; fi
  echo "mutant $1 STRUCTURAL: $2" >> "$S"
}
# A site mutant no production entry can observe, with the invariant it maps
# to and the evidence for the ruling.
equivalent() { # name, ruling
  if [ -n "${P1_ROWS_ONLY:-}" ] && ! [[ $1 =~ $P1_ROWS_ONLY ]]; then return; fi
  echo "mutant $1 EQUIVALENT: $2" >> "$S"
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

# R7a: the retained signal wait's ForbidInstalled arm; W7 never reaches it,
# the terminal-close signal-wait witness does (its quarantine is the claim).
mutant R7a-ExecSkipsSettle-signal-wait $SV '                    self.settle_closing_slot(
                        Closing::ForbidInstalled(NativeServiceQuarantine::SignalWaitAdapter),
                        proof,
                    )?;' '                    let _ = proof;
                    Ok::<(), NativeProcessError>(())?;' 'expected SignalWaitAdapterQuarantine, got' $W7A

mutant R7b-ExecSkipsSettle-cancel-installed $SV '                    self.settle_closing_slot(Closing::CancelInstalled, proof)?;' '                    let _ = proof;
                    Ok::<(), NativeProcessError>(())?;' 'called .Result::unwrap\(\). on an .Err. value: Quarantined' $W7

# R8a: the row a finished owner wait leaves is met by the next resume.
mutant R8a-PreparedSurvivesExit-finish-owner-wait $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::Stale)?;
        drop(queue);' '            .service_wait(&self.record)
            .and_then(|_| None)
            .ok_or(NativeProcessError::Stale)?;
        drop(queue);' 'NativeRunFailureCause \{ reason: NativeStale' $W8 $W8A

mutant R8b-PreparedSurvivesExit-abort-unpublished $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' '            .service_wait(&self.record)
            .and_then(|_| None::<Box<PendingService<'"'"'a>>>)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' 'duplicate custody must report its exact site' $W8 $W8B

mutant R8c-PreparedSurvivesExit-cancel-unpublished $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::Stale)?;
        drop(guard);
        self.finish_service(' '            .service_wait(&self.record)
            .and_then(|_| None)
            .ok_or(NativeProcessError::Stale)?;
        drop(guard);
        self.finish_service(' 'NativeRunFailureCause \{ reason: NativeStale' $W8 $W8C

structural R10-CancelledExecNeverDischarges "the model's one-discharge for a cancelled exec. No per-closing-branch discharge exists to skip: ServiceObligation (sched-core) is minted only by consume_service_park in resume_service, discharged at its one site after every follow-on (a cancelled exec's close included), and #[must_use] with a Drop that is a fatal in every build. A branch that never discharges is that fatal, not a silent leak (R15's witness kills the drop)."

structural R13-FollowOnBeforeDischarge "the model's round-23 late discharge onto a retired record. resume_service has one discharge site, after the follow-on, and its predicate accepts the row only as removed, replaced by a follow-on request, or parked again (link set); the follow-on begins under the same row and lane, so no late discharge can meet a retired record. Inverting that order is a code move, not a site mutant."

# (R14 is KILLED on hold_service's write, not repark's:)
# R14 ReparkWithoutRow: repark_pending_service holds no record_service_link(Some(link));
# the link's row entry is written by hold_service, the repark's follow-on, so that is the site.
mutant R14-ReparkWithoutRow $SV '        self.record_service_link(Some(link));' '' 'called .Option::unwrap\(\). on a .None. value' $W14

# R15: the follow-on's error must still discharge; a dropped obligation is
# its own fatal.
mutant R15-ErrorDropsObligation $SV '        // Discharge the resumed row'"'"'s obligation once, on every branch: the' '        let result = match result {
            Err(error) => return Some(Err(error)),
            ok => ok,
        };
        // Discharge the resumed row'"'"'s obligation once, on every branch: the' 'undischarged native service obligation' $W15 $W15B

structural R17-ClosedGateKeepsReceipt "removed with ClosingProof (77bb1ee84, addendum 3): settle_closing_slot takes the closed gate's ClosingProof token and settles only an adapter; it has no receipt arm. A replay or metadata receipt retires through the terminal checkpoint's own release (the anonymous edit's terminal release, retire_terminal_metadata_operation), witnessed by W17 (arm_terminal_entries_release_parked_anonymous_edit) and W25's exec_entry_cancels_parked_anonymous_edit_without_effects."

# R18: the production repark is resume_service's consume, which clears the
# row's link before the follow-on parks again; R18 is sited there.
mutant R18-ReparkKeepsLink $SV '            Err(_) => return Some(Err(NativeProcessError::Stale)),
        };
        self.record_service_link(None);' '            Err(_) => return Some(Err(NativeProcessError::Stale)),
        };' 'assertion failed: matches!\(resumed, Ok\(NativeResume::Left\(None\)\)\)' $W18

equivalent R18b-ReparkKeepsLink-repark-pending-arm "repark_pending_service's Some(link) arm. No production entry reaches it: every park or hold that records a link leaves the lane (Left), and the next entry's resume_service consumes and clears the link before any follow-on parks. A probe (panic at the arm) over the whole el1 lib suite fired only in the two ipc_already_ready tests, which call park_service directly mid-service. The model's ReparkKeepsLink is R18 above."
# R19: the error arm that removes the row is abort_unpublished_service (its
# removal is followed by `Err(error)`); the same site as R8b with R19's witness.
mutant R19-ErrorLeavesRow $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' '            .service_wait(&self.record)
            .and_then(|_| None::<Box<PendingService<'"'"'a>>>)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' 'duplicate custody must report its exact site' $W15 $W8B

mutant R21-RetainedWakeEndsService $OW 'self.end_link_flag(RETAINED_WAIT)' 'self.end_link_flag(RETAINED_WAIT | SERVICE_PARK)' 'assertion failed: matches!\(entry.resume_checkpoint' $W21

equivalent R23-SettleUnderLiveService "closing_proof's flag check. The model's SettleUnderLiveService (service ends first) holds through closing_proof's row check: a live service has its row, and the row goes only through the obligation's discharge, after consume_service_park cleared SERVICE_PARK in the same call. A flag outliving its row needs a consume that keeps it (ConsumeKeepsServicePark), which p1-el1.sh kills at the 4.2 sites (run-failure reasons 14 and 15) before any closing owner runs. A probe (panic when closing_proof meets SERVICE_PARK) fired in no test of the el1 lib suite."
mutant R25-FlagClearKeepsParkGeneration $OW 'if self.object_operation_kind() == Some(OperationKind::AnonymousEdit)' 'if flag != SERVICE_PARK && self.object_operation_kind() == Some(OperationKind::AnonymousEdit)' 'the IRQ service must leave the anonymous edit'"'"'s operation installed' $W25

# R28: the owner's edit token pairs with a service's portal link on the
# same Editor queue; only the portal witness builds that pairing.
mutant R28-CancelPairsOwnerTokenWithLink $SV '        if !member.service_parked()
            && let Some(census) = member.object_wait_census()' '        if let Some(census) = member.object_wait_census()' 'the service.s cancellation wrote the owner.s handback' $W28

mutant P15a-OwnerWakeIgnoresServicePark $OW '            || rec.service_parked()
            || rec.installed_identity() != Some(operation)' '            || rec.installed_identity() != Some(operation)' 'an owner-operation wake took a service-parked record' $WP15A

mutant P15b-TakeIgnoresServicePark $CW '    if rec.service_parked() {
        return Err(ObjectWaitError::Occupied);
    }
' '' 'a take under a service park moved the owner' $WP15

mutant P15c-RestoreIgnoresServicePark $CW '    if rec.service_parked() {
        return Err((ObjectWaitError::Occupied, operation));
    }
' '' 'a restore under a service park wrote the owner' $WP15

mutant Y1-YieldWritesOwnerHandback $LIB 'if self.service_parked() && raw_handback != Handback::Cancelled as u32 {' 'if false && raw_handback != Handback::Cancelled as u32 {' 'the (service'"'"'s yield|host'"'"'s handback) overwrote the interrupted (poll|read)'"'"'s handback' $WY1

WY1B="aarch64_process_tests::native_ipc_wake_tests::serial_host_irq_preemption_before_an_interrupted_pipe_read_keeps_its_eintr"
mutant Y1b-IrqPreemptWritesOwnerHandback $LIB '        let keep_owner_handback = rec.service_parked()
            || (rec.has_object_operation()
                && matches!(
                    Handback::from_raw(rec.raw_handback()),
                    Some(Handback::Signal | Handback::Timeout)
                ));' '        let keep_owner_handback = rec.service_parked();' 'ordinary IRQ preemption overwrote the interrupted read'"'"'s Signal handback' $WY1B

mutant Y2-StealHandsOwnerResult $LIB '            _ if self.service_parked() => None,
' '' 'the retained service owns its result' $WY2

git diff --stat >> "$S"
cat "$S"
if grep -q "SURVIVED\|INVALID\|BLOCKED\|^base [1-9]" "$S"; then echo "MUTANTS FAIL"; exit 1; fi
echo "MUTANTS PASS"
