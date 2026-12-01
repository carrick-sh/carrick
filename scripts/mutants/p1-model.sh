#!/bin/bash
# #3368 P2, the service-park model's 30 mutants run against production. Each
# row is one exact replace (the anchors of p1-sched-core.sh, p1-el1.sh and
# p1-rows.sh) run against its named witnesses with the model hook on (the
# hook is cfg(test) in carrick-el1-linux's shared runtime). The verdict is
# read from the log:
#   MODEL-KILLED <invariant>   a witness failed with `model invariant <invariant>`
#   BESPOKE-KILLED <panic>     a witness failed without a model line
#   SURVIVED                   every witness passed
#   INVALID                    the anchor is not unique, or it does not build
# and compared with the name-keyed PRODUCTION_ROWS table in
# crates/carrick-model/src/service_park_view.rs. STRUCTURAL and EQUIVALENT
# rows print their ruling and run nothing; UNSITED rows print UNSITED.
# Witness prefixes: none = carrick-el1-linux lib test, `s:` = carrick-sched-core
# lib test, `L:<substr>` = every el1 test whose name contains <substr>.
#   P1_MODEL_MUTANT_DIR=/var/tmp/p1-model scripts/mutants/p1-model.sh
# P1_MODEL_ONLY=<regex> runs just the matching rows (and skips the base run
# unless P1_MODEL_BASE=1). P1_MODEL_KAT=1 is the known-answer mode: it sets
# CARRICK_P2_KAT_IGNORE_OWNER=1 (the hook then ignores the owner's slot and
# handback), and the owner-untouched model rows must come out BESPOKE-KILLED
# or SURVIVED, printing `KAT OK`.
# Exit 1 on any SURVIVED, INVALID or MISMATCH; UNSITED does not fail it.
set -u
cd "$(git rev-parse --show-toplevel)"
D=${P1_MODEL_MUTANT_DIR:-${TMPDIR:-/tmp}/p1-model}
KAT=${P1_MODEL_KAT:-0}
rm -rf "$D"; mkdir -p "$D"; S=$D/summary; : > "$S"
if ! git diff --quiet || ! git diff --cached --quiet; then echo "dirty tree: commit first" > "$S"; cat "$S"; exit 2; fi
[ "$KAT" = 1 ] && export CARRICK_P2_KAT_IGNORE_OWNER=1

TABLE=crates/carrick-model/src/service_park_view.rs
python3 -I - "$TABLE" > "$D/table" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
s = s[s.index("pub const PRODUCTION_ROWS"):]
for m in re.finditer(r'\(\s*"(\w+)",\s*ProductionRow::(\w+)(?:\((?:"([\w-]+)"|\d+)\))?\s*,?\s*\)', s):
    print(m.group(1), m.group(2), m.group(3) or "-")
PY
[ -s "$D/table" ] || { echo "cannot read PRODUCTION_ROWS" >> "$S"; cat "$S"; exit 1; }

build() { # log, package, target name -> prints the lib test binary
  cargo test --locked -p "$2" --lib --no-run --message-format=json > "$1" 2> "$1.err" || return 1
  python3 -I - "$1" "$3" <<'PY'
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

run1() { # bin, log, test-or-suffix
  echo "=== $3" >> "$2"
  local exact out rc=0
  exact=$("$1" --list 2>/dev/null | sed -n 's/: test$//p' | grep -E "(^|::)${3}$" || true)
  if [ -z "$exact" ] || [ "$(printf '%s\n' "$exact" | wc -l)" -ne 1 ]; then
    echo "NO-TEST $3 (matches: $exact)" >> "$2"
    return 2
  fi
  out=$("$1" "$exact" --exact --test-threads=1 2>&1) || rc=1
  printf '%s\n' "$out" >> "$2"
  if printf '%s' "$out" | grep -q "running 0 tests"; then echo "NO-TEST $exact" >> "$2"; rc=2; fi
  if [ "$rc" -eq 1 ] && [ -n "${EXPECT_DIAG:-}" ] && ! printf '%s' "$out" | grep -Fq "$EXPECT_DIAG"; then
    echo "MISSING-DIAG $exact: $EXPECT_DIAG" >> "$2"
    rc=3
  fi
  return $rc
}

# run log names...: 0 = all green, 1 = a witness failed, 2 = a witness ran no test
run() {
  local log=$1; shift
  : > "$log"
  local rc=0 t r n matched sr any_pass=0
  for t in "$@"; do
    case "$t" in
      s:*) run1 "$SCHED_BIN" "$log" "${t#s:}"; r=$? ;;
      L:*) r=0
           matched=0
           for n in $("$EL1_BIN" --list 2>/dev/null | sed -n 's/: test$//p' | grep -- "${t#L:}"); do
             matched=1
             run1 "$EL1_BIN" "$log" "$n"
             sr=$?
             [ "$sr" -gt "$r" ] && r=$sr
           done
           if [ "$matched" = 0 ]; then
             echo "NO-TEST $t" >> "$log"
             r=2
           fi ;;
      *) run1 "$EL1_BIN" "$log" "$t"; r=$? ;;
    esac
    [ "$r" -eq 0 ] && any_pass=1
    [ "$r" -gt "$rc" ] && rc=$r
  done
  if [ "$rc" -eq 1 ] && [ -n "${EXPECT_DIAG:-}" ] && [ "$any_pass" -eq 1 ]; then
    echo "WITNESS-PASSED under EXPECT_DIAG" >> "$log"
    rc=3
  fi
  return $rc
}

# build_for prefix names...: builds only the test binaries the witnesses need.
build_for() {
  local p=$1; shift
  local t need_el1=0 need_sched=0
  for t in "$@"; do case "$t" in s:*) need_sched=1 ;; *) need_el1=1 ;; esac; done
  EL1_BIN=; SCHED_BIN=
  if [ $need_el1 = 1 ]; then
    EL1_BIN=$(build "$p-el1.json" carrick-el1-linux carrick_el1_linux | tail -1)
    [ -n "$EL1_BIN" ] || return 1
  fi
  if [ $need_sched = 1 ]; then
    SCHED_BIN=$(build "$p-sched.json" carrick-sched-core carrick_sched_core | tail -1)
    [ -n "$SCHED_BIN" ] || return 1
  fi
}

OW=crates/carrick-sched-core/src/object_wait.rs
SV=crates/carrick-el1-linux/src/native_process_runtime/service.rs
LIB=crates/carrick-sched-core/src/lib.rs
SW=s:object_wait::host_tests

# Witness sets, from the three P1 scripts.
W1="arm_irq_service_before_a_parked_anonymous_edit_keeps_the_edit irq_service_before_a_parked_anonymous_edit_keeps_the_edit native_exec_drains_a_sibling_parked_in_an_owned_read"
W3="host_request_during_service_park_yields_then_reparks portal_wait_terminal_cancellation_resumes_exact_native_service_waiter"
W4="exec_settlement_retires_retained_ipc_operation_and_pin_once serial_host_irq_service_before_an_interrupted_pipe_read_keeps_its_eintr"
W5="native_exec_drains_a_sibling_parked_in_an_owned_read serial_host_irq_service_before_an_interrupted_pipe_read_keeps_its_eintr"
W7="exec_settlement_retires_retained_ipc_operation_and_pin_once"
W7A="L:terminal_close_with_signal_wait_rejects_installed_adapter_operation"
W8="exit_group_wins_over_an_in_progress_native_exec_drain post_arm_exec_adoption_failure_is_sigsegv"
W8A="futex_relative_deadline_survives_owner_wait_with_two_live_threads"
W8B="native_service_duplicate_custody_is_an_invariant_at_bridge_settlement"
W8C="L:busy_service_notice_cancellation_wakes_and_retires"
W14="host_request_during_fault_service_park_yields_as_exception ipc_already_ready_refusal_retires_at_the_checkpoint"
W15="ipc_backing_refusal_retires_the_operation_and_pin"
W15B="portal_wait_failed_follow_on_discharges_its_obligation"
W18="host_request_during_service_park_yields_then_reparks ipc_already_ready_refusal_retires_at_the_checkpoint"
W21="native_exec_drains_a_spinning_sibling_without_reentering_el0"
W25="arm_irq_service_before_a_parked_anonymous_edit_keeps_the_edit irq_service_before_a_parked_anonymous_edit_keeps_the_edit exec_entry_cancels_parked_anonymous_edit_without_effects s:a_cancelled_service_park_keeps_its_owners_anonymous_edit"
W28="L:anonymous_edit portal_wait_cancellation_leaves_the_owners_anonymous_edit"
WY1="contended_service_yield_keeps_an_interrupted_polls_signal serial_host_contended_irq_service_before_an_interrupted_pipe_read_keeps_its_eintr"
WLOSER="arm_concurrent_native_exec_loser_is_killed_without_a_run_failure concurrent_native_exec_loser_is_killed_without_a_run_failure"
WS_PARK="$SW::service_link_park_keeps_the_owners_operation_and_wake_state"
WS_HOSTSIG="$SW::host_signal_on_a_woken_service_park_waits_for_its_owner"
WS_CANCEL="$SW::a_cancelled_service_park_reaches_its_checkpoint"
WS_RECEIPT="$SW::a_cancelled_service_park_keeps_its_owners_metadata_receipt"

# The unmutated head: every named witness green with the hook on.
if [ -z "${P1_MODEL_ONLY:-}" ] || [ "${P1_MODEL_BASE:-0}" = 1 ]; then
  # shellcheck disable=SC2086
  set -- $W1 $W3 $W4 $W5 $W7 $W7A $W8 $W8A $W8B $W8C $W14 $W15 $W15B $W18 $W21 $W25 $W28 $WY1 $WLOSER \
    $WS_PARK $WS_HOSTSIG $WS_CANCEL $WS_RECEIPT
  if ! build_for "$D/base" "$@"; then echo "base build FAILED" >> "$S"; cat "$S"; exit 1; fi
  run "$D/base.log" "$@"
  brc=$?
  echo "base $brc" >> "$S"
  if [ $brc -ne 0 ]; then cat "$S"; echo "MODEL MUTANTS FAIL (base is red: see $D/base.log)"; exit 1; fi
fi

# expected NAME -> "<kind> <arg>" from PRODUCTION_ROWS
expected() { awk -v n="$1" '$1 == n { print $2, $3 }' "$D/table"; }
selected() { [ -z "${P1_MODEL_ONLY:-}" ] || [[ $1 =~ $P1_MODEL_ONLY ]]; }
# line NAME VERDICT EXPECTED OK|MISMATCH
line() { echo "$1 | $2 | $3 | $4" >> "$S"; echo "$1 | $2 | $3 | $4"; }
# Names with a line, for the end-of-run coverage check.
SEEN=$D/seen; : > "$SEEN"

# site NAME LABEL FILE FROM TO WITNESSES...   (BESPOKE_ONLY=1: this site is
# model-blind even though its name has a model row, e.g. R7a's arm)
BESPOKE_ONLY=0
site() {
  local name=$1 label=$2 file=$3 from=$4 to=$5; shift 5
  selected "$name" || return 0
  echo "$name" >> "$SEEN"
  local row=$name; [ "$label" != "-" ] && row="$name[$label]"
  local kind arg exp
  read -r kind arg <<< "$(expected "$name")"
  case "$kind" in
    Model) exp="MODEL-KILLED $arg" ;;
    Blind|BlindLiveness) exp="BESPOKE-KILLED" ;;
    *) exp="(no site: table says $kind)" ;;
  esac
  [ "$BESPOKE_ONLY" = 1 ] && exp="BESPOKE-KILLED"
  # In the known-answer run an owner-untouched row must NOT be a model kill.
  local kat_owner=0
  [ "$KAT" = 1 ] && [ "$exp" = "MODEL-KILLED owner-untouched" ] && { kat_owner=1; exp="BESPOKE-KILLED or SURVIVED"; }
  cp "$file" "$D/backup"
  # shellcheck disable=SC2064
  trap "cp '$D/backup' '$file'" EXIT INT TERM
  if ! python3 -I - "$file" "$from" "$to" <<'PY'
import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert s.count(a) == 1, a
open(p, "w").write(s.replace(a, b))
PY
  then
    cp "$D/backup" "$file"; trap - EXIT INT TERM
    line "$row" "INVALID (anchor not unique)" "$exp" MISMATCH; return 0
  fi
  if ! build_for "$D/mutant-$row" "$@"; then
    cp "$D/backup" "$file"; trap - EXIT INT TERM
    line "$row" "INVALID (no build)" "$exp" MISMATCH; return 0
  fi
  local log="$D/mutant-$row.log"
  run "$log" "$@"
  local rc=$?
  cp "$D/backup" "$file"; trap - EXIT INT TERM
  local verdict inv
  if [ $rc -eq 2 ]; then
    verdict="INVALID (a witness ran no test)"
  elif [ $rc -eq 3 ]; then
    verdict="INVALID (witness failed without expected diagnostic: ${EXPECT_DIAG:-})"
  elif [ $rc -eq 0 ]; then
    verdict="SURVIVED"
  elif inv=$(grep -Eo 'model invariant [a-z0-9-]+' "$log" | awk 'NR == 1 { print $3 }') && [ -n "$inv" ]; then
    verdict="MODEL-KILLED $inv"
  elif msg=$(awk '/panicked at/ { getline m; print substr(m, 1, 160); exit }' "$log") && [ -n "$msg" ]; then
    verdict="BESPOKE-KILLED $msg"
  else
    verdict="INVALID (failed without panic)"
  fi
  local ok=MISMATCH
  if [ $kat_owner = 1 ]; then
    case "$verdict" in BESPOKE-KILLED*|SURVIVED) ok=OK ;; esac
    [ $ok = OK ] && echo "$row" >> "$D/kat-ok" || echo "$row" >> "$D/kat-bad"
  else
    case "$verdict" in "$exp"*) ok=OK ;; esac
  fi
  line "$row" "$verdict" "$exp" "$ok"
}

# ruling NAME KIND TEXT: a row with no mutable site; the p1-rows.sh ruling.
ruling() {
  selected "$1" || return 0
  echo "$1" >> "$SEEN"
  local kind arg ok=MISMATCH
  read -r kind arg <<< "$(expected "$1")"
  [ "$kind" = "$2" ] && ok=OK
  line "$1" "$2: $3" "$2" "$ok"
}


# --- model-blind sites in sched-core (p1-sched-core.sh) ---
# shellcheck disable=SC2086
site ParkRefusesOccupiedOwner - $OW '        if rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || rec.object.expired.load(Ordering::Relaxed) & (SERVICE_PARK | RETAINED_WAIT) != 0' '        if rec.has_object_operation() || rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || rec.object.expired.load(Ordering::Relaxed) & (SERVICE_PARK | RETAINED_WAIT) != 0' $WS_PARK

# shellcheck disable=SC2086
site WakeWritesOwnerHandback - $LIB 'if rec.end_retained_wait() || rec.service_parked() {' 'if rec.end_retained_wait() {' $WS_HOSTSIG

# shellcheck disable=SC2086
site NativeEntryMissesServicePark - $LIB '        if self.service_parked() {
            return true;
        }
        match self.resume_disposition() {' '        match self.resume_disposition() {' $WS_CANCEL

# shellcheck disable=SC2086
site HostClaimTakesServicePark Queued $LIB '                    if rec.service_parked() {
                        rec.host_wanted.publish(r.incarnation, kind);' '                    if false {
                        rec.host_wanted.publish(r.incarnation, kind);' $WS_CANCEL

# shellcheck disable=SC2086
site HostClaimTakesServicePark Parked $LIB '                    // `Cancelled` transfers it (`HostCancel`).
                    if rec.service_parked() && kind != Handback::Cancelled {' '                    // `Cancelled` transfers it (`HostCancel`).
                    if false && kind != Handback::Cancelled {' $WS_HOSTSIG

# shellcheck disable=SC2086
site CancelReaderMissesService - $LIB '            if !rec.is_cancelled() || rec.needs_native_checkpoint() {
                continue;' '            if !rec.is_cancelled() || rec.has_adapter_operation() {
                continue;' $WS_CANCEL

# shellcheck disable=SC2086
site RetireIgnoresServicePark - $OW '        if self.service_parked() {
            return;
        }
        let claim = self.claim();' '        let claim = self.claim();' $WS_RECEIPT

# --- production sites in el1 and sched-core (p1-rows.sh) ---
# shellcheck disable=SC2086
site ParkTakesOwnerSlot R1 $OW '        rec.object
            .generation
            .store(self.key.generation, Ordering::Relaxed);
        // The service'"'"'s own owner continuation' '        let _ = unsafe { rec.take_object_operation() };
        rec.object
            .generation
            .store(self.key.generation, Ordering::Relaxed);
        // The service'"'"'s own owner continuation' $W1

# shellcheck disable=SC2086
site WakerReadsOwnerSlot R3 $OW '            || !rec.service_parked()' '            || rec.installed_identity().is_none()' $W3

# shellcheck disable=SC2086
site ResumeConsumesOwner R4 $OW '        self.end_link_flag(SERVICE_PARK);
        Ok(ServiceObligation { link })' '        self.end_link_flag(SERVICE_PARK);
        let _ = unsafe { self.take_object_operation() };
        Ok(ServiceObligation { link })' $W4

# shellcheck disable=SC2086
site DischargeAuthenticatesOwner R5 $SV '        let discharged = obligation.discharge(|record, sequence| {
            self.runtime' '        let discharged = obligation.discharge(|record, sequence| {
            if self.source.zone.record(record.id).has_object_operation() {
                return false;
            }
            self.runtime' $W5

# R7a's arm quarantines first: model-blind.
BESPOKE_ONLY=1
# shellcheck disable=SC2086
site ExecSkipsSettle R7a $SV '                    self.settle_closing_slot(
                        Closing::ForbidInstalled(NativeServiceQuarantine::SignalWaitAdapter),
                        proof,
                    )?;' '                    let _ = proof;
                    Ok::<(), NativeProcessError>(())?;' $W7A
BESPOKE_ONLY=0

# shellcheck disable=SC2086
site ExecSkipsSettle R7b $SV '                    self.settle_closing_slot(Closing::CancelInstalled, proof)?;' '                    let _ = proof;
                    Ok::<(), NativeProcessError>(())?;' $W7

# shellcheck disable=SC2086
site PreparedSurvivesExit R8a $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::Stale)?;
        drop(queue);' '            .service_wait(&self.record)
            .and_then(|_| None)
            .ok_or(NativeProcessError::Stale)?;
        drop(queue);' $W8 $W8A

# shellcheck disable=SC2086
site PreparedSurvivesExit R8b $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' '            .service_wait(&self.record)
            .and_then(|_| None::<Box<PendingService<'"'"'a>>>)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' $W8 $W8B

# shellcheck disable=SC2086
site PreparedSurvivesExit R8c $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::Stale)?;
        drop(guard);
        self.finish_service(' '            .service_wait(&self.record)
            .and_then(|_| None)
            .ok_or(NativeProcessError::Stale)?;
        drop(guard);
        self.finish_service(' $W8 $W8C

# shellcheck disable=SC2086
site ReparkWithoutRow R14 $SV '        self.record_service_link(Some(link));' '' $W14

# shellcheck disable=SC2086
site ErrorDropsObligation R15 $SV '        // Discharge the resumed row'"'"'s obligation once, on every branch: the' '        let result = match result {
            Err(error) => return Some(Err(error)),
            ok => ok,
        };
        // Discharge the resumed row'"'"'s obligation once, on every branch: the' $W15 $W15B

# shellcheck disable=SC2086
site ReparkKeepsLink R18 $SV '            Err(_) => return Some(Err(NativeProcessError::Stale)),
        };
        self.record_service_link(None);' '            Err(_) => return Some(Err(NativeProcessError::Stale)),
        };' $W18

# R19 shares R8b's site with its own witness.
# shellcheck disable=SC2086
site ErrorLeavesRow R19 $SV '            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' '            .service_wait(&self.record)
            .and_then(|_| None::<Box<PendingService<'"'"'a>>>)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,' $W15 $W8B

# shellcheck disable=SC2086
site RetainedWakeEndsService R21 $OW 'self.end_link_flag(RETAINED_WAIT)' 'self.end_link_flag(RETAINED_WAIT | SERVICE_PARK)' $W21

# shellcheck disable=SC2086
site YieldWritesOwnerHandback Y1 $LIB '        // reads no handback (`switch_in_full` hands it `None`).
        if !rec.service_parked() {' '        // reads no handback (`switch_in_full` hands it `None`).
        if true {' $WY1

# shellcheck disable=SC2086
site FlagClearKeepsParkGeneration R25 $OW 'if self.object_operation_kind() == Some(OperationKind::AnonymousEdit)' 'if flag != SERVICE_PARK && self.object_operation_kind() == Some(OperationKind::AnonymousEdit)' $W25

# shellcheck disable=SC2086
site CancelPairsOwnerTokenWithLink R28 $SV '        if !member.service_parked()
            && let Some(census) = member.object_wait_census()' '        if let Some(census) = member.object_wait_census()' $W28

# --- production rulings, including the six previously unsited model rows ---
ruling ExecDischargesAfterHandoff Structural "the service row is removed before a close handoff; discharge cannot follow that handoff"
ruling CancelledExecDischargesAfterHandoff Structural "as for ExecDischargesAfterHandoff, the cancelled exec removes its row before close handoff"
EXPECT_DIAG='losing exec checkpoint must retire quietly: NativeRunFailureCause { reason: NativeStale'
# shellcheck disable=SC2086
site LoserStaleAtCheckpoint R3436 $SV '                ExecClosingOwner::OtherMember => return None,' '                ExecClosingOwner::OtherMember => return Some(Err(NativeProcessError::Stale)),' $WLOSER
EXPECT_DIAG=
ruling OwnerCancelSpins BlindLiveness "the closing adapter cancel can spin on the endpoint backing lock; no finite model stop observes lost progress"
ruling AbortBypassesObligation Blind "abort_unpublished_service fails at duplicate-custody bridge settlement before a model stop can inspect its row"
ruling ExpireSetsOwnerExpired Equivalent "no production service park carries a deadline: every ServiceParkRequest constructor passes None and the link park arms no timer"
ruling CancelledExecNeverDischarges Structural "the model's one-discharge for a cancelled exec. No per-closing-branch discharge exists to skip: ServiceObligation (sched-core) is minted only by consume_service_park in resume_service, discharged at its one site after every follow-on (a cancelled exec's close included), and #[must_use] with a Drop that is a fatal in every build. A branch that never discharges is that fatal, not a silent leak (R15's witness kills the drop)."
ruling FollowOnBeforeDischarge Structural "the model's round-23 late discharge onto a retired record. resume_service has one discharge site, after the follow-on, and its predicate accepts the row only as removed, replaced by a follow-on request, or parked again (link set); the follow-on begins under the same row and lane, so no late discharge can meet a retired record. Inverting that order is a code move, not a site mutant."
ruling ClosedGateKeepsReceipt Structural "removed with ClosingProof (77bb1ee84, addendum 3): settle_closing_slot takes the closed gate's ClosingProof token and settles only an adapter; it has no receipt arm. A replay or metadata receipt retires through the terminal checkpoint's own release (the anonymous edit's terminal release, retire_terminal_metadata_operation), witnessed by W17 (arm_terminal_entries_release_parked_anonymous_edit) and W25's exec_entry_cancels_parked_anonymous_edit_without_effects."
ruling SettleUnderLiveService Equivalent "closing_proof's flag check. The model's SettleUnderLiveService (service ends first) holds through closing_proof's row check: a live service has its row, and the row goes only through the obligation's discharge, after consume_service_park cleared SERVICE_PARK in the same call. A flag outliving its row needs a consume that keeps it (ConsumeKeepsServicePark), which p1-el1.sh kills at the 4.2 sites (run-failure reasons 14 and 15) before any closing owner runs. A probe (panic when closing_proof meets SERVICE_PARK) fired in no test of the el1 lib suite."

# Every table name has exactly its line: an Unsited name prints UNSITED and
# runs nothing; any other name without a row here is a MISMATCH.
while read -r name kind arg; do
  selected "$name" || continue
  if ! grep -qx "$name" "$SEEN"; then
    if [ "$kind" = Unsited ]; then
      line "$name" UNSITED Unsited OK
    else
      line "$name" "NO-ROW" "$kind $arg" MISMATCH
    fi
  fi
done < "$D/table"

git diff --stat >> "$S"
echo "---"
fail=0
if grep ' | ' "$S" | grep -q 'MISMATCH'; then fail=1; fi
if [ "$KAT" = 1 ]; then
  if [ -s "$D/kat-ok" ] && [ ! -s "$D/kat-bad" ]; then
    echo "KAT OK ($(wc -l < "$D/kat-ok") owner-untouched rows not model-killed)"
  else
    echo "KAT FAILED: owner-untouched rows model-killed, or none ran: $(tr '\n' ' ' < "$D/kat-bad" 2>/dev/null)"
    fail=1
  fi
fi
if [ $fail = 1 ]; then echo "MODEL MUTANTS FAIL (summary: $S)"; exit 1; fi
echo "MODEL MUTANTS PASS (summary: $S)"
