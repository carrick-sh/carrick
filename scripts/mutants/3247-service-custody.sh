#!/usr/bin/env bash
# #3247 / #3256 mutants of a native service's custody discharge
# (carrick-el1-linux native_process_runtime/service.rs). Each mutant is
# applied to the checkout (which must be clean), its witnesses run, and the
# file is restored from HEAD. With `--patch M` it prints mutant M as a patch.
#   M1: a cancelled exec keeps its custody instead of settling it for good
#   M2: an exiting group keeps its custody instead of settling it for good
#   M3: a prepared exec keeps its custody before its close handoff
#   M4: a finished service keeps its custody instead of giving it back
#   M5: round 21's tail: resume gives custody back again after the finish
#   M6: round 21's Stale: a losing exec's checkpoint fails resume_exec_closing
# A mutant counts as killed only when a test result reads FAILED; a build
# error or a run with no failing result is reported NOT RUN.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
svc=crates/carrick-el1-linux/src/native_process_runtime/service.rs

# Replace one exact, unique literal (multi-line allowed); refuse otherwise.
replace() {
    FROM=$1 TO=$2 python3 -I -c '
import os, sys
path = sys.argv[1]
text = open(path).read()
old, new = os.environ["FROM"], os.environ["TO"]
if text.count(old) != 1:
    sys.exit("mutant site occurs %d times in %s" % (text.count(old), path))
open(path, "w").write(text.replace(old, new))
' "$3"
}

settle_cancelled='            let settled = self.settle_custody_for_good(owed)?;
            self.discard_rerun_answers();
            self.release_service_claim(pending.claim)?;'
settle_exiting='            let settled = self.settle_custody_for_good(owed)?;
            self.discard_rerun_answers();
            if let (ServiceOperation::Exec { .. }, ServiceResult::ExecPrepared(receipt)) ='
settle_prepared='            let settled = self.settle_custody_for_good(owed)?;
            return self
                .finish_prepared_exec(request, receipt, pending)'
finish='        let owed = Owed::from_row(pending.custody);
        self.finish_owed_service(request, result, pending, owed)
            .map(|(resume, _discharged)| resume)'
tail='        let owed = Owed::from_row(pending.custody);
        let tail = pending.custody;
        let resume = self
            .finish_owed_service(request, result, pending, owed)
            .map(|(resume, _discharged)| resume)?;
        if tail.returns_to_owner() && !self.runtime.graph.lock().has_member_wait(&self.record) {
            carrick_core::wait::return_adopted_service_operation(
                self.source.zone,
                self.source.slot,
                self.source.zone.record(self.record.id).identity(),
                tail,
            )
            .map_err(|_| NativeProcessError::Stale)?;
        }
        Ok(resume)'
loser='            if !core::ptr::eq(pending.caller.control(), self.control) {
                return None;
            }'

mutate() {
    case $1 in
    M1) replace "$settle_cancelled" "${settle_cancelled/self.settle_custody_for_good(owed)?/Self::keep_custody_in_row(owed)}" "$svc" ;;
    M2) replace "$settle_exiting" "${settle_exiting/self.settle_custody_for_good(owed)?/Self::keep_custody_in_row(owed)}" "$svc" ;;
    M3) replace "$settle_prepared" "${settle_prepared/self.settle_custody_for_good(owed)?/Self::keep_custody_in_row(owed)}" "$svc" ;;
    M4) replace '        let returned = self.return_custody_to_owner(owed)?;' \
        '        let returned = Self::keep_custody_in_row(owed);' "$svc" ;;
    M5) replace "$finish" "$tail" "$svc" ;;
    M6) replace "$loser" "${loser/return None;/return Some(Err(NativeProcessError::Stale));}" "$svc" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git diff --quiet; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

# The witnesses each mutant must fail (filters for cargo test's libtest).
witnesses() {
    case $1 in
    M1) echo native_exec_over_a_borrowed_replay_receipt_settles_when_exit_group_cancels_it ;;
    M2) echo native_exec_over_a_borrowed_replay_receipt_settles_when_exit_group_follows_its_preparation ;;
    M3) echo native_exec_over_a_borrowed_replay_receipt_drains_its_sibling native_exec_over_a_borrowed_replay_receipt_adopts_a_clean_successor ;;
    M4) echo carrier_work_bridge_adopts_the_installed_ipc_operation serial_host_irq_carrier_work_before_a_retried_pipe_read_returns_its_byte_once ;;
    M5) echo native_exec_over_a_borrowed_replay_receipt_settles concurrent_native_exec_loser ;;
    M6) echo concurrent_native_exec_loser_retires_through_resume_checkpoint ;;
    esac
}

if ! git diff --quiet || ! git diff --cached --quiet; then
    echo "the checkout has changes; commit them first" >&2
    exit 2
fi
trap 'git checkout -q -- "$svc"' EXIT

if [ "${1:-}" = "--patch" ]; then
    mutate "$2"
    git diff
    exit 0
fi

logs=${MUTANT_LOGS:-$(mktemp -d)}
mkdir -p "$logs"
status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(M1 M2 M3 M4 M5 M6); fi
for m in "${mutants[@]}"; do
    mutate "$m"
    # shellcheck disable=SC2046 # the witness filters are separate words
    if cargo test -q -p carrick-el1-linux --lib -- --test-threads=1 $(witnesses "$m") > "$logs/$m.log" 2>&1; then
        echo "$m SURVIVED (see $logs/$m.log)"
        status=1
    elif grep -q '^test result: FAILED' "$logs/$m.log"; then
        echo "$m killed: $(grep -m1 -oE '^test [^ ]+ \.\.\. FAILED' "$logs/$m.log" || echo 'test failed')"
    else
        echo "$m NOT RUN: no failing test result (see $logs/$m.log)"
        status=1
    fi
    git checkout -q -- "$svc"
done
exit $status
