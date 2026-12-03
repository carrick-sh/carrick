#!/usr/bin/env bash
# #3368 S3-P2a cluster 6: every moved carrier-custody test kills a mutant of
# the neutral ledger or destroy protocol it now drives in hosted CI.
# Run from an idle checkout; the file is restored after each mutation.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
file=crates/carrick-aarch64/src/carrier_custody.rs
git diff --quiet HEAD -- "$file" || {
    echo "Commit or restore local changes to $file before running mutants" >&2
    exit 2
}
logs=$(mktemp -d "${TMPDIR:-/var/tmp}/carrick-3368-c6-mutants.XXXXXXXX")
echo "Logs: $logs"
cp "$file" "$logs/original.rs"
trap 'cp "$logs/original.rs" "$file"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run() {
    cargo test -p carrick-aarch64 --lib "carrier_custody::tests::$1" -- --exact
}

# The external carrier probe (crates/carrick-aarch64/tests/).
run_probe() {
    cargo test -p carrick-aarch64 --test carrier_custody_cross_ledger "$1" -- --exact
}

base_log="$logs/base.log"
cargo test -p carrick-aarch64 --lib carrier_custody >"$base_log" 2>&1
grep -q "test result: ok. 21 passed; 0 failed" "$base_log"
echo "base PASS: 21 carrier_custody tests"

survived=0
mutant() {
    local name=$1 from=$2 to=$3 witness=$4 runner=${5:-run} prefix=${6-carrier_custody::tests::}
    local log="$logs/$name.log" rc=0
    python3 - "$file" "$from" "$to" <<'PY'
from pathlib import Path
import sys

name, old, new = sys.argv[1:]
path = Path(name)
source = path.read_text()
assert source.count(old) == 1, old
path.write_text(source.replace(old, new))
PY
    "$runner" "$witness" >"$log" 2>&1 || rc=$?
    cp "$logs/original.rs" "$file"
    if [[ $rc == 101 ]] && grep -q "test $prefix$witness ... FAILED" "$log"; then
        echo "mutant $name KILLED by $witness"
    else
        echo "mutant $name SURVIVED-or-INVALID (exit $rc): $log" >&2
        survived=1
    fi
}

# M1: Live destroy restores no custody on a backend failure.
mutant AbortDestroySkipped \
    'if matches!(target, CarrierVmDestroyTarget::Live) {
            ledger
                .abort_destroy(seal, generation)' \
    'if matches!(target, CarrierVmDestroyTarget::Creating(_)) {
            ledger
                .abort_destroy(seal, generation)' \
    backend_destroy_failure_preserves_live_custody_and_skips_release_publication
# M2: release published before Vacant.
mutant ReleaseBeforeCommit \
    'commit_destroy(seal, vm, generation).map_err(transition("commit_destroy"))?;
            vm.vm_released(seal);' \
    'vm.vm_released(seal);
            commit_destroy(seal, vm, generation).map_err(transition("commit_destroy"))?;' \
    backend_destroy_success_terminalizes_before_release_publication
# M3: an unsettled physical proof still publishes Vacant.
mutant UnsettledIgnored \
    'vm.settle_physical_grants(seal)
        .map_err(|UnsettledPhysicalGrants| CarrierVmCustodyError::UnsettledPhysicalGrants)?;' \
    'let _ = vm.settle_physical_grants(seal);' \
    unsettled_physical_grants_retain_the_exact_destroying_generation
# M4: callbacks joined after the carrier released its custody.
mutant JoinAfterRelease \
    'vm.join_physical_callbacks(seal);
    let (released, terminalized) = vm.release_destroyed(seal, generation)?;' \
    'let (released, terminalized) = vm.release_destroyed(seal, generation)?;
    vm.join_physical_callbacks(seal);' \
    commit_destroy_joins_releases_and_proves_before_publishing_vacant
# M5: commit accepts any Destroying generation.
mutant CommitAnyDestroying \
    '            CarrierVmLifecycle::Destroying(current) if current == generation => Ok(()),' \
    '            CarrierVmLifecycle::Destroying(current) if current == generation || current != generation => Ok(()),' \
    committed_destroy_prevents_a_stale_generation_from_mutating_its_successor
# M6: destroy does not terminalize the generation's records.
mutant NoTerminalizeOnDestroy \
    '        Self::destroying_check(state.lifecycle, generation)?;
        state.terminalize_generation(generation);' \
    '        Self::destroying_check(state.lifecycle, generation)?;' \
    successful_vm_destroy_terminalizes_generation_without_post_destroy_unmap
# M7: a raw-destroyed Creating VM keeps its records live.
mutant NoTerminalizeOnCreatingRollback \
    '            CarrierVmLifecycle::Creating(current) if current == generation => {
                state.terminalize_generation(generation);
                state.lifecycle = CarrierVmLifecycle::Vacant;' \
    '            CarrierVmLifecycle::Creating(current) if current == generation => {
                state.lifecycle = CarrierVmLifecycle::Vacant;' \
    post_raw_create_failures_never_publish_live_and_terminalize_exact_setup_generation
# M8: a failed abort_create reuses the generation number.
mutant GenerationReused \
    '        state.next_generation = next_generation;
        state.lifecycle = CarrierVmLifecycle::Creating(generation);' \
    '        let _ = next_generation;
        state.lifecycle = CarrierVmLifecycle::Creating(generation);' \
    aborted_create_returns_custody_to_vacant_without_reusing_the_generation
# M9: the live hook runs for a stale commit.
mutant HookBeforeCheck \
    '        let mut state = self.state.lock();
        match state.lifecycle {
            CarrierVmLifecycle::Creating(current) if current == generation => {
                on_live();' \
    '        let mut state = self.state.lock();
        on_live();
        match state.lifecycle {
            CarrierVmLifecycle::Creating(current) if current == generation => {' \
    commit_create_runs_its_live_hook_before_publication_and_only_for_the_exact_generation
# M10: a failed map leaves the unpublished record behind.
mutant FailedMapKeepsRecord \
    '        if rc != 0 {
            let _ = state.remove_record(identity.record_id);
            return Err(Stage2PublishError::Map(rc));' \
    '        if rc != 0 {
            return Err(Stage2PublishError::Map(rc));' \
    publish_removes_the_unpublished_record_on_a_failed_map_and_refuses_before_mapping
# M11: rebind ignores an in-flight terminal release.
mutant RebindDuringRelease \
    '        if old.snapshot.release_in_flight {
            return Err(CarrierStage2RecordError::ReleaseInFlight);
        }
        if old.snapshot.vm_generation == live_generation {' \
    '        if old.snapshot.vm_generation == live_generation {' \
    terminal_release_claim_blocks_generation_rebind_until_abort
# M12: an aborted claim forgets its retry.
mutant AbortForgetsRetry \
    '        record.snapshot.release_in_flight = false;
        record.snapshot.release_retry_pending = true;' \
    '        record.snapshot.release_in_flight = false;' \
    terminal_release_claim_aborts_for_retry_and_commits_removal_exactly_once
# M13 (equivalent, not run): dropping the ledger's Live-generation pin check
# is unobservable, because carrick-core's pin_record rejects the same
# mismatch with the same VmGenerationMismatch. pins_follow_the_exact_live_generation
# still witnesses the VmNotLive arm.
# M14: a Creating rollback is refused for its exact generation.
mutant CreatingRollbackRefused \
    '            if ledger.creating_generation() != Some(generation) {' \
    '            if ledger.creating_generation() == Some(generation) {' \
    creating_target_destroy_terminalizes_the_setup_generation_and_keeps_it_on_failure
# M15: a record of a foreign generation is admitted.
mutant AdmitForeignGeneration \
    '            CarrierVmLifecycle::Creating(_) | CarrierVmLifecycle::Live(_) => {
                return Err(CarrierStage2RecordError::VmGenerationMismatch);
            }
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Destroying(_) => {
                return Err(CarrierStage2RecordError::NoLiveVm);
            }
        }
        let next_id = self' \
    '            CarrierVmLifecycle::Creating(_) | CarrierVmLifecycle::Live(_) => {}
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Destroying(_) => {
                return Err(CarrierStage2RecordError::NoLiveVm);
            }
        }
        let next_id = self' \
    publish_removes_the_unpublished_record_on_a_failed_map_and_refuses_before_mapping
# M17: the proof names any generation.
mutant ProofAnyGeneration \
    '        self.destroying.map(|generation| DestroyingTerminalized {
            generation,' \
    '        self.destroying.map(|generation| DestroyingTerminalized {
            generation: CarrierVmGeneration(generation.0 + 1),' \
    only_a_destroying_lock_mints_the_terminalization_proof
# M16: record ids are reused.
mutant RecordIdReused \
    '        let record_id = CarrierStage2RecordId(self.next_stage2_record_id);
        self.next_stage2_record_id = next_id;' \
    '        let record_id = CarrierStage2RecordId(self.next_stage2_record_id);
        let _ = next_id;' \
    logical_owners_and_record_ids_are_monotonic_and_distinct
# M18: commit_destroy accepts a proof minted by another ledger (#3536 P0).
mutant ForeignProofAccepted \
    '    if terminalized.ledger != ledger.id() {' \
    '    if false && terminalized.ledger != ledger.id() {' \
    commit_destroy_refuses_a_terminalization_proof_minted_by_another_ledger run_probe ''
# M19: every ledger shares one identity.
mutant LedgerIdShared \
    '        CarrierVmLedgerId(core::ptr::from_ref(self).addr())' \
    '        CarrierVmLedgerId(0)' \
    commit_destroy_refuses_a_terminalization_proof_minted_by_another_ledger run_probe ''
# M20: Vacant is published over an unterminalized record of the generation.
mutant UnterminalizedVacant \
    '                    record.snapshot.vm_generation == generation
                        && !record.snapshot.terminalized_by_vm_destroy' \
    '                    false && record.snapshot.vm_generation == generation
                        && !record.snapshot.terminalized_by_vm_destroy' \
    commit_destroy_refuses_a_replayed_proof_from_an_earlier_destroying_round run_probe ''

if [[ $survived != 0 ]]; then
    echo "MUTANTS FAIL" >&2
    exit 1
fi
echo "MUTANTS PASS"
