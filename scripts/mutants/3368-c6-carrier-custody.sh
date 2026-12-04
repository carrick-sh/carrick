#!/usr/bin/env bash
# Round 5 of #3368: mutate the production custody protocol, then run its
# production-entry witnesses. Each mutation is restored before the next.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
file=crates/carrick-aarch64/src/carrier_custody.rs
git diff --quiet HEAD -- "$file" || {
    echo "Commit changes to $file before running mutants" >&2
    exit 2
}
logs=$(mktemp -d "${TMPDIR:-/var/tmp}/carrick-3368-c6-round5.XXXXXXXX")
echo "Logs: $logs"
cp "$file" "$logs/original.rs"
trap 'cp "$logs/original.rs" "$file"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cargo test --locked -p carrick-aarch64 --lib carrier_custody > "$logs/base.log" 2>&1
grep -q 'test result: ok.' "$logs/base.log"
echo "base PASS"

mutant() {
    local name=$1 from=$2 to=$3 witness=$4 kind=${5:-lib}
    local log="$logs/$name.log" rc=0
    python3 - "$file" "$from" "$to" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
old, new = sys.argv[2:]
old = old.replace(r'\n', '\n')
new = new.replace(r'\n', '\n')
source = path.read_text()
assert source.count(old) == 1, (old, source.count(old))
path.write_text(source.replace(old, new))
PY
    if [[ $kind == doc ]]; then
        timeout 90 cargo test --locked -p carrick-aarch64 --doc carrier_custody > "$log" 2>&1 || rc=$?
    else
        timeout 90 cargo test --locked -p carrick-aarch64 --lib "$witness" -- --exact > "$log" 2>&1 || rc=$?
    fi
    cp "$logs/original.rs" "$file"
    if [[ $rc == 101 ]] && grep -q 'FAILED' "$log"; then
        echo "mutant $name KILLED by $witness"
    elif [[ ( $name == BusyBecomesFatal || $name == MissedEnrolmentProbe || $name == ParkedClaimWaitsSuccessor ) && $rc == 124 ]]; then
        echo "mutant $name KILLED: production waiter never enrolled ($witness)"
    else
        echo "mutant $name SURVIVED-or-INVALID (exit $rc): $log" >&2
        return 1
    fi
}

# A direct commit must not steal the release while raw destruction runs.
mutant RawDestroyAllowsCommit \
    'ReleasePhase::RawDestroyInFlight(_) | ReleasePhase::Releasing(_) => {\n                return Err(CarrierVmCustodyError::DestroyInFlight);\n            }' \
    'ReleasePhase::RawDestroyInFlight(_) => None,\n            ReleasePhase::Releasing(_) => {\n                return Err(CarrierVmCustodyError::DestroyInFlight);\n            }' \
    carrier_custody::tests::raw_destroy_in_flight_refuses_a_second_commit
# No other seal holder may restore Live while raw destroy is still running.
mutant RawDestroyAllowsAbort \
    'ReleasePhase::RawDestroyInFlight(_) => {\n                        return Err(CarrierVmCustodyError::DestroyInFlight);\n                    }' \
    'ReleasePhase::RawDestroyInFlight(_) => {}' \
    carrier_custody::tests::raw_destroy_in_flight_refuses_a_second_commit
# A concurrent commit must not create another owner or replace parked custody.
mutant ReleasingAllowsCommit \
    'ReleasePhase::RawDestroyInFlight(_) | ReleasePhase::Releasing(_) => {\n                return Err(CarrierVmCustodyError::DestroyInFlight);\n            }' \
    'ReleasePhase::RawDestroyInFlight(_) => {\n                return Err(CarrierVmCustodyError::DestroyInFlight);\n            }\n            ReleasePhase::Releasing(_) => None,' \
    carrier_custody::tests::concurrent_destroy_and_commit_keep_one_release_owner
# A Busy production entry must enrol and rerun, not escape as a fatal error.
mutant BusyBecomesFatal \
    'ledger.await_release_edge(epoch);' \
    'return Err(CarrierVmDestroyError::NoLiveGeneration);' \
    carrier_custody::tests::concurrent_destroy_and_commit_keep_one_release_owner
# A release completed before enrolment must be seen by the epoch probe.
mutant MissedEnrolmentProbe \
    'if slot.epoch == observed {\n            #[cfg(test)]\n            {\n                slot.waiters += 1;\n                self.waiter_registered.notify_all();\n            }\n            self.release_changed\n                .wait_while(&mut slot, |slot| slot.epoch == observed);' \
    'if true {\n            self.release_changed.wait(&mut slot);' \
    carrier_custody::tests::release_before_enrolment_probes_edge_and_keeps_generation
# A losing parked claimant must recheck the generation before enrolling.
mutant ParkedClaimWaitsSuccessor \
    '                                continue;\n                            }\n                            Err(\n                                CarrierVmCustodyError::LifecycleConflict' \
    '                                let slot = ledger.release.lock();\n                                let epoch = slot.epoch;\n                                let releasing = matches!(slot.phase, ReleasePhase::Releasing(_));\n                                drop(slot);\n                                if releasing { ledger.await_release_edge(epoch); }\n                                continue;\n                            }\n                            Err(\n                                CarrierVmCustodyError::LifecycleConflict' \
    carrier_custody::tests::parked_retry_claim_loser_keeps_the_old_generation
# A released waiter must never tear down a newly admitted VM generation.
mutant WaiterDestroysSuccessor \
    'if current != Some(expected) {' \
    'if false && current != Some(expected) {' \
    carrier_custody::tests::concurrent_destroy_and_commit_keep_one_release_owner
# The released value must remain parked after a refused physical proof.
mutant RefusalDropsCustody \
    'Some(released) => ReleasePhase::Parked(ParkedRelease {\n                generation: self.generation,\n                released,\n            }),' \
    'Some(released) => { drop(released); ReleasePhase::Never },' \
    carrier_custody::tests::unsettled_physical_grants_keep_the_released_custody_alive
# The callback must finish before Vacant can admit a successor.
mutant PublishBeforeCallback \
    'vm.vm_released(seal);\n    ledger.finish_destroy(&mut owner)' \
    'ledger.finish_destroy(&mut owner)?;\n    vm.vm_released(seal);\n    Ok(())' \
    carrier_custody::tests::release_publication_blocks_successor_admission_until_complete
# Dropping a parked ledger must not free its custody before physical proof.
mutant DropFreesParked \
    'core::mem::forget(released);' \
    'drop(released);' \
    carrier_custody::tests::dropping_a_ledger_with_parked_custody_leaks_it_instead_of_freeing
# No carrier may override the fixed leak probe with a panicking hook.
mutant OverridableLeakHook \
    '    type Released;\n}' \
    '    type Released;\n    fn parked_release_leaked() {}\n}' \
    carrier_custody doc

echo 'MUTANTS PASS'
