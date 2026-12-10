#!/usr/bin/env bash
# Mutants of #3631 L2b-2's zoned-seat reload lifecycle. The shared executor
# must vacate slot 0 when it saves the parked root and reoccupy/republish it
# when it reloads the root after the idle peer. The production sleep fixture
# performs that park -> idle -> resume sequence twice.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
seat=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$seat")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$seat"; }
trap restore EXIT

T=soft_run_clock_nanosleep_parks_and_resumes_in_the_executor_pool
REASON="the soft root's sleep did not park and resume to its exit"
witness() {
    CARRICK_SOFT_A64_TESTS=a64_soft_run CARRICK_SOFT_A64_LOG_DIR="$logs/run-$1" \
        just test-soft-a64-runtime "$1"
}
replace() {
    local count
    count=$(FROM=$1 perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$seat")
    [ "$count" = 1 ] || {
        echo "mutant pattern matched $count times in $seat: $1" >&2
        exit 2
    }
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$seat"
}
mutant() {
    local name=$1 from=$2 to=$3 log="$logs/$1-$T.log" rc=0
    replace "$from" "$to"
    witness "$T" > "$log" 2>&1 || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($T passed; log: $log)"
        return 1
    fi
    if ! grep -F -q -- "$REASON" "$log"; then
        echo "WRONG-REASON $name ($T exited $rc without '$REASON')"
        tail -30 "$log"
        return 1
    fi
    echo "KILLED $name: $T exited $rc with '$REASON'"
    grep -F -m1 -A3 -- "$REASON" "$log" || true
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
log="$logs/baseline-$T.log"
if ! witness "$T" > "$log" 2>&1; then
    echo "BASELINE-FAILED $T (log: $log)"; tail -60 "$log"; exit 1
fi
grep -F -q "test result: ok. 1 passed" "$log" || {
    echo "BASELINE-RAN-NOTHING $T (log: $log)"; tail -40 "$log"; exit 1
}
echo "PASS baseline $T"

mutant U \
    '        if let Some(zone) = zone.as_mut() {
            zone.vacate_task_slot();
        }
        seat.loaded = None;
        Ok((cpu, ()))' \
    '        seat.loaded = None;
        Ok((cpu, ()))'
mutant L \
    '        if let (Some(zone), Some(root)) = (zone.as_mut(), root.as_ref()) {
            zone.occupy_task_slot(root).map_err(TrapError::Hypervisor)?;
        }
        seat.loaded = Some(self.task());' \
    '        seat.loaded = Some(self.task());'
