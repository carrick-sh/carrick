#!/usr/bin/env bash
# Mutants of #4184's production-sender witness: a fairness deadline the real
# PreemptionDriver delivers (Scheduler::deliver_preemption -> WorkerKick ->
# ExactHardwareKick -> SoftA64Kick -> SoftRunSeat -> RunControl::KICK) ends a
# closed-monitor native chain at its next link. Each hop is broken alone, and
# the witness must go red because the run spends its budget instead.
#
#   M4 the per-link poll drops kicks (dispatch.rs `chain_tail` mask).
#   K1 the pool's delivery never kicks the worker's hardware run.
#   K2 the lane's SoftA64Kick never kicks its bound seat.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Refuses a
# dirty tree and restores every mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
dispatch=crates/carrick-softcpu-aarch64/src/dispatch.rs
pool=crates/carrick-runtime/src/vcpu_loop/executor/pool.rs
facade=crates/carrick-softcpu-aarch64-host/src/facade.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

for f in "$dispatch" "$pool" "$facade"; do
    if [ -n "$(git status --porcelain --untracked-files=no -- "$f")" ]; then
        echo "refusing to mutate a dirty tree: $f" >&2
        exit 2
    fi
done
restore() { git checkout -- "$dispatch" "$pool" "$facade"; }
trap restore EXIT

test=vcpu_loop::executor::carrier::soft_a64::tests::production_preemption_kick_ends_a_closed_monitor_native_chain_at_its_next_link
witness() {
    cargo test --locked -p carrick-runtime --lib --no-default-features \
        --features platform-linux,syscall-shim,test-support,carrier-pool-test-control \
        -- --exact "$test" --nocapture --test-threads=1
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

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
log="$logs/baseline.log"
if ! witness > "$log" 2>&1; then
    echo "BASELINE-FAILED (log: $log)"; tail -40 "$log"; exit 1
fi
grep -F -q "test result: ok. 1 passed" "$log" || {
    echo "BASELINE-RAN-NOTHING (log: $log)"; tail -40 "$log"; exit 1
}
echo "PASS baseline $test"

failed=0
mutant() {
    local name=$1 file=$2 expected=$3 from=$4 to=$5 log="$logs/$1.log" rc=0
    replace "$from" "$to" "$file"
    witness > "$log" 2>&1 || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name (log: $log)"; failed=1; return
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name (exited $rc without '$expected')"; tail -30 "$log"; failed=1; return
    fi
    echo "KILLED $name: exited $rc with '$expected'"
}

M4_FROM='let poll_mask = RunControl::KICK
'
M4_TO='let poll_mask = 0
'
K1_FROM='            hardware.kick(HardwareKickSource::Delivery);'
K1_TO='            let _ = hardware;'
K2_FROM='        if let Some(seat) = self.bound().as_ref() {
            seat.kick();
        }'
K2_TO='        let _ = self.bound();'

mutant M4 "$dispatch" "inside the budget" "$M4_FROM" "$M4_TO"
mutant K1 "$pool" "inside the budget" "$K1_FROM" "$K1_TO"
mutant K2 "$facade" "inside the budget" "$K2_FROM" "$K2_TO"
exit "$failed"
