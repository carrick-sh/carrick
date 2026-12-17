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
#   K3 the run seat wakes without publishing KICK.
#   K4 the exact hardware kick never calls its backend handle.
#   K5 the scheduler skips delivery to the executor.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Refuses a
# dirty tree and restores every mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
dispatch=crates/carrick-softcpu-aarch64/src/dispatch.rs
pool=crates/carrick-runtime/src/vcpu_loop/executor/pool.rs
backend=crates/carrick-runtime/src/vcpu_loop/executor/backend.rs
facade=crates/carrick-softcpu-aarch64-host/src/facade.rs
scheduler=crates/carrick-kernel/src/kernel/scheduler.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

for f in "$dispatch" "$pool" "$backend" "$facade" "$scheduler"; do
    if [ -n "$(git status --porcelain --untracked-files=no -- "$f")" ]; then
        echo "refusing to mutate a dirty tree: $f" >&2
        exit 2
    fi
done
restore() { git checkout -- "$dispatch" "$pool" "$backend" "$facade" "$scheduler"; }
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

# The witness races two threads (the driver's kick against the native chain),
# so it must hold under load: 10 runs beside one busy loop per CPU.
export CARRICK_ALLOW_LOAD=1
hogs=()
stop_hogs() { for pid in "${hogs[@]+"${hogs[@]}"}"; do kill "$pid" 2>/dev/null || true; done; hogs=(); }
trap 'stop_hogs; restore' EXIT
for _ in $(seq "$(nproc)"); do
    bash -c 'while :; do :; done' &
    hogs+=("$!")
done
loaded=0
for run in $(seq 1 10); do
    log="$logs/load-$run.log"
    if witness > "$log" 2>&1 && grep -F -q "test result: ok. 1 passed" "$log"; then
        loaded=$((loaded + 1))
    else
        echo "LOAD-FAILED run $run (log: $log)"; tail -30 "$log"
    fi
done
stop_hogs
echo "LOAD $loaded/10 green beside $(nproc) busy loops"
[ "$loaded" -eq 10 ] || exit 1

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
K2_TO='        drop(self.bound());'
K3_FROM='        self.control.kick();
        self.ring();'
K3_TO='        self.ring();'
K4_FROM='        self.handle.kick();'
K4_TO='        let _ = &self.handle;'
K5_FROM='                    if entry.kick.deliver_exact(req.binding.token()) {'
K5_TO='                    if false && entry.kick.deliver_exact(req.binding.token()) {'

mutant M4 "$dispatch" "inside the budget" "$M4_FROM" "$M4_TO"
mutant K1 "$pool" "inside the budget" "$K1_FROM" "$K1_TO"
mutant K2 "$facade" "inside the budget" "$K2_FROM" "$K2_TO"
mutant K3 "$facade" "inside the budget" "$K3_FROM" "$K3_TO"
mutant K4 "$backend" "inside the budget" "$K4_FROM" "$K4_TO"
mutant K5 "$scheduler" "the driver delivered the deadline to the worker" "$K5_FROM" "$K5_TO"
exit "$failed"
