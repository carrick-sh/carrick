#!/usr/bin/env bash
# Mutants of #3631 L2b's neutral root pool (carrick-runtime
# executor/carrier.rs assemble_carrier_root_pool): the production KVM pool
# assembles through it, so deleting one of its steps must turn a KVM pool
# witness red for its own reason.
#
#   M1 the pool no longer enrols the run's completion on the scheduler's
#      executor-death verdict: a dead idle peer never ends the run.
#
# Runs on Linux x86_64 with /dev/kvm. Refuses a dirty tree and restores the
# mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
carrier=crates/carrick-runtime/src/vcpu_loop/executor/carrier.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$carrier")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$carrier"; }
trap restore EXIT

witness() {
    cargo test --locked -p carrick-vmm-kvm --test cpl0_executor_death \
        -- --exact "$1" --nocapture --test-threads=1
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

T1=idle_peer_death_ends_the_run_with_its_verdict

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
for t in "$T1"; do
    log="$logs/baseline-$t.log"
    if ! witness "$t" > "$log" 2>&1; then
        echo "BASELINE-FAILED $t (log: $log)"; tail -40 "$log"; exit 1
    fi
    grep -F -q "test result: ok. 1 passed" "$log" || {
        echo "BASELINE-RAN-NOTHING $t (log: $log)"; tail -40 "$log"; exit 1
    }
    echo "PASS baseline $t"
done

failed=0
mutant() {
    local name=$1 test=$2 expected=$3 file=$4 from=$5 to=$6 log="$logs/$1.log" rc=0
    replace "$from" "$to" "$file"
    witness "$test" > "$log" 2>&1 || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($test passed; log: $log)"; failed=1; return
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name ($test exited $rc without '$expected')"; tail -30 "$log"; failed=1; return
    fi
    echo "KILLED $name: $test exited $rc with '$expected'"
}

mutant M1 "$T1" "the run must end with its verdict" "$carrier" \
    '    scheduler.observe_executor_death(Arc::new(ExecutorDeathCompletion::new(completed_tx.clone())));' \
    '    let _ = ExecutorDeathCompletion::new(completed_tx.clone());'
exit "$failed"
