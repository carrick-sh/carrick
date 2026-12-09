#!/usr/bin/env bash
# Mutants of #3631 L3: soft A64 blocking outcomes through the shared
# executor (carrick-runtime executor/carrier/soft_a64.rs,
# SoftA64ExitService). Each production site is broken alone, and the
# root-pool sleep witness must go red at its own assertion, with the
# mutant's own refusal as the run's settlement (the assertion's `left`).
#
#   M1 a blocking outcome is refused instead of parking (no
#      block_bound_forward).
#   M2 the parked task's resume is refused (no resume_retained_forward).
#   M3 the park keeps no stopped frame, so the resume has none to complete.
#   M4 the soft root may not park on its own lease (may_park: false).
#   M5 host ingress is refused, so no boundary is ever entered.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Refuses a
# dirty tree and restores the mutated file on exit.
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

features=platform-linux,syscall-shim,test-support,carrier-pool-test-control
prefix=vcpu_loop::executor::carrier::soft_a64::tests::
witness() {
    cargo test --locked -p carrick-runtime --lib --no-default-features --features "$features" \
        -- --exact "$prefix$1" --nocapture --test-threads=1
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

T1=soft_a64_root_sleep_parks_and_resumes_through_the_shared_executor
REASON="the sleeping soft A64 root did not park, wake and resume to its exit"

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
log="$logs/baseline-$T1.log"
if ! witness "$T1" > "$log" 2>&1; then
    echo "BASELINE-FAILED $T1 (log: $log)"; tail -60 "$log"; exit 1
fi
grep -F -q "test result: ok. 1 passed" "$log" || {
    echo "BASELINE-RAN-NOTHING $T1 (log: $log)"; tail -40 "$log"; exit 1
}
echo "PASS baseline $T1"

failed=0
mutant() {
    local name=$1 test=$2 expected=$3 own=$4 file=$5 from=$6 to=$7 log="$logs/$1.log" rc=0
    replace "$from" "$to" "$file"
    witness "$test" > "$log" 2>&1 || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($test passed; log: $log)"; failed=1; return
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name ($test exited $rc without '$expected')"; tail -30 "$log"; failed=1; return
    fi
    if ! grep -F -A3 -- "$expected" "$log" | grep -F -q -- "$own"; then
        echo "WRONG-REASON $name ($test failed '$expected' without its own '$own')"; tail -30 "$log"; failed=1; return
    fi
    echo "KILLED $name: $test exited $rc with '$expected' settled by '$own'"
    grep -F -m1 -A3 -- "$expected" "$log" || true
}

mutant M1 "$T1" "$REASON" "M1: park refused" "$seat" \
    'return block_bound_forward::<SoftA64Seat, _>(' \
    'return Err(TrapError::Hypervisor("M1: park refused".into())); block_bound_forward::<SoftA64Seat, _>('
mutant M2 "$T1" "$REASON" "does not serve M2: resume" "$seat" \
    '        let host = self.host.host();
        resume_retained_forward(' \
    '        let host = self.host.host();
        return Err(Self::unserved("M2: resume")); resume_retained_forward('
mutant M3 "$T1" "$REASON" "blocked task lost its forward frame" "$seat" \
    '                    *outcome,
                    Some(frame),' \
    '                    *outcome,
                    { let _ = frame; None },'
mutant M4 "$T1" "$REASON" "a blocking wait needs the stopped task's own execution lease" "$seat" \
    'HostContextCrossing::Owner { may_park: true },' \
    'HostContextCrossing::Owner { may_park: false },'
mutant M5 "$T1" "$REASON" "does not serve M5: ingress" "$seat" \
    '        lane.seat().holding(task, "a host ingress")?;' \
    '        lane.seat().holding(task, "a host ingress")?; return Err(Self::unserved("M5: ingress"));'
exit "$failed"
