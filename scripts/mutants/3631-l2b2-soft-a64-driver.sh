#!/usr/bin/env bash
# Mutants of #3631 L2b-2: the production soft A64 root in the shared
# executor pool (carrick-runtime executor/carrier/soft_a64.rs,
# run_soft_a64_root and SoftA64ExitService), witnessed through the
# `carrick debug soft-run` CLI (carrick-cli tests/a64_soft_run.rs). Each
# production site is broken alone, and its witness must go red at its own
# assertion.
#
#   M0 `debug soft-run` runs the root in the legacy single-process loop
#      (run_single_process), as on main: the production fix reverted.
#   M1 the driver reports no executor entry (the pool's accounting).
#   M2 a blocking outcome is refused instead of parking.
#   M3 EL1's idle exit with the root parked is refused.
#   M4 an EL0 fault is refused instead of served.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Refuses a
# dirty tree and restores the mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
seat=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
cli=crates/carrick-cli/src/debug_soft_run.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$seat" "$cli")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$seat" "$cli"; }
trap restore EXIT

witness() {
    CARRICK_SOFT_A64_TESTS=a64_soft_run CARRICK_SOFT_A64_LOG_DIR="$logs/run-$1" \
        just test-soft-a64-runtime "$1"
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

T_EXIT=soft_run_exit_group_status_settles_through_the_executor_pool
T_SLEEP=soft_run_clock_nanosleep_parks_and_resumes_in_the_executor_pool
T_PIPE=soft_run_pipe_wait_completes_in_one_task_in_the_executor_pool
T_TOUCH=soft_run_anonymous_first_touch_costs_a_bounded_count_per_fault
R_POOL="the soft root did not run in the shared executor pool"
R_SLEEP="the soft root's sleep did not park and resume to its exit"
R_PIPE="the soft root's pipe wait did not complete"
R_TOUCH="carrick debug soft-run /touch"

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
for t in "$T_EXIT" "$T_SLEEP" "$T_PIPE" "$T_TOUCH"; do
    log="$logs/baseline-$t.log"
    if ! witness "$t" > "$log" 2>&1; then
        echo "BASELINE-FAILED $t (log: $log)"; tail -60 "$log"; exit 1
    fi
    grep -F -q "test result: ok. 1 passed" "$log" || {
        echo "BASELINE-RAN-NOTHING $t (log: $log)"; tail -40 "$log"; exit 1
    }
    echo "PASS baseline $t"
done

failed=0
mutant() {
    local name=$1 test=$2 expected=$3 file=$4 from=$5 to=$6 log="$logs/$1-$2.log" rc=0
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
    grep -F -m1 -A3 -- "$expected" "$log" || true
}

for t in "$T_EXIT:$R_POOL" "$T_SLEEP:$R_SLEEP" "$T_PIPE:$R_PIPE"; do
    mutant M0 "${t%%:*}" "${t#*:}" "$cli" \
        'carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root(config)' \
        'carrick_softcpu_aarch64_host::run_single_process(config).map(|run| (run, 0))'
done
mutant M1 "$T_EXIT" "$R_POOL" "$seat" \
    'let executor_entries = factory.total_exits() as u64;' \
    'let executor_entries = 0u64; let _ = factory.total_exits();'
for t in "$T_SLEEP:$R_SLEEP" "$T_PIPE:$R_PIPE"; do
    mutant M2 "${t%%:*}" "${t#*:}" "$seat" \
        'return block_bound_forward::<SoftA64Seat, _>(' \
        'return Err(TrapError::Hypervisor("M2: park refused".into())); block_bound_forward::<SoftA64Seat, _>('
    mutant M3 "${t%%:*}" "${t#*:}" "$seat" \
        'return self.service_idle_exit(lane, stopped.next);' \
        'return Err(TrapError::Hypervisor("M3: idle exit refused".into()));'
done
mutant M4 "$T_TOUCH" "$R_TOUCH" "$seat" \
    'let exit = self.service_fault(lane, binding, fault)?;' \
    'let exit: ExecutorExit = return Err(fault);'
exit "$failed"
