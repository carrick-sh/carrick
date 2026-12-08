#!/usr/bin/env bash
# Mutants of #3631 L2b's neutral forward arms (carrick-runtime
# executor/carrier/forward.rs serve_neutral). settle_dispatched, which the
# x86 CPL0 and soft A64 exit services settle with, serves each arm through
# it, so deleting one arm must turn its witness red for its own reason.
#
#   M1 a zone futex wake no longer hands its woken waiters back
#   M2 a zone futex wake is no longer a neutral arm (it parks)
#   M3 sched_yield is no longer a neutral arm (it parks)
#   M4 a signal death is no longer a neutral arm (it parks)
#   M5 a signal death accepts a number outside Linux's signal range
#   M6 a memory-model outcome no longer goes to the seat (it parks)
#   M7 a member's signal death is served instead of refused
#
# Runs on Linux (VM-free lib tests). Refuses a dirty tree and restores the
# mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
forward=crates/carrick-runtime/src/vcpu_loop/executor/carrier/forward.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$forward")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$forward"; }
trap restore EXIT

witness() {
    cargo test --locked -p carrick-runtime --no-default-features \
        --features syscall-shim,platform-linux --lib \
        -- --exact "vcpu_loop::executor::carrier::forward::tests::$1" --nocapture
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

T1=neutral_zone_futex_wake_hands_back_its_waiters_then_returns_its_count
T2=neutral_scheduler_yield_returns_zero_on_every_authority
T3=neutral_signal_death_ends_the_owner_with_its_signal
T4=seat_outcomes_go_to_the_seat_never_a_park

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
for t in "$T1" "$T2" "$T3" "$T4"; do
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

mutant M1 "$T1" "every woken waiter is handed back" "$forward" \
    'carrick_kernel::el1_zone::hand_back(&woken);' \
    'let _ = &woken;'
mutant M2 "$T1" "a zone futex wake returns its count" "$forward" \
    'DispatchOutcome::ZoneFutexWoken { value, woken } => {' \
    'DispatchOutcome::ZoneFutexWoken { value, woken } if value == i64::MIN => {'
mutant M3 "$T2" "sched_yield returns 0" "$forward" \
    'DispatchOutcome::SchedulerYield => {' \
    'DispatchOutcome::SchedulerYield if false => {'
mutant M4 "$T3" "an owner's signal death settles as that signal" "$forward" \
    'DispatchOutcome::SignalDeath { signum } => {' \
    'DispatchOutcome::SignalDeath { signum } if signum == i32::MIN => {'
mutant M5 "$T3" "names no Linux signal" "$forward" \
    '.filter(|signum| (1..=64).contains(signum))' \
    '.filter(|_| true)'
mutant M6 "$T4" "a memory-model outcome is the seat's" "$forward" \
    'DispatchOutcome::SetMemoryModel { tso } => {' \
    'DispatchOutcome::SetMemoryModel { tso } if !tso && tso => {'
mutant M7 "$T3" "HostTaskContext" "$forward" \
    'ForwardDisposition::Exit(_) | ForwardDisposition::Signaled(_),' \
    'ForwardDisposition::Exit(_),'
exit "$failed"
