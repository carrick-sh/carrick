#!/usr/bin/env bash
# Mutants of #4171: soft A64's chained-launch bound
# (carrick-softcpu-aarch64 dispatch.rs `launch_bound` and its call site in
# `run_inner`). Each production site is broken alone, and a witness must go
# red for its own reason, on the native JIT (`HostBlockRunner`) and on the
# portable dispatcher double.
#
#   M1 every launch is capped at CHAIN_QUANTUM again (the pre-#4171 bound).
#   M2 an open-monitor launch is granted the whole budget too.
#   M2b the call site reports the monitor closed.
#   M3 the census never counts a quantum exit.
#   M4 the per-link poll drops kicks (what bounds a closed-monitor launch).
#   M5 the per-link poll drops unmasked IRQs.
# Also runs the armed-seat production preemption witness and its sender
# mutants via 4184-production-kick.sh.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Refuses a
# dirty tree and restores the mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
dispatch=crates/carrick-softcpu-aarch64/src/dispatch.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$dispatch")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$dispatch"; }
trap restore EXIT

# `crate:target:test`: target `lib` is the crate's unit tests.
witness() {
    local crate target test
    IFS=: read -r crate target test <<< "$1"
    if [ "$target" = lib ]; then
        cargo test --locked -p "$crate" --lib -- --exact "$test" --nocapture --test-threads=1
    else
        cargo test --locked -p "$crate" --test "$target" -- --exact "$test" --nocapture --test-threads=1
    fi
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

host=carrick-softcpu-aarch64-host
soft=carrick-softcpu-aarch64
J1=$host:boot_probe:chain_stops_on_exact_step_budget
J2=$host:boot_probe:target_table_move_preserves_exit_ownership_collision_simd_and_per_frame_unlink
J3=$host:inline_pair_span:chain_table_holds_8192_hot_blocks_without_thrashing
J4=$host:boot_probe:an_open_monitor_chain_forces_the_hand_off_within_cap_chain_quanta
P1=$soft:lib:dispatch::tests::a_closed_monitor_chain_runs_to_its_budget_in_one_launch
P2=$soft:lib:dispatch::tests::an_open_monitor_chain_is_still_bounded_by_the_chain_quantum
P3=$soft:lib:dispatch::tests::a_withheld_hand_off_is_forced_within_cap_chain_quanta
J5=$host:boot_probe:a_kick_or_irq_from_another_thread_ends_a_closed_monitor_native_chain
P4=$soft:lib:dispatch::tests::a_request_landing_mid_chain_ends_a_closed_monitor_launch_at_the_next_link

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
for t in "$J1" "$J2" "$J3" "$J4" "$J5" "$P1" "$P2" "$P3" "$P4"; do
    log="$logs/baseline-${t##*:}.log"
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
    local name=$1 test=$2 expected=$3 from=$4 to=$5 log="$logs/$1-${2##*:}.log" rc=0
    replace "$from" "$to" "$dispatch"
    witness "$test" > "$log" 2>&1 || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name (${test##*:} passed; log: $log)"; failed=1; return
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name (${test##*:} exited $rc without '$expected')"; tail -30 "$log"; failed=1; return
    fi
    echo "KILLED $name: ${test##*:} exited $rc with '$expected'"
}

M1_FROM='    if monitor_open && CHAIN_QUANTUM < run {'
M1_TO='    if CHAIN_QUANTUM < run {'
M2_TO='    if false && monitor_open && CHAIN_QUANTUM < run {'
M2B_FROM='launch_bound(budget - blocks, until_quantum, monitor.is_open())'
M2B_TO='launch_bound(budget - blocks, until_quantum, false)'
M3_FROM='                work.quantum_exits += 1;'
M3_TO='                let _ = ();'
M4_FROM='let poll_mask = RunControl::KICK
'
M4_TO='let poll_mask = 0
'
M5_FROM='                    } else {
                        RunControl::IRQ
                    };'
M5_TO='                    } else {
                        0
                    };'

mutant M1 "$J1" "assertion \`left == right\` failed" "$M1_FROM" "$M1_TO"
mutant M1 "$J2" "assertion \`left == right\` failed" "$M1_FROM" "$M1_TO"
mutant M1 "$J3" "no closed-monitor launch ends at the chain quantum" "$M1_FROM" "$M1_TO"
mutant M1 "$P1" "one launch, granted the whole budget" "$M1_FROM" "$M1_TO"
mutant M2 "$J4" "assertion \`left == right\` failed" "$M1_FROM" "$M2_TO"
mutant M2 "$P2" "assertion \`left == right\` failed" "$M1_FROM" "$M2_TO"
mutant M2 "$P3" "assertion \`left == right\` failed" "$M1_FROM" "$M2_TO"
mutant M2b "$J4" "assertion \`left == right\` failed" "$M2B_FROM" "$M2B_TO"
mutant M2b "$P3" "assertion \`left == right\` failed" "$M2B_FROM" "$M2B_TO"
mutant M3 "$J4" "each withheld boundary after the first came from a quantum exit" "$M3_FROM" "$M3_TO"
mutant M3 "$P2" "the LDXR, then four quantum launches" "$M3_FROM" "$M3_TO"
mutant M4 "$J5" "the request ended the chain inside the budget" "$M4_FROM" "$M4_TO"
mutant M4 "$P4" "the chain stopped at the next link" "$M4_FROM" "$M4_TO"
mutant M5 "$J5" "the request ended the chain inside the budget" "$M5_FROM" "$M5_TO"
mutant M5 "$P4" "the chain stopped at the next link" "$M5_FROM" "$M5_TO"
LOG_DIR="$logs/production-kick" bash scripts/mutants/4184-production-kick.sh || failed=1
exit "$failed"
