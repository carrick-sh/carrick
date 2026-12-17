#!/usr/bin/env bash
# Linux arm64 witness for the authenticated soft A64 idle root exit: the
# idle crossing settles its slot and the shared carrier lane publishes the
# ring's verdict as the run's terminal, with no host owner (#4123).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "3988-terminal-owner: refusing a dirty tree" >&2
    exit 2
fi

runtime=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
carrier=crates/carrick-runtime/src/vcpu_loop/executor/carrier.rs
cli_summary=crates/carrick-cli/src/debug_soft_run.rs
log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/3988-terminal-owner.XXXXXX)}
repeat=${REPEAT:-10}
export CARRICK_RUN_ID=${CARRICK_RUN_ID:-3988-idle-owner}
mkdir -p "$log_dir"
hogs=()

restore() { git restore --source=HEAD -- "$runtime" "$carrier" "$cli_summary"; }
cleanup() {
    if (( ${#hogs[@]} )); then
        kill "${hogs[@]}" 2>/dev/null || true
        wait "${hogs[@]}" 2>/dev/null || true
    fi
    restore
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_witness() {
    local selection=$1 label=$2 filter=$3
    CARRICK_SOFT_A64_TESTS=$selection CARRICK_SOFT_A64_LOG_DIR="$log_dir/$label" \
        just test-soft-a64-runtime "$filter" > "$log_dir/$label.log" 2>&1
}

witness=soft_a64_terminal_owner_idle_receipt_carries_sigkill
cli_witness=soft_run_terminal_owner_sigkill_beside_a_blocked_reader_is_signal_9
run_witness lib baseline "$witness"
run_witness a64_soft_run baseline-cli "$cli_witness"
grep -Eq "^test ${cli_witness} \.\.\. ok$" "$log_dir/baseline-cli/lane-1.log"
# The load population runs after the mutants, so a bounded job that runs
# out of time still records every kill.
run_load() {
    # Every terminal-owner row in the CLI lane, counted from its source.
    local cli_rows
    cli_rows=$(grep -Ec '^fn soft_run_terminal_owner_' crates/carrick-cli/tests/a64_soft_run.rs)
    export CARRICK_ALLOW_LOAD=1
    for _ in $(seq "$(nproc)"); do
        sh -c 'while :; do :; done' &
        hogs+=("$!")
    done
    ok=0
    for run in $(seq "$repeat"); do
        if run_witness lib,a64_soft_run "load-$run" terminal_owner &&
            grep -Eq "^test .*::${witness} \.\.\. ok$" "$log_dir/load-$run/runtime-lib.log" &&
            [[ $(grep -Ec '^test soft_run_terminal_owner_.* \.\.\. ok$' "$log_dir/load-$run/lane-1.log") == "$cli_rows" ]]; then
            ok=$((ok + 1))
        else
            echo "load-$run: expected the idle receipt and all $cli_rows CLI controls"
        fi
    done
    kill "${hogs[@]}"
    wait "${hogs[@]}" 2>/dev/null || true
    hogs=()
    unset CARRICK_ALLOW_LOAD
    echo "load: $ok/$repeat (every CPU busy, CARRICK_ALLOW_LOAD=1)"
    [[ "$ok" == "$repeat" ]]
}

mutate() {
    python3 -I - "$runtime" "$carrier" "$cli_summary" "$1" <<'PY'
from pathlib import Path
import re
import sys

runtime, carrier, cli_summary, mutation = sys.argv[1:]
path = Path(carrier if mutation == "M-no-lane-verdict" else
            cli_summary if mutation == "M-no-cli-projection" else runtime)
source = path.read_text()

def replace_one(pattern, replacement):
    result, count = re.subn(pattern, replacement, source, flags=re.DOTALL)
    if count != 1:
        raise SystemExit(f"{mutation}: anchor matched {count} times")
    return result

if mutation == "M-bypass-idle-settle":
    # The L1 behavior published directly from the idle lane.
    result = replace_one(
        r"if let Err\(TrapError::NativeRootExit \{ status, binding \}\) = stopped.next \{"
        r".*?return Ok\(ServicedStop::RootExit\(exit\)\);",
        "if let Err(TrapError::NativeRootExit { status, .. }) = stopped.next {\n"
        "    let _ = self.publish_native_root_exit(lane, status)?;\n"
        "    return Ok(ServicedStop::Unsupported);",
    )
elif mutation == "M-no-lane-verdict":
    # The pre-#4123 handoff: the lane returns the crossing to the pool,
    # which looks for the exiting thread's host job.
    result = replace_one(
        r"ServicedStop::RootExit\(exit\) => \{.*?Ok\(GuestIdleExit::Idle\(exit\.into_settled\(\)\)\)\s*\}",
        "ServicedStop::RootExit(exit) => Ok(GuestIdleExit::RootExit(exit)),",
    )
elif mutation == "M-no-maintenance-root":
    result = replace_one(
        r"IdleRootExit::settle\(slot, status, binding, \|\| \{\s*"
        r"engine\s*\.vcpu_mut\(\)\s*\.set_sys_reg\(carrick_hal::SysReg::Ttbr0, maintenance_root.raw\(\)\)"
        r"\s*\}\)",
        "IdleRootExit::settle(slot, status, binding, || Ok(()))",
    )
elif mutation == "M-no-owner-report":
    result = replace_one(
        r"Some\(carrick_softcpu_aarch64_host::SoftTerminalOwner::IdleRootExit\)",
        "None",
    )
elif mutation == "M-no-run-projection":
    result = replace_one(
        r"(terminating_fault: summary\.terminating_fault,\s*)terminal_owner,",
        r"\1terminal_owner: None,",
    )
elif mutation == "M-no-cli-projection":
    result = replace_one(
        r"summary\.terminal_owner = run\.terminal_owner\.map\(\|owner\| owner\.name\(\)\);",
        "summary.terminal_owner = None;",
    )
else:
    raise SystemExit(f"unknown mutant {mutation}")

path.write_text(result)
PY
}

load=0
(( $# == 0 && repeat > 0 )) && load=1
if (( $# == 0 )); then
    set -- M-bypass-idle-settle M-no-lane-verdict M-no-maintenance-root \
        M-no-owner-report M-no-run-projection M-no-cli-projection
fi
status=0
for mutant in "$@"; do
    restore
    mutate "$mutant"
    case "$mutant" in
        M-no-owner-report|M-no-run-projection|M-no-cli-projection)
            cli_rc=0
            run_witness a64_soft_run "$mutant" "$cli_witness" || cli_rc=$?
            cli_log="$log_dir/$mutant/lane-1.log"
            if [[ "$cli_rc" == 1 ]] &&
                grep -Eq "^test ${cli_witness} \.\.\. FAILED$" "$cli_log" &&
                grep -Fq 'SIGKILL idle root exit must publish its settlement receipt' "$cli_log"; then
                echo "$mutant: KILLED (CLI exit $cli_rc; receipt assertion)"
            else
                echo "$mutant: missing the CLI receipt assertion (exit $cli_rc, log $cli_log)"
                status=1
            fi
            continue
            ;;
    esac
    case "$mutant" in
        M-bypass-idle-settle) detail='the SIGKILL fixture must settle an idle root exit' ;;
        # Without the lane's verdict the pool hands the crossing to a host
        # owner: with ring-owned births there is none (OwnerGone); with a
        # host-born exiting member, no loop top takes the verdict any more, so
        # the woken owner resumes the record the crossing already retired.
        M-no-lane-verdict) detail='idle-vCPU root exit: root exit owner .* is not a live host thread|the idle lane must apply the ring|zone resume: record .* is gone' ;;
        M-no-maintenance-root) detail='the idle root exit must restore the maintenance TTBR0' ;;
    esac
    rc=0
    run_witness lib "$mutant" "$witness" || rc=$?
    log="$log_dir/$mutant.log"
    if [[ "$rc" == 1 ]] &&
        grep -Eq "^test .*::${witness} \.\.\. FAILED$" "$log" &&
        grep -Ei "$detail" "$log"; then
        if [[ "$mutant" == M-bypass-idle-settle ]]; then
            # The SIGKILL CLI row is green on the unmodified head and drives
            # this same idle settlement site through the production CLI.
            cli_rc=0
            run_witness a64_soft_run "$mutant-cli" "$cli_witness" || cli_rc=$?
            cli_log="$log_dir/$mutant-cli/lane-1.log"
            if [[ "$cli_rc" == 1 ]] &&
                grep -Eq "^test ${cli_witness} \.\.\. FAILED$" "$cli_log" &&
                grep -Fq 'SIGKILL idle root exit must publish its settlement receipt' "$cli_log"; then
                echo "$mutant: KILLED (runtime exit $rc; CLI exit $cli_rc)"
            else
                echo "$mutant: CLI settlement witness did not fail as expected (exit $cli_rc, log $cli_log)"
                status=1
            fi
        else
            echo "$mutant: KILLED (exit $rc)"
        fi
    else
        echo "$mutant: missing the expected witness failure (exit $rc, log $log)"
        status=1
    fi
done
restore
if (( load )); then
    run_load || status=1
fi
exit "$status"
