#!/usr/bin/env bash
# Linux arm64 witness for the authenticated soft A64 idle root-exit handoff.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "3988-terminal-owner: refusing a dirty tree" >&2
    exit 2
fi

runtime=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
engine=crates/carrick-aarch64/src/engine.rs
cli_summary=crates/carrick-cli/src/debug_soft_run.rs
log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/3988-terminal-owner.XXXXXX)}
repeat=${REPEAT:-10}
export CARRICK_RUN_ID=${CARRICK_RUN_ID:-3988-idle-owner}
mkdir -p "$log_dir"
hogs=()

restore() { git restore --source=HEAD -- "$runtime" "$engine" "$cli_summary"; }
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
run_witness lib baseline "$witness"
if (( $# == 0 && repeat > 0 )); then
    export CARRICK_ALLOW_LOAD=1
    for _ in $(seq "$(nproc)"); do
        sh -c 'while :; do :; done' &
        hogs+=("$!")
    done
    ok=0
    for run in $(seq "$repeat"); do
        if run_witness lib,a64_soft_run "load-$run" terminal_owner &&
            grep -Eq "^test .*::${witness} \.\.\. ok$" "$log_dir/load-$run/runtime-lib.log" &&
            [[ $(grep -Ec '^test soft_run_terminal_owner_.* \.\.\. ok$' "$log_dir/load-$run/lane-1.log") == 3 ]]; then
            ok=$((ok + 1))
        else
            echo "load-$run: expected the idle receipt and all three CLI controls"
        fi
    done
    kill "${hogs[@]}"
    wait "${hogs[@]}" 2>/dev/null || true
    hogs=()
    unset CARRICK_ALLOW_LOAD
    echo "load: $ok/$repeat (every CPU busy, CARRICK_ALLOW_LOAD=1)"
    [[ "$ok" == "$repeat" ]]
fi

mutate() {
    python3 -I - "$runtime" "$engine" "$cli_summary" "$1" <<'PY'
from pathlib import Path
import re
import sys

runtime, engine, cli_summary, mutation = sys.argv[1:]
path = Path(engine if mutation == "M-foreign-serial" else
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
        r".*?return Ok\(IdleStop::RootExit\(exit\)\);",
        "if let Err(TrapError::NativeRootExit { status, .. }) = stopped.next {\n"
        "    let _ = self.publish_native_root_exit(lane, status)?;\n"
        "    return Ok(IdleStop::Unsupported);",
    )
elif mutation == "M-no-owner-take":
    result = replace_one(
        r"if let Some\(exit\) = self.take_delivered_root_exit\([^)]*\)\? \{",
        "if let Some(exit) = None::<ExecutorExit> {",
    )
elif mutation == "M-no-maintenance-root":
    result = replace_one(
        r"IdleRootExit::settle\(slot, status, binding, \|\| \{\s*"
        r"engine\s*\.vcpu_mut\(\)\s*\.set_sys_reg\(carrick_hal::SysReg::Ttbr0, maintenance_root.raw\(\)\)"
        r"\s*\}\)",
        "IdleRootExit::settle(slot, status, binding, || Ok(()))",
    )
elif mutation == "M-foreign-serial":
    result = replace_one(
        r"return Err\(TrapError::NativeRootExit \{ status, binding \}\);",
        "let mut binding = binding;\n"
        "binding.thread_generation = carrick_core_abi::EntryThreadGeneration::from_raw(\n"
        "    binding.thread_generation.raw() ^ (1u64 << 63),\n"
        ");\n"
        "return Err(TrapError::NativeRootExit { status, binding });",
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

if (( $# == 0 )); then
    set -- M-bypass-idle-settle M-no-owner-take M-no-maintenance-root M-foreign-serial \
        M-no-owner-report M-no-run-projection M-no-cli-projection
fi
status=0
for mutant in "$@"; do
    restore
    mutate "$mutant"
    case "$mutant" in
        M-no-owner-report|M-no-run-projection|M-no-cli-projection)
            cli=soft_run_l2a_idle_root_exit_publishes_settlement
            cli_rc=0
            run_witness a64_soft_run "$mutant" "$cli" || cli_rc=$?
            cli_log="$log_dir/$mutant/lane-1.log"
            if [[ "$cli_rc" == 1 ]] &&
                grep -Eq "^test ${cli} \.\.\. FAILED$" "$cli_log" &&
                grep -Fq 'idle root exit did not publish its settlement receipt' "$cli_log"; then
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
        M-no-owner-take) detail='the SIGKILL fixture must finish through the production root driver.*record.*(gone|retired)' ;;
        M-no-maintenance-root) detail='the idle root exit must restore the maintenance TTBR0' ;;
        M-foreign-serial) detail='idle-vCPU root exit: root exit owner .* is not a live host thread' ;;
    esac
    rc=0
    run_witness lib "$mutant" "$witness" || rc=$?
    log="$log_dir/$mutant.log"
    if [[ "$rc" == 1 ]] &&
        grep -Eq "^test .*::${witness} \.\.\. FAILED$" "$log" &&
        grep -Ei "$detail" "$log"; then
        if [[ "$mutant" == M-bypass-idle-settle ]]; then
            # The promoted W row drives the same deleted settlement site
            # through the production CLI, with its own status and receipt
            # assertion. A library-only failure does not prove that claim.
            cli=soft_run_l2a_idle_root_exit_publishes_settlement
            cli_rc=0
            run_witness a64_soft_run "$mutant-cli" "$cli" || cli_rc=$?
            cli_log="$log_dir/$mutant-cli.log"
            if [[ "$cli_rc" == 1 ]] &&
                grep -Eq "^test ${cli} \.\.\. FAILED$" "$log_dir/$mutant-cli/lane-1.log" &&
                grep -Eq 'idle terminal did not finish with 61|idle root exit did not publish its settlement receipt' "$cli_log"; then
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
exit "$status"
