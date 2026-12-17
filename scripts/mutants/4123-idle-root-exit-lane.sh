#!/usr/bin/env bash
# Linux arm64 witness for #4123: a carrier lane applies an idle root exit's
# ring verdict itself. The production CLI row crosses exit_group(61) from a
# ring-owned member while the root parks on a futex; each removal mutant of
# the lane verdict must turn it red. The loaded population runs last.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "4123-idle-root-exit-lane: refusing a dirty tree" >&2
    exit 2
fi

carrier=crates/carrick-runtime/src/vcpu_loop/executor/carrier.rs
log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4123-idle-root-exit-lane.XXXXXX)}
repeat=${REPEAT:-10}
export CARRICK_RUN_ID=${CARRICK_RUN_ID:-4123-idle-root-exit-lane}
mkdir -p "$log_dir"
hogs=()
row=soft_run_l2a_exit_group_61_matches_native

restore() { git restore --source=HEAD -- "$carrier"; }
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

run_row() {
    local label=$1
    CARRICK_SOFT_A64_TESTS=a64_soft_run CARRICK_SOFT_A64_LOG_DIR="$log_dir/$label" \
        just test-soft-a64-runtime "$row" > "$log_dir/$label.log" 2>&1
}
row_ok() { grep -Eq "^test ${row} \.\.\. ok$" "$log_dir/$1/lane-1.log"; }

status=0
if run_row baseline && row_ok baseline; then
    echo "baseline: ${row} ok"
else
    echo "baseline: ${row} is not green on the unmodified head (log $log_dir/baseline.log)"
    exit 1
fi

mutate() {
    python3 -I - "$carrier" "$1" <<'PY'
from pathlib import Path
import re
import sys

carrier, mutation = sys.argv[1:]
path = Path(carrier)
source = path.read_text()

def replace_one(pattern, replacement):
    result, count = re.subn(pattern, replacement, source, flags=re.DOTALL)
    if count != 1:
        raise SystemExit(f"{mutation}: anchor matched {count} times")
    return result

if mutation == "M-no-lane-verdict":
    # The pre-#4123 handoff: the pool looks for the exiting thread's host job.
    result = replace_one(
        r"ServicedStop::RootExit\(exit\) => \{.*?Ok\(GuestIdleExit::Idle\(exit\.into_settled\(\)\)\)\s*\}",
        "ServicedStop::RootExit(exit) => Ok(GuestIdleExit::RootExit(exit)),",
    )
elif mutation == "M-no-publish":
    # The lane settles the slot but never publishes the run's terminal.
    result = replace_one(
        r"lane\.publish_exit\(terminal\)\?;\s*Ok\(GuestIdleExit::Idle\(exit\.into_settled\(\)\)\)",
        "let _ = terminal;\nOk(GuestIdleExit::Idle(exit.into_settled()))",
    )
else:
    raise SystemExit(f"unknown mutant {mutation}")

path.write_text(result)
PY
}

for mutant in M-no-lane-verdict M-no-publish; do
    restore
    mutate "$mutant"
    case "$mutant" in
        M-no-lane-verdict) detail='is not a live host thread' ;;
        M-no-publish) detail='idle terminal did not finish with 61' ;;
    esac
    rc=0
    run_row "$mutant" || rc=$?
    lane_log="$log_dir/$mutant/lane-1.log"
    if [[ "$rc" != 0 ]] && grep -Eq "^test ${row} \.\.\. FAILED$" "$lane_log" &&
        grep -Fq "$detail" "$lane_log"; then
        echo "$mutant: KILLED (exit $rc; '$detail')"
    else
        echo "$mutant: missing the expected failure (exit $rc, log $lane_log)"
        status=1
    fi
done
restore

if (( repeat > 0 )); then
    export CARRICK_ALLOW_LOAD=1
    for _ in $(seq "$(nproc)"); do
        sh -c 'while :; do :; done' &
        hogs+=("$!")
    done
    ok=0
    for run in $(seq "$repeat"); do
        if run_row "load-$run" && row_ok "load-$run"; then
            ok=$((ok + 1))
        else
            echo "load-$run: ${row} not green"
        fi
    done
    kill "${hogs[@]}"
    wait "${hogs[@]}" 2>/dev/null || true
    hogs=()
    echo "load: $ok/$repeat (every CPU busy, CARRICK_ALLOW_LOAD=1)"
    [[ "$ok" == "$repeat" ]] || status=1
fi
exit "$status"
