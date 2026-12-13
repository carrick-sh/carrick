#!/usr/bin/env bash
# Production-entry soft A64 root-settlement and fixture-ordering mutants.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
[[ -z $(git status --porcelain --untracked-files=no) ]] || { echo 'dirty tree' >&2; exit 2; }
log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4014-terminal.XXXXXX)}
repeat=${REPEAT:-20}
runtime=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
cli=crates/carrick-cli/tests/a64_soft_run.rs
fixture=crates/carrick-cli/tests/fixtures/a64_terminal_owner.h
watcher=crates/carrick-test-support/src/report_watch.rs
mkdir -p "$log_dir"
hogs=()
load_ok=1
restore() { git restore --source=HEAD -- "$runtime" "$cli" "$fixture" "$watcher"; }
cleanup() {
    if (( ${#hogs[@]} )); then kill "${hogs[@]}" 2>/dev/null || true; wait "${hogs[@]}" 2>/dev/null || true; fi
    restore
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
run_row() {
    local selection=$1 label=$2 filter=$3
    CARRICK_SOFT_A64_TESTS=$selection CARRICK_SOFT_A64_LOG_DIR="$log_dir/$label" \
        just test-soft-a64-runtime "$filter" > "$log_dir/$label.log" 2>&1
}
runtime_row=soft_a64_terminal_owner_idle_receipt_carries_sigkill
cli_row=soft_run_terminal_owner_sigkill_beside_a_blocked_reader_is_signal_9
negative_row=soft_run_terminal_owner_refuses_a_root_on_a_futex_wait
run_row lib baseline-runtime "$runtime_row"
run_row a64_soft_run baseline-cli "$cli_row"
run_row a64_soft_run baseline-negative "$negative_row"
if (( $# == 0 && repeat > 0 )); then
    export CARRICK_ALLOW_LOAD=1
    for _ in $(seq "$(nproc)"); do sh -c 'while :; do :; done' & hogs+=("$!"); done
    ok=0
    for run in $(seq "$repeat"); do
        if run_row lib "load-$run-runtime" "$runtime_row" &&
            run_row a64_soft_run "load-$run-cli" "$cli_row"; then ok=$((ok + 1)); fi
    done
    negative_ok=0
    for run in $(seq 10); do
        if run_row a64_soft_run "load-$run-negative" "$negative_row"; then
            negative_ok=$((negative_ok + 1))
        fi
    done
    echo "loaded negative rows: $negative_ok/10"
    [[ "$negative_ok" == 10 ]] || load_ok=0
    kill "${hogs[@]}" 2>/dev/null || true
    wait "${hogs[@]}" 2>/dev/null || true
    hogs=()
    unset CARRICK_ALLOW_LOAD
    echo "loaded paired rows: $ok/$repeat"
    [[ "$ok" == "$repeat" ]] || load_ok=0
fi
mutate() {
    python3 -I - "$1" "$runtime" "$cli" "$fixture" "$watcher" <<'PY'
from pathlib import Path
import sys
name, runtime, cli, fixture, watcher = sys.argv[1:]
if name == 'M-no-worker-wait':
    p, before, after = Path(fixture), 'i64 received = read_into_page(0, &release, 1);', "i64 received = 1; release = 'K';"
elif name == 'M-no-idle-observation':
    p, before, after = Path(runtime), 'observations.lock().0 = Some(IdleRootCrossing {', 'observations.lock().0 = None; /* mutant */ let _ = Some(IdleRootCrossing {'
elif name == 'M-no-take-observation':
    p, before, after = Path(runtime), 'observations.lock().1 = Some((owner, task.shared().mm().id().entry_key()));', 'observations.lock().1 = None;'
elif name == 'M-cli-early-release':
    p, before, after = Path(cli), 'match watch.wait_for(\n            bound,\n            carrick_test_support::report_watch::soft_root_has_host_wait,\n        )', 'match Ok::<String, String>(String::new())'
elif name == 'M-cli-state-only-release':
    p, before, after = Path(watcher), 'line == "root read wait evidence: ZoneParkedObjectWait"', 'line.starts_with("root thread")'
elif name == 'M-runtime-early-release':
    p, before, after = Path(runtime), 'match watch.wait_for(\n                std::time::Duration::from_secs(30),\n                carrick_test_support::report_watch::soft_root_has_host_wait,\n            )', 'match Ok::<String, String>(String::new())'
else:
    raise SystemExit(f'unknown mutant {name}')
s = p.read_text()
if s.count(before) != 1:
    raise SystemExit(f'{name}: anchor count {s.count(before)}')
p.write_text(s.replace(before, after, 1))
PY
}
if (( $# == 0 )); then
    set -- M-no-worker-wait M-no-idle-observation M-no-take-observation M-cli-early-release M-cli-state-only-release M-runtime-early-release
fi
for mutant in "$@"; do
    restore
    mutate "$mutant"
    selection=lib; filter=$runtime_row
    [[ "$mutant" == M-cli-early-release ]] && { selection=a64_soft_run; filter=$cli_row; }
    [[ "$mutant" == M-cli-state-only-release ]] && { selection=a64_soft_run; filter=$negative_row; }
    rc=0
    run_row "$selection" "$mutant" "$filter" || rc=$?
    case "$mutant" in
        M-no-worker-wait) expected='never established the root host wait' ;;
        M-no-idle-observation) expected='must settle an idle root exit' ;;
        M-no-take-observation) expected='must take the delivered root exit' ;;
        M-cli-early-release|M-runtime-early-release) expected="release requires a report of the root's settled host wait" ;;
        M-cli-state-only-release) expected='a root futex park must not release the SIGKILL worker' ;;
    esac
    log="$log_dir/$mutant/runtime-lib.log"
    [[ "$selection" == a64_soft_run ]] && log="$log_dir/$mutant/lane-1.log"
    if [[ "$rc" == 0 ]] || ! grep -Fq "$expected" "$log"; then
        echo "$mutant: expected red assertion '$expected', got exit $rc" >&2
        exit 1
    fi
    echo "$mutant: red exit=$rc assertion=$expected"
done
[[ "$load_ok" == 1 ]]
