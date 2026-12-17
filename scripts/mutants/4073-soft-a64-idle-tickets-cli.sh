#!/usr/bin/env bash
# Linux arm64 mutant runner for #4073 (L4c layer 2) review P0-2 on the
# carrick-cli `a64_soft_run` lane: the soft A64 idle seat's ticket branches,
# each applied ALONE (run 49273879433 applied S4 and S6 together):
#   S4  idle ticket handed back to the pool -> ServicedStop::Service, on its
#       witness soft_run_non_last_thread_raw_exit_leaves_its_siblings_running
#   C4  S4's filter with no mutant (the head's green control)
#   S6  run the idle-worker stock check against removal of ring admission
# A mutant is KILLED when the run fails and a test fails carrying that
# mutant's message. The mutation text is the one in
# 4073-soft-a64-idle-tickets.sh.
# Usage: [LOG_DIR=..] 4073-soft-a64-idle-tickets-cli.sh
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "4073-soft-a64-idle-tickets-cli: refusing a dirty tree" >&2
    exit 2
fi

runtime=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4073-soft-a64-idle-tickets-cli.XXXXXX)}
export CARRICK_RUN_ID=${CARRICK_RUN_ID:-4073-soft-a64-idle-tickets-cli}
mkdir -p "$log_dir"

restore() { git restore --source=HEAD -- "$runtime"; }
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mutate() {
    python3 -I - "$runtime" "$1" <<'PY'
from pathlib import Path
import sys

runtime, mutation = sys.argv[1:]
path = Path(runtime)
source = path.read_text()

if mutation == "S4":
    anchor = "                        Some(service) => ServicedStop::Service(Box::new(service)),"
    if source.count(anchor) != 1:
        raise SystemExit(f"S4: anchor matched {source.count(anchor)} times")
    result = source.replace(
        anchor,
        "                        Some(_service) => {\n"
        "                            return Err(TrapError::Hypervisor(\n"
        '                                "mutant S4: soft idle Service".into(),\n'
        "                            ));\n"
        "                        }",
    )
else:
    raise SystemExit(f"unknown mutant {mutation}")

path.write_text(result)
PY
}

s4_filter=soft_run_non_last_thread_raw_exit_leaves_its_siblings_running
status=0
# name mutant filter ("" runs the whole lane)
for row in "C4 - $s4_filter" "S4 S4 $s4_filter"; do
    read -r name mutant filter <<<"$row"
    restore
    [[ "$mutant" != - ]] && mutate "$mutant"
    args=()
    [[ "$filter" != - ]] && args=("$filter")
    rc=0
    CARRICK_SOFT_A64_TESTS=a64_soft_run CARRICK_SOFT_A64_LOG_DIR="$log_dir/$name" \
        just test-soft-a64-runtime "${args[@]}" > "$log_dir/$name.log" 2>&1 || rc=$?
    logs=("$log_dir/$name"/*.log)
    [[ -e "${logs[0]}" ]] || logs=("$log_dir/$name.log")
    failed=$(cat "${logs[@]}" | grep -Ec '^test .* \.\.\. FAILED$' || true)
    passed=$(cat "${logs[@]}" | grep -Ec '^test .* \.\.\. ok$' || true)
    if [[ "$mutant" == - ]]; then
        if [[ "$rc" == 0 ]] && (( failed == 0 && passed > 0 )); then
            echo "$name: GREEN control (exit 0; $passed passed)"
        else
            echo "$name: control NOT green (exit $rc; $failed failed, $passed passed; log $log_dir/$name.log)"
            cat "${logs[@]}" | grep -E '^test .* \.\.\. FAILED$' | head -8 | sed "s/^/  $name: /"
            status=1
        fi
        continue
    fi
    message="mutant $mutant: "
    carrying=$(cat "${logs[@]}" | grep -Fc "$message" || true)
    if [[ "$rc" != 0 ]] && (( failed > 0 && carrying > 0 )); then
        echo "$mutant: KILLED (exit $rc; $failed failed, $passed passed; $carrying lines carry '$message')"
        cat "${logs[@]}" | grep -E '^test .* \.\.\. FAILED$' | head -8 | sed "s/^/  $mutant red: /"
    else
        echo "$mutant: SURVIVED (exit $rc; $failed failed, $passed passed; $carrying lines carry '$message'; log $log_dir/$name.log)"
        status=1
    fi
done
restore
# There is no longer an idle ThreadStock arm to poison. Exercise the
# lifecycle ownership that excludes this ticket, in the real idle driver.
filter=soft_a64_idle_seat_serves_a_released_workers_tickets
export CARRICK_ALLOW_LOAD=1
yes > /dev/null &
load_pid=$!
trap 'kill "$load_pid" 2>/dev/null || true; restore' EXIT
for i in {1..10}; do
    CARRICK_RUN_ID="idle-stock-$i" CARRICK_SOFT_A64_TESTS=lib \
        CARRICK_SOFT_A64_LOG_DIR="$log_dir/stock-$i" \
        just test-soft-a64-runtime "$filter" > "$log_dir/stock-$i.log" 2>&1
    grep -Fq 'test result: ok. 1 passed' "$log_dir/stock-$i/runtime-lib.log"
done
kill "$load_pid"
wait "$load_pid" || true
trap restore EXIT
echo "$filter: 10/10 under load"
FILTER="$filter" LOG_DIR="$log_dir/stock-removal" \
    bash scripts/mutants/4073-soft-a64-idle-tickets.sh S6 || status=1
exit "$status"
