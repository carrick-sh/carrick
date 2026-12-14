#!/usr/bin/env bash
# Linux arm64 mutant runner for #4073 (L4c layer 2) review P0-2 on the
# carrick-cli `a64_soft_run` lane: the soft A64 idle seat's ticket branches,
# each applied ALONE (run 49273879433 applied S4 and S6 together):
#   S4  idle ticket handed back to the pool -> ServicedStop::Service, on its
#       witness soft_run_non_last_thread_raw_exit_leaves_its_siblings_running
#   S6  idle thread-stock ticket in `finish_service`, on its witness
#       soft_run_live_thread_births_stock_the_pool_from_the_idle_seat (the
#       whole lane left S6 alive: run 49406395626)
#   C4, C6  each filter with no mutant (the head's green controls)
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
elif mutation == "S6":
    anchor = "            None if thread_stock => {"
    if source.count(anchor) != 1:
        raise SystemExit(f"S6: anchor matched {source.count(anchor)} times")
    result = source.replace(
        anchor,
        anchor
        + "\n                if std::hint::black_box(true) {\n"
        + '                    return Err(TrapError::Hypervisor("mutant S6: soft idle thread stock".into()));\n'
        + "                }",
    )
else:
    raise SystemExit(f"unknown mutant {mutation}")

path.write_text(result)
PY
}

s4_filter=soft_run_non_last_thread_raw_exit_leaves_its_siblings_running
s6_filter=soft_run_live_thread_births_stock_the_pool_from_the_idle_seat
status=0
# name mutant filter ("" runs the whole lane)
for row in "C4 - $s4_filter" "S4 S4 $s4_filter" "C6 - $s6_filter" "S6 S6 $s6_filter"; do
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
exit "$status"
