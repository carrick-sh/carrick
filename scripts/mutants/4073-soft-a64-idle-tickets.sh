#!/usr/bin/env bash
# Linux arm64 mutant runner for #4073 (L4c layer 2) review P0-2: the soft A64
# idle seat's ticket branches, which the runtime lib suite and a64_soft_run
# left unwitnessed. Each mutant makes ONE branch fail with its own message,
# alone, and is restored before the next:
#   S4  idle ticket handed back to the pool -> ServicedStop::Service
#   S6  remove root ring stock at admission, the invariant retiring the idle special case
#   S2  idle `Ok(None)` -> Returned (the idle peer's kick or host-work return)
# The witness is soft_a64_idle_seat_serves_a_released_workers_tickets (a worker
# released only once the root waits on the host). A mutant is KILLED when the run fails and a test
# fails carrying that mutant's message; the head's green control is the
# dispatch's own test step (same filter).
# Usage: [LOG_DIR=..] 4073-soft-a64-idle-tickets.sh [S4 S6 S2]
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "4073-soft-a64-idle-tickets: refusing a dirty tree" >&2
    exit 2
fi

runtime=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
admission=crates/carrick-el1-linux/src/aarch64_process.rs
log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4073-soft-a64-idle-tickets.XXXXXX)}
filter=${FILTER:-soft_a64_idle_seat_serves_a_released_workers_tickets}
export CARRICK_RUN_ID=${CARRICK_RUN_ID:-4073-soft-a64-idle-tickets}
mkdir -p "$log_dir"

restore() { git restore --source=HEAD -- "$runtime" "$admission"; }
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
elif mutation == "S2":
    anchor = "                    None => ExecutionStop::Kick,"
    if source.count(anchor) != 1:
        raise SystemExit(f"S2: anchor matched {source.count(anchor)} times")
    result = source.replace(
        anchor,
        "                    None => return Err(TrapError::Hypervisor(\n"
        '                "mutant S2: soft idle Ok(None) Returned".into(),\n'
        "            )),",
    )
else:
    raise SystemExit(f"unknown mutant {mutation}")

path.write_text(result)
PY
}

if (( $# == 0 )); then
    set -- S4 S6 S2
fi
status=0
for mutant in "$@"; do
    restore
    message="mutant $mutant: "
    if [[ $mutant == S6 ]]; then
        # The removed branch had no producer. Remove the stock admission
        # that rules it out and require the release snapshot to notice.
        CARRICK_SOFT_A64_TESTS=lib CARRICK_SOFT_A64_LOG_DIR="$log_dir/control" \
            just test-soft-a64-runtime "$filter" > "$log_dir/control.log" 2>&1
        grep -Fq 'test result: ok. 1 passed' "$log_dir/control/runtime-lib.log"
        sed -i '/^    let stock_claim = if let Some(controls) = page.slot_controls() {$/,/^    };$/c\    let stock_claim = None;' "$admission"
        ! git diff --quiet HEAD -- "$admission" || exit 2
        message="idle worker must share the root's ring stock at release"
    else
        mutate "$mutant"
    fi
    rc=0
    CARRICK_SOFT_A64_TESTS=lib CARRICK_SOFT_A64_LOG_DIR="$log_dir/$mutant" \
        just test-soft-a64-runtime "$filter" > "$log_dir/$mutant.log" 2>&1 || rc=$?
    if [[ $mutant == S6 ]]; then
        read -r control_hash _ < "$log_dir/control/el1.sha256"
        read -r mutant_hash _ < "$log_dir/S6/el1.sha256"
        echo "S6 EL1: $control_hash -> $mutant_hash"
        [[ $control_hash != "$mutant_hash" ]] || { echo 'S6: unchanged ELF' >&2; exit 2; }
    fi
    # The recipe writes each step's libtest output under its log dir; read
    # those, falling back to the recipe's own output.
    logs=("$log_dir/$mutant"/*.log)
    [[ -e "${logs[0]}" ]] || logs=("$log_dir/$mutant.log")
    failed=$(cat "${logs[@]}" | grep -Ec '^test .* \.\.\. FAILED$' || true)
    passed=$(cat "${logs[@]}" | grep -Ec '^test .* \.\.\. ok$' || true)
    carrying=$(cat "${logs[@]}" | grep -Fc "$message" || true)
    if [[ "$rc" != 0 ]] && (( failed > 0 && carrying > 0 )); then
        echo "$mutant: KILLED (exit $rc; $failed failed, $passed passed; $carrying lines carry '$message')"
        cat "${logs[@]}" | grep -E '^test .* \.\.\. FAILED$' | head -8 | sed "s/^/  $mutant red: /"
    else
        echo "$mutant: SURVIVED (exit $rc; $failed failed, $passed passed; $carrying lines carry '$message'; log $log_dir/$mutant.log)"
        status=1
    fi
done
exit "$status"
