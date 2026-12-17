#!/usr/bin/env bash
# Linux arm64 mutant runner for #4073 (L4c layer 2) review P0-2: the soft A64
# `SoftA64ExitService::decode` arms that every soft A64 run passes
# through. Each mutant makes ONE arm fail with its own message, alone, and is
# restored before the next:
#   S1  loaded `Ok(None)`      -> Returned / Settled (the kick or no-owe stop)
#   S2  idle   `Ok(None)`      -> Returned           (the idle peer's kick)
#   S3  loaded `Ok(Some(raw))` -> Settled            (the loaded syscall)
# A mutant is KILLED when the run fails and at least one test fails with that
# mutant's own message; the head's green control is the dispatch's own test
# step (same filter). Usage: [LOG_DIR=..] 4073-soft-a64-stop-arms.sh [S1 S2 S3]
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "4073-soft-a64-stop-arms: refusing a dirty tree" >&2
    exit 2
fi

runtime=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4073-soft-a64-stop-arms.XXXXXX)}
filter=${FILTER:-soft_a64}
export CARRICK_RUN_ID=${CARRICK_RUN_ID:-4073-soft-a64-stop-arms}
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

cases = {
    "S1": ("            Ok(None) => ExecutionStop::Kick,", "soft loaded Ok(None) Returned"),
    "S2": ("                    None => ExecutionStop::Kick,", "soft idle Ok(None) Returned"),
    "S3": ("            Ok(Some(raw)) => ExecutionStop::Crossing(raw),", "soft loaded syscall Settled"),
}
anchor, message = cases[mutation]
if source.count(anchor) != 1:
    raise SystemExit(f"{mutation}: anchor matched {source.count(anchor)} times")
result = source.replace(
    anchor,
    anchor.replace("=> ", "=> { if std::hint::black_box(true) { "
                   f'return Err(TrapError::Hypervisor("mutant {mutation}: {message}".into())); '
                   "} ")[:-1] + " },",
)
path.write_text(result)
PY
}

if (( $# == 0 )); then
    set -- S1 S2 S3
fi
status=0
for mutant in "$@"; do
    restore
    mutate "$mutant"
    rc=0
    CARRICK_SOFT_A64_TESTS=lib CARRICK_SOFT_A64_LOG_DIR="$log_dir/$mutant" \
        just test-soft-a64-runtime "$filter" > "$log_dir/$mutant.log" 2>&1 || rc=$?
    message="mutant $mutant: "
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
