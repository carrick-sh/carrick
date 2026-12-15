#!/usr/bin/env bash
# Linux arm64 witness + removal mutant for #4141 (#4142):
# 1. Verifies `soft_a64_seat_note_bound_cpu_updates_zone_slot_cpu` green on head
#    and red when `SoftA64Seat::note_bound_cpu` is removed.
# 2. Verifies `soft_run_ring_member_runs_beside_a_spinning_host_leader` 10/10
#    under `CARRICK_ALLOW_LOAD=1`.
# 3. Reports the static Go soft-A64 rows (`static_go` and `empty_go_main`) on this head.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "4142-zone-queue-fairness-arm64: refusing a dirty tree" >&2
    exit 2
fi

soft_a64=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
scheduler=crates/carrick-kernel/src/kernel/scheduler.rs
log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4142-zone-queue-fairness-arm64.XXXXXX)}
repeat=${REPEAT:-10}
export CARRICK_RUN_ID=${CARRICK_RUN_ID:-4142-zone-queue-fairness-arm64}
mkdir -p "$log_dir"
hogs=()

restore() { git restore --source=HEAD -- "$soft_a64" "$scheduler"; }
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

seat_test=soft_a64_seat_note_bound_cpu_updates_zone_slot_cpu
spin_row=soft_run_ring_member_runs_beside_a_spinning_host_leader

run_lib() {
    local label=$1
    CARRICK_SOFT_A64_TESTS=lib CARRICK_SOFT_A64_LOG_DIR="$log_dir/$label" \
        just test-soft-a64-runtime "$seat_test" > "$log_dir/$label.log" 2>&1
}

run_cli() {
    local label=$1
    local filter=$2
    CARRICK_SOFT_A64_TESTS=a64_soft_run CARRICK_SOFT_A64_LOG_DIR="$log_dir/$label" \
        just test-soft-a64-runtime "$filter" > "$log_dir/$label.log" 2>&1
}

status=0
if run_lib seat-baseline && grep -Eq "test .*${seat_test} \.\.\. ok$" "$log_dir/seat-baseline.log"; then
    echo "seat-baseline: ${seat_test} ok"
else
    echo "seat-baseline: ${seat_test} NOT green (log $log_dir/seat-baseline.log)"
    cat "$log_dir/seat-baseline.log"
    exit 1
fi

python3 -I - "$soft_a64" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
source = path.read_text()
pattern = r"fn note_bound_cpu\(&mut self, cpu: Option<u32>\) \{\s*if let Some\(carrier\) = self\.carrier\.as_mut\(\) \{\s*carrier\.set_bound_cpu\(cpu\.map\(carrick_hal::GuestCpuId::new\)\);\s*\}\s*\}"
result, count = re.subn(pattern, "fn note_bound_cpu(&mut self, _cpu: Option<u32>) {}", source, flags=re.DOTALL)
if count != 1:
    raise SystemExit(f"M-no-seat-note-bound-cpu: anchor matched {count} times")
path.write_text(result)
PY

rc=0
run_lib M-no-seat-note-bound-cpu || rc=$?
if [[ "$rc" != 0 ]] && grep -Eq "test .*${seat_test} \.\.\. FAILED$" "$log_dir/M-no-seat-note-bound-cpu.log" &&
    grep -Fq "SoftA64Seat::note_bound_cpu must update slot 0's published CPU" "$log_dir/M-no-seat-note-bound-cpu.log"; then
    echo "M-no-seat-note-bound-cpu: KILLED (exit $rc)"
else
    echo "M-no-seat-note-bound-cpu: NOT killed as expected (exit $rc)"
    cat "$log_dir/M-no-seat-note-bound-cpu.log" 2>/dev/null || true
    status=1
fi
restore

if (( repeat > 0 )); then
    export CARRICK_ALLOW_LOAD=1
    for _ in $(seq "$(nproc)"); do
        sh -c 'while :; do :; done' &
        hogs+=("$!")
    done
    ok=0
    for run in $(seq "$repeat"); do
        if run_cli "spin-load-$run" "$spin_row" && grep -Eq "^test ${spin_row} \.\.\. ok$" "$log_dir/spin-load-$run.log"; then
            ok=$((ok + 1))
        else
            echo "spin-load-$run: ${spin_row} FAILED"
            cat "$log_dir/spin-load-$run.log" 2>/dev/null || true
        fi
    done
    kill "${hogs[@]}"
    wait "${hogs[@]}" 2>/dev/null || true
    hogs=()
    echo "spin-load-population: ${ok}/${repeat}"
    if (( ok != repeat )); then
        status=1
    fi
fi

# Removal mutant on the real soft-A64 spinning-leader fixture: delete the
# zone-queued demand loop from `recompute_demand_state` and verify the row
# fails (stalls at its bound) without fairness demand accounting.
python3 -I - "$scheduler" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
source = path.read_text()
pattern = r"if let Some\(zone\) = crate::el1_zone::zone\(\) \{\s*for candidate in &sorted_candidates \{\s*let queued = zone\.queued_on_cpu\(candidate\.cpu\.as_u32\(\)\);\s*if queued > 0 \{\s*matched_executors\.insert\(candidate\.executor\);\s*\*candidate_backlog\.entry\(candidate\.executor\)\.or_insert\(0\) \+= queued;\s*\}\s*\}\s*\}"
result, count = re.subn(pattern, "/* M-no-zone-demand-loop */", source, flags=re.DOTALL)
if count != 1:
    raise SystemExit(f"M-no-zone-demand-loop: anchor matched {count} times")
path.write_text(result)
PY

rc=0
run_cli M-no-zone-demand-loop "$spin_row" || rc=$?
if [[ "$rc" != 0 ]] && grep -Eq "^test ${spin_row} \.\.\. FAILED$" "$log_dir/M-no-zone-demand-loop.log"; then
    echo "M-no-zone-demand-loop: KILLED (exit $rc)"
    grep -E "the ring member did not run beside|stall:" "$log_dir/M-no-zone-demand-loop.log" | head -n 5 || true
else
    echo "M-no-zone-demand-loop: NOT killed as expected (exit $rc)"
    cat "$log_dir/M-no-zone-demand-loop.log" 2>/dev/null || true
    status=1
fi
restore

# Report static Go soft-A64 rows on this head (informational — full Go progress
# also depends on #4118's ring-owned member crossings).
go_rc=0
run_cli static-go "go_" || go_rc=$?
echo "static-go exit=$go_rc"
grep -E "^test .* (ok|FAILED)$|^test result:" "$log_dir/static-go.log" 2>/dev/null || true

exit "$status"
