#!/usr/bin/env bash
# Population and mutant runner for #3728: the soft AArch64 witness
# `soft_zone.rs::soft_zone_host_sigterm_during_odd_zone_record_window_reaches_ring_bound_root`
# must force its odd `zone_record` window on the publish that carries the
# SIGTERM on every run, under deliberate CPU load, and stay red under #3704's
# M1 mutant (scripts/mutants/3380-soft-a64-host-signal.sh).
#
#   1. RUNS (default 20) runs of the witness with 2x nproc busy loops running
#      (CARRICK_ALLOW_LOAD=1). Each run prints its window events: the publish
#      site that carried the SIGTERM and whether #3704's pre-window predicate
#      (`has_process_pending()` at hook entry, pre-entry and idle-exit sites
#      only) would have seen it. The tally names the paths that made #3704's
#      version fire 0 times.
#   2. M1_RUNS (default 5) runs of the M1 mutant runner under the same load;
#      each must kill M1.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Finds the
# production EL1 ELF built by the workflow unless CARRICK_A64_ELF is set.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
runs=${RUNS:-20}
m1_runs=${M1_RUNS:-5}
export CARRICK_ALLOW_LOAD=1

if [ -z "${CARRICK_A64_ELF:-}" ]; then
    elf=$(find "${CARGO_TARGET_DIR:-target}/debug/build" \
        -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
        -type f -print -quit 2>/dev/null || true)
    [ -n "$elf" ] || { echo "NOT RUN: no production EL1 ELF; set CARRICK_A64_ELF" >&2; exit 1; }
    case $elf in /*) ;; *) elf="$repo/$elf" ;; esac
    export CARRICK_A64_ELF=$elf
fi
witness=(cargo test --release -p carrick-softcpu-aarch64-host --test soft_zone -- --ignored
    --nocapture --exact soft_zone_host_sigterm_during_odd_zone_record_window_reaches_ring_bound_root)

# L9a-2 also drives the original EL0 spin beside the ring-bound loop.
if [[ ${CHECK_EL0_SPIN:-0} == 1 ]]; then
    witness=(cargo test --release -p carrick-softcpu-aarch64-host --test soft_zone -- --ignored
        --nocapture soft_zone_host_sigterm_)
fi

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
cargo test --release -p carrick-softcpu-aarch64-host --test soft_zone --no-run \
    > "$logs/build.log" 2>&1 || { echo "build failed (see $logs/build.log)"; tail -40 "$logs/build.log"; exit 1; }

load_pids=()
stop_load() {
    [ "${#load_pids[@]}" -eq 0 ] || kill "${load_pids[@]}" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap stop_load EXIT
for _ in $(seq $(($(nproc) * 2))); do
    (while :; do :; done) &
    load_pids+=($!)
done
echo "load: ${#load_pids[@]} busy loops"

ok=0
failed=0
for i in $(seq 1 "$runs"); do
    log="$logs/run-$i.log"
    if "${witness[@]}" > "$log" 2>&1; then
        ok=$((ok + 1))
        verdict=pass
    else
        failed=$((failed + 1))
        verdict=FAIL
    fi
    events=$(grep -h 'window events' "$log" || echo 'no window-events line')
    echo "run $i: $verdict $events"
    [ "$verdict" = pass ] || grep -h -E 'panicked at|pending_host_work FUTEX|spinning root must exit|^entry |^\(getpid served|assertion|left:|right:' "$log" | head -6 || true
done
echo "population under load: runs=$runs ok=$ok failed=$failed"
echo "carrying publish (site, pre-window predicate input) tally:"
cat "$logs"/run-*.log \
    | grep -o 'OddWindowEvent { site: [A-Za-z]*, native_signal_owner: [a-z]*, pending_at_hook_entry: [a-z]*, pending_in_window: true' \
    | sort | uniq -c || true

status=0
[ "$failed" -eq 0 ] || status=1
for k in $(seq 1 "$m1_runs"); do
    if LOG_DIR="$logs/m1-$k" bash scripts/mutants/3380-soft-a64-host-signal.sh > "$logs/m1-$k.log" 2>&1; then
        echo "M1 run $k under load: killed"
    else
        echo "M1 run $k under load: NOT killed (see $logs/m1-$k.log)"
        status=1
    fi
    grep -h -E '^M1 |baseline' "$logs/m1-$k.log" || true
done
if [[ ${CHECK_EL0_SPIN:-0} == 1 ]]; then
    # Delete the post-drain projection check alone. Require a real stall
    # with unblocked SIGTERM and empty ingress, not just any failing test.
    runner=crates/carrick-softcpu-aarch64-host/src/runner.rs
    git diff --quiet HEAD -- "$runner" || exit 2
    trap 'git restore --worktree -- "$runner"; stop_load' EXIT
    sed -i 's/if ingress || !pending.difference(thread.blocked_mask()).is_empty() {/if ingress {/' "$runner"
    git diff --quiet -- "$runner" && exit 2
    spin=(cargo test --release -p carrick-softcpu-aarch64-host --test soft_zone -- --ignored
        --nocapture --exact soft_zone_host_sigterm_interrupts_spinning_root_and_runs_handler)
    echo "queue-only mutant: ${spin[*]}"
    red=0
    for i in $(seq 1 "$runs"); do
        log="$logs/queue-only-$i.log"
        rc=0
        "${spin[@]}" > "$log" 2>&1 || rc=$?
        if [[ $rc == 101 ]] && grep -q 'spinning root must exit.*block budget' "$log" &&
            grep -qF '(16384, 0, Some((1, true)))' "$log"; then
            echo "queue-only mutant trial $i rc=$rc"
            grep -E 'spinning root must exit|^entry ' "$log"
            red=$((red+1))
        elif [[ $rc != 0 ]]; then
            tail -30 "$log"
            exit 1
        fi
    done
    echo "queue-only stalls under load: $red/$runs"
    [[ $red -gt 0 ]] || status=1
fi
exit "$status"
