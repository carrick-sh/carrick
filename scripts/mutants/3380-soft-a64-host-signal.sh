#!/usr/bin/env bash
# Mutant of #3380's soft AArch64 host-signal odd-seqlock recovery, killed by
# the production-entry witness
# `soft_zone.rs::soft_zone_host_sigterm_during_odd_zone_record_window_reaches_ring_bound_root`.
#
#   M1: soft AArch64 `publish_soft_host_signals` stops marking
#       `pending_host_work` when `entry_action` returns
#       `MarkPendingHostWorkAndEnter`. The one-shot pump kick lands during the
#       forced odd `zone_record` seqlock window, the guest keeps spinning in
#       ring-served `FUTEX_WAKE_PRIVATE`, and the run exhausts its block budget
#       instead of delivering SIGTERM.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Finds the
# production EL1 ELF built by the workflow unless CARRICK_A64_ELF is set.
# Refuses a dirty tree and restores `runner.rs` on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
runner=crates/carrick-softcpu-aarch64-host/src/runner.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$runner")" ]; then
    echo "refusing to mutate a dirty tree: $runner is modified" >&2
    exit 2
fi
if [ -z "${CARRICK_A64_ELF:-}" ]; then
    elf=$(find "${CARGO_TARGET_DIR:-target}/debug/build" \
        -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
        -type f -print -quit 2>/dev/null || true)
    [ -n "$elf" ] || { echo "NOT RUN: no production EL1 ELF; set CARRICK_A64_ELF" >&2; exit 1; }
    case $elf in /*) ;; *) elf="$repo/$elf" ;; esac
    export CARRICK_A64_ELF=$elf
fi
witness=${CARRICK_SOFT_SIGNAL_WITNESS:-cargo test --release -p carrick-softcpu-aarch64-host --test soft_zone -- --ignored --nocapture --exact soft_zone_host_sigterm_during_odd_zone_record_window_reaches_ring_bound_root}

restore() { git checkout -- "$runner"; }
trap restore EXIT

replace() {
    local count
    count=$(FROM=$1 perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$3")
    if [ "$count" != 1 ]; then
        echo "mutant pattern matched $count times in $3: $1" >&2
        return 2
    fi
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

soft_mark_block='    if external_signals.entry_action(
        target,
        context.thread().registry_id(),
        host_signal.as_ref(),
    ) == carrick_kernel::signal_ingress_producer::HostSignalEntryAction::MarkPendingHostWorkAndEnter
    {
        carrick_el1_abi::mark_pending_host_work(SOFT_ZONE_SLOT.index());
    }
'

run() {
    local log="$logs/$1.log"
    if $2 > "$log" 2>&1; then
        echo pass
    elif grep -q '^test result: FAILED' "$log"; then
        echo fail
    else
        echo norun
    fi
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
case $(run baseline "$witness") in
pass) echo "baseline green: the witness passes on the unmutated tree" ;;
*) echo "baseline NOT GREEN (see $logs/baseline.log)"; tail -40 "$logs/baseline.log"; exit 1 ;;
esac
grep -h 'soft odd-seqlock SIGTERM' "$logs/baseline.log" || true

replace "$soft_mark_block" '' "$runner"
status=0
case $(run M1 "$witness") in
pass) echo "M1 SURVIVED (see $logs/M1.log)"; status=1 ;;
fail) echo "M1 killed: $witness"
    grep -h -E 'panicked at|soft CPU block budget|ring-bound root|assertion|left:|right:' "$logs/M1.log" | head -12 || true ;;
norun) echo "M1 NOT RUN: no failing test result (see $logs/M1.log)"; tail -20 "$logs/M1.log"; status=1 ;;
esac
restore
exit "$status"
