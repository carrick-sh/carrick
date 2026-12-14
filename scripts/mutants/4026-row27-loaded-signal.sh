#!/usr/bin/env bash
# Mutants of #4026 row 27 (the loaded lane's post-arm host-signal recheck),
# killed by the production soft A64 root-pool witness
# `soft_a64/tests.rs::serial_host_soft_a64_loaded_signal_between_arm_and_entry_reaches_handler`.
#
#   M1: the shared loaded entry (`carrier.rs::run_loaded_lane`) no longer
#       rechecks a host signal published after its kick was armed, and
#       enters the guest with it unpublished.
#   M2: soft A64's own recheck (`soft_a64.rs::signal_pending_at_entry`)
#       answers that no signal arrived, so the shared recheck never fires
#       on this ISA.
#
# The witness signals at the first armed entry after the root's readiness
# write reached its stdout, so each mutant leaves the guest in its
# crossing-free spin with SIGTERM unpublished: it exits 42 after the spin
# (stdout "R\n") or the witness times out.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Finds the
# production EL1 ELF built by the workflow unless CARRICK_A64_ELF is set.
# Refuses a dirty tree and restores the mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
carrier=crates/carrick-runtime/src/vcpu_loop/executor/carrier.rs
soft=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$carrier" "$soft")" ]; then
    echo "refusing to mutate a dirty tree: $carrier or $soft is modified" >&2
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
test_name=vcpu_loop::executor::carrier::soft_a64::tests::serial_host_soft_a64_loaded_signal_between_arm_and_entry_reaches_handler
witness="cargo test --locked -p carrick-runtime --lib --no-default-features --features platform-linux,syscall-shim,test-support,carrier-pool-test-control -- --exact $test_name"

restore() { git checkout -- "$carrier" "$soft"; }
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

recheck_block='        if service.signal_pending_at_entry(lane, &ingress) {
            return Ok(ExecutorExit::ResumeEl1);
        }
'

run() {
    local log="$logs/$1.log"
    if timeout 900 $2 > "$log" 2>&1; then
        echo pass
    elif grep -q '^test result: FAILED' "$log"; then
        echo fail
    else
        echo norun
    fi
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
status=0
# The witness races a host publisher thread against the armed entry: its
# unmutated population runs under deliberate CPU load (one busy loop per
# CPU, bounded), CARRICK_ALLOW_LOAD=1.
runs=${CARRICK_ROW27_RUNS:-10}
cargo test --locked -p carrick-runtime --lib --no-default-features \
    --features platform-linux,syscall-shim,test-support,carrier-pool-test-control \
    --no-run > "$logs/build.log" 2>&1 || { echo "NOT RUN: witness build failed"; tail -20 "$logs/build.log"; exit 1; }
export CARRICK_ALLOW_LOAD=1
load=()
for _ in $(seq "$(nproc)"); do
    timeout 1200 sh -c 'while :; do :; done' &
    load+=("$!")
done
green=0
for i in $(seq "$runs"); do
    case $(run "baseline-$i" "$witness") in
    pass) green=$((green + 1)) ;;
    *) echo "baseline $i NOT GREEN under load (see $logs/baseline-$i.log)"
        grep -h -E 'panicked at|left:|right:|signalled at|production soft A64' "$logs/baseline-$i.log" | head -12 || true
        status=1 ;;
    esac
done
kill "${load[@]}" 2>/dev/null || true
wait 2>/dev/null || true
unset CARRICK_ALLOW_LOAD
echo "baseline under load ($(nproc) busy loops): $green/$runs green"

replace "$recheck_block" '' "$carrier"
case $(run M1 "$witness") in
pass) echo "M1 SURVIVED (see $logs/M1.log)"; status=1 ;;
fail) echo "M1 killed: $test_name"
    grep -h -E 'panicked at|assertion|left:|right:|calls=' "$logs/M1.log" | head -12 || true ;;
norun) echo "M1 NOT RUN: no failing test result (see $logs/M1.log)"; tail -20 "$logs/M1.log"; status=1 ;;
esac
restore

replace 'ingress.entry_action(&self.external_signals) == HostSignalEntryAction::RepublishBeforeEntry' \
    'false && ingress.entry_action(&self.external_signals) == HostSignalEntryAction::RepublishBeforeEntry' "$soft"
case $(run M2 "$witness") in
pass) echo "M2 SURVIVED (see $logs/M2.log)"; status=1 ;;
fail) echo "M2 killed: $test_name"
    grep -h -E 'panicked at|assertion|left:|right:|calls=' "$logs/M2.log" | head -12 || true ;;
norun) echo "M2 NOT RUN: no failing test result (see $logs/M2.log)"; tail -20 "$logs/M2.log"; status=1 ;;
esac
restore
exit "$status"
