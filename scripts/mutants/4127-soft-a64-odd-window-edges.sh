#!/usr/bin/env bash
# Mutant runner for #4127: verifies that the three soft AArch64 odd-seqlock
# SIGTERM witnesses in `soft_zone.rs` pass baseline and kill all four required
# removal/corruption mutants:
#
#   M1: drop `mark_pending_host_work` in `soft_a64.rs::entering_loaded`
#       (killed by Witness A, B, and C via block-budget exhaustion).
#   M2a: `entry_state.rs::take_host_work_doorbell` loads without clearing
#        `pending_host_work` (doubles/leaks host work; killed by Witness A, B, C).
#   M2b: `soft_a64.rs::entering_loaded` marks `pending_host_work` on `Enter`
#        as well as `MarkPendingHostWorkAndEnter` (doubles host work after
#        recovery; killed by Witness A, B, C).
#   M3: skip `EL0_SIGNAL_HOOK`'s (`HookEntry::SignalCheck`) served-path
#       `pending_host_work` bounce in `carrick-mem/src/memory.rs` (killed by
#       Witness B via pure-EL0-spin block-budget exhaustion). The hook's
#       served path is a resident root's return from a call the host completes
#       itself, so B holds its window on the return of a `brk`; a ring
#       service's return is EL1's idle entry, which leaves for the work first.
#   M4: drop `has_owed_return_work()` in `carrick-personality-linux/src/dispatch.rs`
#       (rebuilds `carrick-el1-image`; killed by Witness C because the first
#       `FUTEX_WAKE_PRIVATE` after host work lands at EL0 no longer forwards).
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host).
# Refuses a dirty tree on the mutated files and restores them (and clean EL1) on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"

soft_a64=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
entry_state=crates/carrick-el1-abi/src/entry_state.rs
memory_rs=crates/carrick-mem/src/memory.rs
dispatch_rs=crates/carrick-personality-linux/src/dispatch.rs
mutated_files=("$soft_a64" "$entry_state" "$memory_rs" "$dispatch_rs")

logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

for f in "${mutated_files[@]}"; do
    if [ -n "$(git status --porcelain --untracked-files=no -- "$f")" ]; then
        echo "refusing to mutate a dirty tree: $f is modified" >&2
        exit 2
    fi
done

find_el1_elf() {
    local elf
    elf=$(find "${CARGO_TARGET_DIR:-target}/release/build" "${CARGO_TARGET_DIR:-target}/debug/build" \
        -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
        -type f -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n 1 | cut -d' ' -f2- || true)
    [ -n "$elf" ] || return 1
    case $elf in /*) ;; *) elf="$repo/$elf" ;; esac
    printf '%s\n' "$elf"
}

if [ -z "${CARRICK_A64_ELF:-}" ]; then
    CARRICK_A64_ELF=$(find_el1_elf) || {
        echo "NOT RUN: no production EL1 ELF; set CARRICK_A64_ELF" >&2
        exit 1
    }
    export CARRICK_A64_ELF
fi

el1_rebuilt=0
load_pids=()
stop_load() {
    [ "${#load_pids[@]}" -eq 0 ] || kill "${load_pids[@]}" 2>/dev/null || true
    wait 2>/dev/null || true
    load_pids=()
}
restore() {
    stop_load
    git checkout -- "${mutated_files[@]}" 2>/dev/null || true
    if [ "$el1_rebuilt" -eq 1 ]; then
        cargo build --release -p carrick-el1-image > "$logs/el1-restore.log" 2>&1 || true
    fi
}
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

run_witness() {
    local label=$1
    local test_name=$2
    local log="$logs/$label.log"
    if cargo test --release -p carrick-softcpu-aarch64-host --test soft_zone \
        -- --ignored --nocapture --exact "$test_name" > "$log" 2>&1; then
        echo pass
    elif grep -q '^test result: FAILED' "$log"; then
        echo fail
    else
        echo norun
    fi
}

W_ASYNC=soft_zone_host_sigterm_during_odd_zone_record_window_reaches_ring_bound_root
W_BOUNCE=soft_zone_host_sigterm_odd_window_on_syscall_return_recovers_via_interrupt_host_work
W_FUTEX=soft_zone_host_sigterm_odd_window_at_el0_recovers_via_futex_forward

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"

for w in "$W_ASYNC" "$W_BOUNCE" "$W_FUTEX"; do
    case $(run_witness "baseline-$w" "$w") in
    pass) echo "baseline PASS: $w" ;;
    *) echo "baseline FAILED: $w (see $logs/baseline-$w.log)"; tail -30 "$logs/baseline-$w.log"; exit 1 ;;
    esac
done

# 20x under-load population on W_ASYNC (paired with main's 3728 20x runs) plus
# 5x under-load on each deterministic edge witness.
export CARRICK_ALLOW_LOAD=1
for _ in $(seq $(($(nproc) * 2))); do
    (while :; do :; done) &
    load_pids+=($!)
done
echo "load: ${#load_pids[@]} busy loops"
pop_ok=0
pop_fail=0
for i in $(seq 1 "${RUNS:-20}"); do
    if cargo test --release -p carrick-softcpu-aarch64-host --test soft_zone \
        -- --ignored --nocapture --exact "$W_ASYNC" > "$logs/load-async-$i.log" 2>&1; then
        pop_ok=$((pop_ok + 1))
        summary=$(grep -E 'soft odd-seqlock SIGTERM:' "$logs/load-async-$i.log" | tail -1 || true)
        echo "load async $i: pass $summary"
    else
        pop_fail=$((pop_fail + 1))
        echo "load async $i: FAIL (see $logs/load-async-$i.log)"
        tail -20 "$logs/load-async-$i.log"
    fi
done
echo "population under load ($W_ASYNC): runs=${RUNS:-20} ok=$pop_ok failed=$pop_fail"
edge_fail=0
for w in "$W_BOUNCE" "$W_FUTEX"; do
    e_ok=0
    e_fail=0
    for i in $(seq 1 5); do
        if cargo test --release -p carrick-softcpu-aarch64-host --test soft_zone \
            -- --ignored --nocapture --exact "$w" > "$logs/load-$w-$i.log" 2>&1; then
            e_ok=$((e_ok + 1))
        else
            e_fail=$((e_fail + 1))
            echo "load $w $i: FAIL (see $logs/load-$w-$i.log)"
            tail -20 "$logs/load-$w-$i.log"
        fi
    done
    echo "population under load ($w): runs=5 ok=$e_ok failed=$e_fail"
    edge_fail=$((edge_fail + e_fail))
done
stop_load
if [ "$pop_fail" -ne 0 ] || [ "$edge_fail" -ne 0 ]; then
    exit 1
fi

status=0
expect_kill() {
    local label=$1
    local test_name=$2
    case $(run_witness "$label" "$test_name") in
    pass)
        echo "$label SURVIVED on $test_name (see $logs/$label.log)"
        status=1
        ;;
    fail)
        echo "$label KILLED by $test_name"
        grep -h -E 'panicked at|soft CPU block budget|assertion|left:|right:' "$logs/$label.log" | head -8 || true
        ;;
    norun)
        echo "$label NOT RUN on $test_name (see $logs/$label.log)"
        tail -25 "$logs/$label.log"
        status=1
        ;;
    esac
}

# M1: drop mark_pending_host_work in entering_loaded (bounce + futex edges; async covered by 3380 script too)
soft_mark_block='        if ingress.entry_action(&self.external_signals)
            == HostSignalEntryAction::MarkPendingHostWorkAndEnter
        {
            carrick_el1_abi::mark_pending_host_work(SOFT_A64_SEAT_SLOT);
        }
'
replace "$soft_mark_block" '' "$soft_a64"
expect_kill "M1-async" "$W_ASYNC"
expect_kill "M1-bounce" "$W_BOUNCE"
expect_kill "M1-futex" "$W_FUTEX"
git checkout -- "$soft_a64"

# M2a: take_host_work_doorbell reads pending_host_work without clearing it
replace \
    'let work = self.pending_host_work.swap(0, Ordering::AcqRel);' \
    'let work = self.pending_host_work.load(Ordering::Acquire);' \
    "$entry_state"
expect_kill "M2a-async" "$W_ASYNC"
expect_kill "M2a-bounce" "$W_BOUNCE"
expect_kill "M2a-futex" "$W_FUTEX"
git checkout -- "$entry_state"

# M2b: entering_loaded doubles host work by marking on Enter as well as MarkPendingHostWorkAndEnter
replace \
    '== HostSignalEntryAction::MarkPendingHostWorkAndEnter' \
    '!= HostSignalEntryAction::RepublishBeforeEntry' \
    "$soft_a64"
expect_kill "M2b-async" "$W_ASYNC"
expect_kill "M2b-bounce" "$W_BOUNCE"
expect_kill "M2b-futex" "$W_FUTEX"
git checkout -- "$soft_a64"

# M3: skip EL0_SIGNAL_HOOK's served-path pending_host_work bounce only
replace \
    '    emit(bytes, &mut cursor, enc_ldar_wt_xn(2, 1)); // ldar w2, [x1]' \
    '    if entry == HookEntry::SignalCheck {
        emit(bytes, &mut cursor, enc_movz_xn(2, 0, 0));
    } else {
        emit(bytes, &mut cursor, enc_ldar_wt_xn(2, 1)); // ldar w2, [x1]
    }' \
    "$memory_rs"
expect_kill "M3-bounce" "$W_BOUNCE"
git checkout -- "$memory_rs"

# M4: drop has_owed_return_work() forward gate in dispatch.rs (rebuilds EL1 ELF)
replace \
    'Some(state) if state.has_pending_host_work() => state.has_owed_return_work(),' \
    'Some(state) if state.has_pending_host_work() => false,' \
    "$dispatch_rs"
el1_rebuilt=1
if cargo build --release -p carrick-el1-image > "$logs/m4-el1-build.log" 2>&1; then
    CARRICK_A64_ELF=$(find_el1_elf)
    export CARRICK_A64_ELF
    expect_kill "M4-futex" "$W_FUTEX"
else
    echo "M4 EL1 build failed (see $logs/m4-el1-build.log)"
    tail -30 "$logs/m4-el1-build.log"
    status=1
fi
git checkout -- "$dispatch_rs"
cargo build --release -p carrick-el1-image > "$logs/el1-restore.log" 2>&1
el1_rebuilt=0

exit "$status"
