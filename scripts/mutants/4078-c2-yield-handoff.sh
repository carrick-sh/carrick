#!/usr/bin/env bash
# #4078 C2 single-site mutants: prove each production site changed by PR #4084
# is independently witnessed red when mutated alone.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

files=(
    crates/carrick-aarch64/src/stopped_abi.rs
    crates/carrick-softcpu-aarch64-host/src/facade.rs
    crates/carrick-el1/src/sched.rs
    crates/carrick-el1-linux/src/native_process_runtime.rs
)
logs=${LOG_DIR:-/var/tmp/4078-r2/c2-mutants}
mkdir -p "$logs"

git diff --quiet HEAD -- "${files[@]}" || {
    echo "4078-c2-yield-handoff: tracked source dirty before mutant run" >&2
    exit 2
}

restore() {
    git restore --worktree -- "${files[@]}"
}
trap restore EXIT

expect_killed() {
    local name=$1 pkg=$2 test_filter=$3
    shift 3
    local log="$logs/$name.log"
    local rc=0
    echo "=== $name: cargo test --locked -p $pkg --lib -- --exact $test_filter ==="
    cargo test --locked -p "$pkg" --lib -- --exact "$test_filter" >"$log" 2>&1 || rc=$?
    echo "$name rc=$rc"
    if [[ $rc -ne 101 ]] || ! grep -q '^test result: FAILED' "$log"; then
        echo "MUTANT SURVIVED: $name (rc=$rc)" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    for expected_substr in "$@"; do
        if ! grep -Fq "$expected_substr" "$log"; then
            echo "MUTANT FAILED FOR WRONG REASON: $name (missing: $expected_substr)" >&2
            tail -n 40 "$log" >&2
            exit 1
        fi
    done
    echo "KILLED: $name (matched: $*)"
}

# M0: drop saved_x8 capture in shared stopped_abi::entry_binding_fatal_context.
python3 - <<'PY'
p = "crates/carrick-aarch64/src/stopped_abi.rs"
s = open(p).read()
old = "saved_x8: frame.x[8],"
new = "saved_x8: 0,"
assert s.count(old) == 1, f"expected 1 occurrence of {old!r}"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M0_stopped_abi_saved_x8 carrick-aarch64 \
    stopped_abi::tests::entry_binding_fatal_context_captures_frame_x8_and_queue_head \
    "right: 124"
restore

# M1: bypass soft_entry_binding_fatal wiring in soft A64 CurrentElFault handler.
python3 - <<'PY'
p = "crates/carrick-softcpu-aarch64-host/src/facade.rs"
s = open(p).read()
old = "match soft_entry_binding_fatal(&stage2, registers) {"
new = "match Option::<carrick_aarch64::stopped_abi::StoppedEntryBindingFatal>::None {"
assert s.count(old) == 1, f"expected 1 occurrence of {old!r}"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M1_soft_facade_fatal_wiring carrick-softcpu-aarch64-host \
    facade::tests::soft_current_el_fault_captures_entry_binding_context_and_falls_back_when_unmapped \
    "expected full entry-binding fatal context from soft HVC #3"
restore

# M2: remove head_needs_host requeue branch in Sched::preempt_record.
python3 - <<'PY'
p = "crates/carrick-el1/src/sched.rs"
s = open(p).read()
old = """                if zone.head_needs_host(slot)
                    && self.owing(|passes| requeue_owned(zone, slot, prev, passes))"""
new = """                if false
                    && zone.head_needs_host(slot)
                    && self.owing(|passes| requeue_owned(zone, slot, prev, passes))"""
assert s.count(old) == 1, f"expected 1 occurrence of preempt_record head_needs_host branch"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M2a_host_loaded_needs_host_head carrick-el1-linux \
    lifecycle::tests::host_loaded_sched_yield_behind_needs_host_head_requeues_and_suspends \
    "host-loaded sched_yield behind a needs_host head must requeue and suspend"
expect_killed M2b_switched_in_needs_host_head carrick-el1-linux \
    lifecycle::tests::switched_in_sched_yield_behind_needs_host_head_requeues_and_suspends \
    "switched-in sched_yield behind a needs_host head must requeue and suspend"
restore

# M3: restore old slot.current() == Some(record) check instead of !requeue.is_queued().
python3 - <<'PY'
p = "crates/carrick-el1/src/sched.rs"
s = open(p).read()
old = "if !requeue.is_queued() {"
new = "if self.zone.slot(self.slot).current() == Some(record) {"
assert s.count(old) == 1, f"expected 1 occurrence of {old!r}"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M3_stolen_head_requeue_check carrick-el1-linux \
    lifecycle::tests::host_loaded_sched_yield_stolen_head_race_keeps_caller_without_invalid_completion \
    "left: WithWork" "right: Served"
restore

# M4: omit discard_unpublished when prepare_handoff refuses in yield_queued.
python3 - <<'PY'
p = "crates/carrick-el1/src/sched.rs"
s = open(p).read()
old = """        ) else {
            if fresh {
                self.zone.discard_unpublished(self.slot, record);
            }
            return None;
        };"""
new = """        ) else {
            let _ = fresh;
            return None;
        };"""
assert s.count(old) == 1, f"expected 1 occurrence of yield_queued prepare_handoff refusal"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M4_prepare_handoff_refusal_discard carrick-el1-linux \
    lifecycle::tests::host_loaded_yield_queued_refusal_discards_unpublished_home_record \
    "refused yield_queued must discard its fresh unpublished home record"
restore

# M5: make x86 native_yield decline when head_needs_host(slot) is true (parity witness).
python3 - <<'PY'
p = "crates/carrick-el1-linux/src/native_process_runtime.rs"
s = open(p).read()
old = "if zone.yield_turn(slot) == carrick_sched_core::YieldTurn::Keep {"
new = "if zone.yield_turn(slot) == carrick_sched_core::YieldTurn::Keep || zone.head_needs_host(slot) {"
assert s.count(old) == 1, f"expected 1 occurrence of native_yield yield_turn check"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M5_x86_native_yield_declines_needs_host carrick-el1-linux \
    native_process_runtime::host_test_support::native_yield_requeues_behind_needs_host_service_sibling \
    "entry.native_yield()"
restore

# M6: check head_needs_host BEFORE switch_in_full in preempt_record (raw-clone in-ring-first ordering witness).
python3 - <<'PY'
p = "crates/carrick-el1/src/sched.rs"
s = open(p).read()
old = "        match self.owing(|passes| zone.switch_in_full(slot, passes)) {"
new = """        if zone.head_needs_host(slot)
            && self.owing(|passes| requeue_owned(zone, slot, prev, passes))
        {
            return (false, carrick_sched_core::Requeue::Queued);
        }
        match self.owing(|passes| zone.switch_in_full(slot, passes)) {"""
assert s.count(old) == 1, f"expected 1 occurrence of preempt_record switch_in_full"
open(p, "w").write(s.replace(old, new, 1))
PY
expect_killed M6_raw_clone_in_ring_first_order carrick-el1-linux \
    lifecycle::tests::raw_clone_sibling_runs_when_parent_only_sched_yields \
    "left: Idle" "right: Served"
restore

echo "ALL 7 C2 SINGLE-SITE MUTANTS KILLED"
