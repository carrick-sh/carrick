#!/usr/bin/env bash
# Mutant runner for L7b.3a (#4258, #3981).
# Run in a clean worktree. Each mutant must compile and fail the named test by
# assertion (exit 101 with no compiler error).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

sched=crates/carrick-sched-core/src/lib.rs
lifecycle=crates/carrick-personality-linux/src/lifecycle.rs
signals=crates/carrick-el1-linux/src/native_process_signals.rs
runtime=crates/carrick-el1-linux/src/native_process_runtime.rs
arch=$(uname -m)
active=

restore() {
    if [[ -n $active ]]; then
        git restore --source=HEAD -- "$active"
        active=
    fi
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_cmd() {
    local name=$1
    shift
    echo "$name: $*"
    CARRICK_RUN_ID="3981-mut-$name" "$@" > "$logs/$name.log" 2>&1
}

mutant() {
    local name=$1 file=$2 py_edit=$3 assertion=$4 test_name=$5
    shift 5
    local rc=0
    git diff --quiet HEAD -- "$file" || {
        echo "$name: dirty tree at $file" >&2
        exit 2
    }
    active=$file
    python3 -c "$py_edit" "$file"
    git diff -- "$file" > "$logs/$name.diff"
    [[ -s $logs/$name.diff ]] || {
        echo "$name: empty diff for $file" >&2
        exit 2
    }
    run_cmd "$name" "$@" || rc=$?
    restore
    echo "$name: exit $rc (see $logs/$name.log)"
    if [[ $rc -ne 101 ]]; then
        echo "$name: expected exit 101, got $rc" >&2
        exit 1
    fi
    if grep -Fq "error: could not compile" "$logs/$name.log"; then
        echo "$name: mutant failed to compile instead of failing assertion" >&2
        exit 1
    fi
    grep -Fq "$test_name ... FAILED" "$logs/$name.log" || {
        echo "$name: expected test $test_name to fail" >&2
        exit 1
    }
    grep -Fq "$assertion" "$logs/$name.log" || {
        echo "$name: expected assertion text not found: $assertion" >&2
        exit 1
    }
}

# Mutant 1: restore host GroupStop/Control claims on native-owned records
# without a host continuation.
mutant restore_host_claim "$sched" '
import sys
p = sys.argv[1]
s = open(p).read()
old = "&& rec.is_native_owned()\n            && !rec.has_host_continuation(r.incarnation)"
new = "&& false && rec.is_native_owned()\n            && !rec.has_host_continuation(r.incarnation)"
assert old in s, "missing claim_for_host guard"
s = s.replace(old, new, 1)
old2 = "&& rec.is_native_owned()\n                && !rec.has_host_continuation(r.incarnation)"
new2 = "&& false && rec.is_native_owned()\n                && !rec.has_host_continuation(r.incarnation)"
assert old2 in s, "missing claim_for_host_inner guard"
s = s.replace(old2, new2, 1)
open(p, "w").write(s)
' "left: Claimed" "native_owned_without_host_continuation_refuses_group_stop_and_control" \
    cargo test --locked -p carrick-sched-core --lib native_owned_without_host_continuation_refuses_group_stop_and_control

# Mutant 2: restore ExitPending decline for ring-owned records.
if [[ $arch == aarch64 || $arch == arm64 ]]; then
    run_soft_a64_exit_pending() {
        local elf
        elf=$(just _soft-a64-el1 "$logs/restore_exit_pending_el1") || return 2
        CARRICK_A64_ELF="$elf" CARRICK_VCPU=soft "$@"
    }
    mutant restore_exit_pending "$lifecycle" '
import sys
p = sys.argv[1]
s = open(p).read()
old = "let ring_owned = native.exit_is_ring_owned();"
new = "let _ = native.exit_is_ring_owned(); let ring_owned = false;"
assert old in s, "missing ring_owned binding"
open(p, "w").write(s.replace(old, new, 1))
' "ExitPending" "soft_run_member_raw_exit_with_pending_signals_leaves_its_siblings_running" \
        run_soft_a64_exit_pending cargo test --locked -p carrick-cli --no-default-features --features syscall-shim,platform-linux --test a64_soft_run soft_run_member_raw_exit_with_pending_signals_leaves_its_siblings_running
else
    mutant restore_exit_pending "$lifecycle" '
import sys
p = sys.argv[1]
s = open(p).read()
old = "let ring_owned = native.exit_is_ring_owned();"
new = "let _ = native.exit_is_ring_owned(); let ring_owned = false;"
assert old in s, "missing ring_owned binding"
open(p, "w").write(s.replace(old, new, 1))
' "authority_host_task_context" "mounted_static_x86_member_raw_exit_with_pending_signals_matches_native" \
        cargo test --locked -p carrick-cli --no-default-features --features platform-linux --test x86_kvm_run mounted_static_x86_member_raw_exit_with_pending_signals_matches_native
fi

# Mutant 3: re-target the leaver's private pending signals to the group
# instead of discarding them.
mutant retarget_private_to_group "$signals" '
import sys
p = sys.argv[1]
s = open(p).read()
old = "let _ = resources.take_thread_pending(tid);"
new = """let leaked = resources.take_thread_pending(tid);
        let mut bits = leaked.present().bits();
        while bits != 0 {
            let num = bits.trailing_zeros() as i32 + 1;
            bits &= bits - 1;
            if let Some(sig) = Signal::from_number(num) {
                let _ = resources.inbox.enqueue_for(self.key, sig, None);
            }
        }"""
assert old in s, "missing take_thread_pending line"
open(p, "w").write(s.replace(old, new, 1))
' 'left:' "discard_thread_pending_clears_private_signals_and_keeps_process_signals" \
    cargo test --locked -p carrick-el1-linux --lib discard_thread_pending_clears_private_signals_and_keeps_process_signals

# Mutant 4: drop the process-directed signal re-offer in retire_thread_identity.
if [[ $arch == aarch64 || $arch == arm64 ]]; then
    reoffer_test=ring_raw_exit_reoffers_chosen_targets_process_sigalrm_to_sleeping_sibling_aarch64
    fold_test=folded_host_exit_reoffers_chosen_targets_process_sigalrm_to_sleeping_sibling_aarch64
else
    reoffer_test=ring_raw_exit_reoffers_chosen_targets_process_sigalrm_to_sleeping_sibling_x86
    fold_test=folded_host_exit_reoffers_chosen_targets_process_sigalrm_to_sleeping_sibling_x86
fi
mutant drop_process_signal_reoffer "$runtime" '
import sys
p = sys.argv[1]
s = open(p).read()
old = "if !retired.is_empty()\n            && let Ok(task) = graph.owner.task(self.key)"
new = "if false && !retired.is_empty()\n            && let Ok(task) = graph.owner.task(self.key)"
assert old in s, "missing retire_thread_identity re-offer guard"
open(p, "w").write(s.replace(old, new, 1))
' "re-offer remaining process-directed SIGALRM" "$reoffer_test" \
    cargo test --locked -p carrick-el1-linux --lib "$reoffer_test"

# Mutant 5: drop the process-directed signal re-offer in fold_host_receipts.
mutant drop_fold_signal_reoffer "$runtime" '
import sys
p = sys.argv[1]
s = open(p).read()
old = "if !remaining.is_empty() {\n                    collect_signal_member_wakes("
new = "if false && !remaining.is_empty() {\n                    collect_signal_member_wakes("
assert old in s, "missing fold_host_receipts re-offer guard"
open(p, "w").write(s.replace(old, new, 1))
' "re-offer remaining process-directed SIGALRM" "$fold_test" \
    cargo test --locked -p carrick-el1-linux --lib "$fold_test"

echo "all L7b.3a mutants killed"
