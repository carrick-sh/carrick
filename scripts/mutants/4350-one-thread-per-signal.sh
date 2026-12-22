#!/usr/bin/env bash
# Mutant runner for #4350 (PR #4370): a deliverable signal ends exactly one
# thread's wait, and a wait it ends without a handler keeps its deadline.
# Run in a clean worktree. Each mutant must compile and fail the named test by
# assertion (exit 101 with no compiler error).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

sched=crates/carrick-sched-core/src/lib.rs
ipc=crates/carrick-el1-linux/src/ipc.rs
signals=crates/carrick-el1-linux/src/native_process_signals.rs
runtime=crates/carrick-el1-linux/src/native_process_runtime.rs
service=crates/carrick-el1-linux/src/native_process_runtime/service.rs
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

# mutant <name> <file> <package> <test> <old> <new>
mutant() {
    local name=$1 file=$2 package=$3 test_name=$4 rc=0
    git diff --quiet HEAD -- "$file" || {
        echo "$name: dirty tree at $file" >&2
        exit 2
    }
    active=$file
    OLD=$5 NEW=$6 python3 - "$file" <<'PY'
import os, sys
path = sys.argv[1]
text = open(path).read()
old, new = os.environ["OLD"], os.environ["NEW"]
assert text.count(old) == 1, f"{text.count(old)} matches for: {old}"
open(path, "w").write(text.replace(old, new))
PY
    git diff -- "$file" > "$logs/$name.diff"
    CARRICK_RUN_ID="4350-mut-$name" cargo test --locked -p "$package" --lib "$test_name" \
        > "$logs/$name.log" 2>&1 || rc=$?
    restore
    if [[ $rc -ne 101 ]] || grep -Fq "could not compile" "$logs/$name.log" ||
        ! grep -Eq "$test_name.* \.\.\. FAILED" "$logs/$name.log"; then
        echo "$name: SURVIVED or did not run (exit $rc, see $logs/$name.log)" >&2
        exit 1
    fi
    echo "$name: killed by $test_name"
}

one=one_thread_takes_a_signal

# Every thread that could take the signal sees it, as before #4350.
mutant every_thread_sees_it "$signals" carrick-el1-linux \
    "$one::the_main_thread_if_it_can_and_nobody_else" \
    '            .difference(self.given.difference(own))' \
    '            .difference(SignalSet::EMPTY.difference(own))'

# The youngest thread is asked first.
mutant youngest_first "$signals" carrick-el1-linux \
    "$one::the_oldest_sibling_when_the_main_thread_blocks_it" \
    'let rank = (!member.given.is_empty(), projection.member_key);' \
    'let rank = (!member.given.is_empty(), core::cmp::Reverse(projection.member_key));'

# A thread the ring cannot reach is chosen all the same.
mutant unreachable_is_chosen "$signals" carrick-el1-linux \
    "$one::a_thread_the_ring_can_reach" \
    '        if self.reach.reaches(record, &self.control) {' \
    '        if true || self.reach.reaches(record, &self.control) {'

# A thread the host loads is passed over while the ring has no record of it.
mutant no_record_is_unreachable "$runtime" carrick-el1-linux \
    a_thread_on_its_way_through_the_host_takes_its_signal \
    '        if control.has_host_wait() || !signal_record_exists(self, record) {
            return true;' \
    '        if control.has_host_wait() || !signal_record_exists(self, record) {
            return control.has_host_wait();'

# It is passed over while the host has its record.
mutant loaded_by_host_is_unreachable "$runtime" carrick-el1-linux \
    a_thread_on_its_way_through_the_host_takes_its_signal \
    '        !record.has_native_execution_owner()
            || ' \
    '        '

# A ring thread the host claimed is chosen, though it may sleep there unseen.
mutant claimed_ring_thread_is_chosen "$runtime" carrick-el1-linux \
    a_thread_on_its_way_through_the_host_takes_its_signal \
    '            || !matches!(record.claim(), carrick_sched_core::Claim::Host { .. })' \
    '            || true'

# A wait in ring is left alone when the host loads the thread.
mutant loaded_ring_wait_goes_on "$service" carrick-el1-linux \
    a_signal_ends_a_pipe_read_of_a_thread_the_host_loads \
    '            if !member.has_adapter_operation() {' \
    '            if !member.is_native_owned() || !member.has_adapter_operation() {'

# A thread that blocks the signal it was given keeps it.
mutant blocked_keeps_it "$signals" carrick-el1-linux \
    "$one::a_thread_that_blocks_it_first_hands_it_on" \
    '.intersect(caught).intersect(member.takeable());' \
    '.intersect(caught);'

# Signals queued for a process with one thread stay both threads' when it
# starts a second one.
mutant second_thread_shares "$signals" carrick-el1-linux \
    "$one::the_only_thread_and_then_the_older_of_two" \
    '        if !resources.inbox.pending().is_empty() {
            // A signal queued' \
    '        if false && !resources.inbox.pending().is_empty() {
            // A signal queued'

# A thread's signals leave with it, and no other thread's word shows them.
mutant left_behind_unseen "$signals" carrick-el1-linux \
    "$one::a_thread_that_exits_leaves_it_open_when_nobody_can_take_it" \
    '            changed: held != self.given,' \
    '            changed: false && held != self.given,'

# A thread that exits before it takes the signal leaves it with nobody.
mutant exit_keeps_it "$signals" carrick-el1-linux \
    "$one::a_thread_that_exits_first_hands_it_on" \
    '        let host_wait = self
            .resources
            .settle(&mut resources, ProjectionUpdate::Member(tid))
            .host_wait;' \
    '        let host_wait = self
            .resources
            .refresh_summary(&mut resources, ProjectionUpdate::Member(tid));'

# A thread in rt_sigtimedwait is passed over because it blocks the signal.
mutant waiter_is_passed_over "$signals" carrick-el1-linux \
    "$one::a_thread_that_waits_for_it" \
    '            SignalSet::from_bits(unblocked | self.awaits.load(Ordering::SeqCst))' \
    '            SignalSet::from_bits(unblocked | (self.awaits.load(Ordering::SeqCst) & 0))'

# Its claim outlives the wait.
mutant ended_wait_keeps_claim "$signals" carrick-el1-linux \
    "$one::a_thread_whose_wait_ends_first_hands_it_on" \
    '            projection.awaits.store(0, Ordering::SeqCst);' \
    '            projection.awaits.fetch_or(0, Ordering::SeqCst);'

# A woken futex wait starts its relative timeout again.
mutant timeout_starts_again "$runtime" carrick-el1-linux \
    futex_stop_interrupt_retains_untimed_ifsarestart_and_timed_never \
    '            RestartClass::Never,
            InterruptedRerun::RestartSyscall(RestartBlock::Futex { deadline }),' \
    '            RestartClass::Never,
            if deadline.raw() == 0 { InterruptedRerun::RestartSyscall(RestartBlock::Futex { deadline }) } else { InterruptedRerun::Entry },'

# An interrupted ppoll leaves its caller's timeout alone and starts it again.
mutant ppoll_starts_again "$ipc" carrick-el1-linux \
    an_interrupted_readiness_wait_keeps_the_time_it_has_left \
    '        (!restarted && frame.poll_timeout_kind() == PollTimeoutKind::Timespec)' \
    '        (false && !restarted && frame.poll_timeout_kind() == PollTimeoutKind::Timespec)'

# The restart record is written after the thread can already run.
mutant record_after_run "$sched" carrick-sched-core \
    an_interrupted_futex_wait_is_retained_before_any_cpu_can_take_the_thread \
    '            retain(park);
            // Placed only after the bucket is released (#3191); the
            // `Transferring` custody keeps the thread from running until then.
            self.deliver_collected_owing(
                CollectedWake {
                    record: record.id,
                    seq,
                    index: result,
                    waitv: false,
                },
                waker,
                effects,
                passes,
            );
' \
    '            // Placed only after the bucket is released (#3191); the
            // `Transferring` custody keeps the thread from running until then.
            self.deliver_collected_owing(
                CollectedWake {
                    record: record.id,
                    seq,
                    index: result,
                    waitv: false,
                },
                waker,
                effects,
                passes,
            );
            retain(park);
'

echo "all mutants killed (logs: $logs)"
