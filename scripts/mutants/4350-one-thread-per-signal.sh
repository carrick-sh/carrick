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
signals=crates/carrick-el1-linux/src/native_process_signals.rs
runtime=crates/carrick-el1-linux/src/native_process_runtime.rs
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
    '        if !self.given.is_empty() {' \
    '        if false && !self.given.is_empty() {'

# The youngest thread is asked first.
mutant youngest_first "$signals" carrick-el1-linux \
    "$one::the_oldest_sibling_when_the_main_thread_blocks_it" \
    '.min_by_key(|key| (self.given.iter().any(|given| given.member == *key), *key))' \
    '.min_by_key(|key| (self.given.iter().any(|given| given.member == *key), core::cmp::Reverse(*key)))'

# A thread the ring cannot reach is chosen all the same.
mutant unreachable_is_chosen "$signals" carrick-el1-linux \
    "$one::a_thread_the_ring_can_reach" \
    '            .filter(|(record, projection)| projection.can_take(*record, signal))' \
    '            .filter(|(_, projection)| !projection.blocked_mask().select(SignalSet::EMPTY.with(signal)).is_empty())'

# A thread that blocks the signal it was given keeps it.
mutant blocked_keeps_it "$signals" carrick-el1-linux \
    "$one::a_thread_that_blocks_it_first_hands_it_on" \
    '            let holds = open.contains(row.signal) && self.can_take(row.member, row.signal);' \
    '            let holds = open.contains(row.signal);'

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

# A woken futex wait starts its relative timeout again.
mutant timeout_starts_again "$runtime" carrick-el1-linux \
    futex_stop_interrupt_retains_untimed_ifsarestart_and_timed_never \
    '            RestartClass::Never,
            InterruptedRerun::RestartSyscall(RestartBlock::Futex { deadline }),' \
    '            RestartClass::Never,
            if deadline.raw() == 0 { InterruptedRerun::RestartSyscall(RestartBlock::Futex { deadline }) } else { InterruptedRerun::Entry },'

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
