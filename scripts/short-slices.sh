#!/bin/sh
# Runs the tests that boot a kernel on the fake CPU, and there whoever computes loses its CPU as soon as somebody else wants it. A good
# test passes here each time. One that counts on nobody losing its CPU fails here often, and not once in hundreds of runs on a busy
# machine: those of #5254 did in 3 to 30 of 40. Such a test stops the clock: `host.stop_the_clock()`. Then time passes only when it says so.
#
# The alarm still comes at any moment, as on a real CPU, so one round doesn't find each such test. `short-slices.sh 10` tries the ladder's
# tests ten times. It goes on after a red round, and is red at its end.
#
# It plants `ASliceIsNothing`, as `scripts/mistakes.sh` does, and wants the opposite: all these tests still pass, but for those that
# measure a slice. They are named here, each with its reason and with what it has to say. This is red too if one of them passes, says
# something else, or isn't there any more.
set -eu
cd "$(dirname "$0")/.."
rounds=${1-1}
case $rounds in
'' | *[!0-9]* | 0*) echo "short-slices.sh [ROUNDS]: \"$rounds\" is no number of rounds" >&2; exit 2 ;;
esac
export CARGO_TARGET_DIR="$PWD/target/planted"
export CARGO_PROFILE_DEV_DEBUG=0
planted="--cfg carrick_planted"
case "$(uname -m)" in
arm64 | aarch64) planted="$planted -C target-feature=+lse" ;;
esac
planted="$planted -C force-unwind-tables=yes" # as `scripts/mistakes.sh`, so nothing is built twice
export RUSTFLAGS="$planted"
export CARRICK_PLANTED=carrick_kernel::ASliceIsNothing
# The fake CPU's clock stands still by default; turn it on for this whole run so slices end anywhere.
export CARRICK_FAKE_CLOCK=run

# The ladder's files whose tests boot a kernel on the fake CPU. `fake_memory`, `fake_programs`, `fake_cpu` and others use that CPU without a
# kernel, so nobody has a slice there.
files="container copies fake_kernel fake_linux fake_threads features images inputs jobs long_calls streams"

# These two are in the files above and start a real machine. The first builds its kernel inside its own limit. In the second two programs
# compute on one CPU, and with an alarm at every tick a real CPU gets no further.
one_real=on_carrick::a_write_copies_each_piece_once
other_real=closing::two_programs_with_other_code_take_turns

# It wants no alarm before 3 ms, and one then.
never_early=a_slice_ends_each_three_ms_and_never_alone
# It ends a slice so many times itself, and wants no alarm a tick sooner.
so_many=threads::a_yield_costs_two_switches_and_each_slice_end_costs_at_most_one
# It wants as much time for a thread that computes as for one that yields just before the end of each slice.
whole=threads::each_turn_is_a_whole_slice
# It wants the alarm of a slice, 3 ms after that began, before the one of a sleeper.
old_alarm=threads::an_old_alarm_before_a_sleepers_time
# It ends a slice in the middle of a debt by itself, and that has to begin just before.
in_a_debt=debts::a_slice_ends_in_the_middle_of_a_debt
# It counts how often a CPU looks at the time that a process has used, and that is a third of a slice apart at least.
few_looks=work::a_second_takes_few_looks
# In these the way out to a program takes 50 us or more. A slice has to be longer than that, or it's always over before the program begins. It's 3 ms
# on a real CPU, however slow that is.
way_out="turns::a_turn_isnt_over_before_the_program_has_begun turns::a_slow_way_out_is_no_turn
turns::whoever_waits_has_the_next_turn turns::a_call_lets_in_whoever_waits turns::a_page_fault_lets_in_whoever_waits
turns::a_brake_hides_no_earlier_time turns::a_slice_ends_a_turn_in_which_nothing_happens"

said=$(mktemp)
clock_log=$(mktemp)
trap 'rm -f "$said" "$clock_log"' EXIT
export CARRICK_FAKE_CLOCK_LOG="$clock_log"
red=0
cargo test --locked --no-fail-fast -p carrick-guest-linux --lib || red=1
set --
for file in $files; do set -- "$@" --test "$file"; done
skip_way_out=
for test in $way_out; do skip_way_out="$skip_way_out --skip $test"; done
round=0
while [ "$round" -lt "$rounds" ]; do
    round=$((round + 1))
    cargo test --locked --no-fail-fast -p carrick-ladder "$@" \
        -- --exact --skip "$one_real" --skip "$other_real" \
        --skip "$never_early" --skip "$so_many" --skip "$whole" \
        --skip "$old_alarm" --skip "$in_a_debt" --skip "$few_looks" $skip_way_out ||
        { echo "round $round of $rounds is red" >&2; red=1; }
done
if [ ! -s "$clock_log" ]; then
    echo "no slice ended under CARRICK_FAKE_CLOCK=run during short-slices.sh" >&2
    red=1
fi
# In this file this test fails, and says this.
fails() {
    if cargo test --locked -p carrick-ladder --test "$1" -- --exact "$2" >"$said" 2>&1; then
        echo "$2 in $1 passes without a slice, or isn't there" >&2
    elif ! grep -qF "$3" "$said"; then
        cat "$said" >&2
        echo "$2 in $1 doesn't say \"$3\"" >&2
    else
        echo "$2 says \"$3\", as it should"
        return
    fi
    red=1
}
fails jobs "$never_early" "no slice alarm before 3 ms"
fails fake_linux "$so_many" "no alarm due at SLICE-1"
fails fake_linux "$whole" "each turn gets a fair share"
fails fake_linux "$old_alarm" "when an alarm rang"
fails fake_linux "$in_a_debt" "alarms at the end of a slice"
fails fake_linux "$few_looks" "too early"
for test in $way_out; do fails fake_linux "$test" "no program ever begins"; done
[ "$red" = 0 ] || { echo "red: see above" >&2; exit 1; }
echo "all of these tests do without a slice, and the named ones measure one"
