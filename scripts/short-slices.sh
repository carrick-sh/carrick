#!/bin/sh
# Runs the tests that boot a kernel on the fake CPU, and there whoever computes loses its CPU as soon as somebody else wants it. A good
# test passes here each time. One that counts on nobody losing its CPU fails here often, and not once in hundreds of runs on a busy
# machine: those of #5254 did in 3 to 30 of 40. Such a test stops the clock: `host.stop_the_clock()`. Then time passes only when it says so.
#
# The alarm still comes at any moment, as on a real CPU, so one round doesn't find each such test. `short-slices.sh 10` tries the ladder's
# tests ten times.
#
# It plants `ASliceIsNothing`, as `scripts/mistakes.sh` does, and wants the opposite: all these tests still pass, but for those that
# measure a slice. They are named here, each with its reason, and this fails too if one of them passes or has another name.
set -eu
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target/planted"
export CARGO_PROFILE_DEV_DEBUG=0
planted="--cfg carrick_planted"
case "$(uname -m)" in
arm64 | aarch64) planted="$planted -C target-feature=+lse" ;;
esac
export RUSTFLAGS="$planted"
export CARRICK_PLANTED=carrick_kernel::ASliceIsNothing

# It wants no alarm before 3 ms, and one then.
never_early=a_slice_ends_each_three_ms_and_never_alone
# It ends a slice so many times itself, and wants no alarm a tick sooner.
so_many=threads::a_yield_costs_two_switches_and_each_slice_end_costs_at_most_one
# It wants as much time for a thread that computes as for one that yields just before the end of each slice.
whole=threads::each_turn_is_a_whole_slice

cargo test --locked --no-fail-fast -p carrick-guest-linux --lib
for _ in $(seq "${1-1}"); do
    cargo test --locked --no-fail-fast -p carrick-ladder \
        --test fake_kernel --test fake_linux --test fake_memory --test fake_threads --test inputs --test jobs \
        -- --exact --skip "$never_early" --skip "$so_many" --skip "$whole"
done
fails() {
    if cargo test --locked -p carrick-ladder --test "$1" -- --exact "$2"; then
        echo "$2 passes without a slice, or it has another name now. See $0" >&2
        exit 1
    fi
}
fails jobs "$never_early"
fails fake_linux "$so_many"
fails fake_linux "$whole"
echo "all of these tests do without a slice, and three measure one"
