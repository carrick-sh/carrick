#!/bin/sh
# Every lint that a pull request must pass. CI runs this file too. DESIGN.md 3.1 has the reasons.
# `every_habit_is_caught` in `carrick-ladder` checks that each set of flags finds what it should.
set -eu
cd "$(dirname "$0")/.."
all="-D warnings -A clippy::todo"
# Tests may stop, cast, index and throw away as they like. The other rules hold for them too.
tests="$all -A clippy::unwrap_used -A clippy::let_underscore_must_use -A clippy::mem_forget
    -A clippy::indexing_slicing -A clippy::cast_possible_truncation -A clippy::cast_possible_wrap
    -A clippy::cast_sign_loss -A clippy::fn_params_excessive_bools"
# Kernel stacks are small.
guest="$all -W clippy::large_stack_frames"
# Here every number may have come from a program or from the guest.
door="-W clippy::arithmetic_side_effects"

# Everything twice: as it is, and with the planted mistakes, which nobody compiles otherwise. A hook
# without a line in its crate's list doesn't build then. `scripts/mistakes.sh` uses the same directory.
lint() {
    cargo clippy --locked "$@"
    RUSTFLAGS="--cfg carrick_planted" CARGO_TARGET_DIR=target/planted cargo clippy --locked "$@"
}

# Not here: `carrick-ladder/programs`, because `rustc` builds them without Cargo.
lint --workspace --all-targets -- $tests
lint --workspace --lib --bins --exclude carrick-ladder --exclude carrick-bare \
    --exclude carrick-cpu-x86 --exclude carrick-cpu-arm64 -- $all
# The Mac's adapter is empty anywhere else, and so are its tests.
lint --workspace --all-targets --target aarch64-apple-darwin -- $tests
lint --no-deps --target aarch64-apple-darwin -p carrick-hvf -p carrick-machine -- $all
# Some tests ask the Linux that they run on, each on its own CPU.
lint --workspace --all-targets --target aarch64-unknown-linux-gnu -- $tests
for cpu in "x86_64-unknown-none carrick-cpu-x86" "aarch64-unknown-none-softfloat carrick-cpu-arm64"; do
    set -- $cpu
    # Without `--no-deps`, because only this one switches on the leaves' `programs`.
    lint --target "$1" -p carrick-bare -- $tests
    lint --no-deps --target "$1" -p carrick-wire -p carrick-sync -p carrick-arch -p carrick-mem -p carrick-kernel -- $guest
    # A CPU's own tables are indexed by what the CPU says.
    lint --no-deps --target "$1" -p "$2" -- $guest -A clippy::indexing_slicing
    # T3 moves carrick-mem to:  -- $guest -W clippy::disallowed_types     and T4 does it with carrick-kernel.
    lint --no-deps --target "$1" -p carrick-linux-abi -- $guest $door -W clippy::disallowed_types
    # 1.5b adds carrick-guest-linux to that line.
done
# T5 adds:  -p carrick -- $all $door -W clippy::expect_used -W clippy::panic -W clippy::exit
#           -W clippy::print_stdout -W clippy::print_stderr
# 1.3a adds:  --exclude carrick-model     to the second line, because it is a test's harness.
