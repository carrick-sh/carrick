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

# Not here: `carrick-ladder/programs`, because `rustc` builds them without Cargo.
cargo clippy --locked --workspace --all-targets -- $tests
cargo clippy --locked --workspace --lib --bins --exclude carrick-ladder --exclude carrick-bare \
    --exclude carrick-cpu-x86 --exclude carrick-cpu-arm64 -- $all
# The Mac's adapter is empty anywhere else, and so are its tests.
cargo clippy --locked --workspace --all-targets --target aarch64-apple-darwin -- $tests
cargo clippy --locked --no-deps --target aarch64-apple-darwin -p carrick-hvf -p carrick-machine -- $all
# Some tests ask the Linux that they run on, each on its own CPU.
cargo clippy --locked --workspace --all-targets --target aarch64-unknown-linux-gnu -- $tests
for cpu in "x86_64-unknown-none carrick-cpu-x86" "aarch64-unknown-none-softfloat carrick-cpu-arm64"; do
    set -- $cpu
    # Without `--no-deps`, because only this one switches on the leaves' `programs`.
    cargo clippy --locked --target "$1" -p carrick-bare -- $tests
    cargo clippy --locked --no-deps --target "$1" -p carrick-wire -p carrick-sync -p carrick-arch -- $guest
    # A CPU's own tables are indexed by what the CPU says.
    cargo clippy --locked --no-deps --target "$1" -p "$2" -- $guest -A clippy::indexing_slicing
    # T3 adds:  -p carrick-mem -- $guest -W clippy::disallowed_types     and T4 adds carrick-kernel to it.
    cargo clippy --locked --no-deps --target "$1" -p carrick-linux-abi -- $guest $door -W clippy::disallowed_types
    # 1.5b adds carrick-guest-linux to that line.
done
# Once more with the planted mistakes, which nobody compiles above. `scripts/mistakes.sh` builds there too.
planted() {
    RUSTFLAGS="--cfg carrick_planted" CARGO_TARGET_DIR=target/planted cargo clippy --locked "$@"
}
planted --workspace --all-targets -- $tests
planted --target x86_64-unknown-none -p carrick-bare -- $tests
planted --target aarch64-unknown-none-softfloat -p carrick-bare -- $tests
# T5 adds:  -p carrick -- $all $door -W clippy::expect_used -W clippy::panic -W clippy::exit
#           -W clippy::print_stdout -W clippy::print_stderr
# 1.3a adds:  --exclude carrick-model     to the second line, because it is a test's harness.
