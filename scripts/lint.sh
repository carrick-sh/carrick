#!/bin/sh
# Every lint that a pull request must pass. CI runs this file too. DESIGN.md 3.1 has the reasons.
# `carrick-ladder/tests/habits.rs` checks that each set of flags finds what it should, and that every
# crate is linted wherever its code is. A new crate, target or set of flags goes into its tables too.
set -eu
cd "$(dirname "$0")/.."
all="-D warnings -A clippy::todo"
# Tests may stop, cast, index and throw away as they like. The other rules hold for them too, BYTES above all.
tests="$all -A clippy::unwrap_used -A clippy::let_underscore_must_use -A clippy::mem_forget
    -A clippy::indexing_slicing -A clippy::cast_possible_truncation -A clippy::cast_possible_wrap
    -A clippy::cast_sign_loss -A clippy::fn_params_excessive_bools"
# In guest code, `carrick_wire::stop` is the only way to stop. And kernel stacks are small.
guest="$all -W clippy::panic -W clippy::expect_used -W clippy::unreachable -W clippy::unimplemented
    -W clippy::disallowed_macros -W clippy::large_stack_frames"
# Here every number may have come from a program or from the guest, or the embedder's profile lets a sum wrap.
door="-W clippy::arithmetic_side_effects"

# Everything twice: as it is, and with the planted mistakes, which nobody compiles otherwise. A hook
# without a line in its crate's list doesn't build then. `scripts/mistakes.sh` uses the same directory.
lint() {
    cargo clippy --locked "$@"
    RUSTFLAGS="--cfg carrick_planted" CARGO_TARGET_DIR=target/planted cargo clippy --locked "$@"
}

# Every line names its target, or `carrick-kvm` would go unseen on a Mac.
# Not here: `carrick-ladder/programs`, because `rustc` builds them without Cargo.
lint --workspace --all-targets --target x86_64-unknown-linux-gnu -- $tests
lint --workspace --lib --bins --target x86_64-unknown-linux-gnu \
    --exclude carrick-ladder --exclude carrick-bare --exclude carrick-cpu-x86 --exclude carrick-cpu-arm64 -- $all
# What an embedder builds with their own profile, where a sum that is too big may wrap without a word.
lint --no-deps --target x86_64-unknown-linux-gnu \
    -p carrick-machine -p carrick-kvm -p carrick-elf -p carrick-cpu-model -- $all $door
# The Mac's adapter is empty anywhere else, and so are its tests.
lint --workspace --all-targets --target aarch64-apple-darwin -- $tests
lint --no-deps --target aarch64-apple-darwin -p carrick-hvf -p carrick-machine -- $all $door
# Some tests ask the Linux that they run on, each on its own CPU.
lint --workspace --all-targets --target aarch64-unknown-linux-gnu -- $tests
for cpu in "x86_64-unknown-none carrick-cpu-x86" "aarch64-unknown-none-softfloat carrick-cpu-arm64"; do
    set -- $cpu
    # Without `--no-deps`, because only this one switches on the leaves' `programs`.
    lint --target "$1" -p carrick-bare -- $tests
    # Not the ladder's other programs, which are for the host.
    lint --target "$1" -p carrick-ladder --lib --bin memory -- $tests
    lint --no-deps --target "$1" -p carrick-wire -p carrick-elf -p carrick-sync -p carrick-arch \
        -p carrick-kernel -- $guest
    # A CPU's own tables are indexed by what the CPU says.
    lint --no-deps --target "$1" -p "$2" -- $guest -A clippy::indexing_slicing
    lint --no-deps --target "$1" -p carrick-mem -- $guest -W clippy::disallowed_types
    # T4a moves carrick-kernel to that line.
    lint --no-deps --target "$1" -p carrick-linux-abi -- $guest $door -W clippy::disallowed_types
    # 1.5b adds carrick-guest-linux to that line.
done
# T2 adds -p carrick-wire to the third line, what an embedder builds.
# T5 adds:  -p carrick -- $all $door -W clippy::expect_used -W clippy::panic -W clippy::exit
#           -W clippy::print_stdout -W clippy::print_stderr
# 1.3a adds:  --exclude carrick-model     to the second line, because it is a test's harness.
