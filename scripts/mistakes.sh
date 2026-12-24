#!/bin/sh
# Plants every mistake that our crates list, one in each run, and wants their tests to fail. CI runs this file
# too. It builds all test programs once and starts them itself. Tests without a machine run side by side, and those
# with one run alone. Only the mistakes that do nothing but wait for a limit share the CPUs with each other, and before
# that their tests do so with nothing planted (docs/design/SLICES.md, 1.0e).
# To try one by hand, set these two variables and CARRICK_PLANTED=crate_name::Name for `cargo test`.
# `mistakes.sh miri` tries those that show only under Miri, one after the other, and no others.
# `mistakes.sh aarch64-linux` tries those of the soft arm64 CPU, which runs only there, and no others.
# `mistakes.sh list` tries none, and prints a line for each test that has to notice one.
# `mistakes.sh LANE` tries what a change in that lane can lose, as `core`, `soft` or `files`. That is never a whole run.
set -eu
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target/planted"
planted="--cfg carrick_planted"
# `RUSTFLAGS` replaces what `.cargo/config.toml` says for the arm64 kernel, so that is here too.
arm="$planted -C target-feature=+lse"
# Both, so that a hook with a wrong name doesn't build on any machine. Miri runs no kernel, the
# soft CPU's own tests have no use for ours, and a list needs none.
case "${1-}" in
aarch64-linux | miri | list) ;;
*)
    RUSTFLAGS="$planted" cargo build --locked --profile checked --target x86_64-unknown-none -p carrick-bare
    RUSTFLAGS="$arm" cargo build --locked --profile checked --target aarch64-unknown-none-softfloat -p carrick-bare
    ;;
esac
# The tests build the kernel of the machine that they run on.
case "$(uname -m)" in
arm64 | aarch64) planted="$arm" ;;
esac
export RUSTFLAGS="$planted"
# Only to prove #4869, and never to land.
if [ $# = 0 ]; then
    five() {
        for i in 1 2 3 4 5; do
            code=0
            env ${1:+CARRICK_PLANTED="$1"} cargo test --locked -p "$2" --test "$3" "$4" -- --exact || code=$?
            echo "PROOF ${1:-nothing} $4 $i: exit $code"
        done
    }
    for plant in "" carrick_cpu_x86::BootLoadsNoTable; do
        five "$plant" carrick-bare kvm x86_every_cpu_starts_with_a_table
    done
    for plant in "" carrick_mem::PlacesGoBeforeTheFlush; do
        five "$plant" carrick-ladder fake_memory a_place_is_taken_until_the_flush_is_over
    done
    exit 1
fi
exec cargo run --locked -p carrick-ladder --bin mistakes -- "$@"
