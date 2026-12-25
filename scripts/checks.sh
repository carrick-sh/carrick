#!/bin/sh
# Every test that needs no other tool, in four parts. The job `checks` runs each on a machine of its own:
#   checks.sh long      the ladder's two longest files of tests
#   checks.sh rest      whatever else the ladder has, and the examples in the documentation of all crates
#   checks.sh kernel    the crates of the kernel
#   checks.sh others    whatever crate is in no other part
# So a new crate and a new file of tests are always in one of them. The job `sync` has the crate that is left out here.
# It goes on after a failure: a test may be red only because a record is missing, and a later one prints that record.
set -eu
cd "$(dirname "$0")/.."
long="fake_memory native"
kernel="carrick-kernel carrick-guest-linux carrick-bare"
part=${1-}

tests() {
    cargo test --locked --no-fail-fast "$@"
}
case $part in
long | rest)
    set -- -p carrick-ladder
    if [ "$part" = rest ]; then set -- "$@" --lib --bins --examples --benches; fi
    for file in crates/carrick-ladder/tests/*.rs; do
        name=$(basename "$file" .rs)
        case " $long " in
        *" $name "*) its=long ;;
        *) its=rest ;;
        esac
        if [ "$its" = "$part" ]; then set -- "$@" --test "$name"; fi
    done
    tests "$@"
    ;;
kernel)
    for crate in $kernel; do set -- "$@" -p "$crate"; done
    shift
    tests "$@" --all-targets
    ;;
others)
    for crate in carrick-sync carrick-ladder $kernel; do set -- "$@" --exclude "$crate"; done
    shift
    tests --workspace "$@" --all-targets
    ;;
*)
    echo "checks.sh knows long, rest, kernel and others, and not \"$part\"" >&2
    exit 1
    ;;
esac
# Only with this variable does a stable compiler check that a `compile_fail` test fails with the error it names.
if [ "$part" = rest ]; then
    RUSTC_BOOTSTRAP=1 cargo test --locked --workspace --exclude carrick-sync --doc
fi
