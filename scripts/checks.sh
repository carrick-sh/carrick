#!/bin/sh
# Every test that needs no other tool, in parts. The job `checks` runs each on a machine of its own, and GitHub ends a job that takes
# too long. So each part is about as long as the others:
#   checks.sh parts     the names of all parts, as CI wants them
#   checks.sh PART      the tests of that part
# Three of them have the ladder's files of tests with these names, and `ladder` has whatever else the ladder has. `kernel` and `guests`
# have crates, and `others` has whatever crate is in no other part, and the examples in the documentation of all crates. `pages` has
# the kernel's memory, pieces and pockets models, `turns` has the sleeps and scheduler-turn models, and `models` has the models with
# the locks as the kernel has them, by their names. `waits` has the other models of ends and of waits by a key, which are the longest.
# `kernel` leaves out all eight of these words. `guest-models` has those tests of `guests` that have the word of `models`. How long the models take differs a lot
# from one of GitHub's machines to the next: `turns` and `kernel` as one part took 11 minutes, and on another machine over 15 with the
# same code.
# So whatever cargo knows is in one of them, also a new crate or a new file of tests, and a new part needs no change of the workflow. If
# cargo doesn't know a file of tests, `no_file_of_tests_is_lost` says so. The job `sync` has the crate that is left out here. If `limits`
# says that a part comes close to its limit, move something from it, or add one.
# It goes on after a failure, and is red at its end: a test may be red only because a record is missing, and a later one prints that
# record. A name in these lists that no file has is an error, or a part might ask for no file, and cargo would run them all.
set -eu
cd "$(dirname "$0")/.."
parts="memory native programs ladder kernel waits pages turns models guests guest-models others"
memory="fake_linux fake_memory habits beside slice3"
native="linux native stumble frames stacks space only_builds"
programs="children embedder forms jobs ladder line streams"
kernel="carrick-kernel"
pages1="model::memory::"
pages2="model::pieces::"
pages3="model::pockets::"
sleeps="model::sleeps::"
turns="::turns::"
models="::ships::"
waits1="model::exits::"
waits2="model::by_key::"
guests="carrick-bare carrick-guest-linux carrick-kvm"
part=${1-}

red=0
tests() {
    cargo test --locked --no-fail-fast "$@" || red=1
}
# The ladder's files of tests, as cargo finds them: `NAME.rs` and `NAME/main.rs`.
files() {
    for file in crates/carrick-ladder/tests/*.rs crates/carrick-ladder/tests/*/main.rs; do
        [ -e "$file" ] || continue
        file=${file%/main.rs}
        basename "$file" .rs
    done
}
# In which part a file of the ladder's tests is.
part_of() {
    case " $memory " in *" $1 "*) echo memory; return ;; esac
    case " $native " in *" $1 "*) echo native; return ;; esac
    case " $programs " in *" $1 "*) echo programs; return ;; esac
    echo ladder
}
# Checks that each part of the kernel's tests has at least one: each of the eight split words in order, and the rest.
has_tests() {
    what=$1
    shift
    listed=$(cargo test --locked -p "$kernel" --all-targets -- --list "$@") || { red=1; return; }
    echo "$listed" | grep -q ': test$' || {
        echo "checks.sh splits $kernel by \"$pages1\", \"$pages2\", \"$pages3\", \"$sleeps\", \"$turns\", \"$models\", \"$waits1\", \"$waits2\", and $what" >&2
        exit 1
    }
}
check_kernel() {
    has_tests "no test has the first word" "$pages1"
    has_tests "no other test has the second word" --skip "$pages1" "$pages2"
    has_tests "no other test has the third word" --skip "$pages1" --skip "$pages2" "$pages3"
    has_tests "no other test has the fourth word" --skip "$pages1" --skip "$pages2" --skip "$pages3" "$sleeps"
    has_tests "no other test has the fifth word" --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" "$turns"
    has_tests "no other test has the sixth word" --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" --skip "$turns" "$models"
    has_tests "no other test has the seventh word" --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" --skip "$turns" --skip "$models" "$waits1"
    has_tests "no other test has the eighth word" --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" --skip "$turns" --skip "$models" --skip "$waits1" "$waits2"
    has_tests "every test has one of them" --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" --skip "$turns" --skip "$models" --skip "$waits1" --skip "$waits2"
}
case $part in
parts)
    # ["one", "two"]
    printf '"%s"\n' $parts | paste -sd, - | sed 's/.*/[&]/'
    ;;
memory | native | programs | ladder)
    all=$(files)
    for name in $memory $native $programs; do
        echo "$all" | grep -qx "$name" || { echo "checks.sh has \"$name\", and the ladder has no such file of tests" >&2; exit 1; }
    done
    set -- -p carrick-ladder
    if [ "$part" = ladder ]; then set -- "$@" --lib --bins --examples --benches; fi
    for name in $all; do
        if [ "$(part_of "$name")" = "$part" ]; then set -- "$@" --test "$name"; fi
    done
    tests "$@"
    ;;
kernel)
    check_kernel
    tests -p "$kernel" --all-targets -- --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" --skip "$turns" --skip "$models" --skip "$waits1" --skip "$waits2"
    ;;
waits)
    check_kernel
    tests -p "$kernel" --all-targets -- --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" --skip "$turns" --skip "$models" "$waits1"
    tests -p "$kernel" --all-targets -- --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" --skip "$turns" --skip "$models" --skip "$waits1" "$waits2"
    ;;
pages)
    check_kernel
    tests -p "$kernel" --all-targets -- "$pages1"
    tests -p "$kernel" --all-targets -- --skip "$pages1" "$pages2"
    tests -p "$kernel" --all-targets -- --skip "$pages1" --skip "$pages2" "$pages3"
    ;;
turns)
    check_kernel
    tests -p "$kernel" --all-targets -- --skip "$pages1" --skip "$pages2" --skip "$pages3" "$sleeps"
    tests -p "$kernel" --all-targets -- --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" "$turns"
    ;;
models)
    check_kernel
    tests -p "$kernel" --all-targets -- --skip "$pages1" --skip "$pages2" --skip "$pages3" --skip "$sleeps" --skip "$turns" "$models"
    ;;
guests | guest-models)
    set --
    for crate in $guests; do set -- "$@" -p "$crate"; done
    # No test of these may be lost if somebody gives the models another name.
    listed=$(cargo test --locked "$@" --all-targets -- --list "$models") || { red=1; listed=": test"; }
    echo "$listed" | grep -q ': test$' || { echo "checks.sh splits $guests by \"$models\", and no test has that word" >&2; exit 1; }
    if [ "$part" = guests ]; then set -- "$@" --all-targets -- --skip "$models"; else set -- "$@" --all-targets -- "$models"; fi
    tests "$@"
    ;;
others)
    set --
    for crate in carrick-sync carrick-ladder $kernel $guests; do set -- "$@" --exclude "$crate"; done
    tests --workspace "$@" --all-targets
    # Only with this variable does a stable compiler check that a `compile_fail` test fails with the error it names.
    export RUSTC_BOOTSTRAP=1
    tests --workspace --exclude carrick-sync --doc
    ;;
*)
    echo "checks.sh knows parts, $(echo "$parts" | sed 's/ /, /g'), and not \"$part\"" >&2
    exit 1
    ;;
esac
exit $red
