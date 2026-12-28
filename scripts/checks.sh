#!/bin/sh
# Every test that needs no other tool, in parts. The job `checks` runs each on a machine of its own, and GitHub ends a job that takes
# too long. So each part is about as long as the others:
#   checks.sh parts     the names of all parts, as CI wants them
#   checks.sh PART      the tests of that part
# Three of them have the ladder's files of tests with these names, and `ladder` has whatever else the ladder has. `kernel` and `guests`
# have crates, and `others` has whatever crate is in no other part, and the examples in the documentation of all crates. `models` has
# the kernel's models with the locks as the kernel is to have them, by their names, and `kernel` leaves out exactly these.
# So whatever cargo knows is in one of them, also a new crate or a new file of tests, and a new part needs no change of the workflow. If
# cargo doesn't know a file of tests, `no_file_of_tests_is_lost` says so. The job `sync` has the crate that is left out here. If `limits`
# says that a part comes close to its limit, move something from it, or add one.
# It goes on after a failure, and is red at its end: a test may be red only because a record is missing, and a later one prints that
# record. A name in these lists that no file has is an error, or a part might ask for no file, and cargo would run them all.
set -eu
cd "$(dirname "$0")/.."
parts="memory native programs ladder kernel models guests others"
memory="fake_linux fake_memory"
native="linux native stumble"
programs="children embedder forms jobs ladder line slice3 streams"
kernel="carrick-kernel"
models="::ships::"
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
# Checks that both halves of the kernel's split have at least one test.
check_models() {
    listed=$(cargo test --locked -p "$kernel" --all-targets -- --list "$models") || { red=1; return; }
    echo "$listed" | grep -q ': test$' || {
        echo "checks.sh splits $kernel by \"$models\", and no test has that word" >&2
        exit 1
    }
    listed=$(cargo test --locked -p "$kernel" --all-targets -- --list --skip "$models") || { red=1; return; }
    echo "$listed" | grep -q ': test$' || {
        echo "checks.sh splits $kernel by \"$models\", and every test has that word" >&2
        exit 1
    }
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
    check_models
    tests -p "$kernel" --all-targets -- --skip "$models"
    ;;
models)
    check_models
    tests -p "$kernel" --all-targets -- "$models"
    ;;
guests)
    set --
    for crate in $guests; do set -- "$@" -p "$crate"; done
    tests "$@" --all-targets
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
