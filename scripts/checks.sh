#!/bin/sh
# Every test that needs no other tool, in parts. The job `checks` runs each on a machine of its own, and GitHub ends a job that takes
# too long. So each part is about as long as the others:
#   checks.sh parts     the names of all parts, as CI wants them
#   checks.sh PART      the tests of that part
# Three of them have the ladder's files of tests with these names, and `ladder` has whatever else the ladder has. `kernel` and `guests`
# have crates, and `others` has whatever crate is in no other part, and the examples in the documentation of all crates.
# So a new crate and a new file of tests are always in one of them, and a new part needs no change of the workflow. The job `sync` has
# the crate that is left out here. If `limits` says that a part comes close to its limit, move something from it, or add one.
# It goes on after a failure: a test may be red only because a record is missing, and a later one prints that record.
set -eu
cd "$(dirname "$0")/.."
parts="memory native programs ladder kernel guests others"
memory="fake_linux fake_memory"
native="linux native stumble"
programs="children embedder forms jobs ladder line slice3 streams"
kernel="carrick-kernel"
guests="carrick-bare carrick-guest-linux carrick-kvm"
part=${1-}

tests() {
    cargo test --locked --no-fail-fast "$@"
}
# In which part a file of the ladder's tests is.
part_of() {
    case " $memory " in *" $1 "*) echo memory; return ;; esac
    case " $native " in *" $1 "*) echo native; return ;; esac
    case " $programs " in *" $1 "*) echo programs; return ;; esac
    echo ladder
}
case $part in
parts)
    # ["one", "two"]
    printf '"%s"\n' $parts | paste -sd, - | sed 's/.*/[&]/'
    ;;
memory | native | programs | ladder)
    set -- -p carrick-ladder
    if [ "$part" = ladder ]; then set -- "$@" --lib --bins --examples --benches; fi
    for file in crates/carrick-ladder/tests/*.rs; do
        name=$(basename "$file" .rs)
        if [ "$(part_of "$name")" = "$part" ]; then set -- "$@" --test "$name"; fi
    done
    tests "$@"
    ;;
kernel | guests)
    if [ "$part" = kernel ]; then crates=$kernel; else crates=$guests; fi
    set --
    for crate in $crates; do set -- "$@" -p "$crate"; done
    tests "$@" --all-targets
    ;;
others)
    set --
    for crate in carrick-sync carrick-ladder $kernel $guests; do set -- "$@" --exclude "$crate"; done
    tests --workspace "$@" --all-targets
    # Only with this variable does a stable compiler check that a `compile_fail` test fails with the error it names.
    RUSTC_BOOTSTRAP=1 cargo test --locked --workspace --exclude carrick-sync --doc
    ;;
*)
    echo "checks.sh knows parts, $(echo "$parts" | sed 's/ /, /g'), and not \"$part\"" >&2
    exit 1
    ;;
esac
