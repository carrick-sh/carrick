#!/bin/sh
# Every test that needs no other tool, in parts. The job `checks` runs each on a machine of its own, and GitHub ends a job that takes
# too long. So each part is about as long as the others:
#   checks.sh parts     the names of all parts, as CI wants them
#   checks.sh PART      the tests of that part
# Six of them have the ladder's files of tests with these names, and `ladder` has whatever else the ladder has. `kernel` and `guests`
# have crates, and `others` has whatever crate is in no other part, and the examples in the documentation of all crates.
# `split` has words that take some of the kernel's tests out of `kernel`, each with the part that gets them. A test goes with the first word
# that is in its name. `guest-models` has those tests of `guests` that have the word of `models`.
# `net` has the crates whose own models take the longest. `others` had them too, until it reached its 15 minutes with every test green (#5883).
# How long the models take differs a lot from one of GitHub's machines to the next: `models` reached its 15-minute limit on slower
# machines (#5872), so `operations` (`model::operations::`) has a part of its own beside `pages` and `turns`.
# And then it has three, because their models try more orders now: `long-operations` has those of the mode that ships, and `ends-of-operations` takes
# those of them whose names begin with `the_`. In `turns` there was no more room for `model::sleeps::`.
# So whatever cargo knows is in one of them, also a new crate or a new file of tests, and a new part needs no change of the workflow. If
# cargo doesn't know a file of tests, `no_file_of_tests_is_lost` says so. The job `sync` has the crate that is left out here. If `limits`
# says that a part comes close to its limit, move something from it, or add one.
# It goes on after a failure, and is red at its end: a test may be red only because a record is missing, and a later one prints that
# record. A name in these lists that no file has is an error, or a part might ask for no file, and cargo would run them all.
set -eu
cd "$(dirname "$0")/.."
parts="memory slice3 native builds programs kernels ladder kernel waits pages pieces turns operations long-operations ends-of-operations models long-models guests guest-models net others"
memory="fake_linux fake_memory space"
slice3="slice3 frames stumble"
native="native beside"
builds="only_builds habits"
programs="children embedder forms jobs ladder line streams"
kernels="any_calls d_scripts elsewhere kernel reasons stacks tiers whole_stacks"
kernel="carrick-kernel"
models="::ships::"
split="pages=model::memory:: pieces=model::pieces:: pieces=model::pockets:: long-models=model::sleeps:: turns=::turns::
    ends-of-operations=model::operations::ships::the_ long-operations=model::operations::ships:: operations=model::operations::
    long-models=model::exits::ships:: long-models=model::by_key::ships:: models=$models
    waits=model::exits:: waits=model::by_key::"
guests="carrick-bare carrick-guest-linux carrick-kvm"
net="carrick-mem carrick-net"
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
    case " $slice3 " in *" $1 "*) echo slice3; return ;; esac
    case " $native " in *" $1 "*) echo native; return ;; esac
    case " $builds " in *" $1 "*) echo builds; return ;; esac
    case " $programs " in *" $1 "*) echo programs; return ;; esac
    case " $kernels " in *" $1 "*) echo kernels; return ;; esac
    echo ladder
}
# Checks that the kernel has such a test. The first argument says which, and the others are for cargo.
has_tests() {
    what=$1
    shift
    listed=$(cargo test --locked -p "$kernel" --all-targets -- --list "$@") || { red=1; return; }
    echo "$listed" | grep -q ': test$' || {
        echo "checks.sh splits $kernel by the words in \`split\`, and no test has $what" >&2
        exit 1
    }
}
# The tests of the kernel that are in this part: for each of its words those that have none of the words before it. A word that has no test
# by then is an error, whichever part it's in.
of_the_kernel() {
    set --
    for one in $split; do
        has_tests "only the word \"${one#*=}\" of them so far" "$@" "${one#*=}"
        set -- "$@" --skip "${one#*=}"
    done
    has_tests "none of them" "$@"
    if [ "$part" = kernel ]; then tests -p "$kernel" --all-targets -- "$@"; return; fi
    set --
    for one in $split; do
        if [ "${one%%=*}" = "$part" ]; then tests -p "$kernel" --all-targets -- "$@" "${one#*=}"; fi
        set -- "$@" --skip "${one#*=}"
    done
}
case $part in
parts)
    # ["one", "two"]
    printf '"%s"\n' $parts | paste -sd, - | sed 's/.*/[&]/'
    ;;
memory | slice3 | native | builds | programs | kernels | ladder)
    all=$(files)
    for name in $memory $slice3 $native $builds $programs $kernels; do
        echo "$all" | grep -qx "$name" || { echo "checks.sh has \"$name\", and the ladder has no such file of tests" >&2; exit 1; }
    done
    set -- -p carrick-ladder
    if [ "$part" = ladder ]; then set -- "$@" --lib --bins --examples --benches; fi
    for name in $all; do
        if [ "$(part_of "$name")" = "$part" ]; then set -- "$@" --test "$name"; fi
    done
    tests "$@"
    ;;
kernel | waits | pages | pieces | turns | operations | long-operations | ends-of-operations | models | long-models)
    of_the_kernel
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
net)
    set --
    for crate in $net; do set -- "$@" -p "$crate"; done
    tests "$@" --all-targets
    ;;
others)
    set --
    for crate in carrick-sync carrick-ladder $kernel $guests $net; do set -- "$@" --exclude "$crate"; done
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
