#!/bin/sh
# Runs tests under Miri, which sees undefined behaviour that no ordinary run shows. `miri.list` says which, and how:
#   miri.sh PART        the tests of that part
#   miri.sh TEST        one test of the list, by its name
#   miri.sh parts       the names of all parts, as CI wants them
#   miri.sh install     the compiler that has Miri
# Each test has a process of its own, because Miri can't start one and a fake machine lives as long as its process.
set -eu
cd "$(dirname "$0")/.."
nightly=nightly-2026-12-22
list=scripts/miri.list
[ $# -eq 1 ] || { echo "miri.sh PART, TEST, parts or install" >&2; exit 1; }
asked=$1

case $asked in
parts)
    # ["one", "two"]
    sed -n 's/^\[\(.*\)\].*/"\1"/p' $list | sort -u | paste -sd, - | sed 's/.*/[&]/'
    exit
    ;;
install) exec rustup toolchain install $nightly --profile minimal -c miri -c rust-src ;;
esac

# How long the storm of carrick-sync lasts. Only its tests are told.
export STORM_SECS=2
# Runs a test with the flags of its part: PACKAGE PROGRAM TEST
run() {
    # A name that isn't there would run nothing and pass. So we look for "running 1 test": the lines that come after it are
    # often torn, because the different orders run side by side.
    case $3 in
    '*') set -- "$1" "$2" ;;
    *) set -- "$1" "$2" --exact --include-ignored --nocapture "$3" ;;
    esac
    package=$1
    case $2 in
    lib) program=--lib ;;
    *) program=--test=$2 ;;
    esac
    shift 2
    out=$(MIRIFLAGS=$flags cargo +$nightly miri test --locked -p "$package" "$program" -- "$@" </dev/null 2>&1) ||
        { echo "$out"; echo "$line: failed" >&2; exit 1; }
    case "$#$out" in
    0*"running 0 tests"*) ;;
    0*"running "* | [1-9]*"running 1 test"*) echo "$line: passed"; return ;;
    esac
    echo "$out"
    echo "$line: did not run" >&2
    exit 1
}

ran=no
# The last line may lack its end. Then `read` has the line, and says that there is no more.
while read -r line || [ -n "$line" ]; do
    case $line in
    '' | '#'*) continue ;;
    '['*)
        part=${line%%]*}
        part=${part#[}
        flags=${line#*]}
        # Only that one has no tests here. Our lists of mistakes name them.
        if [ "$asked $part" = "mistakes mistakes" ]; then exec scripts/mistakes.sh miri; fi
        ;;
    *)
        if [ "$asked" = "$part" ] || [ "$asked" = "${line##* }" ]; then
            # shellcheck disable=SC2086 # three words
            set -f && run $line
            ran=yes
        fi
        ;;
    esac
done <$list
[ $ran = yes ] || { echo "$list has neither a part nor a test with the name $asked" >&2; exit 1; }
