#!/bin/sh
# Runs tests under Miri, which sees undefined behaviour that no ordinary run shows. `miri.list` says which, and how:
#   miri.sh PART        the tests of that part
#   miri.sh TEST        one test of the list, by its name
#   miri.sh parts       the names of all parts, as CI wants them
#   miri.sh times 1/20  how long each test takes that is in no part, though its program is in the list: the first of 20 shares.
#                       It only measures (#4994). One without an end after ten minutes is `late`, and one that does what Miri doesn't
#                       offer is `unsupported`. Only a red one is an error.
#   miri.sh install     the compiler that has Miri
# Each test has a process of its own, because Miri can't start one and a fake machine lives as long as its process.
set -eu
cd "$(dirname "$0")/.."
nightly=nightly-2026-12-22
list=scripts/miri.list
[ $# -eq 1 ] || [ "$#${1-}" = 2times ] || { echo "miri.sh PART, TEST, parts, times N/M or install" >&2; exit 1; }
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
# What Cargo calls a program of the list.
option() {
    case $1 in
    lib) echo --lib ;;
    *) echo "--test=$1" ;;
    esac
}
# Runs a test with the flags of its part: PACKAGE PROGRAM TEST
run() {
    # A name that isn't there would run nothing and pass. So we look for "running 1 test": the lines that come after it are
    # often torn, because the different orders run side by side.
    case $3 in
    '*') set -- "$1" "$2" ;;
    *) set -- "$1" "$2" --exact --include-ignored --nocapture "$3" ;;
    esac
    package=$1
    program=$(option "$2")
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

# Prints a line for each test that nobody has put into a part: `time SECONDS RESULT PACKAGE PROGRAM TEST`.
measure() {
    share=${1%/*} of=${1#*/} red=0
    case $1 in
    */*) ;;
    *) of=0 ;;
    esac
    [ "$share" -ge 1 ] 2>/dev/null && [ "$share" -le "$of" ] 2>/dev/null ||
        { echo "miri.sh times: which share is \"$1\"? 1/20 is the first of 20" >&2; exit 1; }
    all=$(mktemp) its=$(mktemp)
    trap 'rm "$all" "$its"' EXIT
    # Each program whose tests have a name in the list, with the flags of its last part. The compiler says which tests it has. It's
    # asked without those flags: with several orders it would say each name once for each of them, and in another order each time.
    awk '/^\[/ { flags = $0; sub(/^[^]]*\]/, "", flags) }
        /^[^#[]/ && NF == 3 && $3 != "*" { its[$1 " " $2] = flags }
        END { for (program in its) print program, its[program] }' $list | sort |
        while read -r package program flags; do
            tests=$(MIRIFLAGS='' cargo +$nightly miri test --locked -p "$package" "$(option "$program")" -- --list </dev/null)
            echo "$tests" | sed -n 's/: test$//p' | while read -r test; do
                grep -qxF "$package $program $test" $list || echo "$package $program $test $flags"
            done
        done >"$all"
    awk -v share="$share" -v of="$of" 'NR % of == share % of' "$all" >"$its"
    # If the time is up before the last one, somebody can see that some are missing.
    echo "$(wc -l <"$its") tests in share $1, of $(wc -l <"$all") in no part"
    [ -s "$its" ] || { echo "so there's nothing to measure" >&2; exit 1; }
    while read -r package program test flags; do
        begin=$(date +%s)
        end=0
        out=$(MIRIFLAGS=$flags timeout 600 cargo +$nightly miri test --locked -p "$package" "$(option "$program")" -- \
            --exact --nocapture "$test" </dev/null 2>&1) || end=$?
        # With several orders it may have ended in several ways, and what is wrong with the test counts first.
        case "$end$out" in
        0*"1 ignored"*) result=ignored ;;
        0*"running 1 test"*) result=passed ;;
        124*) result=late ;;
        *"error: Undefined Behavior: "*) result=red ;;
        *"Miri can't start a process"*) result=process ;;
        *"test result: FAILED"*) result=red ;;
        *"error: unsupported operation: "*) result=unsupported ;;
        *) result=red ;;
        esac
        case $result in
        red) red=1 && echo "$out" ;;
        unsupported) echo "$out" | sed -n 's/.*error: unsupported operation: /Miri lacks: /p' | sort -u ;;
        esac
        echo "time $(($(date +%s) - begin)) $result $package $program $test"
    done <"$its"
    exit $red
}
if [ "$asked" = times ]; then measure "$2"; fi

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
