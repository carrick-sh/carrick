#!/bin/sh
# Runs tests of the ladder under Miri, each in a process of its own, because Miri can't start one and a fake
# machine lives as long as its process: miri-each.sh TEST-FILE NAME... with the flags in MIRIFLAGS.
# For the tests inside a crate, miri-each.sh lib:CRATE NAME...
# A name that isn't there would run nothing and pass. So we look for "running 1 test": the lines that come
# after it are often torn, because the different orders run side by side.
set -eu
file=$1
shift
[ $# -gt 0 ] || { echo "no tests named" >&2; exit 1; }
case $file in
lib:*) from="-p ${file#lib:} --lib" ;;
*) from="-p carrick-ladder --test $file" ;;
esac
for name; do
    # shellcheck disable=SC2086 # several words
    out=$(cargo +nightly-2026-12-22 miri test --locked $from -- \
        --exact --include-ignored --nocapture "$name" 2>&1) ||
        { echo "$out"; echo "$name failed" >&2; exit 1; }
    case $out in
        *"running 1 test"*) echo "$name: passed" ;;
        *) echo "$out"; echo "$name did not run" >&2; exit 1 ;;
    esac
done
