#!/bin/sh
# Runs tests of the ladder under Miri, each in a process of its own, because Miri can't start one and a fake
# machine lives as long as its process: miri-each.sh TEST-FILE NAME... with the flags in MIRIFLAGS.
# A name that isn't there would run nothing and pass, so each has to say that it did pass.
set -eu
file=$1
shift
[ $# -gt 0 ] || { echo "no tests named" >&2; exit 1; }
for name; do
    out=$(cargo +nightly-2026-12-22 miri test --locked -p carrick-ladder --test "$file" -- --exact "$name" 2>&1) ||
        { echo "$out"; echo "$name failed" >&2; exit 1; }
    case $out in
        *"test result: ok. 1 passed; 0 failed"*) echo "$name: passed" ;;
        *) echo "$out"; echo "$name did not run" >&2; exit 1 ;;
    esac
done
