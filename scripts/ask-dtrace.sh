#!/bin/sh
# Asks the dtrace of a Mac what it says to the small scripts of carrick-d. Run it on that Mac, as somebody who may use sudo. It writes the records that
# `what_dtrace_says_too_is_the_same` compares with. Without a name it asks about all of them: scripts/ask-dtrace.sh [NAME...]
set -eu
cd "$(dirname "$0")/../crates/carrick-d/tests/dtrace-records/scripts"
if [ $# -eq 0 ]; then
    for script in *.d; do set -- "$@" "${script%.d}"; done
fi
for name; do
    ended=0
    # Each of them ends by itself. The alarm is for one that doesn't.
    perl -e 'alarm 20; exec @ARGV' sudo dtrace -q -s "$name.d" >"../said/$name.out" 2>"../said/$name.err" || ended=$?
    echo "exit $ended" >>"../said/$name.err"
done
{
    sw_vers -productVersion
    uname -m
} >../said/which-mac.txt
