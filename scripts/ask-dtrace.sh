#!/bin/sh
# Asks the dtrace of a Mac what it says to the small scripts of carrick-d. Run it on that Mac, as somebody whose sudo runs dtrace without a password. It
# writes the records that `what_dtrace_says_too_is_the_same` compares with: scripts/ask-dtrace.sh [NAME...]
#
# Without a name it asks about all of them, and only then may the Mac be another one than before. It puts no record in place before all of them
# are there, so it changes all that it was asked for, or nothing.
set -eu
cd "$(dirname "$0")/../crates/carrick-d/tests/dtrace-records"
stop() {
    echo "$1. No record was changed." >&2
    exit 1
}
new=$(mktemp -d)
(sw_vers -productVersion && uname -m) >"$new/which-mac.txt" || stop "This is no Mac"
# An older one doesn't always pass a signal on to its command, so nobody could end a dtrace that doesn't end by itself.
sudo -V | awk -F '[ .p]+' 'NR == 1 { new = $3 * 1000000 + $4 * 1000 + $5 >= 1009013 } END { exit !new }' ||
    stop "This sudo can't end a dtrace that goes on for ever: it has to be 1.9.13 or later"
if [ $# -eq 0 ]; then
    for script in scripts/*.d; do
        name=$(basename "$script" .d)
        # With system integrity protection it never comes to its exit(). Its record was shortened by hand, and says so.
        [ "$name" = 22_caller_sign ] || set -- "$@" "$name"
    done
else
    cmp -s "$new/which-mac.txt" said/which-mac.txt || stop "The other records are from another Mac or release: ask about all of them"
fi
for name; do
    [ -f "scripts/$name.d" ] || stop "There is no script $name"
    [ "$name" != 22_caller_sign ] || stop "22_caller_sign never ends by itself, and its record was shortened by hand"
done
sudo -n dtrace -q -n 'BEGIN { exit(0); }' >"$new/first" 2>&1 || stop "sudo doesn't run dtrace here: $(cat "$new/first")"

# Whoever takes longer than 20 seconds is told to end. sudo passes that on to dtrace and ends after it, so once this is back, no dtrace is left.
within='my $child = fork // die "no fork";
if (!$child) { exec @ARGV or exit 127 }
my $late = 0;
$SIG{ALRM} = sub { $late = 1; kill TERM => $child };
alarm 20;
1 while waitpid($child, 0) != $child;
exit($late ? 124 : $? & 127 ? 125 : $? >> 8)'
for name; do
    ended=0
    (cd scripts && perl -e "$within" sudo -n dtrace -q -s "$name.d") >"$new/$name.out" 2>"$new/$name.err" || ended=$?
    [ "$ended" -lt 124 ] || stop "$name didn't end by itself ($ended)"
    if grep -q '^sudo:' "$new/$name.err"; then stop "sudo didn't run dtrace for $name"; fi
    echo "exit $ended" >>"$new/$name.err"
done
# First all of them beside the old ones, because a disk may be full. To put them in place needs no more room.
trap 'rm -f said/*.new' EXIT
set -- which-mac.txt $(for name; do echo "$name.out" "$name.err"; done)
for file; do cp "$new/$file" "said/$file.new" || stop "There is no room for $file"; done
for file; do
    mv -f "said/$file.new" "said/$file" || {
        echo "$file can't be replaced, and some others were: see git status" >&2
        exit 1
    }
done
