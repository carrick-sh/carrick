#!/bin/sh
# Asks the dtrace of a Mac what it says to the small scripts of carrick-d. Run it on that Mac, as somebody whose sudo runs dtrace without a password. It
# writes the records that `what_dtrace_says_too_is_the_same` compares with: scripts/ask-dtrace.sh [NAME...]
#
# Without a name it asks about all of them, and only then may the Mac be another one than before. It puts nothing into the tree before the last script has
# ended well, so it changes all that it was asked for, or nothing.
set -eu
cd "$(dirname "$0")/../crates/carrick-d/tests/dtrace-records"
stop() {
    echo "$1. No record was changed." >&2
    exit 1
}
new=$(mktemp -d)
{
    sw_vers -productVersion
    uname -m
} >"$new/which-mac.txt" || stop "This is no Mac"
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
for name; do cp "$new/$name.out" "$new/$name.err" said/; done
cp "$new/which-mac.txt" said/
