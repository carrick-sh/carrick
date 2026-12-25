#!/bin/sh
# Runs a program for cargo on Linux. If a test program is asked for a test by its whole name and this build ignores that one,
# nothing runs, and libtest still says "ok". Many of our tests only run in a build with planted mistakes, and somebody took that
# "ok" for a pass four times. So here it's an error (#4994).

# Cargo asks this one before Miri's own, because it's named for the target. What Miri builds isn't a program, and only its own
# runner knows what to do with that.
case ${RUSTC_WRAPPER-} in
*/cargo-miri) exec "$RUSTC_WRAPPER" runner "$@" ;;
esac
case " $* " in
*" --ignored "* | *" --include-ignored "* | *" --list "*) exec "$@" ;;
*" --exact "*) ;;
*) exec "$@" ;;
esac
"$@"
end=$?
[ "$end" -eq 0 ] || exit "$end"
ignored=$("$1" --list --ignored --format terse) || exit
before=
for word in "$@"; do
    if [ "$before" != --skip ] && printf '%s\n' "$ignored" | grep -qxF -e "$word: test"; then
        echo "error: $word didn't run, because this build ignores it. The line above says why" >&2
        end=1
    fi
    before=$word
done
exit "$end"
