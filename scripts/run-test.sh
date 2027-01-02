#!/bin/sh
# Runs a program for cargo on Linux. If a test program is asked for a test by its whole name and nothing runs, libtest still says
# "ok". Many of our tests only run in a build with planted mistakes, and somebody took that "ok" for a pass four times. So here it's
# an error if this build ignores the test, or if there's no such test (#4994).

# Cargo asks this one before Miri's own, because it's named for the target. What Miri builds isn't a program, and only its own
# runner knows what to do with that.
case ${RUSTC_WRAPPER-} in
*/cargo-miri) exec "$RUSTC_WRAPPER" runner "$@" ;;
esac
# Cargo builds test programs there, and whatever it runs with `cargo run` somewhere else.
case $1 in
*/deps/*) ;;
*) exec "$@" ;;
esac
case " $* " in
*" --list "*) exec "$@" ;;
esac
# On CI (or when asked), have libtest print each test's time (`<0.123s>`) so `scripts/test-times.sh` can report them.
# Setting RUSTC_BOOTSTRAP=libtest only enables libtest's `-Z` option without affecting any child `rustc` calls.
report_time=
if [ "${CARRICK_REPORT_TIME-}" != 0 ] && { [ -n "${CARRICK_REPORT_TIME-}" ] || [ "${GITHUB_ACTIONS-}" = true ]; }; then
    case " $* " in
    *" --report-time "* | *" -Z "* | *" --format "* | *" --format="*) ;;
    *)
        program=$1
        shift
        set -- "$program" -Z unstable-options --report-time "$@"
        report_time=yes
        ;;
    esac
fi
exact=
case " $* " in
*" --exact "*) exact=yes ;;
esac

# Whether cargo was asked for this test program and no other. With several, each of them gets all names, and has only its own.
is_the_only_one() {
    if [ -r "/proc/$PPID/cmdline" ]; then
        asked=$(tr '\0' '\n' <"/proc/$PPID/cmdline")
    else
        asked=$(ps -o args= -p "$PPID" | tr ' ' '\n')
    fi
    case ${asked%%
*} in
    cargo | */cargo) ;;
    *) return 1 ;;
    esac
    programs=0
    packages=0
    files=
    before=
    # Cargo takes `--test 'a*'`, and that isn't about our files.
    set -f
    for word in $asked; do
        case $word in
        --) break ;;
        *[*?[]*) programs=2 ;;
        --test=* | --bin=* | --package=*)
            before=${word%%=*}
            word=${word#*=}
            ;;
        -p?*)
            before=-p
            word=${word#-p}
            ;;
        esac
        case $before in
        --test)
            programs=$((programs + 1))
            files="tests/$word.rs tests/$word/main.rs"
            ;;
        --bin)
            programs=$((programs + 1))
            files="src/bin/$word.rs src/bin/$word/main.rs"
            ;;
        -p | --package) packages=$((packages + 1)) ;;
        esac
        case $word in
        --lib) programs=$((programs + 1)) ;;
        --tests | --bins | --example* | --bench* | --all-targets) programs=2 ;;
        esac
        before=$word
    done
    set +f
    [ "$programs" -eq 1 ] || return 1
    [ "$packages" -ne 1 ] || return 0
    # Several crates may have one of this name.
    have=0
    for crate in "$(dirname "$0")"/../crates/*; do
        for file in $files; do
            if [ -e "$crate/$file" ]; then have=$((have + 1)); fi
        done
    done
    [ "$packages" -eq 0 ] && [ "$have" -eq 1 ]
}

alone=
if is_the_only_one; then alone=yes; fi
if [ -z "$exact" ] && [ -z "$alone" ]; then
    if [ -n "$report_time" ]; then exec env RUSTC_BOOTSTRAP=libtest "$@"; fi
    exec "$@"
fi

if [ -n "$report_time" ]; then
    RUSTC_BOOTSTRAP=libtest "$@"
else
    "$@"
fi
end=$?
[ "$end" -eq 0 ] || exit "$end"
case " $* " in
*" --ignored "* | *" --include-ignored "*) ignored= ;;
*) ignored=$("$1" --list --ignored --format terse) || exit ;;
esac
all=
if [ -n "$alone" ]; then all=$("$1" --list --format terse) || exit; fi
program=$1
shift
before=
for word in "$@"; do
    case $before in
    --skip | --test-threads | --logfile | --color | --format | --shuffle-seed | -Z)
        before=
        continue
        ;;
    esac
    before=$word
    case $word in
    -*) ;;
    *)
        if [ -n "$exact" ]; then
            if printf '%s\n' "$ignored" | grep -qxF -e "$word: test"; then
                echo "error: $word didn't run, because this build ignores it. The line above says why" >&2
                end=1
            elif [ -n "$all" ] && ! printf '%s\n' "$all" | grep -qxF -e "$word: test"; then
                echo "error: $(basename "$program") has no test with the whole name $word, so that didn't run" >&2
                end=1
            fi
        elif [ -n "$all" ] && ! printf '%s\n' "$all" | grep -qF -e "$word"; then
            echo "error: $(basename "$program") has no test matching $word, so nothing ran" >&2
            end=1
        fi
        ;;
    esac
done
exit "$end"
