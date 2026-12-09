#!/usr/bin/env bash
# Diagnostics for #3631 L2b-2 (#3839): `carrick debug soft-run /hello`
# dies on `delegated anonymous root refused a program break observation:
# Refused(Stale)` (run 48265247928), and the sleep, first-touch and pipe
# fixtures end at the test's 120 s bound with no output.
#
# This runner applies a temporary diagnostic patch
# (3631-l2b2-stale-diag.patch: it names which Stale check refused, with the
# MM key and incarnations it compared, the refusing thread and a backtrace,
# in the fatal's text), rebuilds the CLI, runs hello and records its stderr,
# then runs the sleep and pipe fixtures through the hang recorder (thread
# backtraces after a bound). It restores the tree before it exits. Nothing it
# prints is a verdict: it reads real values.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host), after
# `just test-soft-a64-runtime` built target/debug/carrick and the EL1 image.
set -uo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
patch=scripts/mutants/3631-l2b2-stale-diag.patch
restore() { git apply -R "$patch" 2> /dev/null || true; }
trap restore EXIT
git apply "$patch" || { echo "diag patch does not apply" >&2; exit 2; }
cargo build -p carrick-cli --no-default-features --features syscall-shim,platform-linux \
    > "$logs/diag-build.log" 2>&1 || { tail -60 "$logs/diag-build.log"; exit 2; }
carrick=${CARGO_TARGET_DIR:-target}/debug/carrick
elf=${CARRICK_A64_ELF:-$(find "${CARGO_TARGET_DIR:-target}/debug/build" -path '*el1-image/carrick-el1' -type f | head -1)}
[ -n "$elf" ] && [ -f "$elf" ] || { echo "no production EL1 ELF" >&2; exit 2; }
command -v gdb > /dev/null || sudo -n apt-get install -y -qq gdb > "$logs/gdb-install.log" 2>&1 || true

run_one() {
    local name=$1 source=$2 bound=$3 rootfs pid
    rootfs=$(mktemp -d)
    cc -nostdlib -static -no-pie -o "$rootfs/$name" "crates/carrick-cli/tests/fixtures/$source" || return 2
    local started=$SECONDS
    CARRICK_RUN_ID="stale-diag-$name-$$" RUST_BACKTRACE=1 \
        "$carrick" debug soft-run --rootfs "$rootfs" --el1-elf "$elf" \
        --summary-out "$logs/$name-summary.json" -- "/$name" \
        > "$logs/$name.stdout" 2> "$logs/$name.stderr" &
    pid=$!
    for _ in $(seq "$bound"); do
        kill -0 "$pid" 2> /dev/null || break
        sleep 1
    done
    if kill -0 "$pid" 2> /dev/null; then
        echo "HUNG $name after ${bound}s"
        if command -v gdb > /dev/null; then
            sudo -n gdb -p "$pid" -batch -nx -ex 'set pagination off' \
                -ex 'thread apply all bt 40' > "$logs/$name-bt-all.txt" 2>&1 || true
            grep -E '^(Thread|#)' "$logs/$name-bt-all.txt" | cut -c1-240
        fi
        kill -KILL "$pid" 2> /dev/null
        wait "$pid" 2> /dev/null
    else
        wait "$pid"
        echo "EXITED $name: status $? after $((SECONDS - started))s"
    fi
    echo "-- $name stdout:"; cat "$logs/$name.stdout"
    echo "-- $name stderr:"; head -c 20000 "$logs/$name.stderr"
    echo "-- $name summary:"; cat "$logs/$name-summary.json" 2> /dev/null
    rm -rf "$rootfs"
}

run_one hello a64_hello.S 60
run_one sleep a64_sleep.S 30
run_one pipe_wait a64_pipe_wait.S 30
exit 0
