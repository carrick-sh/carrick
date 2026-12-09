#!/usr/bin/env bash
# Diagnostics for #3631 L2b-2 (#3839): `carrick debug soft-run /hello` hangs
# on hosted Linux arm64 (run 48231169852: status None, no output after the
# test's 120 s bound). This runner mutates nothing. It starts the production
# CLI on the hello fixture and, if the CLI is still running after a bound,
# records every thread's backtrace (gdb `thread apply all bt`) and each
# thread's kernel wait channel. Then it kills the CLI. Logs go to LOG_DIR,
# which the dispatch workflow uploads.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host), after
# `just test-soft-a64-runtime` built target/debug/carrick and the EL1 image.
set -uo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
bound=${HANG_BOUND_SECS:-25}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
carrick=${CARGO_TARGET_DIR:-target}/debug/carrick
[ -x "$carrick" ] || { echo "no $carrick: the runtime suite did not build the CLI" >&2; exit 2; }
elf=${CARRICK_A64_ELF:-$(find "${CARGO_TARGET_DIR:-target}/debug/build" -path '*el1-image/carrick-el1' -type f | head -1)}
[ -n "$elf" ] && [ -f "$elf" ] || { echo "no production EL1 ELF" >&2; exit 2; }
echo "carrick=$carrick elf=$elf"

command -v gdb > /dev/null || sudo -n apt-get install -y -qq gdb > "$logs/gdb-install.log" 2>&1 || true
command -v gdb > /dev/null || echo "gdb unavailable; kernel stacks only"

status=0
run_fixture() {
    local name=$1 source=$2 rootfs pid
    rootfs=$(mktemp -d)
    cc -nostdlib -static -no-pie -o "$rootfs/$name" "crates/carrick-cli/tests/fixtures/$source" || return 2
    CARRICK_RUN_ID="hang-bt-$name-$$" RUST_BACKTRACE=1 \
        "$carrick" debug soft-run --rootfs "$rootfs" --el1-elf "$elf" \
        --summary-out "$logs/$name-summary.json" -- "/$name" \
        > "$logs/$name.stdout" 2> "$logs/$name.stderr" &
    pid=$!
    for _ in $(seq "$bound"); do
        kill -0 "$pid" 2> /dev/null || break
        sleep 1
    done
    if kill -0 "$pid" 2> /dev/null; then
        echo "HUNG $name: pid $pid still running after ${bound}s"
        {
            for task in /proc/"$pid"/task/*; do
                echo "== tid ${task##*/} comm=$(cat "$task/comm") state=$(awk '/^State/{print $2,$3}' "$task/status") wchan=$(cat "$task/wchan" 2> /dev/null)"
                sudo -n cat "$task/stack" 2> /dev/null
            done
        } > "$logs/$name-kernel-stacks.txt" 2>&1
        cat "$logs/$name-kernel-stacks.txt"
        if command -v gdb > /dev/null; then
            sudo -n gdb -p "$pid" -batch -nx \
                -ex 'set pagination off' -ex 'thread apply all bt 40' \
                > "$logs/$name-bt-all.txt" 2>&1 || true
            # The frames, without gdb's symbol-loading noise.
            grep -E '^(Thread|#)' "$logs/$name-bt-all.txt" | cut -c1-220
            # Real values: the pool's receipts and exit count (main thread,
            # run_soft_a64_root and its pool closure) and the executor's
            # locals (its seat's loaded task and idle-parked flag).
            gdb_rust=$(command -v rust-gdb || command -v gdb)
            sudo -n env PATH="$PATH" "$gdb_rust" -p "$pid" -batch -nx \
                -ex 'set pagination off' -ex 'set print pretty on' \
                -ex 'set print elements 400' \
                -ex 'thread 1' -ex 'bt 20' \
                -ex 'frame 15' -ex 'info locals' -ex 'print executors' \
                -ex 'frame function run_soft_a64_root' -ex 'info locals' \
                -ex 'print *factory.ptr.pointer' \
                -ex 'thread 2' -ex 'bt 16' \
                -ex 'frame 12' -ex 'info locals' -ex 'frame 13' -ex 'info locals' \
                > "$logs/$name-values.txt" 2>&1 || true
            grep -vE '^\[|^Reading|^Download|warning: (Unable|Could not)' "$logs/$name-values.txt" \
                | cut -c1-220 | head -600
        fi
        kill -KILL "$pid" 2> /dev/null
        wait "$pid" 2> /dev/null
        status=1
    else
        wait "$pid"
        echo "EXITED $name: status $?"
    fi
    echo "-- $name stdout:"; cat "$logs/$name.stdout"
    echo "-- $name stderr:"; tail -40 "$logs/$name.stderr"
    rm -rf "$rootfs"
}

run_fixture hello a64_hello.S
exit "$status"
