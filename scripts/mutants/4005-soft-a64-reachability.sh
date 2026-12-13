#!/usr/bin/env bash
# Reproduce the two production CLI close statuses against native Linux and
# the arm64 Docker oracle. The historical USDT trace is attached to #4005.
set -euo pipefail

git diff --quiet && git diff --cached --quiet || {
    echo 'reachability: tracked source changed before run' >&2
    exit 2
}
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
binary="$PWD/target/debug/carrick"
[ -x "$binary" ] || { echo 'reachability: missing production carrick binary' >&2; exit 2; }
elf=$(find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
[ -n "$elf" ] || { echo 'reachability: missing production EL1 image' >&2; exit 2; }
cc -nostdlib -static -no-pie -o "$root/close_worker" crates/carrick-cli/tests/fixtures/a64_exit_group_running_worker.S
cc -nostdlib -static -no-pie -o "$root/last_raw_exit" crates/carrick-cli/tests/fixtures/a64_last_raw_exit.S

run_row() {
    local name=$1 expected=$2
    local native_status docker_status cli_status
    set +e
    "$root/$name" > "$root/$name.native.log" 2>&1
    native_status=$?
    set -e
    [ "$native_status" -eq "$expected" ] || { echo "reachability: $name native Linux exit $native_status, expected $expected" >&2; exit 1; }

    # The Docker oracle finishes before Carrick starts on this host.
    set +e
    docker run --rm --platform linux/arm64 --name "4005-$name-$$" \
        -v "$root:/work:ro" --entrypoint "/work/$name" ubuntu:24.04 \
        > "$root/$name.docker.log" 2>&1
    docker_status=$?
    set -e
    cat "$root/$name.docker.log"
    [ "$docker_status" -eq "$expected" ] || { echo "reachability: $name Docker exit $docker_status, expected $expected" >&2; exit 1; }

    set +e
    CARRICK_RUN_ID="4005-$name-$$" "$binary" debug soft-run \
        --rootfs "$root" --el1-elf "$PWD/$elf" \
        --summary-out "$root/$name.summary.json" -- "/$name" \
        > "$root/$name.carrick.log" 2>&1
    cli_status=$?
    set -e
    cat "$root/$name.carrick.log"
    if [ "$cli_status" -ne 0 ] && [ "$cli_status" -ne "$expected" ]; then
        echo "reachability: $name CLI status $cli_status" >&2
        exit "$cli_status"
    fi
    python3 - "$root/$name.summary.json" "$expected" "$name" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1]))
expected, name = int(sys.argv[2]), sys.argv[3]
assert summary['exit_code'] == expected, (name, summary)
assert summary['executor_entries'] > 0, (name, summary)
print(name, 'native/Docker/CLI exit_code=', expected,
      'executor_entries=', summary['executor_entries'])
PY
}

run_row close_worker 42
run_row last_raw_exit 79
