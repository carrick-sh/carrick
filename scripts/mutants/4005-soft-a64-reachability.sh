#!/usr/bin/env bash
# Reproduce the two production CLI close statuses against native Linux and
# the arm64 Docker oracle. The historical USDT trace is attached to #4005.
set -euo pipefail

git diff --quiet && git diff --cached --quiet || {
    echo 'reachability: tracked source changed before run' >&2
    exit 2
}
root=$(mktemp -d)
load_pids=()
cleanup() {
    for pid in "${load_pids[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    rm -rf "$root"
}
trap cleanup EXIT
binary="$PWD/target/debug/carrick"
[ -x "$binary" ] || { echo 'reachability: missing production carrick binary' >&2; exit 2; }
elf=$(find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
[ -n "$elf" ] || { echo 'reachability: missing production EL1 image' >&2; exit 2; }
cc -nostdlib -static -no-pie -o "$root/close_worker" crates/carrick-cli/tests/fixtures/a64_exit_group_running_worker.S
cc -nostdlib -static -no-pie -o "$root/last_raw_exit" crates/carrick-cli/tests/fixtures/a64_last_raw_exit.S
cc -nostdlib -static -no-pie -o "$root/last_sibling_raw_exit" crates/carrick-cli/tests/fixtures/a64_last_sibling_raw_exit.S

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
    CARRICK_RUN_ID="4005-$name-$$" timeout 120 "$binary" debug soft-run \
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
run_row last_sibling_raw_exit 79

# Exercise the two-thread handoff with deliberate local CPU load. The
# CARRICK_ALLOW_LOAD admission is explicit, and the exact load PIDs are reaped.
yes > /dev/null & load_pids+=("$!")
yes > /dev/null & load_pids+=("$!")
for name in last_raw_exit last_sibling_raw_exit; do
    for sample in $(seq 1 10); do
        CARRICK_ALLOW_LOAD=1 CARRICK_RUN_ID="4005-$name-load-$sample-$$" \
            timeout 120 "$binary" debug soft-run --rootfs "$root" --el1-elf "$PWD/$elf" \
            --summary-out "$root/$name-load-$sample.json" -- "/$name" \
            > "$root/$name-load-$sample.log" 2>&1 || cli_status=$?
        [ "${cli_status:-0}" -eq 0 ] || [ "$cli_status" -eq 79 ] || {
            cat "$root/$name-load-$sample.log"
            echo "reachability: loaded $name sample $sample failed with $cli_status" >&2
            exit 1
        }
        python3 - "$root/$name-load-$sample.json" "$sample" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1]))
assert summary['exit_code'] == 79, (sys.argv[2], summary)
assert summary['executor_entries'] > 0, (sys.argv[2], summary)
PY
        unset cli_status
    done
    echo "$name under CARRICK_ALLOW_LOAD=1 local CPU load: 10/10 status 79"
done
for pid in "${load_pids[@]}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
done
load_pids=()

# Perturb each guest fixture's terminal status, then drive the same production
# CLI entry. The expected-status assertion must go red for each row.
run_status_mutant() {
    local name=$1 source=$2 old=$3 new=$4 expected=$5 mutated=$6
    [ "$(grep -Fc "$old" "$source")" -eq 1 ] || {
        echo "reachability: $name mutant source pattern is not unique" >&2
        exit 1
    }
    sed "s/$old/$new/" "$source" > "$root/$name.mutant.S"
    cc -nostdlib -static -no-pie -o "$root/$name" "$root/$name.mutant.S"
    CARRICK_RUN_ID="4005-$name-mutant-$$" timeout 120 "$binary" debug soft-run \
        --rootfs "$root" --el1-elf "$PWD/$elf" \
        --summary-out "$root/$name.mutant.json" -- "/$name" \
        > "$root/$name.mutant.log" 2>&1 || cli_status=$?
    cat "$root/$name.mutant.log"
    [ "${cli_status:-0}" -eq 0 ] || [ "$cli_status" -eq "$mutated" ] || {
        echo "reachability: $name mutant CLI failed before status assertion: $cli_status" >&2
        exit 1
    }
    python3 - "$root/$name.mutant.json" "$mutated" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1]))
mutated = int(sys.argv[2])
assert summary['exit_code'] == mutated, summary
PY
    if python3 - "$root/$name.mutant.json" "$expected" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1]))
expected = int(sys.argv[2])
assert summary['exit_code'] == expected, f"expected {expected}, got {summary['exit_code']}"
PY
    then
        echo "reachability: $name status mutant survived" >&2
        exit 1
    fi
    echo "reachability: $name status mutant red (exit 1, expected $expected got $mutated)"
}
run_status_mutant close_worker crates/carrick-cli/tests/fixtures/a64_exit_group_running_worker.S \
    'mov x20, #42' 'mov x20, #43' 42 43
run_status_mutant last_raw_exit crates/carrick-cli/tests/fixtures/a64_last_raw_exit.S \
    'mov x0, #79' 'mov x0, #80' 79 80
run_status_mutant last_sibling_raw_exit crates/carrick-cli/tests/fixtures/a64_last_sibling_raw_exit.S \
    'mov x0, #79' 'mov x0, #80' 79 80
