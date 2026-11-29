#!/usr/bin/env bash
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

DIR="scripts/mutants/3368-s1"
TARGET="crates/carrick-softcpu-aarch64-host/src/facade.rs"
LOG_DIR="/var/tmp/C6/r65/s1a-mutants"
mkdir -p "$LOG_DIR"

restore() {
    git checkout HEAD -- "$TARGET"
}
trap restore EXIT

run_baseline() {
    local name="$1"
    local witness="$2"
    local log="$LOG_DIR/$name.log"
    echo "=== Baseline: $name ($witness) ==="
    local rc=0
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact "$witness" > "$log" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "BASELINE-FAILED $name ($witness exited $rc; log: $log)" >&2
        exit 1
    fi
    echo "PASS $name ($witness)"
}

run_mutant() {
    local name="$1"
    local patch="$2"
    local witness="$3"
    local expected="$4"
    local log="$LOG_DIR/$name.log"
    echo "=== Mutant: $name ($patch) -> expected red on $witness ==="
    git apply "$DIR/$patch"
    local rc=0
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact "$witness" > "$log" 2>&1 || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($patch passed $witness; log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name ($patch exited $rc without '$expected'; log: $log)" >&2
        exit 1
    fi
    echo "KILLED $name ($expected)"
}

run_baseline "baseline-W1" "two_soft_seats_are_kicked_independently"
run_baseline "baseline-W4" "each_soft_seat_reads_its_own_affinity"

run_mutant "M1" "M1-shared-seat.patch" "two_soft_seats_are_kicked_independently" "left on another seat's kick before its WFI"
run_mutant "M4" "M4-slot-ignored.patch" "each_soft_seat_reads_its_own_affinity" "right: 2147483649"
