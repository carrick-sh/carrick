#!/usr/bin/env bash
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

DIR="scripts/mutants/3368-s1"
TARGET="crates/carrick-softcpu-aarch64-host/src/facade.rs"

restore() {
    git checkout HEAD -- "$TARGET"
}
trap restore EXIT

run_mutant() {
    local patch="$1"
    local witness="$2"
    echo "=== Mutant: $patch -> expected red on $witness ==="
    git apply "$DIR/$patch"
    local rc=0
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact "$witness" || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED: $patch passed $witness!" >&2
        exit 1
    fi
    echo "KILLED: $patch failed $witness (exit $rc)"
}

run_mutant "M1-shared-seat.patch" "two_soft_seats_are_kicked_independently"
run_mutant "M4-slot-ignored.patch" "each_soft_seat_reads_its_own_affinity"
