#!/usr/bin/env bash
# #3392 item 2 native-chain mutants (M23, M24). boot_probe runs only on an
# aarch64 Linux host, where the host JIT chains blocks.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

DIR="scripts/mutants/3368-s1"
LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/3368-s1-native-mutants}"
mkdir -p "$LOG_DIR"
trap 'git checkout HEAD -- crates/' EXIT

N1=a_withheld_hand_off_does_not_end_every_chained_block
N2=a_chained_launch_before_the_quantum_ends_where_the_quantum_is_met

witness() {
    cargo test --locked -p carrick-softcpu-aarch64-host --test boot_probe -- --exact "$1"
}

for t in "$N1" "$N2"; do
    log="$LOG_DIR/baseline-$t.log"
    witness "$t" > "$log" 2>&1 || {
        echo "BASELINE-FAILED $t (log: $log)" >&2
        exit 1
    }
    # A cfg-disabled binary or an unmatched filter runs no test and exits 0.
    grep -F -q "test result: ok. 1 passed" "$log" || {
        echo "BASELINE-RAN-NOTHING $t (log: $log)" >&2
        exit 1
    }
    echo "PASS baseline $t"
done

run_mutant() {
    local name="$1" test="$2" expected="$3" log="$LOG_DIR/$1.log" rc=0
    python3 "$DIR/mutate.py" "$name"
    witness "$test" > "$log" 2>&1 || rc=$?
    git checkout HEAD -- crates/
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($test passed; log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name ($test exited $rc without '$expected'; log: $log)" >&2
        exit 1
    fi
    echo "KILLED $name ($expected)"
}

run_mutant M23 "$N1" "the window ran out its loop and its STXR succeeded"
run_mutant M24 "$N2" "the hand-off was served after exactly Q blocks"
