#!/usr/bin/env bash
# #3711 known-answer mutants for the soft A64 runtime venue
# (`just test-soft-a64-runtime`, `soft-a64-dispatch.yml` `suite: runtime`).
# Linux arm64 only. Each mutant breaks one production check that a venue
# witness covers; the venue must turn red for the stated reason.
#   M1 carrick-runtime: LoadedOwner::admit stops comparing the thread key.
#   M2 carrick-cli: `debug soft-run` exits 0 instead of the guest's status.
#   M3 carrick-cli: `debug soft-run` exits 0 instead of 127/126 when the
#      rootfs lookup refuses the command.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/3711-soft-a64-runtime-mutants}"
mkdir -p "$LOG_DIR"
trap 'git checkout HEAD -- crates/' EXIT

RUNTIME_FILE=crates/carrick-runtime/src/vcpu_loop/executor/carrier.rs
RUNTIME_TEST=loaded_owner_tests::loaded_owner_rejects_wrong_lease_and_idle_peer
CLI_FILE=crates/carrick-cli/src/debug_soft_run.rs
CLI_TEST=soft_run_hello_exits_with_the_guest_status_and_stdout
CLI_REFUSAL=soft_run_refuses_a_missing_command_with_127

venue() {
    local tests="$1" filter="$2" log="$3"
    CARRICK_SOFT_A64_TESTS="$tests" CARRICK_SOFT_A64_LOG_DIR="$LOG_DIR/venue-$(basename "$log" .log)" \
        just test-soft-a64-runtime "$filter" > "$log" 2>&1
}

mutate() {
    local file="$1" from="$2" to="$3"
    grep -F -q -- "$from" "$file" || { echo "MUTANT-SITE-MISSING $file: $from" >&2; exit 1; }
    FROM="$from" TO="$to" perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$file"
    ! git diff --quiet -- "$file" || { echo "MUTANT-NO-CHANGE $file" >&2; exit 1; }
}

for row in "lib|$RUNTIME_TEST" "a64_soft_run|$CLI_TEST" "a64_soft_run|$CLI_REFUSAL"; do
    tests="${row%%|*}" test="${row#*|}"
    log="$LOG_DIR/baseline-${test##*::}.log"
    venue "$tests" "$test" "$log" || { echo "BASELINE-FAILED $test (log: $log)" >&2; exit 1; }
    grep -F -q "test result: ok. 1 passed" "$log" || { echo "BASELINE-RAN-NOTHING $test (log: $log)" >&2; exit 1; }
    echo "PASS baseline $test"
done

run_mutant() {
    local name="$1" tests="$2" test="$3" expected="$4" log="$LOG_DIR/$1.log" rc=0
    venue "$tests" "$test" "$log" || rc=$?
    git checkout HEAD -- crates/
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($test passed; log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name ($test exited $rc without '$expected'; log: $log)" >&2
        exit 1
    fi
    echo "KILLED $name rc=$rc ($expected)"
}

mutate "$RUNTIME_FILE" "if thread != self.thread || generation" "if generation"
run_mutant M1 lib "$RUNTIME_TEST" "test vcpu_loop::executor::carrier::$RUNTIME_TEST ... FAILED"

mutate "$CLI_FILE" "run.exit_code & 0xff" "0"
run_mutant M2 a64_soft_run "$CLI_TEST" "test $CLI_TEST ... FAILED"

mutate "$CLI_FILE" "return Ok(error.exit_status());" "return Ok(0);"
run_mutant M3 a64_soft_run "$CLI_REFUSAL" "test $CLI_REFUSAL ... FAILED"
