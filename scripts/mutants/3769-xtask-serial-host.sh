#!/usr/bin/env bash
# #3769 known-answer mutants for `_test-xtask` serial_host partitioning.
# Each mutant removes or weakens one part of the fix; its witness must fail
# for the stated reason.
#   M1  justfile: collapse `_test-xtask` back to one unpartitioned parallel lane.
#   M2  justfile: weaken `RUST_TEST_THREADS=1` to `RUST_TEST_THREADS=2` on the serial lane.
#   M3  justfile: drop `--test fixtures` from the serial lane (target skew).
#   M4  test_batch: strip `RUST_TEST_THREADS` even when the serial lane declares it.
#   M5  test_shards: stop clearing ambient `RUST_TEST_THREADS` in `capture_records`.
#   M6  test_shards: stop clearing ambient `RUST_MIN_STACK` in `capture_records` (self-contained witness).
#   M6b test_shards: stop clearing ambient `RUST_MIN_STACK` in `capture_records` (direct ambient env on partition test).
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/3769-xtask-serial-host-mutants}"
mkdir -p "$LOG_DIR"
trap 'git checkout HEAD -- justfile crates/carrick-xtask/src/test_batch.rs crates/carrick-xtask/src/test_shards.rs' EXIT

TEST_PARTITION=test_xtask_partitions_serial_host_with_single_test_thread
TEST_STACK=capture_records_scrubs_ambient_rust_min_stack_and_preserves_explicit_recipe_stack
TEST_MECHANISM=test_batch_serial_host_partition_isolates_tmpdir_mutation_from_sibling_child_spawn

run_witness() {
    local test="$1" log="$2"
    CARGO_NET_OFFLINE=true cargo --locked --offline --config 'build.rustc-wrapper=""' --config 'profile.dev.package.carrick-xtask.opt-level=0' test --locked -p carrick-xtask --features carrick-xtask/default,carrick-xtask/impact,carrick-xtask/smoke-signed --test test_batch -- --exact "$test" --nocapture > "$log" 2>&1
}

mutate() {
    local file="$1" from="$2" to="$3"
    grep -F -q -- "$from" "$file" || { echo "MUTANT-SITE-MISSING $file: $from" >&2; exit 1; }
    FROM="$from" TO="$to" perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$file"
    ! git diff --quiet -- "$file" || { echo "MUTANT-NO-CHANGE $file" >&2; exit 1; }
}

for test in "$TEST_PARTITION" "$TEST_STACK" "$TEST_MECHANISM"; do
    log="$LOG_DIR/baseline-$test.log"
    run_witness "$test" "$log" || { echo "BASELINE-FAILED $test (log: $log)" >&2; exit 1; }
    grep -F -q "test result: ok. 1 passed" "$log" || { echo "BASELINE-RAN-NOTHING $test (log: $log)" >&2; exit 1; }
    echo "PASS baseline $test"
done

run_mutant() {
    local name="$1" test="$2" expected="$3" log="$LOG_DIR/$1.log" rc=0
    run_witness "$test" "$log" || rc=$?
    git checkout HEAD -- justfile crates/carrick-xtask/src/test_batch.rs crates/carrick-xtask/src/test_shards.rs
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

# M1: revert `_test-xtask` to one unpartitioned lane.
python3 - <<'PY'
from pathlib import Path
p = Path("justfile")
lines = p.read_text().splitlines(keepends=True)
out = []
i = 0
while i < len(lines):
    if lines[i].startswith("_test-xtask *ARGS:"):
        out.append(lines[i])
        out.append(lines[i + 1].replace(" -- --skip serial_host", ""))
        i += 3
        continue
    out.append(lines[i])
    i += 1
p.write_text("".join(out))
PY
! git diff --quiet -- justfile || { echo "MUTANT-NO-CHANGE M1" >&2; exit 1; }
run_mutant M1 "$TEST_PARTITION" "must partition parallel and serial_host lanes"

# M2: weaken RUST_TEST_THREADS=1 to RUST_TEST_THREADS=2 on `_test-xtask`'s serial lane.
mutate justfile \
    "env RUST_TEST_THREADS=1 {{_cargo}} test --locked -p carrick-xtask" \
    "env RUST_TEST_THREADS=2 {{_cargo}} test --locked -p carrick-xtask"
run_mutant M2 "$TEST_PARTITION" "serial _test-xtask lane must run with RUST_TEST_THREADS=1"

# M3: drop `--test fixtures` from `_test-xtask`'s serial lane.
python3 - <<'PY'
from pathlib import Path
p = Path("justfile")
text = p.read_text()
old = "env RUST_TEST_THREADS=1 {{_cargo}} test --locked -p carrick-xtask --all-features --lib --bins --test build_cache --test host_lease --test fixtures "
new = "env RUST_TEST_THREADS=1 {{_cargo}} test --locked -p carrick-xtask --all-features --lib --bins --test build_cache --test host_lease "
assert old in text
p.write_text(text.replace(old, new, 1))
PY
! git diff --quiet -- justfile || { echo "MUTANT-NO-CHANGE M3" >&2; exit 1; }
run_mutant M3 "$TEST_PARTITION" "parallel and serial _test-xtask lanes must cover the exact same targets and features"

# M4: drop RUST_TEST_THREADS propagation in `test-batch` execution.
mutate crates/carrick-xtask/src/test_batch.rs \
    "(\"RUST_TEST_THREADS\", &lane.record[0])," \
    "(\"RUST_TEST_THREADS\", &String::new()),"
run_mutant M4 "$TEST_MECHANISM" "serial_host must run under RUST_TEST_THREADS=1"

# M5: stop clearing ambient RUST_TEST_THREADS in `test_shards::capture_records`.
mutate crates/carrick-xtask/src/test_shards.rs \
    "        .env_remove(\"RUST_TEST_THREADS\")" \
    "        // mutated: keep ambient RUST_TEST_THREADS"
rc=0
log="$LOG_DIR/M5.log"
RUST_TEST_THREADS=1 run_witness "$TEST_PARTITION" "$log" || rc=$?
git checkout HEAD -- justfile crates/carrick-xtask/src/test_batch.rs crates/carrick-xtask/src/test_shards.rs
if [ "$rc" -eq 0 ]; then
    echo "SURVIVED M5 ($TEST_PARTITION passed under ambient RUST_TEST_THREADS=1; log: $log)" >&2
    exit 1
fi
if ! grep -F -q -- "parallel _test-xtask lane must not pin RUST_TEST_THREADS" "$log"; then
    echo "WRONG-REASON M5 ($TEST_PARTITION exited $rc without expected message; log: $log)" >&2
    exit 1
fi
echo "KILLED M5 rc=$rc (parallel _test-xtask lane must not pin RUST_TEST_THREADS)"

# M6: stop clearing ambient RUST_MIN_STACK in `test_shards::capture_records` (self-contained witness).
mutate crates/carrick-xtask/src/test_shards.rs \
    "        .env_remove(\"RUST_MIN_STACK\")" \
    "        // mutated: keep ambient RUST_MIN_STACK"
run_mutant M6 "$TEST_STACK" "parallel _test-xtask lane must not inherit or pin RUST_MIN_STACK"

# M6b: same removal mutant verified directly under ambient RUST_TEST_THREADS=1 RUST_MIN_STACK=8388608.
mutate crates/carrick-xtask/src/test_shards.rs \
    "        .env_remove(\"RUST_MIN_STACK\")" \
    "        // mutated: keep ambient RUST_MIN_STACK"
rc=0
log="$LOG_DIR/M6b.log"
RUST_TEST_THREADS=1 RUST_MIN_STACK=8388608 run_witness "$TEST_PARTITION" "$log" || rc=$?
git checkout HEAD -- justfile crates/carrick-xtask/src/test_batch.rs crates/carrick-xtask/src/test_shards.rs
if [ "$rc" -eq 0 ]; then
    echo "SURVIVED M6b ($TEST_PARTITION passed under ambient RUST_MIN_STACK=8388608; log: $log)" >&2
    exit 1
fi
if ! grep -F -q -- "parallel _test-xtask lane must not inherit or pin RUST_MIN_STACK" "$log"; then
    echo "WRONG-REASON M6b ($TEST_PARTITION exited $rc without expected message; log: $log)" >&2
    exit 1
fi
echo "KILLED M6b rc=$rc (parallel _test-xtask lane must not inherit or pin RUST_MIN_STACK)"

echo "ALL 7 MUTANTS KILLED"
