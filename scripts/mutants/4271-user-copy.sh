#!/usr/bin/env bash
# #4189 / #4271 mutants for the ARM64 bulk user-copy path (`crates/carrick-el1/src/file.rs`).
#
# Runs `soft_run_user_copy_fault_paths_match_native` (via `just test-soft-a64-runtime`,
# `CARRICK_SOFT_A64_TESTS=a64_soft_run`) against:
#   - `par_inverted`: invert `PAR_EL1.F` check (`par & 1 != 0` -> `par & 1 == 0`); must FAIL
#     at W0 (`FAIL W0_write got=-14 want=4157`).
#   - `drop_page_reprobe_and_validator`: drop the 4 KiB page-boundary step in both
#     `copy_user_guarded_pages` (`file.rs`) and `HardwareValidator::checked_bytes`
#     (`file.rs`); must FAIL on S4 (`rt_sigreturn` upper page PROT_NONE read via
#     AP_PRIV_RO, exit 83). Note: dropping `copy_user_guarded_pages`'s split alone
#     survived in run 50719529410 because `ValidatedCopy::copy_in_diagnosed`
#     already probes every 4 KiB page via `HardwareValidator::checked_bytes`
#     before calling `copy_from_user_guarded` (defense in depth against TOCTOU).
#   - `ldtr_sttr_control`: route every chunk through `copy_small` (the LDTR/STTR path
#     from main); must PASS, confirming unchanged behavior vs main.
#
# Refuses a dirty working tree and restores `crates/carrick-el1/src/file.rs` on exit.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

TARGET_FILE="crates/carrick-el1/src/file.rs"
TEST_NAME="soft_run_user_copy_fault_paths_match_native"
LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/4271-user-copy-mutants}"
mkdir -p "$LOG_DIR"

restore() {
    git checkout HEAD -- "$TARGET_FILE"
}
trap restore EXIT

mutate() {
    python3 - "$TARGET_FILE" "$1" "$2" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
src = open(path, "r", encoding="utf-8").read()
count = src.count(old)
if count != 1:
    raise SystemExit(f"expected 1 occurrence of {old!r} in {path}, found {count}")
open(path, "w", encoding="utf-8").write(src.replace(old, new, 1))
PY
}

run_case() {
    local name="$1"
    local log="$LOG_DIR/$name.log"
    local case_logs="$LOG_DIR/run-$name"
    mkdir -p "$case_logs"
    local rc=0
    CARRICK_SOFT_A64_TESTS=a64_soft_run \
        CARRICK_SOFT_A64_LOG_DIR="$case_logs" \
        just test-soft-a64-runtime "$TEST_NAME" > "$log" 2>&1 || rc=$?
    return "$rc"
}

run_mutant() {
    local name="$1" old="$2" new="$3" expected_re="$4"
    local log="$LOG_DIR/$name.log"
    echo "=== Mutant: $name ==="
    mutate "$old" "$new"
    local rc=0
    run_case "$name" || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($TEST_NAME passed; log: $log)" >&2
        exit 1
    fi
    local matched
    if ! matched=$(grep -E -m 1 -- "$expected_re" "$log"); then
        echo "WRONG-REASON $name (exited $rc without /$expected_re/; log: $log)" >&2
        tail -n 60 "$log" >&2 || true
        exit 1
    fi
    echo "KILLED $name (rc=$rc, matched: $matched)"
}

run_control() {
    local name="$1" old="$2" new="$3"
    local log="$LOG_DIR/$name.log"
    echo "=== Control: $name ==="
    mutate "$old" "$new"
    local rc=0
    run_case "$name" || rc=$?
    restore
    if [ "$rc" -ne 0 ]; then
        echo "CONTROL-FAILED $name (exited $rc; log: $log)" >&2
        tail -n 60 "$log" >&2 || true
        exit 1
    fi
    if ! grep -F -q "test result: ok. 1 passed" "$log"; then
        echo "CONTROL-RAN-NOTHING $name (log: $log)" >&2
        exit 1
    fi
    echo "PASS control $name"
}

run_mutant_multi() {
    local name="$1" expected_re="$2"
    shift 2
    local log="$LOG_DIR/$name.log"
    echo "=== Mutant: $name ==="
    while [ "$#" -ge 2 ]; do
        mutate "$1" "$2"
        shift 2
    done
    local rc=0
    run_case "$name" || rc=$?
    restore
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($TEST_NAME passed; log: $log)" >&2
        exit 1
    fi
    local matched
    if ! matched=$(grep -E -m 1 -- "$expected_re" "$log"); then
        echo "WRONG-REASON $name (exited $rc without /$expected_re/; log: $log)" >&2
        tail -n 60 "$log" >&2 || true
        exit 1
    fi
    echo "KILLED $name (rc=$rc, matched: $matched)"
}

run_mutant \
    par_inverted \
    $'if par & 1 != 0 {\n            return false;\n        }' \
    $'if par & 1 == 0 {\n            return false;\n        }' \
    "FAIL W0_write got=-14 want=4157"

run_mutant_multi \
    drop_page_reprobe_and_validator \
    "FAIL S4_status got=21248 want=11" \
    "let page_rem = 4096 - (cur_user as usize & 4095);" \
    "let page_rem = len - offset;" \
    "checked += core::cmp::min(len - checked, 4096 - (cur_va as usize & 4095));" \
    "checked = len;"

run_control \
    ldtr_sttr_control \
    "let ok = if chunk <= 16 {" \
    "let ok = if chunk <= usize::MAX {"
