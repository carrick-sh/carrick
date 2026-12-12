#!/usr/bin/env bash
# Site mutants for #3932: splitting .github/retired-tests.toml into one file
# per entry under .github/retired-tests/.
#
# Each mutant deletes or weakens one production site and requires its named
# witness to go red:
#
#   M1  ci_receipt::load_retired_tests returns empty for .github/retired-tests/
#   M2  ci_receipt::load_retired_tests swallows parse_retired_test errors
#   M3  ci_receipt::load_retired_tests skips cross-file duplicate validation
#   M4  ci_receipt::load_retired_tests skips non-.toml stray files
#   M5  ci_receipt::load_retired_tests stops rejecting legacy .github/retired-tests.toml
#   M6  ci_receipt::load_retired_tests uses fs::metadata (follows symlinked entry files)
#   M7  retired_gate::extract omits RETIRED_TESTS_DIR from git archive
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

LOG_DIR="${LOG_DIR:-/var/tmp/gates/3932-mutants}"
mkdir -p "$LOG_DIR"

CI_RECEIPT=crates/carrick-xtask/src/ci_receipt.rs
RETIRED_GATE=crates/carrick-xtask/src/retired_gate.rs
trap 'git checkout HEAD -- "$CI_RECEIPT" "$RETIRED_GATE"' EXIT

echo "head: $(git rev-parse HEAD)"

run_witness() {
    local target="$1"
    local name="$2"
    cargo test --locked -p carrick-xtask --test "$target" -- --exact "$name"
}

check_baseline() {
    local target="$1"
    local name="$2"
    local log="$LOG_DIR/baseline-$target-$name.log"
    run_witness "$target" "$name" > "$log" 2>&1 || {
        echo "BASELINE-FAILED $target::$name (log: $log)" >&2
        tail -n 30 "$log" >&2
        exit 1
    }
    grep -F -q "test result: ok. 1 passed" "$log" || {
        echo "BASELINE-RAN-NOTHING $target::$name (log: $log)" >&2
        exit 1
    }
    echo "PASS baseline $target::$name"
}

check_baseline ci_receipt load_retired_tests_reads_directory_and_rejects_malformed_duplicate_stray_and_legacy
check_baseline ci_receipt load_retired_tests_skips_symlink_files_and_directories
check_baseline ci_receipt repo_retired_tests_directory_loads_all_entries_cleanly
check_baseline retired_gate a_renamed_kvm_test_fails_until_a_retired_entry_is_added
check_baseline retired_gate malformed_retired_test_entry_fails_retired_tests_and_lint_source
check_baseline retired_gate legacy_single_file_retired_tests_toml_is_rejected_by_retired_tests
check_baseline retired_gate two_prs_retiring_different_tests_merge_without_conflict

run_mutant() {
    local id="$1"
    local file="$2"
    local old="$3"
    local new="$4"
    local target="$5"
    local test_name="$6"
    local expected_msg="$7"
    local log="$LOG_DIR/mutant-$id.log"

    python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
src = open(path, encoding="utf-8").read()
count = src.count(old)
if count != 1:
    sys.exit(f"expected exactly 1 occurrence in {path}, found {count}: {old!r}")
open(path, "w", encoding="utf-8").write(src.replace(old, new, 1))
PY

    set +e
    run_witness "$target" "$test_name" > "$log" 2>&1
    local rc=$?
    set -e

    git checkout HEAD -- "$file"

    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $id: $target::$test_name exited 0 (log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q "$expected_msg" "$log"; then
        echo "WRONG-FAILURE $id: expected '$expected_msg' in $log" >&2
        tail -n 30 "$log" >&2
        exit 1
    fi
    echo "KILLED $id (exit=$rc): $target::$test_name failed with '$expected_msg'"
}

run_mutant M1 "$CI_RECEIPT" \
    '    let dir = tree_root.join(dir_rel);' \
    '    if tree_root.join(dir_rel).is_dir() { return Ok(Vec::new()); } let dir = tree_root.join(dir_rel);' \
    retired_gate a_renamed_kvm_test_fails_until_a_retired_entry_is_added \
    'assertion `left == right` failed'

run_mutant M2 "$CI_RECEIPT" \
    '        retired.push(parse_retired_test(&raw, &entry_path)?);' \
    '        if let Ok(parsed) = parse_retired_test(&raw, &entry_path) { retired.push(parsed); }' \
    retired_gate malformed_retired_test_entry_fails_retired_tests_and_lint_source \
    'malformed entry must fail retired-tests'

run_mutant M3 "$CI_RECEIPT" \
    '    validate_retired_entries(&retired)?;' \
    '    // mutant M3: skip cross-file duplicate validation' \
    ci_receipt load_retired_tests_reads_directory_and_rejects_malformed_duplicate_stray_and_legacy \
    'called `Result::unwrap_err()` on an `Ok` value'

run_mutant M4 "$CI_RECEIPT" \
    '        if entry_path.extension().and_then(|ext| ext.to_str()) != Some("toml") {
            return Err(ReceiptError::Retired(format!(
                "unexpected non-.toml file '\''{}'\'' in '\''{RETIRED_TESTS_DIR}'\''; each retired test must be a .toml file",
                entry_path.display()
            )));
        }' \
    '        if entry_path.extension().and_then(|ext| ext.to_str()) != Some("toml") { continue; }' \
    ci_receipt load_retired_tests_reads_directory_and_rejects_malformed_duplicate_stray_and_legacy \
    'called `Result::unwrap_err()` on an `Ok` value'

run_mutant M5 "$CI_RECEIPT" \
    '    if regular_path(tree_root, Path::new(LEGACY_RETIRED_TESTS_PATH), false)? {
        return Err(ReceiptError::Retired(format!(
            "legacy '\''{LEGACY_RETIRED_TESTS_PATH}'\'' is no longer supported; move each entry into its own file under '\''{RETIRED_TESTS_DIR}/<test-name>.toml'\''"
        )));
    }' \
    '    // mutant M5: skip legacy file check' \
    retired_gate legacy_single_file_retired_tests_toml_is_rejected_by_retired_tests \
    'legacy single file must be rejected'

run_mutant M6 "$CI_RECEIPT" \
    '        let metadata = std::fs::symlink_metadata(&entry_path)
            .map_err(|source| source_io(&entry_path, source))?;' \
    '        let metadata = std::fs::metadata(&entry_path)
            .map_err(|source| source_io(&entry_path, source))?;' \
    ci_receipt load_retired_tests_skips_symlink_files_and_directories \
    'load_retired_tests(&tree_file).unwrap().is_empty()'

run_mutant M7 "$RETIRED_GATE" \
    '        RETIRED_TESTS_DIR,' \
    '        // mutant M7: omit RETIRED_TESTS_DIR' \
    retired_gate two_prs_retiring_different_tests_merge_without_conflict \
    'merged PRs must pass retired-tests cleanly'

echo "ALL 7 MUTANTS KILLED"
