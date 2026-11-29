#!/usr/bin/env bash
# Mutants of #3294's soft first-touch backing, each with the soft witness
# that must kill it. The witnesses boot the production EL1 image on the soft
# CPU, so they run only on Linux arm64 with CARRICK_A64_ELF set (the
# soft-a64-dispatch workflow's host). Elsewhere, `--patch M` prints the
# mutant's diff, to push as a never-merged branch and dispatch.
#
#   M1: munmap keeps first-touch windows (retire_mapping skips the release)
#       -> soft_cpu_high_hint_mmap_churn_holds_one_window
#   M2: MADV_DONTNEED drops the leaves but keeps the windows
#       -> soft_cpu_high_hint_mmap_dontneed_reads_zero
#   M3: zero_backing of a first-touch range scrubs the identity GPA again
#       -> soft_cpu_high_hint_mmap_mremap_dontunmap_keeps_zero_source
#   M4: relocation reads an untouched first-touch page raw
#       -> soft_cpu_high_hint_mmap_mremap_partly_touched_moves
#
# A mutant counts as killed only when a test result reads FAILED; a build
# error is reported NOT RUN.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
engine=crates/carrick-aarch64/src/engine.rs

# Portable in-place edit (GNU and BSD alike). The pattern is literal and
# must match exactly once.
replace() {
    local count
    count=$(FROM=$1 perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$3")
    if [ "$count" != 1 ]; then
        echo "mutant pattern matched $count times in $3: $1" >&2
        return 2
    fi
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    M1) replace '        self.release_first_touch(address, len)
            .map_err(MappingRetirementError::Indeterminate)?;
' '' "$2/$engine" ;;
    M2) replace '            self.zero_high_va_first_touch(address, len)
                .map_err(RepointPrivateError::indeterminate)?;' \
        '            self.withdraw_high_va_first_touch(address, len)
                .map_err(RepointPrivateError::indeterminate)?;' "$2/$engine" ;;
    M3) replace '            // A first-touch range has no identity backing to scrub: its
            // pages read zero once their backing is withdrawn (#3294).
            return self.zero_high_va_first_touch(address, len);' \
        '            return self.vm.zero_backing(address, len);' "$2/$engine" ;;
    M4) replace '        if length == 0 || !self.first_touch_high_va(address, length) {
            return self.read_bytes_raw(address, length);' \
        '        if true {
            return self.read_bytes_raw(address, length);' "$2/$engine" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
}

witness() {
    case $1 in
    M1) echo soft_cpu_high_hint_mmap_churn_holds_one_window ;;
    M2) echo soft_cpu_high_hint_mmap_dontneed_reads_zero ;;
    M3) echo soft_cpu_high_hint_mmap_mremap_dontunmap_keeps_zero_source ;;
    M4) echo soft_cpu_high_hint_mmap_mremap_partly_touched_moves ;;
    esac
}

if [ "${1:-}" = "--patch" ]; then
    tree=$(mktemp -d)
    git -C "$repo" worktree add -q --detach "$tree" HEAD
    mutate "$2" "$tree"
    git -C "$tree" diff
    git -C "$repo" worktree remove --force "$tree"
    exit 0
fi

if [ "$(uname -s)/$(uname -m)" != "Linux/aarch64" ] || [ -z "${CARRICK_A64_ELF:-}" ]; then
    echo "the soft witnesses need Linux arm64 and CARRICK_A64_ELF; use --patch" >&2
    exit 2
fi

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(M1 M2 M3 M4); fi
for m in "${mutants[@]}"; do
    tree=$(mktemp -d)
    git -C "$repo" worktree add -q --detach "$tree" HEAD
    mutate "$m" "$tree"
    test_name=$(witness "$m")
    if (cd "$tree" && CARGO_TARGET_DIR="$tree/target" cargo test --release \
        -p carrick-softcpu-aarch64-host --test boot_probe -- --ignored --exact "$test_name") \
        > "$tree.log" 2>&1; then
        echo "$m SURVIVED $test_name (see $tree.log)"
        status=1
    elif grep -q '^test result: FAILED' "$tree.log"; then
        echo "$m killed by $test_name"
    else
        echo "$m NOT RUN: no failing test result (see $tree.log)"
        status=1
    fi
    git -C "$repo" worktree remove --force "$tree"
done
exit "$status"
