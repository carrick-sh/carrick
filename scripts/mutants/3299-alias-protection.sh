#!/usr/bin/env bash
# #3299 mutants of HostAliasLeafAccess::protection_edit. Each mutant is
# applied in a detached worktree at HEAD and the decision table
# (`carrick-hal` `host_alias_protection`) must fail on it. With `--patch M`
# it prints mutant M as a patch instead (for a soft-lane run of the
# production witnesses, which need a Linux arm64 host).
#   M1: a removed write is not edited (the #3299 hole)
#   M2: an execute grant is not edited
#   M3: PROT_NONE is not edited
#   M4: runtime.rs's single-threaded loop skips the edit (killed by
#       carrick-runtime runtime_loop_narrows_a_read_only_alias_published_writable,
#       a platform-macos test: run `scripts/mutants/3299-alias-protection.sh M4`
#       on a Mac)
# A mutant counts as killed only when a test result reads FAILED; a build
# error is reported NOT RUN.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
file=crates/carrick-hal/src/trap.rs

# Portable in-place edit (GNU and BSD alike): perl, never `sed -i`, whose
# backup-suffix argument differs between them. The pattern is literal.
replace() {
    FROM=$1 TO=$2 perl -pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    M1) replace 'let write_removed = self.writable && !flags.contains(carrick_abi::LinuxProtFlags::WRITE);' \
        'let write_removed = false;' "$2/$file" ;;
    M2) replace 'let exec_granted = !self.executable && flags.contains(carrick_abi::LinuxProtFlags::EXEC);' \
        'let exec_granted = false;' "$2/$file" ;;
    M3) replace '        if prot_none {' '        if false && prot_none {' "$2/$file" ;;
    M4) replace 'published.protection_edit(prot, prot_none)' 'carrick_hal::HostAliasProtectionEdit::None' \
        "$2/crates/carrick-runtime/src/runtime.rs" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$2" diff --quiet; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

if [ "${1:-}" = "--patch" ]; then
    tree=$(mktemp -d)
    git -C "$repo" worktree add -q --detach "$tree" HEAD
    mutate "$2" "$tree"
    git -C "$tree" diff
    git -C "$repo" worktree remove --force "$tree"
    exit 0
fi

status=0
# Mutants to run: the arguments, else all four (`... M4` on a Mac).
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(M1 M2 M3 M4); fi
for m in "${mutants[@]}"; do
    tree=$(mktemp -d)
    git -C "$repo" worktree add -q --detach "$tree" HEAD
    mutate "$m" "$tree"
    if [ "$m" = M4 ]; then
        # runtime_loop is platform-macos only: M4 runs on a Mac.
        run=(cargo test -q -p carrick-runtime --test runtime_loop runtime_loop_narrows_a_read_only_alias_published_writable)
    else
        run=(cargo test -q -p carrick-hal --lib host_alias_protection)
    fi
    if (cd "$tree" && CARGO_TARGET_DIR="$tree/target" "${run[@]}") > "$tree.log" 2>&1; then
        echo "$m SURVIVED (see $tree.log)"
        status=1
    elif grep -q '^test result: FAILED' "$tree.log"; then
        echo "$m killed: $(grep -m1 -o 'prot=0x[0-9a-f]* prot_none=[a-z]*' "$tree.log" || echo 'test failed')"
    else
        # A build error or a missing test is not a kill.
        echo "$m NOT RUN: no failing test result (see $tree.log)"
        status=1
    fi
    git -C "$repo" worktree remove --force "$tree"
done
exit $status
