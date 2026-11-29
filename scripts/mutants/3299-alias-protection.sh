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
#       a platform-macos test: run M4 on a Mac)
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
file=crates/carrick-hal/src/trap.rs

mutate() {
    case $1 in
    M1) sed -i 's/let write_removed = self.writable \&\& !flags.contains(carrick_abi::LinuxProtFlags::WRITE);/let write_removed = false;/' "$2/$file" ;;
    M2) sed -i 's/let exec_granted = !self.executable \&\& flags.contains(carrick_abi::LinuxProtFlags::EXEC);/let exec_granted = false;/' "$2/$file" ;;
    M3) sed -i 's/^        if prot_none {$/        if false \&\& prot_none {/' "$2/$file" ;;
    M4) sed -i 's/published.protection_edit(prot, prot_none)/carrick_hal::HostAliasProtectionEdit::None/' "$2/crates/carrick-runtime/src/runtime.rs" ;;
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
for m in M1 M2 M3 M4; do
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
    else
        echo "$m killed: $(grep -m1 -o 'prot=0x[0-9a-f]* prot_none=[a-z]*' "$tree.log" || echo 'test failed')"
    fi
    git -C "$repo" worktree remove --force "$tree"
done
exit $status
