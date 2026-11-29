#!/usr/bin/env bash
# #3299 mutants of HostAliasLeafAccess::protection_edit. Each mutant is
# applied in a detached worktree at HEAD and the decision table
# (`carrick-hal` `host_alias_protection`) must fail on it. With `--patch M`
# it prints mutant M as a patch instead (for a soft-lane run of the
# production witnesses, which need a Linux arm64 host).
#   M1: a removed write is not edited (the #3299 hole)
#   M2: an execute grant is not edited
#   M3: PROT_NONE is not edited
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
file=crates/carrick-hal/src/trap.rs

mutate() {
    case $1 in
    M1) sed -i 's/let write_removed = self.writable \&\& !flags.contains(carrick_abi::LinuxProtFlags::WRITE);/let write_removed = false;/' "$2/$file" ;;
    M2) sed -i 's/let exec_granted = !self.executable \&\& flags.contains(carrick_abi::LinuxProtFlags::EXEC);/let exec_granted = false;/' "$2/$file" ;;
    M3) sed -i 's/^        if prot_none {$/        if false \&\& prot_none {/' "$2/$file" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$2" diff --quiet -- "$file"; then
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
for m in M1 M2 M3; do
    tree=$(mktemp -d)
    git -C "$repo" worktree add -q --detach "$tree" HEAD
    mutate "$m" "$tree"
    if (cd "$tree" && CARGO_TARGET_DIR="$tree/target" cargo test -q -p carrick-hal --lib host_alias_protection) > "$tree.log" 2>&1; then
        echo "$m SURVIVED (see $tree.log)"
        status=1
    else
        echo "$m killed: $(grep -m1 -o 'prot=0x[0-9a-f]* prot_none=[a-z]*' "$tree.log" || echo 'test failed')"
    fi
    git -C "$repo" worktree remove --force "$tree"
done
exit $status
