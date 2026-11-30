#!/usr/bin/env bash
# #3408 mutants of the native fork's absent-terminal inheritance
# (crates/carrick-core/src/mm/fork.rs, `copy_entry` and
# `covered_by_mapping`). Each mutant is applied in one detached worktree at
# HEAD, in turn, and at least one witness must fail on it (the one each
# mutant names):
#   owner_fork_child_inherits_no_unmapped_absent_terminal (AArch64, the
#   production owner fork entry) and x86_fork_child_inherits_no_unmapped_
#   absent_terminal (x86, the shared copy).
#   FD1: an unmapped absent terminal is inherited verbatim (main's rule):
#        both witnesses.
#   FD2: a mapped absent terminal is dropped too: both witnesses.
#   FD3: only a mapping that starts at or before the terminal covers it:
#        the x86 witness (its PD[1] mapping starts inside the span).
#   FD4: a mapping ending exactly at the terminal's base covers it: the x86
#        witness (a mapping ends where PD[64] begins).
#   FD5: the parent's own word is dropped with the child's: both witnesses
#        (the parent keeps every word).
#   FD6: the census budgets a child table for an absent terminal: the x86
#        witness (the copy uses exactly the census budget).
# A mutant counts as killed only when a test result reads FAILED; a build
# error is reported NOT RUN.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
file=crates/carrick-core/src/mm/fork.rs

# Portable in-place edit (GNU and BSD alike). The pattern is literal and
# may span lines; the first match in the file is replaced.
replace() {
    FROM=$1 TO=$2 perl -0777 -pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    FD1) replace 'AbsentTerminal::Unmapped => 0,' 'AbsentTerminal::Unmapped => descriptor,' "$2/$file" ;;
    FD2) replace 'AbsentTerminal::Mapped => descriptor,' 'AbsentTerminal::Mapped => 0,' "$2/$file" ;;
    FD3) replace '.is_some_and(|mapping| mapping.range.start() < end)' \
        '.is_some_and(|mapping| mapping.range.start() <= base)' "$2/$file" ;;
    FD4) replace 'let first = mappings.partition_point(|mapping| mapping.range.end() <= base);' \
        'let first = mappings.partition_point(|mapping| mapping.range.end() < base);' "$2/$file" ;;
    FD5) replace '        return Ok((descriptor, inherited));' '        return Ok((inherited, inherited));' "$2/$file" ;;
    FD6) replace '    if B::is_absent_unowned(descriptor) {
        return Ok(());' '    if B::is_absent_unowned(descriptor) {
        count.child += 512;
        return Ok(());' "$2/$file" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$2" diff --quiet; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(FD1 FD2 FD3 FD4 FD5 FD6); fi
tree=$(mktemp -d)
git -C "$repo" worktree add -q --detach "$tree" HEAD
for m in "${mutants[@]}"; do
    git -C "$tree" checkout -q -- "$file"
    mutate "$m" "$tree"
    # Run both witnesses; the mutant is killed when either reads FAILED.
    killed=""
    (cd "$tree" && CARGO_TARGET_DIR="${MUTANT_TARGET_DIR:-$tree/target}" \
        cargo test -q -p carrick-el1-linux --lib \
        owner_fork_child_inherits_no_unmapped_absent_terminal) > "$tree.$m.arm.log" 2>&1 || true
    (cd "$tree" && CARGO_TARGET_DIR="${MUTANT_TARGET_DIR:-$tree/target}" \
        cargo test -q -p carrick-core --test x86_acceleration \
        x86_fork_child_inherits_no_unmapped_absent_terminal) > "$tree.$m.x86.log" 2>&1 || true
    for isa in arm x86; do
        log=$tree.$m.$isa.log
        if grep -q '^test result: FAILED' "$log"; then
            killed="$killed $isa($(grep -m1 -oE 'failed: [^"]+$' "$log" || echo failed))"
        elif ! grep -q '^test result: ok' "$log"; then
            echo "$m NOT RUN on $isa: no test result (see $log)"
            status=1
        fi
    done
    if [ -n "$killed" ]; then
        echo "$m killed by$killed"
    else
        echo "$m SURVIVED (see $tree.$m.*.log)"
        status=1
    fi
done
git -C "$repo" worktree remove --force "$tree"
exit $status
