#!/usr/bin/env bash
# #3408 mutants of the reservation placeholder and the native fork's
# inheritance of absent words. Each mutant is applied in turn in one detached
# worktree at HEAD, and the witness it names must fail on it:
#   mmu:  carrick-mmu-core aarch64::tests::reserve_placeholder_tags_the_arena_
#         and_every_other_edit_drops_the_tag
#   arm:  carrick-el1-linux mm_portal::tests::owner_fork_child_drops_only_
#         reservation_placeholders (the production owner fork entry)
#   x86:  carrick-core x86_acceleration fork_cow::x86_fork_child_inherits_
#         every_absent_word
#   PH1: the child inherits a placeholder (main's rule): arm.
#   PH2: the child drops every absent word (6423cd1fe's rule, which SIGSEGVed
#        the HVF child on its inherited heap): arm and x86.
#   PH3: AArch64 never sees a placeholder: arm.
#   PH4: no edit drops the tag: mmu.
#   PH5: fork arming drops the tag: mmu.
#   PH6: reserve_placeholder tags nothing: mmu.
#   PH7: x86 reads every absent word as a placeholder: x86.
#   PH8: fork clears the parent's placeholder too: arm (the parent keeps
#        every word).
# A mutant counts as killed only when a test result reads FAILED; a build
# error is reported NOT RUN.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
fork=crates/carrick-core/src/mm/fork.rs
mmu=crates/carrick-mmu-core/src/aarch64.rs
arm_mmu=crates/carrick-mmu-core/src/aarch64/owner_fork.rs
trait_mmu=crates/carrick-mmu-core/src/owner_mmu.rs

# Portable in-place edit (GNU and BSD alike). The pattern is literal and
# may span lines; the first match in the file is replaced.
replace() {
    FROM=$1 TO=$2 perl -0777 -pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    PH1) replace '        return Ok((descriptor, 0));
    }
    if B::is_absent_unowned(descriptor) {' '        return Ok((descriptor, descriptor));
    }
    if B::is_absent_unowned(descriptor) {' "$2/$fork" ;;
    PH2) replace '    if B::is_absent_unowned(descriptor) {
        return Ok((descriptor, descriptor));' '    if B::is_absent_unowned(descriptor) {
        return Ok((descriptor, 0));' "$2/$fork" ;;
    PH3) replace 'crate::aarch64::terminal_descriptor_is_reservation_placeholder(word)' 'false && word == 0' "$2/$arm_mmu" ;;
    PH4) replace '    if desc & SW_RESERVATION_PLACEHOLDER != 0 && desc & VALID == 0 {' \
        '    if false && desc & SW_RESERVATION_PLACEHOLDER != 0 && desc & VALID == 0 {' "$2/$mmu" ;;
    PH5) replace '        if matches!(op, PtOp::ForkReadOnly) {
            return None;
        }
        let untagged' '        let untagged' "$2/$mmu" ;;
    PH6) replace 'self.write_desc(location, descriptor | SW_RESERVATION_PLACEHOLDER)?;' \
        'self.write_desc(location, descriptor)?;' "$2/$mmu" ;;
    PH7) replace '    fn is_reservation_placeholder(_word: u64) -> bool {
        false' '    fn is_reservation_placeholder(_word: u64) -> bool {
        true' "$2/$trait_mmu" ;;
    PH8) replace '        return Ok((descriptor, 0));
    }
    if B::is_absent_unowned(descriptor) {' '        return Ok((0, 0));
    }
    if B::is_absent_unowned(descriptor) {' "$2/$fork" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$2" diff --quiet; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

witness() {
    case $1 in
    mmu) echo "-p carrick-mmu-core --lib reserve_placeholder_tags_the_arena_and_every_other_edit_drops_the_tag" ;;
    arm) echo "-p carrick-el1-linux --lib owner_fork_child_drops_only_reservation_placeholders" ;;
    x86) echo "-p carrick-core --test x86_acceleration x86_fork_child_inherits_every_absent_word" ;;
    esac
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(PH1 PH2 PH3 PH4 PH5 PH6 PH7 PH8); fi
tree=$(mktemp -d)
git -C "$repo" worktree add -q --detach "$tree" HEAD
for m in "${mutants[@]}"; do
    git -C "$tree" checkout -q -- .
    mutate "$m" "$tree"
    killed=""
    for w in mmu arm x86; do
        log=$tree.$m.$w.log
        # shellcheck disable=SC2046
        (cd "$tree" && CARGO_TARGET_DIR="${MUTANT_TARGET_DIR:-$tree/target}" \
            cargo test -q $(witness "$w")) > "$log" 2>&1 || true
        if grep -q '^test result: FAILED' "$log"; then
            killed="$killed $w($(grep -m1 -oE 'failed: [^"]+$|panicked at [^ ]+' "$log" || echo failed))"
        elif ! grep -q '^test result: ok' "$log"; then
            echo "$m NOT RUN on $w: no test result (see $log)"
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
