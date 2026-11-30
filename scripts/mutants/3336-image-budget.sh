#!/usr/bin/env bash
# #3336 mutants of the ring image size rule
# (crates/carrick-el1-image/image_budget.rs). Each mutant is applied in a
# detached worktree at HEAD and the rule's known answers must fail on it.
#   IB1: a headroom equal to the margin is refused (`<` becomes `<=`):
#        an_image_exactly_at_the_margin_fits must fail.
#   IB2: a headroom one byte short of the margin is accepted (the margin
#        check is off by one): an_image_one_byte_inside_the_margin_fails
#        must fail.
#   IB3: an image past its capacity reads as a margin miss
#        (`checked_sub` becomes `saturating_sub`): an_image_at_capacity_is_
#        inside_the_margin_and_past_it_overlaps must fail.
#   IB4: the margin is halved to 8 KiB: the_margin_is_sixteen_kib must fail.
# A mutant counts as killed only when a test result reads FAILED; a build
# error is reported NOT RUN.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
file=crates/carrick-el1-image/image_budget.rs

# Portable in-place edit (GNU and BSD alike). The pattern is literal.
replace() {
    FROM=$1 TO=$2 perl -pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    IB1) replace '    if headroom < margin {' '    if headroom <= margin {' "$2/$file" ;;
    IB2) replace '    if headroom < margin {' '    if headroom + 1 < margin {' "$2/$file" ;;
    IB3) replace '    let Some(headroom) = capacity.checked_sub(loaded) else {' \
        '    let Some(headroom) = Some(capacity.saturating_sub(loaded)) else {' "$2/$file" ;;
    IB4) replace 'pub const RING_IMAGE_MARGIN: u64 = 16 * 1024;' 'pub const RING_IMAGE_MARGIN: u64 = 8 * 1024;' "$2/$file" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$2" diff --quiet; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(IB1 IB2 IB3 IB4); fi
for m in "${mutants[@]}"; do
    tree=$(mktemp -d)
    git -C "$repo" worktree add -q --detach "$tree" HEAD
    mutate "$m" "$tree"
    if (cd "$tree" && CARGO_TARGET_DIR="${MUTANT_TARGET_DIR:-$tree/target}" \
        cargo test -q -p carrick-el1-image --lib image_budget) > "$tree.log" 2>&1; then
        echo "$m SURVIVED (see $tree.log)"
        status=1
    elif grep -q '^test result: FAILED' "$tree.log"; then
        echo "$m killed: $(grep -m1 -oE 'image_budget::tests::[a-z_]+' "$tree.log" || echo 'test failed')"
    else
        echo "$m NOT RUN: no failing test result (see $tree.log)"
        status=1
    fi
    git -C "$repo" worktree remove --force "$tree"
done
exit $status
