#!/bin/sh
# What the ladder knows of each program and each call used to be in shared lists. Now each has a file of its own: carrick-ladder's
# src/facts.rs (#4994). This brings a tree with the lists over.
#   run.sh lists          in this tree, for the one commit on main
#   run.sh merge OTHER    merges OTHER, such as origin/main, if one of the two still has the lists
#   run.sh same OLD NEW   says whether the compiler finds the same in both: each program, on which CPU, in which form, and what we
#                         expect of it. Takes a few minutes
# After the first two, look at what is staged and commit it. Once the last branch with lists has landed, this whole folder goes, with
# carrick-ladder's tests/to_facts.rs.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$(git rev-parse --show-toplevel)"
ladder=crates/carrick-ladder
room=$(mktemp -d)
# Only our own worktrees go. Somebody else's may have a folder that is away for now.
trap 'for tree in old new; do git worktree remove --force "$room/$tree" 2>/dev/null || true; done; rm -rf "$room"' EXIT

# The tool, for a tree that has nothing to lose.
build() {
    if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
        echo "run.sh: commit first. This changes the tree" >&2
        exit 1
    fi
    if [ -n "$(git status --porcelain -- "$ladder/programs/facts" "$ladder/calls")" ]; then
        echo "run.sh: this would write over files that git doesn't know, in $ladder/programs/facts or $ladder/calls" >&2
        exit 1
    fi
    rustc --edition 2024 -O -o "$room/to-facts" "$here/to-facts.rs"
}

# A commit with the same tree as $1, but in the new form. $2 is its name here.
new_form() {
    if git cat-file -e "$1:$ladder/programs/facts" 2>/dev/null; then
        git rev-parse "$1^{commit}"
        return
    fi
    mkdir "$room/$2"
    git archive "$1" "$ladder" | tar x -C "$room/$2"
    "$room/to-facts" "$room/$2" >"$room/$2.notes"
    export GIT_INDEX_FILE="$room/$2.index"
    git read-tree "$1"
    git --work-tree="$room/$2" add "$ladder"
    tree=$(git write-tree)
    unset GIT_INDEX_FILE
    git commit-tree "$tree" -p "$1" -m "$2 in the new form"
}

# Everything that the compiler makes of the lists in $1. $2 is its name here.
print() {
    git worktree add -q --detach "$room/$2" "$1"
    for part in src/programs src/early src/refused src/soft_arm64 tests/stumble; do
        cat "$here/prints/$(basename $part).rs" >>"$room/$2/$ladder/$part.rs"
    done
    # Only some branches have this list.
    early="$room/$2/$ladder/src/early.rs"
    if grep -q "^pub [a-z]* RUN_ALREADY: " "$early"; then
        push='for case in RUN_ALREADY.iter() { out.push(format!("RUN_ALREADY\\t{case}")) }'
        sed "s|^ *// RUN_ALREADY\$|$push|" "$early" >"$room/$2.early"
        mv "$room/$2.early" "$early"
    fi
    (
        cd "$room/$2"
        # Not where the environment says: there one tree could get the program of the other.
        CARRICK_LISTS="$room/$2.txt" cargo test --locked -q --target-dir target -p carrick-ladder --test stumble -- \
            --exact what_the_lists_say
    ) >"$room/$2.log" 2>&1 || {
        cat "$room/$2.log" >&2
        exit 1
    }
    # It says first which tree it was built from.
    case $(head -n 1 "$room/$2.txt") in
    "FROM "*"/$2/$ladder") ;;
    *)
        echo "run.sh: cargo ran the program of another tree: $(head -n 1 "$room/$2.txt")" >&2
        exit 1
        ;;
    esac
    tail -n +2 "$room/$2.txt" >"$room/$2.lists"
}

case ${1-} in
lists)
    build
    "$room/to-facts" .
    git add "$ladder"
    ;;
merge)
    build
    other=$(git rev-parse --verify "${2:?which one?}^{commit}")
    base=$(git merge-base HEAD "$other")
    if [ "$base" = "$(git rev-parse HEAD)" ]; then
        echo "run.sh: $2 has all of this branch already" >&2
        exit 1
    fi
    was=$(new_form "$base" base)
    ours=$(new_form HEAD ours)
    theirs=$(new_form "$other" theirs)
    # What the base's lists said already is no news.
    for notes in "$room"/ours.notes "$room"/theirs.notes; do
        if [ -e "$notes" ] && [ -e "$room/base.notes" ]; then grep -vxF -f "$room/base.notes" "$notes" || true; fi
    done
    git read-tree -m -u HEAD "$ours"
    clean=yes
    git merge-recursive "$was" -- "$ours" "$theirs" || clean=no
    echo "$other" >"$(git rev-parse --git-path MERGE_HEAD)"
    echo "Merge ${2} into $(git branch --show-current)" >"$(git rev-parse --git-path MERGE_MSG)"
    if [ "$clean" = no ]; then
        echo "run.sh: these need a person, and then a commit:" >&2
        git diff --name-only --diff-filter=U >&2
        exit 1
    fi
    ;;
same)
    old=$(git rev-parse --verify "${2:?the tree with the lists}^{commit}")
    new=$(git rev-parse --verify "${3:?the tree with the files}^{commit}")
    print "$old" old &
    its=$!
    print "$new" new
    wait "$its"
    if ! diff "$room/old.lists" "$room/new.lists"; then
        echo "run.sh: they aren't the same" >&2
        exit 1
    fi
    echo "the same in both: $(wc -l <"$room/old.lists") lines"
    ;;
*)
    sed -n 's/^# \{0,1\}//p' "$0" >&2
    exit 1
    ;;
esac
