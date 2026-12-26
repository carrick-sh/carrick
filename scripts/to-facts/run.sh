#!/bin/sh
# What the ladder knows of each program and each call used to be in shared lists. Now each has a file of its own: carrick-ladder's
# src/facts.rs (#4994). And in docs/linux.md an empty line keeps the entries apart, where a table had them side by side. This brings
# a tree with the old form of either over.
#   run.sh lists          in this tree, for the one commit on main
#   run.sh merge OTHER    merges OTHER, such as origin/main, if one of the two still has an old form
#   run.sh same OLD NEW   says whether the page has the same words in both, and the compiler finds the same: each program, on which
#                         CPU, in which form, and what we expect of it. Takes a few minutes
#   run.sh words OLD NEW  only the page
# After the first two, look at what is staged and commit it. Once the last branch with lists has landed, this whole folder goes, with
# carrick-ladder's tests/to_facts.rs.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$(git rev-parse --show-toplevel)"
ladder=crates/carrick-ladder
page=docs/linux.md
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
    mkdir "$room/$2"
    git archive "$1" "$ladder" "$page" | tar x -C "$room/$2"
    "$room/to-facts" "$room/$2" >"$room/$2.notes"
    export GIT_INDEX_FILE="$room/$2.index"
    git read-tree "$1"
    git --work-tree="$room/$2" add "$ladder" "$page"
    tree=$(git write-tree)
    unset GIT_INDEX_FILE
    if [ "$tree" = "$(git rev-parse "$1^{tree}")" ]; then
        git rev-parse "$1^{commit}"
        return
    fi
    git commit-tree "$tree" -p "$1" -m "$2 in the new form"
}

# Each word of the page in $1, in its order. A table says "both" for a call and has a head, a list says "Why", and the names of the
# calls without code are gone, because they are all that the list of the others lacks.
words() {
    git show "$1:$page" | sed -E '
        /^\| (Call \| CPU|Where \| What a program notices) \|/d
        /^- (On both CPUs|Only on x86-64): `/d
        /^code yet:$/d
        s/ For these there is a place in the kernel, but no$//
        s/^These work.*:$/These work/
        s/^the (table|list) above\.$/the list above/
        s/^(\| `[a-z0-9_]+` \|) both \|/\1/
        s/^(\| `[a-z0-9_]+` \|) x86-64 \|/\1 only on x86-64/
        s/^  \*Why:\* //' | tr -cs '[:alnum:]_`' '\n'
}
same_words() {
    words "$1" >"$room/old.words"
    words "$2" >"$room/new.words"
    if ! diff "$room/old.words" "$room/new.words"; then
        echo "run.sh: $page doesn't say the same" >&2
        exit 1
    fi
    echo "$page says the same in both: $(wc -l <"$room/old.words") words"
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
    git add "$ladder" "$page"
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
same | words)
    old=$(git rev-parse --verify "${2:?the tree in the old form}^{commit}")
    new=$(git rev-parse --verify "${3:?the tree in the new form}^{commit}")
    same_words "$old" "$new"
    if [ "$1" = words ]; then exit; fi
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
