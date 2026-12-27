#!/bin/sh
# Which checks does this push get? The job `what` in checks.yml asks this first:
#   tier.sh BRANCH DRAFT < FILES
# BRANCH is the pull request's, and DRAFT is `true` or `false`, as GitHub says it. FILES has what the change touches, a line for each file.
# A renamed one has both names, with a tab between them.
#
# It prints three lines for the workflow:
#   code=false    text alone. Only the job `documents` runs.
#   full=true     everything runs. If not, then only what takes about ten minutes: the quick set.
#   later=true    this run is quick, and the change needs the full set before it joins a batch.
#
# A batch always gets the full set, because `main` moves only from there. So does a change of anything that `scripts/quick.list` doesn't
# name, as soon as its pull request is no draft any more. A draft gets the quick set at each push (owner, 2026-12-27).
#
# A list that names something that isn't there is an error, and so is a word that nobody understands. `tests/tiers.rs` tries all this.
set -eu
cd "$(dirname "$0")/.."
list=scripts/quick.list
branch=${1-}
draft=${2-}
wrong() {
    echo "tier.sh: $1" >&2
    exit 1
}
[ -n "$branch" ] || wrong "which branch?"
case $draft in
true | false) ;;
*) wrong "a pull request is a draft or not, \`true\` or \`false\`, and not \"$draft\"" ;;
esac
some=
while IFS= read -r line; do
    case $line in
    '' | '#'*) continue ;;
    */) [ -d "$line" ] || wrong "$list has \"$line\", and there is no such folder" ;;
    *) [ -f "$line" ] || wrong "$list has \"$line\", and there is no such file" ;;
    esac
    some=yes
done < "$list"
[ -n "$some" ] || wrong "$list names nothing"

# `text`, `quick` or `sensitive`: the worst of all files. No file at all is something that nobody knows.
kind=$(awk -F '\t' '
    FNR == NR {
        if ($0 == "" || /^#/) next
        if (/\/$/) folder[$0]
        else {
            file[$0]
            # The folder that belongs to `b.rs` is `b/`.
            if (sub(/\.rs$/, "/")) folder[$0]
        }
        next
    }
    {
        for (i = 1; i <= NF; i++) {
            any = 1
            if ($i !~ /^(docs\/.*|[A-Z]+)\.md$/) code = 1
            known = $i in file
            for (its in folder) if (index($i, its) == 1) known = 1
            if (!known) sensitive = 1
        }
    }
    END { print !any ? "sensitive" : !code ? "text" : sensitive ? "sensitive" : "quick" }' "$list" -)

code=true full=false later=false
case $kind:$branch:$draft in
text:*) code=false ;;
*:batch/*) full=true ;;
sensitive:*:false) full=true ;;
sensitive:*:true) later=true ;;
esac
printf '%s\n' "code=$code" "full=$full" "later=$later"
