#!/bin/sh
# Which checks does this push get? The job `what` in checks.yml asks this first:
#   tier.sh BRANCH DRAFT < FILES
# BRANCH is the pull request's, and DRAFT is `true` or `false`, as GitHub says it. FILES has what the change touches, a line for each file.
# A renamed one has both names, with a tab between them.
#
# It prints five lines for the workflow:
#   code=false     text alone. Only the job `documents` runs.
#   full=true      everything runs. If not, then only what takes about ten minutes: the quick set.
#   later=true     this run is quick, and the change needs the full set before it joins a batch.
#   records=true   the change touches `crates/carrick-ladder/` (or its file list is empty) and is no batch: check records first.
#   batch=true     this is a `batch/*` branch with code changes: run batch-only jobs (such as `official-images`).
#
# A batch always gets the full set, because `main` moves only from there. So does a change of anything that `scripts/quick.list` doesn't
# name, and that is no text, as soon as its pull request is no draft any more. A draft gets the quick set at each push (owner, 2026-12-27).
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
    'not '*) line=${line#not } ;;
    *) some=yes ;;
    esac
    case $line in
    */) [ -d "$line" ] || wrong "$list has \"$line\", and there is no such folder" ;;
    *) [ -f "$line" ] || wrong "$list has \"$line\", and there is no such file" ;;
    esac
done < "$list"
[ -n "$some" ] || wrong "$list names nothing"
# `b.rs` stands for the folder `b/` too. With both, or with a line and its `not`, nobody would know which one counts.
twice=$(sed -n '/^#/d; s/^not //; s/\.rs$/\//; /./p' "$list" | sort | uniq -d)
[ -z "$twice" ] || wrong "$list says more than once what these are: $twice"

# `text`, `quick` or `sensitive`: the worst of all files. No file at all is something that nobody knows.
# Second word: whether any changed file (old or new name) is under `crates/carrick-ladder/`, or the list is empty.
both=$(awk -F '\t' '
    FNR == NR {
        if ($0 == "" || /^#/) next
        is = sub(/^not /, "") ? "not" : "quick"
        if (/\/$/) folder[$0] = is
        else {
            file[$0] = is
            # The folder that belongs to `b.rs` is `b/`.
            if (sub(/\.rs$/, "/")) folder[$0] = is
        }
        next
    }
    {
        for (i = 1; i <= NF; i++) {
            any = 1
            if (index($i, "crates/carrick-ladder/") == 1) ladder = 1
            if ($i ~ /^(docs\/.*|[A-Z]+)\.md$/) continue
            code = 1
            known = $i in file && file[$i] == "quick"
            refused = $i in file && file[$i] == "not"
            for (its in folder) if (index($i, its) == 1) {
                if (folder[its] == "not") refused = 1
                else known = 1
            }
            if (!known || refused) sensitive = 1
        }
    }
    END { print (!any ? "sensitive" : !code ? "text" : sensitive ? "sensitive" : "quick"), (!any || ladder ? "true" : "false") }' "$list" -)
kind=${both% *}
has_ladder=${both#* }
case $kind in
text | quick | sensitive) ;;
*) wrong "awk answered unknown kind \"$kind\"" ;;
esac
case $has_ladder in
true | false) ;;
*) wrong "awk answered unknown ladder flag \"$has_ladder\"" ;;
esac

code=true full=false later=false records=false batch=false
case $kind:$branch:$draft in
text:*) code=false ;;
*:batch/*) full=true batch=true ;;
sensitive:*:false) full=true ;;
sensitive:*:true) later=true ;;
esac
if [ "$code" = true ] && [ "$has_ladder" = true ]; then
    case $branch in
    batch/*) ;;
    *) records=true ;;
    esac
fi
printf '%s\n' "code=$code" "full=$full" "later=$later" "records=$records" "batch=$batch"
