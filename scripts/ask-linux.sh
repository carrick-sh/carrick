#!/bin/sh
# Asks real Linux about some programs, on both CPUs, and puts their records into this tree: `ask-linux.sh openat rename`.
#
# A new program has no record yet, and a changed one needs a new one. GitHub's machines have real Linux on both CPUs. So this
# starts a run there that asks about these programs and does nothing else (`ask-linux.yml`), waits for it, and takes the
# records out of it (`take-records.sh`). Look at what they say, and commit them.
#
# The programs have to be committed and pushed, and to be on our lists. No pull request is needed, and none of its checks.
#
#   ask-linux.sh NAME...          a program, or one of its cases
#   ask-linux.sh --run NUMBER     the same with a run that somebody else has started
#   ask-linux.sh --here NAME...   asks the Linux of this machine, and only prints what it says. GitHub's machines do this. It
#                                 needs Docker
#
# If Linux says something else than a record that is here, this fails and shows both. It needs `gh`.
set -eu
cd "$(dirname "$0")/.."
name=carrick-sh/carrick
repo=repos/${GITHUB_REPOSITORY:-$name}
known() { cargo run --quiet --locked -p carrick-ladder --bin take_records -- --known "$@"; }

case ${1:?which programs?} in
--here)
    shift
    # As one word, or as several.
    CARRICK_ASK="$*" exec cargo test --locked -p carrick-ladder --test native -- --nocapture --exact \
        a_child_does_what_process_1_does \
        early::the_records_are_what_linux_says \
        native_linux_agrees_with_the_record
    ;;
--run) run=${2:?which run? Its number is in the address of its page} ;;
-*) echo "what is $1?" >&2; exit 1 ;;
*)
    known "$@"
    branch=$(git symbolic-ref --quiet --short HEAD) || { echo "this is no branch, and GitHub needs its name" >&2; exit 1; }
    new=$(git status --porcelain -- crates/carrick-ladder/programs crates/carrick-ladder/src)
    [ -z "$new" ] || { printf 'GitHub asks about what is committed, and this is not:\n%s\n' "$new" >&2; exit 1; }
    there=$(gh api "$repo/git/ref/heads/$branch" --jq .object.sha) || there=
    [ "$there" = "$(git rev-parse HEAD)" ] || { echo "push $branch first: GitHub has another commit of it, or none" >&2; exit 1; }
    # It answers with the address of the run.
    page=$(gh workflow run ask-linux.yml --repo "${repo#repos/}" --ref "$branch" --raw-field "programs=$*") || {
        echo "Somebody else may be allowed to start it, on $branch with the programs \"$*\". Then: $0 --run NUMBER" >&2
        exit 1
    }
    run=${page##*/}
    ;;
esac
case $run in
'' | *[!0-9]*) echo "\"$run\" is no number of a run" >&2; exit 1 ;;
esac

echo "waiting for run $run" >&2
while state=$(gh api "$repo/actions/runs/$run" --jq '"\(.status) \(.conclusion) \(.html_url)"') && [ "${state%% *}" != completed ]; do
    sleep 10
done
scripts/take-records.sh "$run"
case $state in
"completed success "*) ;;
*) echo "but not all is well with it: ${state#completed }" >&2; exit 1 ;;
esac
