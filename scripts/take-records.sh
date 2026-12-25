#!/bin/sh
# Takes the new records of real Linux out of a run on GitHub and puts them into this tree: `take-records.sh RUN`.
#
# Whoever adds or changes a program has no record of it yet. `ask-linux.sh` gets one, and calls this. If the pull request's
# checks have run already, its records are in their log too: the jobs `records`, `checks` and `native-arm64` print each new one,
# and fail. Then this fetches them. Look at what they say, and commit them.
#
# It writes nothing at all if
# - Linux says something else than a record that is here. If you mean that, delete the old record first.
# - the run had another program than this tree, or ran it in another way. Then the run is too old, or this is the wrong branch.
# - a record isn't whole, or no list of ours has its case.
# - the calls that it notices were asked of another program, or by another `refuses`.
# - the run is of a fork.
# - the run is one of `ask-linux.yml`, and asked about another commit than the one that is here. Such a run is always of `main`, and
#   its name says which commit it asked about.
#
# It takes from each of these jobs that is over, and says so if one isn't. Then call it again later. It needs `gh`.
set -eu
cd "$(dirname "$0")/.."
run=${1:?which run? Its number is in the address of its page}
repo=repos/${GITHUB_REPOSITORY:-carrick-sh/carrick}
# Its programs run with our tests, and what they print becomes our files. So it has to be a run of ours.
from=$(gh api "$repo/actions/runs/$run" --jq '"\(.head_repository.full_name) \(.repository.full_name) \(.head_branch) \(.head_sha[:10]) \(.actor.login) \(.path) \(.display_title | split(" ") | last)"')
read -r of here branch commit who workflow about <<END
$from
END
[ "$of" = "$here" ] || { echo "run $run is of a fork, $of. Nothing is written" >&2; exit 1; }
case $workflow in
.github/workflows/ask-linux.yml*)
    [ "$about" = "$(git rev-parse HEAD)" ] || { echo "run $run is about commit $about, and that isn't here. Nothing is written" >&2; exit 1; }
    echo "run $run asked about this commit, for $who" >&2
    ;;
*) echo "run $run is of $branch at $commit, by $who" >&2 ;;
esac
log=$(mktemp)
trap 'rm -f "$log"' EXIT
jobs=$(gh api --paginate "$repo/actions/runs/$run/jobs?per_page=100" \
    --jq '.jobs[] | select(.name | test("^(native-arm64|checks|records|ask)( |$)")) | "\(.id) \(.status) \(.name)"')
[ -n "$jobs" ] || { echo "run $run has no job that asks Linux" >&2; exit 1; }
while read -r id status name; do
    if [ "$status" = completed ]; then
        # It has colours, and `gh` wants to be told that nobody shows them.
        gh api --allow-escape-sequences "$repo/actions/jobs/$id/logs" >>"$log"
    else
        echo "$name isn't over yet, so none of its records are here" >&2
    fi
done <<END
$jobs
END
cargo run --quiet --locked -p carrick-ladder --bin take_records <"$log"
