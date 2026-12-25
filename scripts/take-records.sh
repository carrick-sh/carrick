#!/bin/sh
# Takes the new records of real Linux out of a run on GitHub and puts them into this tree: `take-records.sh RUN`.
#
# Whoever adds or changes a program has no record of it yet. So GitHub's machines ask Linux: the jobs `records`, `checks`
# and `native-arm64` print each new record, and fail. Then this fetches them. Look at what they say, and commit them.
#
# If Linux says something else than a record that is here, that one stays as it is, and this fails at the end and names it. If you
# mean the new one, delete the old record first. The log also says which calls nobody could refuse, and this repeats it.
#
# It writes nothing at all if
# - the run had another program than this tree, or ran it in another way. Then the run is too old, or this is the wrong branch.
# - a record isn't whole, or no list of ours has its case.
# - the calls that it notices were asked of another program, or by another `refuses`.
# - the run is of a fork.
#
# It takes from each of these jobs that is over, and says so if one isn't. Then call it again later. It needs `gh`.
set -eu
cd "$(dirname "$0")/.."
run=${1:?which run? Its number is in the address of its page}
repo=repos/${GITHUB_REPOSITORY:-carrick-sh/carrick}
# Its programs run with our tests, and what they print becomes our files. So it has to be a run of ours.
from=$(gh api "$repo/actions/runs/$run" --jq '"\(.head_repository.full_name) \(.repository.full_name) \(.head_branch) \(.head_sha[:10]) \(.actor.login)"')
read -r of here branch commit who <<END
$from
END
[ "$of" = "$here" ] || { echo "run $run is of a fork, $of. Nothing is written" >&2; exit 1; }
echo "run $run is of $branch at $commit, by $who" >&2
log=$(mktemp)
trap 'rm -f "$log"' EXIT
jobs=$(gh api --paginate "$repo/actions/runs/$run/jobs?per_page=100" \
    --jq '.jobs[] | select(.name | test("^(native-arm64|checks|records)( |$)")) | "\(.id) \(.status) \(.name)"')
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
