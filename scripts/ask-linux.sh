#!/bin/sh
# Asks real Linux about some programs, on both CPUs, and puts their records into this tree: `ask-linux.sh openat rename`.
#
# A new program has no record yet, and a changed one needs a new one. GitHub's machines have real Linux on both CPUs. So this
# starts a run there that asks about these programs and does nothing else (`ask-linux.yml`), waits for it, and takes the
# records out of it (`take-records.sh`). Look at what they say, and commit them.
#
# The programs have to be committed and pushed, and to be on our lists. No pull request is needed, and none of its checks. The run
# is always one of `main`'s workflow, and is told which commit to ask about: the one that is here.
#
#   ask-linux.sh NAME...          a program, or one of its cases
#   ask-linux.sh --run            the same with a run that somebody else has started for the commit that is here, or starts now. If
#                                 there are several, it takes the last one
#   ask-linux.sh --run NUMBER     the same with that one
#   ask-linux.sh --here NAME...   asks the Linux of this machine, and only prints what it says. GitHub's machines do this. It
#                                 needs Docker
#
# If Linux says something else than a record that is here, this fails and shows both. It needs `gh`.
#
# GitHub's machines run Linux 7.0, so they cannot renew a second record for an older release (such as `*-linux-6.12.json`).
# On a machine running that release, delete the stale older record, run `scripts/ask-linux.sh --here NAME > log 2>&1` (the
# records go to stderr), and then `cargo run --locked -p carrick-ladder --bin take_records < log`. To add the first
# older-Linux record for a CPU, add the version and CPU to `otherwise_on_linux` first.
set -eu
cd "$(dirname "$0")/.."
name=carrick-sh/carrick
repo=repos/${GITHUB_REPOSITORY:-$name}
known() { cargo run --quiet --locked -p carrick-ladder --bin take_records -- --known "$@"; }

case ${1:?which programs?} in
--here)
    shift
    # A trial, and not for `main` (#5143): nobody is asked about, and nothing is recorded. It refuses to run anywhere but at GitHub's.
    [ "${GITHUB_ACTIONS-} ${RUNNER_ENVIRONMENT-}" = "true github-hosted" ] || { echo "this trial runs only on a machine of GitHub's" >&2; exit 1; }
    # `often` instead: one program many times, in Docker and without.
    [ "$1" != often ] || exec scripts/trial-often.sh futex_requeue 400
    cargo build --locked -p carrick-ladder --example direct_trial
    exec sudo GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
        unshare --mount --propagation private target/debug/examples/direct_trial
    ;;
--run)
    run=${2-}
    here=$(git rev-parse HEAD)
    tries=0
    while [ -z "$run" ]; do
        # The name of a run ends with its commit, and the last run comes first.
        run=$(gh api "$repo/actions/workflows/ask-linux.yml/runs?per_page=100" \
            --jq "[.workflow_runs[] | select((.display_title | split(\" \") | last) == \"$here\")] | .[0].id // empty") || run=
        [ -z "$run" ] || break
        tries=$((tries + 1))
        [ "$tries" -lt 30 ] || { echo "GitHub tells of no run about $here, after five minutes. Is that the commit that somebody asked about?" >&2; exit 1; }
        sleep 10
    done
    ;;
-*) echo "what is $1?" >&2; exit 1 ;;
*)
    known "$@"
    new=$(git status --porcelain -- crates/carrick-ladder/programs crates/carrick-ladder/src)
    [ -z "$new" ] || { printf 'GitHub asks about what is committed, and this is not:\n%s\n' "$new" >&2; exit 1; }
    here=$(git rev-parse HEAD)
    gh api "$repo/commits/$here" --jq .sha >/dev/null || { echo "GitHub doesn't have $here. Push it first" >&2; exit 1; }
    # It answers with the address of the run.
    page=$(gh workflow run ask-linux.yml --repo "${repo#repos/}" --ref main \
        --raw-field "programs=$*" --raw-field "commit=$here") || {
        cat >&2 <<END
No run was started, and above is why. If you may not start one, ask somebody who may: ask-linux.yml on main, with the programs
"$*" and the commit $here. Then: $0 --run NUMBER
END
        exit 1
    }
    run=${page##*/}
    [ -n "$run" ] || { echo "a run has begun, and this \`gh\` doesn't say which. Look for its number, and then: $0 --run NUMBER" >&2; exit 1; }
    ;;
esac
case $run in
'' | *[!0-9]*) echo "\"$run\" is no number of a run" >&2; exit 1 ;;
esac

echo "waiting for run $run" >&2
here=$(git rev-parse HEAD)
failed=0
while :; do
    # The run's name ends with the commit. `take-records.sh` looks at that too, before it writes anything.
    if said=$(gh api "$repo/actions/runs/$run" --jq '"\(.status) \(.conclusion) \(.html_url) \(.display_title | split(" ") | last)"'); then
        failed=0
        read -r state conclusion page of <<END
$said
END
        [ "$of" = "$here" ] || { echo "run $run is about commit $of, and here is $here. Nothing is written" >&2; exit 1; }
        [ "$state" != completed ] || break
    else
        # The run goes on, whether GitHub answers or not.
        failed=$((failed + 1))
        [ "$failed" -lt 30 ] || { echo "GitHub doesn't answer any more. Later: $0 --run $run" >&2; exit 1; }
    fi
    sleep 10
done
scripts/take-records.sh "$run"
[ "$conclusion" = success ] || { echo "but not all is well with it: $conclusion $page" >&2; exit 1; }
