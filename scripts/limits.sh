#!/bin/sh
# Warns of each job of a run of checks.yml that has used more than 70% of its `timeout-minutes`. GitHub kills a job at
# its limit, and then nobody hears what it would have said. So a job that comes close has to be split before that.
# `limits.sh RUN` looks at any run that is over. In CI it's the last job of the run that it looks at.
set -eu
cd "$(dirname "$0")/.."
run=${1:-$GITHUB_RUN_ID}
limits=$(awk '/^  [a-z0-9-]+:$/ { job = $1 } $1 == "timeout-minutes:" { print job $2 }' .github/workflows/checks.yml)
jobs=$(gh api "repos/${GITHUB_REPOSITORY:-carrick-sh/carrick}/actions/runs/$run/jobs?per_page=100" \
    --jq '.jobs[] | select(.conclusion != "skipped")
        | "\(if .completed_at then (.completed_at | fromdate) - (.started_at | fromdate) else "-" end) \(.name)"')
printf '%s\n' "$jobs" | awk -v limits="$limits" -v ours="${GITHUB_JOB-}" '
    BEGIN {
        n = split(limits, all, "\n")
        for (i = 1; i <= n; i++) { split(all[i], one, ":"); limit[one[1]] = one[2] }
    }
    # In a matrix the name goes on after the job, as in `miri-jobs (kills_at_any_time)`.
    { seconds = $1; job = $2; sub(/^[^ ]+ /, "") }
    job == ours { next }
    seconds == "-" { print "::error::" $0 " is not over. It belongs into `needs`"; wrong = 1; next }
    !(job in limit) { print "::error::checks.yml has no limit for " $0; wrong = 1; next }
    {
        used = sprintf("%.1f of %d minutes, %d%%", seconds / 60, limit[job], seconds / limit[job] / 0.6)
        print used ": " $0
        if (seconds > limit[job] * 60 * 0.7) print "::warning title=Split this job::" $0 " has used " used
    }
    END { exit wrong }'
