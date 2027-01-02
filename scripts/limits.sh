#!/bin/sh
# Warns of the jobs that have used more than 60% of their `timeout-minutes`, all in one line: of one step, GitHub shows only the first
# few warnings. It stops a job at its limit, and then
# nobody hears what it would have said. So a job that comes close has to be split before that.
#
# And it fails if another job has failed, was cancelled or never began. So whoever lands something has one job to look at.
# RESULTS says how each of them ended, as `toJSON(needs)` in the workflow. Only a job that is for documents alone may be skipped,
# and in a quick run those that only the full set has. `scripts/tier.sh` says which of the two a run is, and the last line here repeats it.
#
# In CI it is the job `limits`, the last one of checks.yml. `limits.sh RUN` looks at any run, with the limits that this
# tree has. `limits.sh - WORKFLOW` takes the times from its input, a line for each job: the seconds, or `-`, and its name.
#
# That GitHub doesn't answer is no error. What the workflow file itself lacks is: a limit, a job that `limits` has to wait for,
# or the results.
set -eu
cd "$(dirname "$0")/.."
run=${1:-$GITHUB_RUN_ID}
workflow=${2:-.github/workflows/checks.yml}
silent=
if [ "$run" = - ]; then
    times=$(cat)
elif ! times=$(gh api --paginate "repos/${GITHUB_REPOSITORY:-carrick-sh/carrick}/actions/runs/$run/jobs?per_page=100" \
    --jq '.jobs[] | select(.conclusion != "skipped")
        | "\(if .completed_at then (.completed_at | fromdate) - (.started_at | fromdate) else "-" end) \(.name)"'); then
    echo "::warning::GitHub doesn't say how long the jobs of run $run took, so nobody has looked"
    times='' silent=yes
fi
printf '%s\n' "$times" | awk -v ours="${GITHUB_JOB-}" -v silent="$silent" '
    function wrong(what) { print "::error::" what; bad = 1 }
    # First the workflow. A step may have a limit of its own, further in.
    FNR == NR {
        if (/^jobs:/) in_jobs = 1
        if (in_jobs && /^  [a-z0-9-]+:$/) { job = $1; sub(/:/, "", job); limit[job] = 0 }
        if (/^    timeout-minutes: [0-9]+/) limit[job] = $2
        if (/^    if: needs.what.outputs.code == .false.$/) for_documents[job] = 1
        if (/^    if: needs.what.outputs.full == .true.$/) { for_full[job] = 1; tiers = 1 }
        if (/^    if: needs.what.outputs.batch == .true.$/) { for_batch[job] = 1; has_batch = 1 }
        if (/^    needs: / && job == "limits") { needs = $0 " "; gsub(/[^a-z0-9-]+/, " ", needs) }
        next
    }
    # Then the times. In a matrix the name goes on after the job, as in `miri (jobs-3)`.
    NF {
        seconds = $1; job = $2; sub(/^[^ ]+ /, "")
        if (job == ours) next
        looked = 1
        if (!(job in limit)) { wrong($0 " is no job of this workflow"); next }
        if (seconds == "-") { print "::warning::GitHub does not say when it was over: " $0; next }
        if (!limit[job]) next
        used = sprintf("%.1f of %d minutes, %d%%", seconds / 60, limit[job], seconds / limit[job] / 0.6)
        print used ": " $0
        if (seconds * 10 > limit[job] * 60 * 6) close_ones = close_ones (close_ones ? "; " : "") $0 " (" used ")"
    }
    END {
        if (close_ones) print "::warning title=Close to their limits::Split these jobs: " close_ones
        for (job in limit) {
            if (!limit[job]) wrong(job " has no limit")
            if ("limits" in limit && job != "limits" && !index(needs, " " job " ")) wrong("limits does not wait for " job)
        }
        if (!looked && !silent) wrong("there is no job to look at")
        # Each job has a line with its name, and one further in with its result.
        lines = split(ENVIRON["RESULTS"], line, "\n")
        for (i = 1; i <= lines; i++) {
            split(line[i], word, "\"")
            if (line[i] ~ /^  "[a-z0-9-]+": [{]$/) job = word[2]
            if (line[i] ~ /^    "result": "/) result[job] = word[4]
            if (job == "what" && line[i] ~ /^      "(full|later|batch)": "/) says[word[2]] = word[4]
        }
        if (tiers && (ours || lines) && says["full"] !~ /^(true|false)$/) wrong("nobody says whether this was the full set")
        if (has_batch && (ours || lines) && says["batch"] !~ /^(true|false)$/) wrong("nobody says whether this was a batch")
        for (job in limit) {
            if (job == "limits" || !(ours || lines)) continue
            if (!(job in result)) wrong("nobody says how " job " ended")
            else if (result[job] == "skipped" && job in for_documents) continue
            else if (result[job] == "skipped" && job in for_full && says["full"] == "false") left_out = left_out " " job
            else if (result[job] == "skipped" && job in for_batch && says["batch"] == "false") continue
            else if (result[job] != "success") wrong(job " did not pass: " result[job])
        }
        if (tiers && says["full"] == "true") print "This was the full set for this branch. Only a batch tries every planted mistake."
        if (tiers && says["full"] == "false") {
            what_next = "Only a batch gets all of it."
            if (says["later"] == "true") what_next = "This change needs the full set before it joins a batch: mark the pull request as ready, and re-run all jobs."
            print "::notice title=Quick run::This was a QUICK run, and not the full set: nobody ran" left_out ". Most planted mistakes were left out too: only those that the change is about were tried, and none of the arm64 CPU. " what_next
        }
        exit bad
    }' "$workflow" -
