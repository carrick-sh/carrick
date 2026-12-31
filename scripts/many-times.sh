#!/bin/bash
# Runs a program in our kernel many times, beside busy processes: `many-times.sh preemptsigstorm stopmatrix-clocks`.
#
# A program that has just begun to count is green once in its pull request, and then every run after it depends on it. One that is right
# only most of the time is red a few hours later, in somebody else's change (#5744, #5745). So whoever brings one, or changes one, runs it
# often before that. `many-times.yml` does it on the soft arm64 CPU, and this script on the machine that you have.
#
# A round is what `cases_that_run_already` does with this one case, on each number of CPUs that its facts name. It goes on after a red
# round, says how many were red, and shows the first of each program. It never runs a round again to get it green.
#
#   CARRICK_ROUNDS   how many rounds for each program: 50
#   CARRICK_BUSY     how many busy processes beside it: 16
#   CARRICK_SECONDS  so long after the build no new round begins: 1200. Fewer rounds than asked for are red, and the last lines say so
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
rounds=${CARRICK_ROUNDS:-50} busy=${CARRICK_BUSY:-16} seconds=${CARRICK_SECONDS:-1200}
for number in "$rounds" "$busy" "$seconds"; do
    [[ $number =~ ^[0-9]{1,4}$ ]] || { echo "this is no number: $number" >&2; exit 2; }
done
# Both as one word and as several.
read -ra names <<< "$*"
[ ${#names[@]} -gt 0 ] || { echo "which programs?" >&2; exit 2; }
for name in "${names[@]}"; do
    [[ $name =~ ^[A-Za-z0-9_-]+$ ]] || { echo "this is no name of a program: $name" >&2; exit 2; }
done
one() { CARRICK_ALONE=yes CARRICK_CASE=$1 cargo test --quiet --locked -p carrick-ladder --test slice3 -- --exact cases_that_run_already; }
cargo test --locked -p carrick-ladder --test slice3 --no-run || exit 1
SECONDS=0

said=$(mktemp -d)
beside=()
trap 'kill "${beside[@]}" 2> /dev/null' EXIT
for ((n = 0; n < busy; n++)); do
    # It looks for this script now and then, because nobody can clean up after `kill -9`.
    while kill -0 $$ 2> /dev/null; do for ((k = 0; k < 100000; k++)); do :; done; done &
    beside+=($!)
done
bad=0 lines=()
for ((round = 1; round <= rounds; round++)); do
    for name in "${names[@]}"; do
        ((SECONDS < seconds)) || break 2
        log=$said/$name.$round
        if one "$name" > "$log" 2>&1; then
            # A name that the test doesn't know, or no test at all, must not look like a green round.
            grep -q "1 passed; 0 failed" "$log" || { cat "$log"; echo "RED: no test ran for $name"; exit 1; }
            echo "$name" >> "$said/green"
        else
            echo "$name, round $round:"; if [ -e "$said/red.$name" ]; then grep -ao "[a-z0-9_]*[^:]\{0,40\}: two seconds, and a [a-z]* stop: [^]]*\]" "$log" | sort -u; else cat "$log"; fi
            echo "$round" >> "$said/red.$name"
        fi
    done
done
for name in "${names[@]}"; do
    red=$(cat "$said/red.$name" 2> /dev/null | wc -l) green=$(grep -cx -e "$name" "$said/green" 2> /dev/null)
    line="$name: $red of $((red + green)) rounds were red, beside $busy busy processes"
    ((red + green == rounds)) || { bad=1; line+=". NOT ALL: $rounds were asked for, and $seconds seconds were over"; }
    ((red == 0 && red + green > 0)) || bad=1
    lines+=("$line")
done
printf '%s\n' "" "${lines[@]}"
exit $bad
