#!/bin/bash
# Runs a program in our kernel many times, beside busy processes: `many-times.sh preemptsigstorm stopmatrix-clocks`.
#
# A program that has just begun to count is green once in its pull request, and then every run after it depends on it. One that is right
# only most of the time is red a few hours later, in somebody else's change (#5744, #5745). So whoever brings one, or changes one, runs it
# often before that. `many-times.yml` does it on the soft arm64 CPU, and this script on the machine that you have.
#
# A round is what its own test does with this one case, on each number of CPUs that the test takes for it. It goes on after a red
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
# The tests that take one case. Each program belongs to one of them.
tests=("slice3 cases_that_run_already_a_e" "slice3 cases_that_run_already_f_m" "slice3 cases_that_run_already_n_r" "slice3 cases_that_run_already_s" "slice3 cases_that_run_already_t_z" "children programs_from_the_manuals" "children programs_that_only_need_children")
round_of() { CARRICK_ALONE=yes CARRICK_CASE=$1 cargo test --quiet --locked -p carrick-ladder --test "$2" -- --exact "$3"; }
# A round of this case. The first one finds its test, and a file keeps it, because the bash of a Mac has no named arrays. Any other test
# says that it has no such case, before it starts a machine.
one() {
    local name=$1 each test
    if [ -e "$said/test.$name" ]; then
        read -ra test < "$said/test.$name"
        round_of "$name" "${test[@]}"
        return
    fi
    for each in "${tests[@]}"; do
        read -ra test <<< "$each"
        round_of "$name" "${test[@]}" > "$said/first" 2>&1
        local ended=$?
        grep -q "this test has no such case" "$said/first" && continue
        echo "$each" > "$said/test.$name"
        cat "$said/first"
        return "$ended"
    done
    echo "none of these tests has this case: ${tests[*]}"
    return 1
}
cargo test --locked -p carrick-ladder --test slice3 --test children --no-run || exit 1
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
            [ -e "$said/red.$name" ] || { echo "$name, round $round:"; cat "$log"; }
            echo "$round" >> "$said/red.$name"
        fi
    done
done
for name in "${names[@]}"; do
    red=$(cat "$said/red.$name" 2> /dev/null | grep -c "") green=$(grep -cx -e "$name" "$said/green" 2> /dev/null)
    line="$name: $red of $((red + green)) rounds were red, beside $busy busy processes"
    ((red + green == rounds)) || { bad=1; line+=". NOT ALL: $rounds were asked for, and $seconds seconds were over"; }
    ((red == 0 && red + green > 0)) || bad=1
    lines+=("$line")
done
printf '%s\n' "" "${lines[@]}"
exit $bad
