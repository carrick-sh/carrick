#!/bin/bash
# Runs named cases alone in the planted `stumble` build, refusing memory and slowing waits at every kind of place:
#   scripts/stumble.sh cut_short epoll_numbers
#
# A full stumble run only visits most cases' places by chance, so a hang or leak at one kind of place (#5792) can slip past until
# much later. Running a case alone with `CARRICK_ALONE=1` forces every kind of place on 1 and 2 CPUs.
#
#   CARRICK_MIN_FREE_GB  stop before building or starting the next case if free disk space is below this many GiB: 20
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

min_free_gb=${CARRICK_MIN_FREE_GB:-20}
[[ $min_free_gb =~ ^[0-9]{1,6}$ ]] || { echo "this is no number: $min_free_gb" >&2; exit 2; }

# Both as one word and as several.
read -ra names <<< "$*"
[ ${#names[@]} -gt 0 ] || { echo "which programs?" >&2; exit 2; }
for name in "${names[@]}"; do
    [[ $name =~ ^[A-Za-z0-9_-]+$ ]] || { echo "this is no name of a program: $name" >&2; exit 2; }
done

target_dir=${CARGO_TARGET_DIR:-target/planted}
flags="--cfg carrick_planted -C force-unwind-tables=yes"

check_disk() {
    local check_path=.
    [ -d "$target_dir" ] && check_path=$target_dir
    local avail_kib
    avail_kib=$(df -Pk "$check_path" 2>/dev/null | awk 'NR==2 { print $4 }')
    if ! [[ $avail_kib =~ ^[0-9]+$ ]]; then
        echo "RED: could not read free disk space for $check_path" >&2
        return 1
    fi
    local avail_gb=$((avail_kib / 1048576))
    local need_kib=$((min_free_gb * 1048576))
    if ((avail_kib < need_kib)); then
        echo "RED: only ${avail_gb} GiB free on $check_path (need at least ${min_free_gb} GiB)" >&2
        return 1
    fi
}

check_disk || exit 1

RUSTFLAGS="$flags" CARGO_TARGET_DIR="$target_dir" \
    cargo test --locked -p carrick-ladder --test stumble --no-run || exit 1

said=$(mktemp -d)
trap 'rm -rf "$said"' EXIT

bad=0
lines=()

for name in "${names[@]}"; do
    check_disk || exit 1
    log=$said/$name.log
    if RUSTFLAGS="$flags" CARGO_TARGET_DIR="$target_dir" \
        CARRICK_ALONE=1 CARRICK_CASE="$name" \
        cargo test --locked -p carrick-ladder --test stumble -- \
            --exact --test-threads=1 --nocapture \
            memory_may_run_out_anywhere every_wait_may_take_a_while \
        > "$log" 2>&1; then
        if grep -q "2 passed; 0 failed" "$log"; then
            status=OK
        else
            cat "$log"
            echo "RED: no test ran for $name"
            status=RED
            bad=1
        fi
    else
        status=RED
        bad=1
    fi

    # Report places tried and places never reached / left out.
    echo "=== $name ($status) ==="
    grep -E "^${name} on [0-9]+ CPUs:|^on [0-9]+ CPUs [0-9]+ of [0-9]+ runs never got to their place$|^left out:" "$log" || true
    if [ "$status" = RED ]; then
        grep -E "panicked at|it still ran|this was |this test has no such case|the test's time is over|FAILED" "$log" || tail -n 30 "$log"
    fi

    summary=$(awk '
        /^on [0-9]+ CPUs [0-9]+ of [0-9]+ runs never got to their place$/ {
            m += $4; t += $6
        }
        END { printf "%d %d\n", t + 0, m + 0 }
    ' "$log")
    read -r tried missed <<< "$summary"
    lines+=("$name: $status — $tried runs tried, $missed never reached")
done

printf '\n'
printf '%s\n' "${lines[@]}"
exit $bad
