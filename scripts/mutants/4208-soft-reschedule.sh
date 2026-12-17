#!/usr/bin/env bash
# soft-a64-dispatch, suite=soft, ignored=true. Use the runtime lane’s production EL1 image.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
src=crates/carrick-softcpu-aarch64-host/src/facade.rs
git diff --quiet HEAD -- "$src" || exit 2
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
CARRICK_A64_ELF=$(just _soft-a64-el1 "$logs")
export CARRICK_A64_ELF
export CARRICK_ALLOW_LOAD=1
test_name=soft_zone_host_futex_wake_reaches_the_parked_ring_waiter

load_pid=
cleanup() {
    if [[ -n $load_pid ]]; then
        kill "$load_pid" 2>/dev/null || true
        wait "$load_pid" 2>/dev/null || true
    fi
    git restore --source=HEAD -- "$src"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
run_wake() {
    CARRICK_RUN_ID="4208-$1" timeout 300 cargo test --locked --release \
        -p carrick-softcpu-aarch64-host --test soft_zone -- \
        --ignored --exact "$test_name" --nocapture > "$logs/$1.log" 2>&1
}
yes > /dev/null &
load_pid=$!
for i in {1..10}; do
    run_wake "head-$i"
    grep -Fq 'test result: ok. 1 passed' "$logs/head-$i.log"
done
echo "$test_name: 10/10 under load"
kill "$load_pid"
wait "$load_pid" || true
load_pid=

for site in double ring present; do
    git restore --source=HEAD -- "$src"
    case "$site" in
        double)
            sed -i '/^        self\.seat\.control\.request_reschedule();$/a\        self.seat.kick();' "$src"
            delta=$'1\t0'
            assertion='the futex wake issued a raw cancellation'
            ;;
        ring)
            sed -i '/^        self\.seat\.ring();$/d' "$src"
            delta=$'0\t1'
            assertion='the futex wake must notify WFI'
            ;;
        present)
            sed -i '/^                                self\.present_reschedule();$/d' "$src"
            delta=$'0\t1'
            assertion='the running seat must recheck scheduler debt before reentry'
            ;;
    esac
    [[ $(git diff --numstat -- "$src") == "$delta"$'\t'"$src" ]] || exit 2
    rc=0
    run_wake "$site" || rc=$?
    if [[ $rc != 101 ]] || ! grep -Fq "    $test_name" "$logs/$site.log" ||
       ! grep -Fq "$assertion" "$logs/$site.log"; then
        echo "$site: no matching assertion (exit $rc)"
        cat "$logs/$site.log"
        exit 1
    fi
    echo "$site: KILLED (exit $rc)"
    grep -F "$assertion" "$logs/$site.log"
done
