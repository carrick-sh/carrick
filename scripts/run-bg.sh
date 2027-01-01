#!/bin/bash
# Bounded wrapper for long checks: gives a wall-clock limit, ends the whole process group on
# timeout or --stop, keeps the log, refuses a second run beside it, and prints what happened.
#   scripts/run-bg.sh [--limit SECS] [--name LABEL] -- COMMAND [ARGS...]
#   scripts/run-bg.sh --status | --stop
# Compatible with bash 3.2 and BSD/macOS tools.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
bg_dir="${CARRICK_BG_DIR:-${TMPDIR:-/tmp}/carrick-bg}"
lock="${CARRICK_BG_LOCK:-$repo/target/.carrick-bg.lock}"
min_free="${CARRICK_MIN_FREE_GB:-20}"
grace="${CARRICK_KILL_GRACE:-5}"
limit=900
label=""
mode="run"

die() { echo "run-bg.sh: $1" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
    case "$1" in
    --status) mode="status"; shift ;;
    --stop) mode="stop"; shift ;;
    --limit) [ "$#" -ge 2 ] || die "--limit needs seconds"; limit="$2"; shift 2 ;;
    --name) [ "$#" -ge 2 ] || die "--name needs a label"; label="$2"; shift 2 ;;
    --) shift; break ;;
    -*) die "unknown option: $1" ;;
    *) break ;;
    esac
done

lock_alive() {
    [ -f "$lock/pid" ] && kill -0 "$(cat "$lock/pid" 2>/dev/null)" 2>/dev/null
}

if [ "$mode" = "status" ]; then
    if lock_alive; then
        echo "running: job=$(cat "$lock/job") pid=$(cat "$lock/pid") pgid=$(cat "$lock/pgid") log=$(cat "$lock/log") cmd=$(cat "$lock/cmd")"
    else
        echo "idle"
    fi
    exit 0
fi

if [ "$mode" = "stop" ]; then
    lock_alive || die "no running job"
    job=$(cat "$lock/job")
    pgid=$(cat "$lock/pgid")
    kill -TERM -- -"$pgid" 2>/dev/null || true
    i=0
    while [ "$i" -lt "$grace" ] && kill -0 -- -"$pgid" 2>/dev/null; do
        sleep 1
        i=$((i + 1))
    done
    kill -KILL -- -"$pgid" 2>/dev/null || true
    echo "run-bg.sh: stopped $job (pgid $pgid)"
    exit 0
fi

[ "$#" -gt 0 ] || die "usage: $0 [--limit SECS] [--name LABEL] -- COMMAND [ARGS...]"
case "$limit" in
'' | *[!0-9]* | 0) die "limit must be a positive integer of seconds, got \"$limit\"" ;;
esac
case "$label" in
*/* | *..*) die "invalid label: $label" ;;
esac

mkdir -p "$bg_dir" "$(dirname "$lock")"
free_kb=$(df -Pk "$bg_dir" | awk 'NR==2 {print $4}')
[ -n "$free_kb" ] && [ "$((free_kb / 1048576))" -ge "$min_free" ] || die "less than ${min_free} GiB free on $bg_dir"

# Prune only finished job directories that this script created (both marker and done present).
for d in "$bg_dir"/*; do
    [ -d "$d" ] && [ -f "$d/.carrick-bg-job" ] && [ -f "$d/done" ] || continue
    [ -n "$(find "$d" -maxdepth 0 -mtime +0 2>/dev/null)" ] && rm -rf "$d"
done

if ! mkdir "$lock" 2>/dev/null; then
    if lock_alive; then
        die "busy: $(cat "$lock/job" 2>/dev/null) (pid $(cat "$lock/pid" 2>/dev/null)) still runs; log: $(cat "$lock/log" 2>/dev/null)"
    fi
    rm -rf "$lock"
    mkdir "$lock" || die "could not claim lock $lock"
fi

job="${label:+${label}-}$(date -u +%Y%m%dT%H%M%SZ)-$$"
dir="$bg_dir/$job"
mkdir -p "$dir"
: > "$dir/.carrick-bg-job"
start_ts=$(date +%s)
pgid=""
timer=""

cleanup() {
    [ -n "$timer" ] && kill -TERM -- -"$timer" 2>/dev/null || true
    [ -n "$pgid" ] && kill -TERM -- -"$pgid" 2>/dev/null || true
    rm -rf "$lock"
}
trap cleanup EXIT INT TERM

set -m
"$@" > "$dir/log" 2>&1 &
pgid=$!
printf '%s\n' "$$" > "$lock/pid"
printf '%s\n' "$pgid" > "$lock/pgid"
printf '%s\n' "$job" > "$lock/job"
printf '%s\n' "$dir/log" > "$lock/log"
printf '%s\n' "$*" > "$lock/cmd"

( sleep "$limit"; : > "$dir/timed_out"; kill -TERM -- -"$pgid" 2>/dev/null || true; sleep "$grace"; kill -KILL -- -"$pgid" 2>/dev/null || true ) &
timer=$!
set +m

rc=0
wait "$pgid" || rc=$?
kill -TERM -- -"$timer" 2>/dev/null || true
wait "$timer" 2>/dev/null || true
timer=""
pgid=""

elapsed=$(($(date +%s) - start_ts))
if [ -f "$dir/timed_out" ]; then
    reason="timeout"; rc=124
elif [ "$rc" -eq 0 ]; then
    reason="ok"
else
    reason="failed"
fi

{
    echo "job=$job reason=$reason exit=$rc elapsed=${elapsed}s log=$dir/log"
    tail -n 20 "$dir/log"
} > "$dir/done.tmp"
mv "$dir/done.tmp" "$dir/done"
echo "run-bg.sh: $job $reason (exit $rc, ${elapsed}s, log: $dir/log)"
tail -n 20 "$dir/log"
exit "$rc"
