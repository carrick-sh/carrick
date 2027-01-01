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

pid_start() {
    ps -o lstart= -p "$1" 2>/dev/null | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

lock_alive() {
    [ -d "$lock" ] || return 1
    [ -f "$lock/pid" ] || return 0
    p=$(cat "$lock/pid" 2>/dev/null || true)
    [ -n "$p" ] || return 0
    kill -0 "$p" 2>/dev/null || return 1
    if [ -f "$lock/start" ]; then
        want=$(cat "$lock/start" 2>/dev/null || true)
        if [ -n "$want" ]; then
            got=$(pid_start "$p")
            [ "$got" = "$want" ] || return 1
        fi
    fi
    return 0
}

kill_group() {
    g="$1"
    [ -n "$g" ] || return 0
    kill -0 -- -"$g" 2>/dev/null || return 0
    kill -TERM -- -"$g" 2>/dev/null || true
    i=0
    while [ "$i" -lt "$grace" ] && kill -0 -- -"$g" 2>/dev/null; do
        sleep 1
        i=$((i + 1))
    done
    if kill -0 -- -"$g" 2>/dev/null; then
        kill -KILL -- -"$g" 2>/dev/null || true
        wait "$g" 2>/dev/null || true
        while kill -0 -- -"$g" 2>/dev/null; do
            sleep 1
        done
    fi
}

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

if [ "$mode" = "status" ]; then
    if lock_alive; then
        echo "running: job=$(cat "$lock/job" 2>/dev/null || echo starting) pid=$(cat "$lock/pid" 2>/dev/null || echo ?) pgid=$(cat "$lock/pgid" 2>/dev/null || echo ?) log=$(cat "$lock/log" 2>/dev/null || echo -) cmd=$(cat "$lock/cmd" 2>/dev/null || echo -)"
    else
        echo "idle"
    fi
    exit 0
fi

if [ "$mode" = "stop" ]; then
    lock_alive || die "no running job"
    job=$(cat "$lock/job" 2>/dev/null || echo unknown)
    pgid=$(cat "$lock/pgid" 2>/dev/null || true)
    [ -n "$pgid" ] || die "job $job has no pgid yet"
    kill_group "$pgid"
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

busy_die() {
    if [ -f "$lock/pid" ]; then
        die "busy: $(cat "$lock/job" 2>/dev/null || echo starting) (pid $(cat "$lock/pid" 2>/dev/null || echo ?)) still runs; log: $(cat "$lock/log" 2>/dev/null || echo -)"
    fi
    die "busy: starting ($lock has no pid yet; if a prior run was killed with SIGKILL, remove $lock)"
}

clear_lock="$lock.clearing"
if ! mkdir "$lock" 2>/dev/null; then
    lock_alive && busy_die
    mkdir "$clear_lock" 2>/dev/null || die "busy: another run-bg.sh is clearing $lock (if stuck after SIGKILL, remove $clear_lock)"
    if lock_alive; then
        rmdir "$clear_lock" 2>/dev/null || true
        busy_die
    fi
    stale="$lock.stale.$$"
    if mv "$lock" "$stale" 2>/dev/null; then
        rm -rf "$stale"
        if ! mkdir "$lock" 2>/dev/null; then
            rmdir "$clear_lock" 2>/dev/null || true
            die "busy: another run-bg.sh claimed $lock"
        fi
    else
        rmdir "$clear_lock" 2>/dev/null || true
        die "busy: another run-bg.sh claimed $lock"
    fi
    rmdir "$clear_lock" 2>/dev/null || true
fi

locked=1
cleaned=0
pgid=""
timer=""

cleanup() {
    [ "$cleaned" -eq 0 ] || return 0
    cleaned=1
    if [ -n "$timer" ]; then
        kill -TERM -- -"$timer" 2>/dev/null || true
        kill -KILL -- -"$timer" 2>/dev/null || true
        wait "$timer" 2>/dev/null || true
        timer=""
    fi
    if [ -n "$pgid" ]; then
        kill_group "$pgid"
        pgid=""
    fi
    [ "$locked" -eq 1 ] && rm -rf "$lock"
}
trap 'cleanup' EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

printf '%s\n' "$(pid_start "$$")" > "$lock/start"
printf '%s\n' "$$" > "$lock/pid.tmp"
mv "$lock/pid.tmp" "$lock/pid"

job="${label:+${label}-}$(date -u +%Y%m%dT%H%M%SZ)-$$"
dir="$bg_dir/$job"
mkdir -p "$dir"
: > "$dir/.carrick-bg-job"
start_ts=$(date +%s)

set -m
"$@" > "$dir/log" 2>&1 &
pgid=$!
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
kill -KILL -- -"$timer" 2>/dev/null || true
wait "$timer" 2>/dev/null || true
timer=""

if [ -f "$dir/timed_out" ]; then
    kill_group "$pgid"
    reason="timeout"; rc=124
else
    if kill -0 -- -"$pgid" 2>/dev/null; then
        echo "run-bg.sh: warning: $job left processes behind in pgid $pgid; killing group" >&2
        kill_group "$pgid"
    fi
    if [ "$rc" -eq 0 ]; then
        reason="ok"
    else
        reason="failed"
    fi
fi
pgid=""

elapsed=$(($(date +%s) - start_ts))
{
    echo "job=$job reason=$reason exit=$rc elapsed=${elapsed}s log=$dir/log"
    tail -n 20 "$dir/log"
} > "$dir/done.tmp"
mv "$dir/done.tmp" "$dir/done"
echo "run-bg.sh: $job $reason (exit $rc, ${elapsed}s, log: $dir/log)"
tail -n 20 "$dir/log"
exit "$rc"
