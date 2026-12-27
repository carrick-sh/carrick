#!/bin/sh
# For #5236, on a branch that never lands: what does it save if an idle CPU leaves its alarm in place?
#   ceiling.sh             # on another CPU than the one that is too slow it says so, and ends with 2
#   ceiling.sh --any-cpu   # there too, to try the script
# Both sides are this tree, and only `sched.rs` differs: `before` has main's, `after` has the change.
set -eu
cd "$(dirname "$0")/.."
cpu=$(sed -n 's/^model name.*: //p' /proc/cpuinfo | head -1)
echo "$cpu, Linux $(uname -r), carrick $(git rev-parse HEAD)"
case "$cpu ${1-}" in
*6975P-C* | *--any-cpu) ;;
*) echo "this isn't the CPU that is too slow, so there is nothing to see here" >&2; exit 2 ;;
esac
rounds=300000
folder=$(mktemp -d)
runs=
trap '[ -z "$runs" ] || kill "$runs" 2>/dev/null; rm -rf "$folder"' EXIT
sched=crates/carrick-kernel/src/sched.rs
git worktree add --detach "$folder/before" HEAD
cp scripts/sched-of-main.rs "$folder/before/$sched"
cp scripts/mistakes-of-main.rs "$folder/before/crates/carrick-kernel/src/mistakes/sched.rs"
after=$(pwd)
before=$folder/before
git -C "$before" diff --stat
for side in "$before" "$after"; do
    (cd "$side" && cargo build --locked --release -p carrick-ladder --bin against-docker --example alone)
done
# Two cores, as `against-docker` has them, and never two threads of one.
cpus=$(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -u | head -2 | cut -d, -f1 | paste -sd,)
# 0x6e0 is the alarm: 0 takes it back. 2096 is 0x830, which sends an interrupt.
cat >"$folder/trips.bt" <<'BT'
tracepoint:kvm:kvm_exit /pid == $1/ { @exits[args->exit_reason] = count(); }
tracepoint:kvm:kvm_msr /pid == $1 && args->write && args->ecx == 0x6e0 && args->data == 0/ { @alarm_back = count(); }
tracepoint:kvm:kvm_msr /pid == $1 && args->write && args->ecx == 0x6e0 && args->data != 0/ { @alarm_set = count(); }
tracepoint:kvm:kvm_msr /pid == $1 && args->write && args->ecx != 0x6e0/ { @other_msr[args->ecx] = count(); }
interval:s:30 { exit(); }
BT
alone() { (cd "$1" && taskset -c "$cpus" target/release/examples/alone "$2" "$3" | grep -v ready); }
for turn in 1 2 3 4 5; do
    for side in before after; do
        eval "tree=\$$side"
        for what in pingpong=$rounds calls lines; do
            echo "== turn $turn, $side, $what"
            alone "$tree" $what 1
        done
    done
done
for side in before after; do
    eval "tree=\$$side"
    # The trace is there before the program is, and sees all of one run.
    echo "
== $side, pingpong once, traced, divided by its rounds. The machine's start and end are in it too."
    mkfifo "$folder/go"
    sh -c "read -r _ <'$folder/go'; cd '$tree'; exec taskset -c '$cpus' target/release/examples/alone pingpong=$rounds 1" >"$folder/run" &
    runs=$!
    sudo bpftrace "$folder/trips.bt" "$runs" >"$folder/trips" 2>&1 &
    trace=$!
    until grep -q Attach "$folder/trips"; do sleep 0.2; kill -0 "$trace"; done
    sleep 2
    echo >"$folder/go"
    wait "$runs"
    runs=
    grep took "$folder/run"
    # It ends by itself.
    wait "$trace" || true
    grep '^@' "$folder/trips" | awk -F': ' -v rounds=$rounds '{ printf "%s: %d, %.3f in each round\n", $1, $2, $2 / rounds }'
    rm "$folder/go"
done
for side in before after; do
    eval "tree=\$$side"
    echo "
== $side, beside Docker, ten turns each"
    (cd "$tree" && target/release/against-docker pingpong=$rounds calls lines) || echo "it ended with $?"
done
