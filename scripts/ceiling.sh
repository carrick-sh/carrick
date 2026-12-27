#!/bin/sh
# For #5236, on a branch that never lands: how fast could `pingpong` be if both programs always had the same CPU?
#   ceiling.sh             # on another CPU than the one that is too slow it says so, and ends with 2
#   ceiling.sh --any-cpu   # there too, to try the script
# `pingpong=300000` is the program as it is. With an odd number of rounds it first binds itself to one CPU with sched_setaffinity(2), and so its
# child. In Docker and on carrick it's the same file.
set -eu
cd "$(dirname "$0")/.."
cpu=$(sed -n 's/^model name.*: //p' /proc/cpuinfo | head -1)
echo "$cpu, Linux $(uname -r), carrick $(git rev-parse HEAD)"
case "$cpu ${1-}" in
*6975P-C* | *--any-cpu) ;;
*) echo "this isn't the CPU that is too slow, so there is nothing to see here" >&2; exit 2 ;;
esac
free=300000 bound=300001
folder=$(mktemp -d)
runs=
trap '[ -z "$runs" ] || kill "$runs" 2>/dev/null; rm -rf "$folder"' EXIT
cargo build --locked --release -p carrick-ladder --bin against-docker --example alone
echo "
== Beside Docker, ten turns each: first as it is, then bound to one CPU"
target/release/against-docker pingpong=$free pingpong=$bound || echo "it ended with $?"
# Two cores, as `against-docker` has them, and never two threads of one.
cpus=$(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -u | head -2 | cut -d, -f1 | paste -sd,)
# 1760 is 0x6e0, the alarm: 0 takes it back. 2096 is 0x830, which sends an interrupt.
cat >"$folder/trips.bt" <<'BT'
tracepoint:kvm:kvm_exit /pid == $1/ { @exits[args->exit_reason] = count(); }
tracepoint:kvm:kvm_msr /pid == $1 && args->write && args->ecx == 0x6e0 && args->data == 0/ { @alarm_back = count(); }
tracepoint:kvm:kvm_msr /pid == $1 && args->write && args->ecx == 0x6e0 && args->data != 0/ { @alarm_set = count(); }
tracepoint:kvm:kvm_msr /pid == $1 && args->write && args->ecx != 0x6e0/ { @other_msr[args->ecx] = count(); }
interval:s:30 { exit(); }
BT
for rounds in $free $bound; do
    echo "
== pingpong=$rounds on CPUs $cpus, three times without a trace"
    taskset -c "$cpus" target/release/examples/alone pingpong=$rounds 3 | grep -v ready
    # The trace is there before the program is, and sees all of one run.
    echo "== pingpong=$rounds once, traced, divided by its rounds. The machine's start and end are in it too."
    mkfifo "$folder/go"
    sh -c "read -r _ <'$folder/go'; exec taskset -c '$cpus' target/release/examples/alone pingpong=$rounds 1" >"$folder/run" &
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
