#!/bin/sh
# For #5236, on a branch that never lands: what does it save if a CPU may put off a wake, and does anything get slower?
#   ceiling.sh             # on another CPU than the one that is too slow it says so, and ends with 2
#   ceiling.sh --any-cpu   # there too, to try the script
# Both sides are this tree, and only the kernel differs: `before` has the one of #5275, `after` has way A.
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
old=85e541fd9d6af5e03995daae40753e564a85d334
git cat-file -e "$old" 2>/dev/null || git fetch -q --depth 1 origin "$old"
git worktree add --detach "$folder/before" HEAD
git -C "$folder/before" checkout "$old" -- crates/carrick-kernel/src crates/carrick-guest-linux/src
after=$(pwd)
before=$folder/before
git -C "$before" diff --cached --stat
for side in "$before" "$after"; do
    (cd "$side" && cargo build --locked --release -p carrick-ladder --bin against-docker --example alone)
done
cpus=$(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -u | head -2 | cut -d, -f1 | paste -sd,)
# When a CPU of the guest halts: how long until it goes on, and did KVM poll all that time, or did the thread sleep? In microseconds.
cat >"$folder/poll.bt" <<'BT'
tracepoint:kvm:kvm_vcpu_wakeup /pid == $1/ {
  @halts[args->waited ? "slept" : "only polled"] = count();
  @us[args->waited ? "slept" : "only polled"] = sum(args->ns / 1000);
}
interval:s:15 { exit(); }
BT
cat /sys/module/kvm/parameters/halt_poll_ns
for side in before after; do
    eval "tree=\$$side"
    echo "
== $side, pingpong once, traced"
    mkfifo "$folder/go"
    sh -c "read -r _ <'$folder/go'; cd '$tree'; exec taskset -c '$cpus' target/release/examples/alone pingpong=$rounds 1" >"$folder/run" &
    runs=$!
    sudo bpftrace "$folder/poll.bt" "$runs" >"$folder/polls" 2>&1 &
    trace=$!
    until grep -q Attach "$folder/polls"; do sleep 0.2; kill -0 "$trace"; done
    sleep 1
    echo >"$folder/go"
    wait "$runs"
    runs=
    grep took "$folder/run"
    wait "$trace" || true
    grep '^@' "$folder/polls"
    rm "$folder/go"
done
# What may lose, by turns.
for turn in 1 2 3; do
    for what in calls pairs-4 forks; do
        for side in before after; do
            eval "tree=\$$side"
            echo "
== $side, beside Docker, ten turns: $what"
            (cd "$tree" && target/release/against-docker "$what") || echo "it ended with $?"
        done
    done
done
