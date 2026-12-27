#!/bin/sh
# For #5236, on a branch that never lands: what does it save if a CPU may put off a wake, and does anything get slower?
#   ceiling.sh             # on another CPU than the one that is too slow it says so, and ends with 2
#   ceiling.sh --any-cpu   # there too, to try the script
# Both sides are this tree, and only the kernel differs: `before` has main's with #5275, `after` has way A too.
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
old=c523eb631799399e47c8d9b1930cac6a06889fe3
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
both() {
    for side in before after; do
        eval "tree=\$$side"
        echo "
== $side, beside Docker, ten turns: $1"
        (cd "$tree" && target/release/against-docker "$1") || echo "it ended with $?"
    done
}
# Where in the kernel the time of `forks` goes, by turns. The trace costs the same on both sides.
for turn in 1 2 3 4 5 6; do
    for side in before after; do
        eval "tree=\$$side"
        mkfifo "$folder/go"
        sh -c "read -r _ <'$folder/go'; cd '$tree'; exec taskset -c '$cpus' target/release/examples/alone forks 10" >"$folder/run" &
        runs=$!
        sudo BPFTRACE_MAX_MAP_KEYS=100000 bpftrace scripts/where.bt "$runs" >"$folder/$side-$turn" 2>&1 &
        trace=$!
        until grep -q Attach "$folder/$side-$turn"; do sleep 0.2; kill -0 "$trace"; done
        sleep 1
        echo >"$folder/go"
        wait "$runs"
        runs=
        echo "== $side"
        grep took "$folder/run"
        wait "$trace" || true
        grep -m1 -i warn "$folder/$side-$turn" || true
        rm "$folder/go"
    done
done
for side in before after; do
    eval "tree=\$$side"
    kernel=$(ls -t "$tree"/target/release/build/carrick-linux-*/out/build/bin/carrick-kernel-linux | head -1)
    echo "== $side, all turns"
    python3 scripts/where.py "$kernel" "$folder/$side"-[0-9]
done
for turn in 1 2; do
    both forks
done
