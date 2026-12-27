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
# One turn of everything, and then again what may lose, as long as there is time. The job ends after 25 minutes.
start=$(date +%s)
both() {
    for side in before after; do
        eval "tree=\$$side"
        echo "
== $side, beside Docker, ten turns: $1"
        (cd "$tree" && target/release/against-docker "$1") || echo "it ended with $?"
    done
}
for what in calls forks pairs-4 pingpong pairs-1 debian-sort phases-20 phases-100 phases-500 phases-change calls forks pairs-4 calls forks pairs-4; do
    [ $(($(date +%s) - start)) -lt 960 ] || { echo "no time left for $what"; continue; }
    both "$what"
done
