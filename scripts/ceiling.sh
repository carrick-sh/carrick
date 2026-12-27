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
# What the change is for and what may lose come first, in case the job's time runs out.
for what in pingpong=$rounds phases-20 phases-100 phases-500 phases-change pairs-1 debian-sort pairs-4 forks calls; do
    for side in before after; do
        eval "tree=\$$side"
        echo "
== $side, beside Docker, ten turns: $what"
        (cd "$tree" && target/release/against-docker "$what") || echo "it ended with $?"
    done
done
