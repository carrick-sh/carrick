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
# The way into the kernel at the start of a cache line, and nothing else than in `after`.
git worktree add --detach "$folder/aligned" HEAD
sed -i 's/^syscall_entry:/.balign 64\n&/' "$folder/aligned/crates/carrick-cpu-x86/src/cpu/entry.s"
git -C "$folder/aligned" diff | cat
aligned=$folder/aligned
after=$(pwd)
before=$folder/before
git -C "$before" diff --cached --stat
for side in "$before" "$after" "$aligned"; do
    (cd "$side" && cargo build --locked --release -p carrick-ladder --bin against-docker --example alone)
done
# What may lose comes first, in case the job's time runs out.
for one in "calls before" "calls after" "calls aligned" "pairs-4 before" "pairs-4 after" "forks before" "forks after" \
    "lines before" "lines after" "calls before" "calls after" "calls aligned" "pairs-4 before" "pairs-4 after" \
    "pingpong=$rounds after" "phases-change after" "phases-20 after" "phases-100 after" "pairs-1 after" "forks before" "forks after" \
    "debian-sort before" "debian-sort after"; do
    side=${one#* }
    what=${one% *}
    eval "tree=\$$side"
    echo "
== $side, beside Docker, ten turns: $what"
    (cd "$tree" && target/release/against-docker "$what") || echo "it ended with $?"
done
