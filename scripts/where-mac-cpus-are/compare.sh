#!/bin/sh
# Do our own looks and `dtrace` find a Mac's guest CPUs in the same places? Both watch the same runs, and this says how much of what each
# saw was the wait for a lock.
#
#   scripts/where-mac-cpus-are/compare.sh [PROGRAM]     one of the ladder's timed ones, by default shells-8
#
# It runs on a Mac with our compiler, needs `sudo` for `dtrace`, and takes about 20 s once all is built. The tree must have no changes of its own:
# `measure.patch` goes in for the time of the run and comes out again. All that was seen stays in a new folder, whose name it prints.
#
# On 28 December 2026, on an M4 with macOS 27.0.1, 7 runs of shells-8 said:
#   waiting for a lock: 69.4 % of 48151 looks, and 76.1 % of the 96074 places that dtrace saw
# Nobody knows yet which is right. dtrace also sees the turns without looks and the start of each machine.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."
[ "$(uname)" = Darwin ] || { echo "only a Mac has dtrace and this hypervisor" >&2; exit 2; }
git diff --quiet HEAD || { echo "the tree has changes: commit them first" >&2; exit 2; }
out=$(mktemp -d "${TMPDIR:-/tmp}/where-mac-cpus-are.XXXXXX")
tool=
ends() {
    if [ -n "$tool" ]; then
        # Cargo's, and the tool that it started.
        kill "$tool" $(cat "$out/pid" 2>/dev/null) 2>/dev/null || true
    fi
    git apply -R "$here/measure.patch"
}
git apply "$here/measure.patch"
trap ends EXIT
trap 'exit 2' INT TERM
# Until this line is there, for at most a minute.
comes() {
    for _ in $(seq 600); do
        grep -qs "$1" "$2" && return
        sleep 0.1
    done
    echo "no measure: $3" >&2
    exit 2
}

cargo build -q --locked --release -p carrick-ladder --bin look-cost
MEASURE_DIR=$out cargo run -q --locked --release -p carrick-ladder --bin look-cost -- \
    --rates=499 --turns=5 "${1:-shells-8}" >"$out/looks" 2>"$out/complaints" &
tool=$!
comes . "$out/pid" "look-cost never began, see $out/complaints"
sudo -n dtrace -s "$here/guest.d" -p "$(cat "$out/pid")" >"$out/places" 2>"$out/dtrace" &
dtrace=$!
comes READY "$out/places" "dtrace never began, see $out/dtrace"
touch "$out/go"
wait "$tool" || { echo "no measure: see $out/complaints" >&2; exit 2; }
tool=
wait "$dtrace" || true
nm -n "$out/kernel" >"$out/names"
grep '^|' "$out/looks"
awk -f "$here/share.awk" "$out/names" "$out/looks" "$out/places"
echo "all that was seen: $out"
