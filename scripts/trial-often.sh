#!/bin/sh
# A trial, and not for `main` (#5143). One program again and again, as an ordinary user: half of the loops in Docker, half without, all at
# the same time. How often does each say something else than most of the time?
set -eu
[ "${GITHUB_ACTIONS-} ${RUNNER_ENVIRONMENT-}" = "true github-hosted" ] || { echo "this trial runs only on a machine of GitHub's" >&2; exit 1; }
cd "$(dirname "$0")/.."
name=$1 seconds=$2
case $(uname -m) in x86_64) cpu=x86_64 ;; *) cpu=aarch64 ;; esac
dir=$(mktemp -d)
cp "crates/carrick-ladder/programs/$name.$cpu" "$dir/p"
chmod -R a+rX "$dir"
cat >"$dir/loop.sh" <<'L'
out=$(mktemp); n=0; bad=0
[ -e /w/p ] && p=/w/p || p=$3
want=$($p | md5sum); end=$(($(date +%s) + $1))
while [ "$(date +%s)" -lt "$end" ]; do
    n=$((n + 1)); $p | cat >"$out"
    if [ "$(md5sum <"$out")" != "$want" ]; then
        bad=$((bad + 1)); $p | cat >"$out.right"; echo "OTHER $2 at $n:"; diff "$out.right" "$out" || true
    fi
done
echo "RUNS $2 $n, other $bad"
L
image=debian:stable-slim
docker pull --quiet $image
echo "$name on $(uname -m) $(uname -r), $(nproc) CPUs"
for _ in 1 2 3 4 5 6 7 8; do
    docker run --rm --network none -v "$dir:/w:ro" $image sh /w/loop.sh "$seconds" docker &
    sh "$dir/loop.sh" "$seconds" direct "$dir/p" &
done
wait
