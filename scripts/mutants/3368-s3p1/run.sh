#!/usr/bin/env bash
# #3368 S3-P1: mutants of the moved task-only projection slot. Each mutant
# must make `cargo test -p carrick-aarch64 --lib task_only` fail. Restores
# the file with `git checkout` after each mutant (never `git stash`).
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2
F=crates/carrick-aarch64/src/task_only.rs
LOG_DIR=${LOG_DIR:-/tmp/3368-s3p1-mutants}
mkdir -p "$LOG_DIR"
git diff --quiet -- "$F" || { echo "dirty $F"; exit 2; }
fail=0
mutant() {
    local name=$1 old=$2 new=$3
    if [ "$(grep -cF -- "$old" "$F")" != 1 ]; then echo "$name=NOT-UNIQUE"; fail=1; return; fi
    OLD="$old" NEW="$new" python3 -c 'import os,sys; p=sys.argv[1]; s=open(p).read(); open(p,"w").write(s.replace(os.environ["OLD"], os.environ["NEW"], 1))' "$F"
    if cargo test -q -p carrick-aarch64 --lib task_only > "$LOG_DIR/$name.log" 2>&1; then
        echo "$name=SURVIVED"; fail=1
    else
        echo "$name=KILLED"
    fi
    git checkout -q -- "$F"
}
# M1: the slot accepts a second publication.
mutant M1-put-twice "        if slot.is_some() {" "        if false {"
# M2: the preflight ignores a manager root that differs from the CPU's TTBR root.
mutant M2-root-drift "        && base != root" "        && false"
exit $fail
