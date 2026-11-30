#!/usr/bin/env bash
# #3368 S3-P1: mutants of the task-only code moved into carrick-aarch64, and
# of the attribution rule that follows its type name. A mutant counts as
# KILLED only when its named test runs and fails; a build failure is
# NOT-BUILT, which fails the run. Restores each file with `git checkout`
# (never `git stash`).
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2
LOG_DIR=${LOG_DIR:-$PWD/target/mutants/3368-s3p1}
mkdir -p "$LOG_DIR"
TO=crates/carrick-aarch64/src/task_only.rs
CLI=crates/carrick-cli/src/hvpatch_carrier_cpu_attribution_profile.rs
# carrick-cli builds only for its host's platform feature.
case "$(uname -s)" in
    Darwin) CLI_PLATFORM=platform-macos ;;
    *) CLI_PLATFORM=platform-linux ;;
esac
git diff --quiet -- "$TO" "$CLI" || { echo "dirty sources"; exit 2; }
fail=0
# mutant NAME FILE OLD NEW TEST-NAME CARGO-TEST-ARGS...
mutant() {
    local name=$1 file=$2 old=$3 new=$4 test=$5; shift 5
    if [ "$(grep -cF -- "$old" "$file")" != 1 ]; then echo "$name=NOT-UNIQUE"; fail=1; return; fi
    OLD="$old" NEW="$new" python3 -c 'import os,sys; p=sys.argv[1]; s=open(p).read(); open(p,"w").write(s.replace(os.environ["OLD"], os.environ["NEW"], 1))' "$file"
    cargo test "$@" -- "$test" > "$LOG_DIR/$name.log" 2>&1
    if grep -q -- "$test .*FAILED\|$test' .*panicked" "$LOG_DIR/$name.log"; then
        echo "$name=KILLED"
    elif grep -q "test result: ok" "$LOG_DIR/$name.log"; then
        echo "$name=SURVIVED"; fail=1
    else
        echo "$name=NOT-BUILT"; fail=1
    fi
    git checkout -q -- "$file"
}
# M1: the slot accepts a second publication.
mutant M1-put-twice "$TO" "        if slot.is_some() {" "        if false {" \
    task_only_runtime_projection_slot_republishes_exec_replacement_exactly_once \
    -q -p carrick-aarch64 --lib
# M2: the preflight ignores a manager root that differs from the CPU's TTBR root.
mutant M2-root-drift "$TO" "        && base != root" "        && false" \
    task_only_projection_preflight_rejects_root_or_numeric_asid_drift \
    -q -p carrick-aarch64 --lib
# M3: the classifier files every task-only method frame as teardown (the
# shape before the review fix).
mutant M3-method-frames-teardown "$CLI" \
    '            && (frame.contains("drop_in_place<")' \
    '            || (frame.contains("drop_in_place<")' \
    task_only_state_drop_glue_is_teardown_and_its_methods_are_not \
    -q -p carrick-cli --bin carrick --no-default-features --features "$CLI_PLATFORM"
# M4: the classifier misses the Drop impl's own frame.
mutant M4-drop-frame-missed "$CLI" \
    '                || frame.contains(" as core::ops::drop::Drop>::drop")))' \
    '                || false))' \
    task_only_state_drop_glue_is_teardown_and_its_methods_are_not \
    -q -p carrick-cli --bin carrick --no-default-features --features "$CLI_PLATFORM"
exit $fail
