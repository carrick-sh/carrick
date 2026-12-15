#!/usr/bin/env bash
# #4118, director ruling 2026-12-15 (condition 3): the soft A64 pipe and
# epoll rows assert each wait cause from its own counter. This runner
# breaks one production mechanism at a time and requires the named row to
# go red for the stated reason, on the production CLI row (`carrick debug
# soft-run` through `just test-soft-a64-runtime`, hosted Linux arm64).
#
#   W  the ring wake removed: a ring writer never notifies the object's
#      wait queue (`ipc.rs` `notify`). Both rows must fail: they hang, or
#      their in-ring wake assertion fails.
#   C  the root's custody resume removed: a zone wait's `Custody` ending
#      replays its syscall instead of resuming its IPC operation through
#      `zone::resume_ipc_operation` (`soft_a64.rs`). Both rows must fail:
#      each asserts the root's custody resume.
#
# MUTANT_CHECK_ONLY=1 applies each mutant and only compiles it for arm64
# (`cargo check --target aarch64-unknown-linux-gnu`), for an x86 host.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
ipc=crates/carrick-el1-linux/src/ipc.rs
seat=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
if [[ -n $(git status --porcelain --untracked-files=no -- "$ipc" "$seat") ]]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$ipc" "$seat"; }
trap restore EXIT
check_only=${MUTANT_CHECK_ONLY:-0}
PIPE=soft_run_two_threads_pipe_wait_resumes_ipc_custody
EPOLL=soft_run_two_threads_epoll_pwait_resumes_ipc_custody

rows() {
    if [[ "$check_only" == 1 ]]; then
        cargo check --locked -p carrick-cli --tests --target aarch64-unknown-linux-gnu \
            --no-default-features --features syscall-shim,platform-linux
    else
        CARRICK_SOFT_A64_TESTS=a64_soft_run CARRICK_SOFT_A64_LOG_DIR="$1" \
            just test-soft-a64-runtime resumes_ipc_custody
    fi
}
replace() {
    local file=$1 from=$2 to=$3 count
    count=$(FROM=$from perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$file")
    [[ "$count" == 1 ]] || {
        echo "mutant pattern matched $count times in $file: $from" >&2
        exit 2
    }
    FROM=$from TO=$to perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$file"
}
failed=0
# mutant NAME FILE FROM TO ROW...
mutant() {
    local name=$1 file=$2 from=$3 to=$4 log="$logs/$1.log" rc=0 row
    shift 4
    replace "$file" "$from" "$to"
    rows "$logs/$name" > "$log" 2>&1 || rc=$?
    restore
    if [[ "$check_only" == 1 ]]; then
        if [[ "$rc" == 0 ]]; then
            echo "mutant $name: compiles"
        else
            echo "mutant $name: does not compile" >&2
            tail -40 "$log" >&2
            failed=1
        fi
        return
    fi
    if [[ "$rc" == 0 ]]; then
        echo "mutant $name: SURVIVED (every row passed)" >&2
        failed=1
        return
    fi
    for row in "$@"; do
        if grep -q "test $row \.\.\. FAILED" "$log"; then
            echo "mutant $name: killed, $row red:"
            grep -A3 -- "---- $row stdout ----" "$log" | cut -c1-600 || true
        else
            echo "mutant $name: $row not red" >&2
            failed=1
        fi
    done
}

# The baseline: both rows green on the unmutated head.
base_rc=0
rows "$logs/base" > "$logs/base.log" 2>&1 || base_rc=$?
if [[ "$check_only" != 1 ]]; then
    if [[ "$base_rc" != 0 ]]; then
        echo "baseline: the rows are not green on the head" >&2
        grep -E "test .* (ok|FAILED)$" "$logs/base.log" >&2 || true
        failed=1
    else
        echo "baseline: green"
    fi
fi

mutant W "$ipc" \
    '        // The queue lock is held only for enqueue/unlink by a running
        // party: finish the notification rather than lose a wake.' \
    '        if key == key {
            continue;
        }
        // The queue lock is held only for enqueue/unlink by a running
        // party: finish the notification rather than lose a wake.' \
    "$PIPE" "$EPOLL"

mutant C "$seat" \
    '                if taken
                    .as_ref()
                    .is_some_and(|token| token.kind().replays_syscall())
                {' \
    '                if taken.is_some() || taken.is_none() {' \
    "$PIPE" "$EPOLL"

exit "$failed"
