#!/usr/bin/env bash
# Restore the former soft A64 loaded-stop behavior and require the real guest
# witness to distinguish Exited(137) from death by SIGKILL.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
seat=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
if [[ -n $(git status --porcelain --untracked-files=no -- "$seat") ]]; then
    echo "refusing to mutate a dirty seat source" >&2
    exit 2
fi
trap 'git restore -- "$seat"' EXIT

from='lane.publish_exit(terminal)?;'
to='let _ = terminal; lane.publish_exit(GuestTerminal::Exited(GuestExitStatus::from_linux_code(code)))?;'
count=$(FROM="$from" perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$seat")
if [[ "$count" != 1 ]]; then
    echo "mutant anchor matched $count times" >&2
    exit 2
fi
FROM="$from" TO="$to" perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$seat"
test=vcpu_loop::executor::carrier::soft_a64::tests::soft_a64_native_root_reports_its_death_signal
command=(cargo test --locked -p carrick-runtime --lib --no-default-features
    --features platform-linux,syscall-shim,test-support,carrier-pool-test-control
    -- --exact "$test" --test-threads=1)
printf 'Mutant command: %s\n' "${command[*]}"
rc=0
"${command[@]}" > "$logs/drop-signal.log" 2>&1 || rc=$?
if [[ "$rc" != 101 ]] ||
    ! grep -Fq 'the in-ring signal death must reach the pool completion' "$logs/drop-signal.log" ||
    ! grep -Fq 'left: Exited(GuestExitStatus(137))' "$logs/drop-signal.log"; then
    echo "WRONG-RESULT drop-signal exited $rc"
    tail -30 "$logs/drop-signal.log"
    exit 1
fi
echo "KILLED drop-signal exited $rc"
grep -F -m1 -A3 'the in-ring signal death must reach the pool completion' "$logs/drop-signal.log"
