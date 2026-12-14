#!/usr/bin/env bash
# Mutants of #4000's typed IPC completion (`vcpu_loop/zone.rs`), killed by
# `zone.rs::ipc_tests::complete_ipc_el0_writes_the_typed_result_word_and_steps_past_svc`
# (host unit test, any Linux or macOS host):
#
#   C1: an errno completion writes 0 (the removed `_ => 0` arm, re-expressed
#       on the typed value).
#   C2: `complete_ipc_el0` leaves the PC on the `svc` (no step past it).
#   C4: the `DispatchOutcome` conversion (HVF prepared outcome, soft A64
#       HostTrap settle) turns an errno into a successful 0.
#   C3: the literal restore: `complete_ipc_el0` takes a `DispatchOutcome`
#       again with `_ => 0`. Expected to be refused by the compiler (the
#       callers pass an `IpcCompletion`), which is the type's claim.
#
# Refuses a dirty tree and restores the mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
zone=crates/carrick-runtime/src/vcpu_loop/zone.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$zone")" ]; then
    echo "refusing to mutate a dirty tree: $zone is modified" >&2
    exit 2
fi
features=
if [ "$(uname -s)" = Linux ]; then
    features="--no-default-features --features syscall-shim,platform-linux"
fi
witness="cargo test --locked -p carrick-runtime $features --lib -- complete_ipc_el0_writes_the_typed_result_word_and_steps_past_svc"

restore() { git checkout -- "$zone"; }
trap restore EXIT

replace() {
    local count
    count=$(FROM=$1 perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$3")
    if [ "$count" != 1 ]; then
        echo "mutant pattern matched $count times in $3: $1" >&2
        return 2
    fi
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

status=0
echo "host: $(uname -s)/$(uname -m); head $(git rev-parse HEAD)"
if $witness > "$logs/head.log" 2>&1 && grep -q '^test result: ok. 1 passed' "$logs/head.log"; then
    echo "head: witness green"
else
    echo "head: witness NOT green (see $logs/head.log)"; status=1
fi

killed() {
    if $witness > "$logs/$1.log" 2>&1; then
        echo "$1 SURVIVED (see $logs/$1.log)"; status=1
    elif grep -q '^test result: FAILED' "$logs/$1.log"; then
        echo "$1 killed by the witness"
        grep -h -E 'panicked at|left:|right:' "$logs/$1.log" | head -6 || true
    elif grep -q '^error\[E' "$logs/$1.log"; then
        echo "$1 refused by the compiler"
        grep -h -E '^error\[E' "$logs/$1.log" | sort -u | head -6 || true
    else
        echo "$1 NOT RUN (see $logs/$1.log)"; tail -20 "$logs/$1.log"; status=1
    fi
}

replace '            Self::Errno(errno) => errno.guest_retval(),
' '            Self::Errno(_) => 0,
' "$zone"
killed C1
restore

replace '        .set_reg(carrick_hal::Reg::Pc, pc.wrapping_add(4))' \
    '        .set_reg(carrick_hal::Reg::Pc, pc)' "$zone"
killed C2
restore

replace '            IpcCompletion::Errno(errno) => DispatchOutcome::Errno { errno },
' '            IpcCompletion::Errno(_) => DispatchOutcome::Returned { value: 0 },
' "$zone"
killed C4
restore

replace '    outcome: IpcCompletion,
) -> Result<i64, RuntimeError> {
    let value = outcome.guest_retval();' '    outcome: DispatchOutcome,
) -> Result<i64, RuntimeError> {
    let value = match outcome {
        DispatchOutcome::Errno { errno } => errno.guest_retval(),
        DispatchOutcome::Returned { value } => value,
        _ => 0,
    };' "$zone"
killed C3
restore
exit "$status"
