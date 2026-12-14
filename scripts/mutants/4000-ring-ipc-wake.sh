#!/usr/bin/env bash
# Mutants of #4000's x86 ring IPC wake claim, killed by the production CPL0
# pool witness on both x86 carriers (one generic body,
# `crates/carrick-vmm-kvm/tests/common/ring_ipc_wake.rs`):
#   `cpl0_initial_mm::two_thread_pipe_epoll_wake_stays_in_ring` (KVM) and
#   `cpl0_soft_pool::soft_two_thread_pipe_epoll_wake_stays_in_ring` (soft x86).
#
#   M1: the shared native IPC venue (`dispatch.rs::gather_native_ipc`) sends
#       `epoll_pwait` out of the ring (`FamilyCompletion::Forward`), the
#       Forward route the host would serve.
#   M2: the native IPC execution (`ipc/execution.rs::NativeIpcExecution::park`)
#       refuses every zone park, so no reader is ever parked in ring.
#
# The witness races a CLONE_THREAD reader's park against the root's write,
# ordered by a host gate: its unmutated population runs under deliberate CPU
# load (one busy loop per CPU, bounded), CARRICK_ALLOW_LOAD=1.
#
# Runs on Linux x86_64 with /dev/kvm, in the in-tree target directory.
# Refuses a dirty tree and restores the mutated files on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
dispatch=crates/carrick-el1-linux/src/dispatch.rs
execution=crates/carrick-el1-linux/src/ipc/execution.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$dispatch" "$execution")" ]; then
    echo "refusing to mutate a dirty tree: $dispatch or $execution is modified" >&2
    exit 2
fi
export CARRICK_REQUIRE_KVM=1
witness="cargo test --locked -p carrick-vmm-kvm --test cpl0_initial_mm --test cpl0_soft_pool --no-fail-fast -- two_thread_pipe_epoll_wake_stays_in_ring"

restore() { git checkout -- "$dispatch" "$execution"; }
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

# Both rows must fail: the KVM row and the soft x86 row.
run() {
    local log="$logs/$1.log"
    if timeout 1500 $2 > "$log" 2>&1; then
        echo pass
    elif [ "$(grep -c '^test result: FAILED' "$log")" -ge 2 ]; then
        echo fail
    elif grep -q '^test result: FAILED' "$log"; then
        echo partial
    else
        echo norun
    fi
}

killed() {
    case $(run "$1" "$witness") in
    pass) echo "$1 SURVIVED (see $logs/$1.log)"; status=1 ;;
    fail) echo "$1 killed on both rows (KVM, soft x86)"
        grep -h -E 'panicked at .*ring_ipc_wake|ring_refused_syscalls: \[[^]]|census:|left:|right:' "$logs/$1.log" | sort -u | head -12 || true ;;
    partial) echo "$1 killed on one row only (see $logs/$1.log)"; status=1 ;;
    norun) echo "$1 NOT RUN: no failing test result (see $logs/$1.log)"; tail -20 "$logs/$1.log"; status=1 ;;
    esac
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
status=0
runs=${CARRICK_RING_IPC_RUNS:-10}
cargo test --locked -p carrick-vmm-kvm --test cpl0_initial_mm --test cpl0_soft_pool \
    --no-run > "$logs/build.log" 2>&1 || { echo "NOT RUN: witness build failed"; tail -20 "$logs/build.log"; exit 1; }
export CARRICK_ALLOW_LOAD=1
load=()
for _ in $(seq "$(nproc)"); do
    timeout 1800 sh -c 'while :; do :; done' &
    load+=("$!")
done
green=0
for i in $(seq "$runs"); do
    case $(run "baseline-$i" "$witness") in
    pass) green=$((green + 1)) ;;
    *) echo "baseline $i NOT GREEN under load (see $logs/baseline-$i.log)"
        grep -h -E 'panicked at|census:|left:|right:' "$logs/baseline-$i.log" | head -12 || true
        status=1 ;;
    esac
done
kill "${load[@]}" 2>/dev/null || true
wait 2>/dev/null || true
unset CARRICK_ALLOW_LOAD
echo "baseline under load ($(nproc) busy loops): $green/$runs green (both rows each run)"

replace '    fn gather_native_ipc(&mut self) -> PollAnswer<'"'"'a> {
' '    fn gather_native_ipc(&mut self) -> PollAnswer<'"'"'a> {
        if self.frame.canonical_ordinal().raw() == 22 {
            return PollAnswer::Done(FamilyCompletion::Forward);
        }
' "$dispatch"
killed M1
restore

replace '        let Some(_resume) = frame.operation_resume_pc() else {
            return Err((ObjectWaitError::Stale, operation));
        };' '        let Some(_resume) = frame.operation_resume_pc().filter(|_| false) else {
            return Err((ObjectWaitError::Stale, operation));
        };' "$execution"
killed M2
restore
exit "$status"
