#!/usr/bin/env bash
# Run the four soft A64 run-root exec witnesses (#4225, #3948 L6b), their
# carrier and EL1 mutants, and a load sample. Linux/aarch64 only.
set -euo pipefail
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
cd "$(git rev-parse --show-toplevel)"
[[ -z $(git status --porcelain --untracked-files=no) ]]
[[ "$(uname -s)/$(uname -m)" == "Linux/aarch64" ]]

log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4225-root-exec.XXXXXX)}
mkdir -p "$log_dir"
facade=crates/carrick-softcpu-aarch64-host/src/facade.rs
stock=crates/carrick-softcpu-aarch64-host/src/facade/fork_stock.rs
dispatch=crates/carrick-el1-linux/src/dispatch.rs
hogs=()

restore() {
    git restore --source=HEAD -- "$facade" "$stock" "$dispatch"
}

cleanup() {
    if (( ${#hogs[@]} )); then
        kill "${hogs[@]}" 2>/dev/null || true
        wait "${hogs[@]}" 2>/dev/null || true
    fi
    restore
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_exec() {
    local name=$1 filter=$2 rc=0
    CARRICK_RUN_ID="4225-$name-$$" CARRICK_SOFT_A64_TESTS=a64_soft_run \
        CARRICK_SOFT_A64_LOG_DIR="$log_dir/$name" \
        just test-soft-a64-runtime "$filter" > "$log_dir/$name.log" 2>&1 || rc=$?
    printf '%s exit=%s\n' "$name" "$rc"
    sed -n '/^test soft_run_.*\.\.\. \(ok\|FAILED\)$/p' "$log_dir/$name.log"
    return "$rc"
}

expect_red() {
    local name=$1 filter=$2 rc=0
    shift 2
    run_exec "$name" "$filter" || rc=$?
    [[ "$rc" == 1 ]]
    local witness
    for witness in "$@"; do
        grep -Fq "test $witness ... FAILED" "$log_dir/$name.log"
    done
}

run_exec head soft_run_root_exec_
grep -Fq 'test result: ok. 4 passed;' "$log_dir/head.log"

# m1: host-forward the soft root's exec again (revert the B1a row). EL1
# routes the root's execve off the ring, and no successor commits.
sed -i 's/root_exec: carrick_guest_arch::carrier_capabilities::RootExec::Ring,/root_exec: carrick_guest_arch::carrier_capabilities::RootExec::HostForward,/' "$facade"
if git diff --quiet -- "$facade"; then exit 2; fi
expect_red m1 soft_run_root_exec_ \
    soft_run_root_exec_from_two_threads_tears_down_the_sibling \
    soft_run_root_exec_failure_before_commit_keeps_the_predecessor \
    soft_run_root_exec_releases_the_predecessor_after_commit
restore

# m2: retarget before publication. Without the settlement's host kick, EL1
# enters the successor's first EL0 instruction before the loaded lane
# commits the root's Kernel half and retargets the seat: the lane must
# refuse a settled root exec it meets at a later stop.
sed -i '/carrick_el1_abi::mark_pending_host_kick(/,/);/d' "$stock"
if git diff --quiet -- "$stock"; then exit 2; fi
expect_red m2 soft_run_root_exec_ \
    soft_run_root_exec_from_two_threads_tears_down_the_sibling \
    soft_run_root_exec_releases_the_predecessor_after_commit
grep -Fm1 'soft A64 root exec settled at an unexpected stop' "$log_dir/m2.log"
restore

# m3 (review P0): a non-leader root thread's unclaimed exec (`NoCustody`)
# keeps the host route again. The forward core refuses
# `UnservedForwardOutcome(Execve)` and the run dies instead of the worker
# seeing a counted -ENOSYS.
sed -i 's/^    if root.is_ring_venue() {$/    if matches!(root, RootExecServer::NativeService) {/' "$dispatch"
if git diff --quiet -- "$dispatch"; then exit 2; fi
expect_red m3 soft_run_root_exec_ \
    soft_run_root_exec_from_a_non_leader_thread_is_a_counted_enosys
grep -Fm1 'unserved control outcome Execve' "$log_dir/m3.log"
restore

# m4 (canary of d16dbbf877): the owned exit asks for a native-owned entry
# again before an exec on a ring venue. The root's own entry is its
# host-loaded venue, so even the leader's exec leaves for the host.
sed -i 's/^    let ring_exec = exec \&\& root.is_ring_venue();$/    let ring_exec = false;/' "$dispatch"
if git diff --quiet -- "$dispatch"; then exit 2; fi
expect_red m4 soft_run_root_exec_ \
    soft_run_root_exec_from_two_threads_tears_down_the_sibling \
    soft_run_root_exec_failure_before_commit_keeps_the_predecessor \
    soft_run_root_exec_releases_the_predecessor_after_commit
grep -Fm1 'unserved control outcome Execve' "$log_dir/m4.log"
restore

export CARRICK_ALLOW_LOAD=1
for _ in $(seq "$(nproc)"); do
    timeout 900 sh -c 'while :; do :; done' &
    hogs+=("$!")
done
for sample in $(seq 10); do
    run_exec "load-$sample" soft_run_root_exec_
    grep -Fq 'test result: ok. 4 passed;' "$log_dir/load-$sample.log"
done
printf 'load: 10/10 samples of four root exec witnesses\n'
