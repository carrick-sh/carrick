#!/usr/bin/env bash
# L9a-2. Poison the pool entry, independently of any fixture's setup.
# On Linux arm64 also exercise the displaced pending-work mutation under load.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
source_file=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
git diff --quiet HEAD -- "$source_file" || exit 2
restore() { git restore --worktree -- "$source_file"; }
trap restore EXIT
export CARRICK_RUN_ID=soft-root-3976-$$
host=(cargo test --locked -p carrick-softcpu-aarch64-host)
native=false
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    native=true
    if [[ -z ${CARRICK_A64_ELF:-} ]]; then
        elf=$(find target/debug/build -path '*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
        test -n "$elf"
        export CARRICK_A64_ELF="$PWD/$elf"
    fi
    LOG_DIR="$logs/odd" CHECK_EL0_SPIN=1 RUNS=10 M1_RUNS=1 bash scripts/mutants/3728-soft-a64-sigterm-odd-window.sh
    host+=(--release)
fi

killed() {
    local target=$1 test=$2 log="$logs/$2.log" rc=0
    shift 2
    local cmd=("${host[@]}" --test "$target" -- --exact "$test" --nocapture "$@")
    echo "${cmd[*]}"
    "${cmd[@]}" >"$log" 2>&1 || rc=$?
    echo "$test rc=$rc"
    [[ $rc == 101 ]] && grep -q '^test result: FAILED' "$log" || { tail -30 "$log"; exit 1; }
    grep -F "$expected" "$log" || { tail -30 "$log"; exit 1; }
}

expected="mutant: run_soft_a64_root bypassed"
sed -i '/^    let (run, metrics, _) = execute_root(/i\    if !config.elf_bytes.is_empty() { return Err("mutant: run_soft_a64_root bypassed".into()); }' "$source_file"
killed soft_dispatch_witness soft_facade_serves_single_process_hvc2_syscalls_via_production_kernel
killed soft_dispatch_witness soft_owner_file_grant_fails_loudly_and_never_declines
killed soft_high_va soft_high_va_rw_reserve_mprotect_and_stdout_write
if $native; then
    killed boot_probe soft_cpu_runs_dynamic_glibc_hello_with_published_root_lifecycle_through_production_dispatch --ignored
    killed soft_zone soft_zone_private_futex_timed_wait_expires_on_the_virtual_timer --ignored
    killed soft_zone soft_zone_host_sigterm_interrupts_spinning_root_and_runs_handler --ignored
    killed soft_zone soft_zone_pid1_sigterm_sig_dfl_is_ignored_and_root_exits_zero --ignored
    expected="forced odd-seqlock window must have carried the pending SIGTERM exactly once"
    killed soft_zone soft_zone_host_sigterm_during_odd_zone_record_window_reaches_ring_bound_root --ignored
fi
