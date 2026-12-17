#!/usr/bin/env bash
# Single-site removal mutants for #4164 (Bug #2: Soft A64 EL1 ServedBoundary
# consumption across non-syscall and idle stops):
#
#   M-runner-idle-host-work: revert SoftZone::settle_idle_host_work in
#       crates/carrick-softcpu-aarch64-host/src/runner.rs back to
#       settle_pending_host_work_for (runs on Linux x86_64 and Linux aarch64).
#   M1-loaded-kick: remove settle_non_syscall_el1_boundary in
#       soft_a64.rs::service_stop (loaded) Ok(None) (runs on Linux aarch64).
#   M2-loaded-el0-fault: remove settle_non_syscall_el1_boundary in
#       soft_a64.rs::service_stop (loaded) Err(TrapError::EL0Fault) (Linux aarch64).
#   M3-idle-stop: remove settle_non_syscall_el1_boundary in
#       soft_a64.rs::service_stop (idle) non-switched stop (Linux aarch64).
#   M4-thread-exit: remove settle_el1_boundary in
#       soft_a64.rs::settle_thread_exit committed retirement (Linux aarch64).
#
# Runs on Linux x86_64 (runner mutant + compile-check of soft_a64 mutants) and
# Linux aarch64 (`soft-a64-dispatch.yml`, full runtime execution of all 5).
set -euo pipefail
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
cd "$(git rev-parse --show-toplevel)"
[[ -z $(git status --porcelain --untracked-files=no) ]] || {
    echo '4164-soft-a64-served-boundary: refusing a dirty tree' >&2
    exit 2
}

log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4164-soft-a64-served-boundary.XXXXXX)}
mkdir -p "$log_dir"

runner_rs=crates/carrick-softcpu-aarch64-host/src/runner.rs
soft_a64_rs=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
runtime_features="platform-linux,syscall-shim,test-support,carrier-pool-test-control"

restore() {
    git restore --source=HEAD -- "$runner_rs" "$soft_a64_rs"
}
cleanup() {
    restore
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

host_os=$(uname -s)
host_arch=$(uname -m)
is_linux_arm64=0
if [[ "$host_os/$host_arch" == "Linux/aarch64" ]]; then
    is_linux_arm64=1
    elf=$(find "${CARGO_TARGET_DIR:-target}/debug/build" \
        -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
        -type f -print -quit 2>/dev/null || true)
    if [[ -z "$elf" ]]; then
        cargo build --locked -p carrick-el1-image > "$log_dir/el1-build.log" 2>&1
        elf=$(find "${CARGO_TARGET_DIR:-target}/debug/build" \
            -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
            -type f -print -quit)
    fi
    [[ -n "$elf" ]] || { echo "production EL1 ELF not found" >&2; exit 1; }
    export CARRICK_A64_ELF="$(realpath "$elf")"
    export CARRICK_VCPU=soft
fi

run_runner_test() {
    local logfile=$1
    cargo test --locked -p carrick-softcpu-aarch64-host --lib \
        soft_zone_settle_idle_host_work_clears_stale_served_boundary \
        -- --nocapture > "$logfile" 2>&1
}

run_soft_a64_test() {
    local logfile=$1
    local filter=$2
    RUST_TEST_THREADS=1 cargo test --locked -p carrick-runtime --lib \
        --no-default-features --features "$runtime_features" \
        -- --nocapture "$filter" > "$logfile" 2>&1
}

echo "=== Baseline (host=${host_os}/${host_arch}, head=$(git rev-parse --short HEAD), logs=${log_dir}) ==="
run_runner_test "$log_dir/baseline-runner.log"
grep -Fq "test runner::tests::soft_zone_settle_idle_host_work_clears_stale_served_boundary ... ok" "$log_dir/baseline-runner.log"
echo "baseline runner witness: ok"

if [[ "$is_linux_arm64" -eq 1 ]]; then
    run_soft_a64_test "$log_dir/baseline-runtime.log" served_boundary_tests
    grep -Fq "soft_a64_kick_exit_clears_stale_served_boundary_before_next_getrandom ... ok" "$log_dir/baseline-runtime.log"
    grep -Fq "soft_a64_idle_fault_and_thread_exit_clear_stale_served_boundary ... ok" "$log_dir/baseline-runtime.log"
    echo "baseline soft_a64 served_boundary_tests (2/2): ok"
fi

mutate() {
    python3 -I - "$1" "$runner_rs" "$soft_a64_rs" <<'PY'
from pathlib import Path
import sys

name, runner_path, soft_a64_path = sys.argv[1:]

if name == "M-runner-idle-host-work":
    p = Path(runner_path)
    before = """    pub fn settle_idle_host_work(&self, dispatcher: &SyscallDispatcher) {
        let _ = settle_el1_boundary_for(SOFT_ZONE_SLOT.index(), dispatcher);
    }"""
    after = """    pub fn settle_idle_host_work(&self, dispatcher: &SyscallDispatcher) {
        let _ = settle_el1_boundary_for;
        carrick_kernel::el1_delegation::settle_pending_host_work_for(
            SOFT_ZONE_SLOT.index(),
            dispatcher,
        );
    }"""
elif name == "M1-loaded-kick":
    p = Path(soft_a64_path)
    before = """            (Ok(None), Some((binding, ..))) => {
                self.settle_non_syscall_el1_boundary(lane)?;
                match self.before_next_entry(lane, binding, ExecutorExit::ResumeEl1)? {"""
    after = """            (Ok(None), Some((binding, ..))) => {
                match self.before_next_entry(lane, binding, ExecutorExit::ResumeEl1)? {"""
elif name == "M2-loaded-el0-fault":
    p = Path(soft_a64_path)
    before = """            (Err(fault @ TrapError::EL0Fault { .. }), Some((binding, ..))) => {
                self.settle_non_syscall_el1_boundary(lane)?;
                let exit = self.service_fault(lane, binding, fault)?;"""
    after = """            (Err(fault @ TrapError::EL0Fault { .. }), Some((binding, ..))) => {
                let exit = self.service_fault(lane, binding, fault)?;"""
elif name == "M3-idle-stop":
    p = Path(soft_a64_path)
    before = """                if !switched && stopped.next.is_ok() {
                    self.settle_non_syscall_el1_boundary(lane)?;
                }"""
    after = """                if !switched && stopped.next.is_ok() {
                    let _ = &lane;
                }"""
elif name == "M4-thread-exit":
    p = Path(soft_a64_path)
    before = """        let slot = lane
            .seat()
            .engine()?
            .mailbox_slot()
            .unwrap_or(SOFT_A64_SEAT_SLOT);
        let _ = carrick_kernel::el1_delegation::settle_el1_boundary(slot, context.kernel());"""
    after = """        let slot = lane
            .seat()
            .engine()?
            .mailbox_slot()
            .unwrap_or(SOFT_A64_SEAT_SLOT);
        let _ = slot;"""
else:
    raise SystemExit(f"unknown mutant {name}")

text = p.read_text()
count = text.count(before)
if count != 1:
    raise SystemExit(f"{name}: anchor count {count} in {p}")
p.write_text(text.replace(before, after, 1))
PY
}

expect_red_runner() {
    local mutant=$1
    local expected=$2
    local log="$log_dir/$mutant.log"
    local rc=0
    run_runner_test "$log" || rc=$?
    if [[ "$rc" -ne 101 ]] || ! grep -Fq "$expected" "$log"; then
        echo "$mutant: expected red rc=101 containing '$expected', got rc=$rc (see $log)" >&2
        tail -n 30 "$log" >&2
        exit 1
    fi
    echo "$mutant: KILLED (rc=$rc; assertion='$expected')"
}

expect_red_soft_a64() {
    local mutant=$1
    local filter=$2
    local expected=$3
    local log="$log_dir/$mutant.log"
    if [[ "$is_linux_arm64" -ne 1 ]]; then
        cargo check --locked -p carrick-runtime --lib \
            --no-default-features --features "$runtime_features" > "$log" 2>&1
        echo "$mutant: anchor+compile verified on ${host_os}/${host_arch} (runtime execution requires Linux/aarch64)"
        return 0
    fi
    local rc=0
    run_soft_a64_test "$log" "$filter" || rc=$?
    if [[ "$rc" -ne 101 ]] || ! grep -Fq "$expected" "$log"; then
        echo "$mutant: expected red rc=101 containing '$expected', got rc=$rc (see $log)" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    echo "$mutant: KILLED (rc=$rc; assertion='$expected')"
}

if (( $# == 0 )); then
    set -- \
        M-runner-idle-host-work \
        M1-loaded-kick \
        M2-loaded-el0-fault \
        M3-idle-stop \
        M4-thread-exit
fi

for mutant in "$@"; do
    restore
    mutate "$mutant"
    case "$mutant" in
        M-runner-idle-host-work)
            expect_red_runner "$mutant" \
                "SoftZone::settle_idle_host_work must consume any stale ServedBoundary"
            ;;
        M1-loaded-kick)
            expect_red_soft_a64 "$mutant" \
                soft_a64_kick_exit_clears_stale_served_boundary_before_next_getrandom \
                "getrandom must return 32 to EL0 x0, not stale raw.args[0]"
            ;;
        M2-loaded-el0-fault)
            expect_red_soft_a64 "$mutant" \
                soft_a64_idle_fault_and_thread_exit_clear_stale_served_boundary \
                "service_stop (loaded) EL0Fault must clear stale ServedBoundary"
            ;;
        M3-idle-stop)
            expect_red_soft_a64 "$mutant" \
                soft_a64_idle_fault_and_thread_exit_clear_stale_served_boundary \
                "service_stop (idle) Ok(None) must clear stale ServedBoundary"
            ;;
        M4-thread-exit)
            expect_red_soft_a64 "$mutant" \
                soft_a64_idle_fault_and_thread_exit_clear_stale_served_boundary \
                "settle_thread_exit must clear stale ServedBoundary"
            ;;
    esac
done

restore
if [[ "$is_linux_arm64" -eq 1 ]]; then
    echo "ALL 5 #4164 SOFT-A64 SERVED-BOUNDARY MUTANTS KILLED CLEANLY"
else
    echo "runner mutant KILLED + 4 soft_a64 anchors/compile verified (run on Linux/aarch64 for full runtime kill)"
fi
