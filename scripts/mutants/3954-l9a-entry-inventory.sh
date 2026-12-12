#!/usr/bin/env bash
# #3954 (L9a): mutants proving:
#   M1 (restore-bhyve-dead-hvvm): restoring dead aarch64 `impl HvVm for BhyveVm`
#      in `crates/carrick-vmm-bhyve/src/vmm.rs` fails
#      `soft_seats::l9a_bhyve_vmm_has_no_dead_aarch64_hvvm_impl`.
#   M2 (revert-soft-fork-refusal-to-legacy): reverting `soft_fork_refusal.rs`
#      to `run_single_process(` fails
#      `soft_seats::l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process`.
#   M3 (bypass-run-soft-a64-root, Linux arm64 only): making
#      `carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root`
#      return `Err("mutant: run_soft_a64_root bypassed")` kills ALL FOUR ported
#      test files (`soft_fork_refusal`, `soft_pipe_readiness`, `soft_topology`,
#      and `boot_probe`'s ported tests) on hosted Linux arm64 with that exact
#      error string, proving every ported witness executes through the shared
#      executor pool entry.
#
# Refuses a dirty tree and restores every mutated file on exit.
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"

bhyve_vmm=crates/carrick-vmm-bhyve/src/vmm.rs
fork_refusal=crates/carrick-softcpu-aarch64-host/tests/soft_fork_refusal.rs
soft_a64=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
logs=${LOG_DIR:-/var/tmp/gates/3954-mutants}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$bhyve_vmm" "$fork_refusal" "$soft_a64")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi

restore() { git checkout -- "$bhyve_vmm" "$fork_refusal" "$soft_a64"; }
trap restore EXIT

replace() {
    local file="$1" old="$2" new="$3"
    python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, encoding="utf-8") as fh:
    src = fh.read()
count = src.count(old)
if count != 1:
    sys.exit(f"expected 1 match in {path}, found {count}")
with open(path, "w", encoding="utf-8") as fh:
    fh.write(src.replace(old, new, 1))
PY
}

run_killed() {
    local name="$1" expected="$2" log="$logs/$1.log" rc=0
    shift 2
    "$@" > "$log" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED: $name (exited 0; see $log)" >&2
        exit 1
    fi
    if ! grep -F -q "test result: FAILED" "$log"; then
        echo "NOT-RUN (build/harness error): $name rc=$rc (see $log)" >&2
        tail -n 30 "$log" >&2
        exit 1
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON: $name rc=$rc missing '$expected' (see $log)" >&2
        tail -n 30 "$log" >&2
        exit 1
    fi
    echo "KILLED $name rc=$rc ($expected)"
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"

# Baseline structural witnesses (portable)
cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- l9a_ --nocapture \
    > "$logs/baseline-structural.log" 2>&1
grep -F -q "test result: ok. 2 passed" "$logs/baseline-structural.log"
echo "BASELINE PASS: soft_seats l9a_ (2 passed)"

# M1: restore dead aarch64 impl HvVm for BhyveVm
cat >> "$bhyve_vmm" <<'EOF'

#[cfg(target_arch = "aarch64")]
impl HvVm for BhyveVm {}
EOF
run_killed M1-restore-bhyve-dead-hvvm "dead \`impl HvVm for BhyveVm\` still present" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_bhyve_vmm_has_no_dead_aarch64_hvvm_impl --nocapture
restore

# M2: revert soft_fork_refusal.rs to run_single_process(
replace "$fork_refusal" \
'    let (run, metrics) =
        carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root(&config, None)
            .expect("the soft run completes");
    assert!(
        metrics.executor_entries > 0,
        "soft_fork_refusal must execute through the shared executor pool"
    );
    run' \
'    carrick_softcpu_aarch64_host::run_single_process(&config).expect("the soft run completes")'
run_killed M2-revert-soft-fork-refusal-to-legacy "soft_fork_refusal.rs still calls \`run_single_process(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M3 (Linux arm64 only): poison run_soft_a64_root and prove all 4 ported targets fail through it.
if [ "$(uname -s)/$(uname -m)" = "Linux/aarch64" ]; then
    if [ -z "${CARRICK_A64_ELF:-}" ]; then
        elf=$(find "${CARGO_TARGET_DIR:-target}/debug/build" \
            -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
            -type f -print -quit 2>/dev/null || true)
        [ -n "$elf" ] || { echo "NOT RUN: no production EL1 ELF; set CARRICK_A64_ELF" >&2; exit 1; }
        case $elf in /*) ;; *) elf="$repo/$elf" ;; esac
        export CARRICK_A64_ELF=$elf
    fi

    replace "$soft_a64" \
'pub fn run_soft_a64_root(
    config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'\''_>,
    stall_report: Option<&std::path::Path>,
) -> Result<(SoftProcessRun<HostBlockRunner>, CarrierRunMetrics), String> {
    let (run, metrics, _) = execute_root(config, RootDriverStop::default(), stall_report)?;
    Ok((run, metrics))
}' \
'pub fn run_soft_a64_root(
    _config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'\''_>,
    _stall_report: Option<&std::path::Path>,
) -> Result<(SoftProcessRun<HostBlockRunner>, CarrierRunMetrics), String> {
    Err("mutant: run_soft_a64_root bypassed".to_owned())
}'

    run_killed M3a-soft-fork-refusal "mutant: run_soft_a64_root bypassed" \
        cargo test --locked --release -p carrick-softcpu-aarch64-host --test soft_fork_refusal -- --ignored --exact soft_a64_refused_fork_is_a_counted_refusal_on_the_production_entry --nocapture
    run_killed M3b-soft-pipe-readiness "mutant: run_soft_a64_root bypassed" \
        cargo test --locked --release -p carrick-softcpu-aarch64-host --test soft_pipe_readiness -- --ignored --exact soft_root_pipe_readiness_timeouts_match_the_native_oracle --nocapture
    run_killed M3c-soft-topology "mutant: run_soft_a64_root bypassed" \
        cargo test --locked --release -p carrick-softcpu-aarch64-host --test soft_topology -- --ignored --exact soft_guest_affinity_is_the_stamped_carrier_topology --nocapture
    run_killed M3d-boot-probe-musl-hello "mutant: run_soft_a64_root bypassed" \
        cargo test --locked --release -p carrick-softcpu-aarch64-host --test boot_probe -- --ignored --exact soft_cpu_runs_static_musl_hello_through_production_dispatch --nocapture
    restore
    echo "ALL L9a ARM64 PRODUCTION-ENTRY MUTANTS KILLED"
else
    echo "M3 (arm64 production-entry mutant) skipped on $(uname -s)/$(uname -m); run via soft-a64-dispatch.yml"
fi

echo "ALL L9a MUTANTS KILLED"
