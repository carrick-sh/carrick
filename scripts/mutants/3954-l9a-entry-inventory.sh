#!/usr/bin/env bash
# #3954 (L9a): mutants proving:
#   M1 (restore-bhyve-dead-hvvm / hvvcpu): restoring dead aarch64
#      `impl HvVm for BhyveVm` or `impl HvVcpu for BhyveVcpu` in
#      `crates/carrick-vmm-bhyve/src/vmm.rs` fails
#      `soft_seats::l9a_bhyve_vmm_has_no_dead_aarch64_hvvm_impl`.
#   M2 (per-site bypass mutants M2a-M2i + local-binding-beside-helper M2j):
#      reverting ANY SINGLE ONE of the 9 rerouted call sites across the 4
#      ported soft A64 test files (via a local binding to `run_single_process`,
#      avoiding the literal string `run_single_process(`) fails
#      `soft_seats::l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process`
#      naming that exact site; keeping a dead helper call beside a local
#      `run_single_process` binding still fails the identifier ban (M2j).
#   M3 (bypass-run-soft-a64-root, Linux arm64 only, M3a-M3i): making
#      `carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root`
#      return `Err("mutant: run_soft_a64_root bypassed")` kills ALL 9 rerouted
#      sites (`soft_fork_refusal`, `soft_pipe_readiness`, `soft_topology`, and
#      all 6 `boot_probe.rs` sites: musl hello, read-only alias, default
#      SIGSEGV alias, dynamic CPython, pip interpreter, and CPython
#      sched_getaffinity) on hosted Linux arm64 with that exact error string,
#      proving every ported witness executes through the shared executor pool.
#
# Refuses a dirty tree and restores every mutated file on exit.
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"

bhyve_vmm=crates/carrick-vmm-bhyve/src/vmm.rs
fork_refusal=crates/carrick-softcpu-aarch64-host/tests/soft_fork_refusal.rs
pipe_readiness=crates/carrick-softcpu-aarch64-host/tests/soft_pipe_readiness.rs
topology=crates/carrick-softcpu-aarch64-host/tests/soft_topology.rs
boot_probe=crates/carrick-softcpu-aarch64-host/tests/boot_probe.rs
soft_a64=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
logs=${LOG_DIR:-/var/tmp/gates/3954-mutants}
mkdir -p "$logs"

mutated_files=(
    "$bhyve_vmm"
    "$fork_refusal"
    "$pipe_readiness"
    "$topology"
    "$boot_probe"
    "$soft_a64"
)

if [ -n "$(git status --porcelain --untracked-files=no -- "${mutated_files[@]}")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi

restore() { git checkout -- "${mutated_files[@]}"; }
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

# M1a: restore dead aarch64 impl HvVm for BhyveVm
cat >> "$bhyve_vmm" <<'EOF'

#[cfg(target_arch = "aarch64")]
impl HvVm for BhyveVm {}
EOF
run_killed M1a-restore-bhyve-dead-hvvm "dead \`impl HvVm for BhyveVm\` still present" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_bhyve_vmm_has_no_dead_aarch64_hvvm_impl --nocapture
restore

# M1b: restore dead aarch64 impl HvVcpu for BhyveVcpu
cat >> "$bhyve_vmm" <<'EOF'

#[cfg(target_arch = "aarch64")]
impl HvVcpu for BhyveVcpu {}
EOF
run_killed M1b-restore-bhyve-dead-hvvcpu "dead \`impl HvVcpu for BhyveVcpu\` still present" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_bhyve_vmm_has_no_dead_aarch64_hvvm_impl --nocapture
restore

# M2 (per-site single-site bypass mutants via local function binding):
# Each mutant reverts ONE site alone using `let legacy = ...::run_single_process; legacy(...)`
# so the literal string `run_single_process(` never appears, proving the per-site
# structural witness fails naming that exact site.

# M2a: soft_fork_refusal.rs::run_rootfs
replace "$fork_refusal" \
'    let (run, metrics) =
        carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root(&config, None)
            .expect("the soft run completes");
    assert!(
        metrics.executor_entries > 0,
        "soft_fork_refusal must execute through the shared executor pool"
    );
    run' \
'    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    legacy(&config).expect("the soft run completes")'
run_killed M2a-bypass-soft-fork-refusal "soft_fork_refusal.rs::run_rootfs must invoke \`run_soft_a64_root(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M2b: soft_pipe_readiness.rs::soft_root_pipe_readiness_timeouts_match_the_native_oracle
replace "$pipe_readiness" \
'    let run = run_production_soft_root(&config);' \
'    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    let run = legacy(&config);'
run_killed M2b-bypass-soft-pipe-readiness "soft_pipe_readiness.rs::soft_root_pipe_readiness_timeouts_match_the_native_oracle must invoke \`run_production_soft_root(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M2c: soft_topology.rs::boot_and_check
replace "$topology" \
'    let run = run_production_soft_root(&config)
        .expect("the affinity fixture must run to exit on the soft carrier");' \
'    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    let run = legacy(&config)
        .expect("the affinity fixture must run to exit on the soft carrier");'
run_killed M2c-bypass-soft-topology "soft_topology.rs::boot_and_check must invoke \`run_production_soft_root(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M2d: boot_probe.rs site 1 (run_hello_via_hvc2_dispatch)
replace "$boot_probe" \
'    let run = run_production_soft_root(config)?;' \
'    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    let run = legacy(config)?;'
run_killed M2d-bypass-boot-probe-hello "boot_probe.rs::run_hello_via_hvc2_dispatch must invoke \`run_production_soft_root(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M2e: boot_probe.rs site 2 (run_alias_fixture)
replace "$boot_probe" \
'    let run = run_production_soft_root(&config)
        .unwrap_or_else(|error| panic!("read-only alias {shape}: the carrier failed: {error}"));
    println!(
        "read-only alias {shape}: exit={} fault={:?} stdout={:?} stderr={:?} counted_enosys={:?}",
        run.exit_code,
        run.terminating_fault,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
        run.counted_enosys
    );
    assert!(' \
'    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    let run = legacy(&config)
        .unwrap_or_else(|error| panic!("read-only alias {shape}: the carrier failed: {error}"));
    println!(
        "read-only alias {shape}: exit={} fault={:?} stdout={:?} stderr={:?} counted_enosys={:?}",
        run.exit_code,
        run.terminating_fault,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
        run.counted_enosys
    );
    assert!('
run_killed M2e-bypass-boot-probe-alias "boot_probe.rs::run_alias_fixture must invoke \`run_production_soft_root(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M2f: boot_probe.rs site 3 (run_default_sigsegv_alias_fixture)
replace "$boot_probe" \
'    let run = run_production_soft_root(&config)
        .unwrap_or_else(|error| panic!("read-only alias {shape}: the carrier failed: {error}"));
    println!(
        "read-only alias {shape}: exit={} fault={:?} stdout={:?} stderr={:?} counted_enosys={:?}",
        run.exit_code,
        run.terminating_fault,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
        run.counted_enosys
    );
    assert_eq!(' \
'    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    let run = legacy(&config)
        .unwrap_or_else(|error| panic!("read-only alias {shape}: the carrier failed: {error}"));
    println!(
        "read-only alias {shape}: exit={} fault={:?} stdout={:?} stderr={:?} counted_enosys={:?}",
        run.exit_code,
        run.terminating_fault,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
        run.counted_enosys
    );
    assert_eq!('
run_killed M2f-bypass-boot-probe-default-sigsegv "boot_probe.rs::run_default_sigsegv_alias_fixture must invoke \`run_production_soft_root(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M2g: boot_probe.rs site 4 (dynamic CPython)
replace "$boot_probe" \
'    let run = run_production_soft_root(&config)
        .expect("CPython must complete through production kernel dispatch");' \
'    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    let run = legacy(&config)
        .expect("CPython must complete through production kernel dispatch");'
run_killed M2g-bypass-boot-probe-cpython "boot_probe.rs::soft_cpu_runs_dynamic_cpython_through_production_dispatch must invoke \`run_production_soft_root(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M2h: boot_probe.rs site 5 (pip interpreter)
replace "$boot_probe" \
'    let run = run_production_soft_root(&config)
        .expect("python --version must complete through production kernel dispatch");' \
'    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    let run = legacy(&config)
        .expect("python --version must complete through production kernel dispatch");'
run_killed M2h-bypass-boot-probe-pip "boot_probe.rs::soft_run_resolves_the_pip_row_and_runs_its_python_through_production_dispatch must invoke \`run_production_soft_root(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M2i: boot_probe.rs site 6 (CPython sched_getaffinity)
replace "$boot_probe" \
'    let run = run_production_soft_root(&config)
        .expect("CPython os.sched_getaffinity(0) must complete through production dispatch");' \
'    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    let run = legacy(&config)
        .expect("CPython os.sched_getaffinity(0) must complete through production dispatch");'
run_killed M2i-bypass-boot-probe-cpython-affinity "boot_probe.rs::soft_cpu_cpython_sched_getaffinity_succeeds_through_production_dispatch must invoke \`run_production_soft_root(\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M2j: local binding to `run_single_process` even alongside a dead helper call is still rejected
replace "$boot_probe" \
'    let run = run_production_soft_root(&config)
        .expect("CPython must complete through production kernel dispatch");' \
'    if false { let _ = run_production_soft_root(&config); }
    let legacy = carrick_softcpu_aarch64_host::run_single_process;
    let run = legacy(&config)
        .expect("CPython must complete through production kernel dispatch");'
run_killed M2j-local-binding-beside-helper "boot_probe.rs still references \`run_single_process\`" \
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_seats -- --exact l9a_ported_soft_a64_tests_route_through_run_soft_a64_root_not_run_single_process --nocapture
restore

# M3 (Linux arm64 only): poison run_soft_a64_root and prove ALL 9 rerouted sites
# across all 4 ported test targets fail through the shared executor pool entry.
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
    run_killed M3e-boot-probe-alias "mutant: run_soft_a64_root bypassed" \
        cargo test --locked --release -p carrick-softcpu-aarch64-host --test boot_probe -- --ignored --exact soft_cpu_store_after_shared_read_only_alias_upgrade_lands --nocapture
    run_killed M3f-boot-probe-default-sigsegv "mutant: run_soft_a64_root bypassed" \
        cargo test --locked --release -p carrick-softcpu-aarch64-host --test boot_probe -- --ignored --exact soft_cpu_default_sigsegv_shared_downgrade_alias_terminates --nocapture
    run_killed M3g-boot-probe-cpython "mutant: run_soft_a64_root bypassed" \
        cargo test --locked --release -p carrick-softcpu-aarch64-host --test boot_probe -- --ignored --exact soft_cpu_runs_dynamic_cpython_through_production_dispatch --nocapture
    run_killed M3h-boot-probe-pip "mutant: run_soft_a64_root bypassed" \
        cargo test --locked --release -p carrick-softcpu-aarch64-host --test boot_probe -- --ignored --exact soft_run_resolves_the_pip_row_and_runs_its_python_through_production_dispatch --nocapture
    run_killed M3i-boot-probe-cpython-affinity "mutant: run_soft_a64_root bypassed" \
        cargo test --locked --release -p carrick-softcpu-aarch64-host --test boot_probe -- --ignored --exact soft_cpu_cpython_sched_getaffinity_succeeds_through_production_dispatch --nocapture
    restore
    echo "ALL L9a ARM64 PRODUCTION-ENTRY MUTANTS KILLED"
else
    echo "M3 (arm64 production-entry mutants M3a-M3i) skipped on $(uname -s)/$(uname -m); run via soft-a64-dispatch.yml"
fi

echo "ALL L9a MUTANTS KILLED"
