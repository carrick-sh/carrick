#!/usr/bin/env bash
# #3953 (L8a) mutation tests for `carrick run` soft A64 selection and execution
# on Linux arm64 (`just test-soft-a64-runtime`, `soft-a64-dispatch.yml`).
#
# Each mutant deletes or breaks one production site added by L8a; its named
# witness must go red for the stated reason.
#   M1 page_profile.rs: Linux/AArch64 Soft returns Unsupported.
#   M2 page_profile.rs: Linux/AArch64 Auto drops kvm_device_present guard.
#   M3 page_profile.rs: Linux/AArch64 Hardware falls back to SoftAarch64.
#   M4 page_profile.rs: kvm_device_present_from_metadata always returns false.
#   M5 prepare.rs: prepare_host_backend skips with_prepared_launch for SoftAarch64.
#   M6 prepare.rs: Linux/AArch64 execute arm refuses SoftAarch64.
#   M7 soft_a64.rs: run_prepared_soft_a64_root omits ExecutionWitness.
#   M8 soft_a64.rs: run_prepared_soft_a64_root forgets carrier instead of retiring.
#   M9 soft_a64.rs: drive_root_pool drops SoftHostSignalScope before pool runs.
#   M10 runner.rs: boot_soft_root_with_dispatcher flattens AddressSpaceError to CarrierFailed.
#   M11 runner.rs: shared boot reinstalls synthetic identity over the prepared launch.
#   M12 prepare.rs: prepare_memory_backend skips with_prepared_launch for SoftAarch64.
#   M13 runner.rs: fresh debug boot omits synthetic executable identity.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/3953-soft-a64-carrick-run-mutants}"
mkdir -p "$LOG_DIR"
load_pids=()
cleanup() {
    if [ "${#load_pids[@]}" -gt 0 ]; then
        kill "${load_pids[@]}" 2>/dev/null || true
        wait "${load_pids[@]}" 2>/dev/null || true
    fi
    git checkout HEAD -- crates/
}
trap cleanup EXIT

PAGE_PROFILE=crates/carrick-kernel/src/page_profile.rs
PREPARE=crates/carrick-runtime/src/prepare.rs
SOFT_A64=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
RUNNER=crates/carrick-softcpu-aarch64-host/src/runner.rs

PP_TEST=page_profile::tests::linux_aarch64_vcpu_selection_respects_hardware_soft_and_auto
RT_TEST=prepare::tests::soft_a64_execute_on_retires_carrier_across_success_and_boot_failure
CLI_SELECT=carrick_run_soft_a64_explicit_and_auto_selection_match_oracle_and_clean_up
CLI_BOOTFAIL=carrick_run_soft_a64_boot_failure_cleans_up_scratch_and_subsequent_run_succeeds
CLI_SIGTERM=carrick_run_soft_a64_forwards_host_sigterm_and_cleans_up
CLI_EXE=carrick_run_soft_a64_opens_proc_exe_after_unlink
CLI_CMDLINE=carrick_run_soft_a64_preserves_prepared_shebang_cmdline
CLI_DEBUG_CMDLINE=soft_run_initializes_fresh_dispatcher_cmdline

venue_kernel() {
    local filter="$1" log="$2"
    cargo test --locked -p carrick-kernel --lib -- "$filter" > "$log" 2>&1
}

venue_runtime() {
    local tests="$1" filter="$2" log="$3"
    CARRICK_SOFT_A64_TESTS="$tests" CARRICK_SOFT_A64_LOG_DIR="$LOG_DIR/venue-$(basename "$log" .log)" \
        just test-soft-a64-runtime "$filter" > "$log" 2>&1
}

mutate() {
    local file="$1" from="$2" to="$3"
    FROM="$from" TO="$to" perl -0777 -i -e '
        my $s = do { local $/; <> };
        my $from = $ENV{FROM};
        my $to = $ENV{TO};
        my $count = ($s =~ s/\Q$from\E/$to/g);
        die "MUTANT-SITE-COUNT=$count in $ARGV\n" unless $count == 1;
        print $s;
    ' "$file" || { echo "MUTANT-APPLY-FAILED $file" >&2; exit 1; }
    ! git diff --quiet -- "$file" || { echo "MUTANT-NO-CHANGE $file" >&2; exit 1; }
}

run_kernel_mutant() {
    local name="$1" test="$2" expected="$3" log="$LOG_DIR/$1.log" rc=0
    venue_kernel "$test" "$log" || rc=$?
    git checkout HEAD -- crates/
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($test passed; log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name ($test exited $rc without '$expected'; log: $log)" >&2
        exit 1
    fi
    echo "KILLED $name rc=$rc ($expected)"
}

run_runtime_mutant() {
    local name="$1" tests="$2" test="$3" log="$LOG_DIR/$1.log" rc=0 expected
    shift 3
    venue_runtime "$tests" "$test" "$log" || rc=$?
    git checkout HEAD -- crates/
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name ($test passed; log: $log)" >&2
        exit 1
    fi
    for expected in "$@"; do
        if ! grep -F -q -- "$expected" "$log"; then
            echo "WRONG-REASON $name ($test exited $rc without '$expected'; log: $log)" >&2
            exit 1
        fi
        printf 'KILLED %s rc=%s (%s)\n' "$name" "$rc" "$expected"
    done
}

# Baseline checks
venue_kernel "$PP_TEST" "$LOG_DIR/baseline-page_profile.log"
grep -F -q "test result: ok. 1 passed" "$LOG_DIR/baseline-page_profile.log"
echo "PASS baseline $PP_TEST"

for row in \
    "lib|$RT_TEST" \
    "a64_soft_run|$CLI_SELECT" \
    "a64_soft_run|$CLI_BOOTFAIL" \
    "a64_soft_run|$CLI_SIGTERM" \
    "a64_soft_run|$CLI_EXE" \
    "a64_soft_run|$CLI_CMDLINE" \
    "a64_soft_run|$CLI_DEBUG_CMDLINE"
do
    tests="${row%%|*}" test="${row#*|}"
    log="$LOG_DIR/baseline-${test##*::}.log"
    venue_runtime "$tests" "$test" "$log" || { echo "BASELINE-FAILED $test (log: $log)" >&2; exit 1; }
    grep -F -q "test result: ok. 1 passed" "$log" || { echo "BASELINE-RAN-NOTHING $test (log: $log)" >&2; exit 1; }
    echo "PASS baseline $test"
done

# M1: Linux/AArch64 Soft returns Unsupported
mutate "$PAGE_PROFILE" \
    'VcpuBackendRequest::Soft => ExecutionBackend::SoftAarch64,' \
    'VcpuBackendRequest::Soft => return Err(RuntimeError::Unsupported("mutant M1".into())),'
run_kernel_mutant M1 "$PP_TEST" "test $PP_TEST ... FAILED"

# M2: Linux/AArch64 Auto drops kvm_device_present guard (silent fallback)
mutate "$PAGE_PROFILE" \
    '                    VcpuBackendRequest::Auto => {
                        if kvm_device_present {
                            return Err(RuntimeError::Unsupported(' \
    '                    VcpuBackendRequest::Auto => {
                        if false && kvm_device_present {
                            return Err(RuntimeError::Unsupported('
run_kernel_mutant M2 "$PP_TEST" "test $PP_TEST ... FAILED"

# M3: Linux/AArch64 Hardware silently selects SoftAarch64
mutate "$PAGE_PROFILE" \
    '                    VcpuBackendRequest::Hardware => {
                        return Err(RuntimeError::Unsupported(
                            "hardware vCPU (KVM) is not wired to production Linux/AArch64 runs yet; pass --vcpu soft"
                                .into(),
                        ));
                    }' \
    '                    VcpuBackendRequest::Hardware => ExecutionBackend::SoftAarch64,'
run_kernel_mutant M3 "$PP_TEST" "test $PP_TEST ... FAILED"

# M4: kvm_device_present_from_metadata always returns false
mutate "$PAGE_PROFILE" \
    '!matches!(metadata, Err(error) if error.kind() == std::io::ErrorKind::NotFound)' \
    '{ let _ = metadata; false }'
run_kernel_mutant M4 "$PP_TEST" "test $PP_TEST ... FAILED"

# M5: prepare_host_backend skips with_prepared_launch for SoftAarch64 (loses private PID ns)
mutate "$PREPARE" \
    '    if let Some((id, scratch)) = &managed_scratch {
        record_detached_scratch(id, scratch);
    }

    let mut dispatcher = if plan.page.backend.uses_prepared_launch() {' \
    '    if let Some((id, scratch)) = &managed_scratch {
        record_detached_scratch(id, scratch);
    }

    let mut dispatcher = if plan.page.backend.is_x86_cpl0() {'
run_runtime_mutant M5 lib "$RT_TEST" "test $RT_TEST ... FAILED"

# M6: Linux/AArch64 execute arm refuses SoftAarch64
mutate "$PREPARE" \
    'let run = if backend == ExecutionBackend::SoftAarch64 {' \
    'let run = if false && backend == ExecutionBackend::SoftAarch64 {'
run_runtime_mutant M6 a64_soft_run "$CLI_SELECT" "test $CLI_SELECT ... FAILED"

# M7: run_prepared_soft_a64_root omits ExecutionWitness
mutate "$SOFT_A64" \
    'backend: "soft-a64".to_owned(),' \
    'backend: "mutant-backend".to_owned(),'
run_runtime_mutant M7 a64_soft_run "$CLI_SELECT" "test $CLI_SELECT ... FAILED"

# M8: run_prepared_soft_a64_root leaks carrier instead of calling carrier.retire()
mutate "$SOFT_A64" \
    'let retired = carrier.retire().map_err(RuntimeError::CarrierFailed);' \
    'std::mem::forget(carrier); let retired: Result<(), RuntimeError> = Ok(());'
run_runtime_mutant M8 lib "$RT_TEST" "test $RT_TEST ... FAILED"

# M9: drive_root_pool drops SoftHostSignalScope before running pool (no host SIGTERM ingress)
mutate "$SOFT_A64" \
    'let host_signals = SoftHostSignalScope::bind(engine);' \
    'let host_signals = SoftHostSignalScope::bind(engine); drop(host_signals); let host_signals = Box::new(());'
run_runtime_mutant M9 a64_soft_run "$CLI_SIGTERM" "test $CLI_SIGTERM ... FAILED"

# M10: boot_soft_root_with_dispatcher flattens AddressSpaceError to CarrierFailed (breaks 126 classification)
mutate "$RUNNER" \
    '        })?
        .with_vdso_auxv(false)' \
    '        }).map_err(|e| carrier_failed(e.to_string()))?
        .with_vdso_auxv(false)'
run_runtime_mutant M10 a64_soft_run "$CLI_BOOTFAIL" "test $CLI_BOOTFAIL ... FAILED"

# M11: replay the old identity overwrite at the common boot boundary.
mutate "$RUNNER" \
    '    let argv = config.stack_argv();

    let root_ctx = dispatcher' \
    '    let argv = config.stack_argv();
    let proc_argv = argv.iter().map(|arg| String::from_utf8_lossy(arg).into_owned()).collect();
    dispatcher.set_executable_identity(config.executable_path, proc_argv, config.envp.clone());

    let root_ctx = dispatcher'
run_runtime_mutant M11 a64_soft_run carrick_run_soft_a64_ \
    "test $CLI_EXE ... FAILED" \
    "expected the retained /proc/self/exe after unlink" \
    "test $CLI_CMDLINE ... FAILED" \
    "expected prepared shebang cmdline with original argv"

# M12: restore the old backend predicate only in prepare_memory_backend.
memory_log="$LOG_DIR/baseline-memory.log"
CARRICK_SOFT_A64_FEATURES=fs-memory venue_runtime lib "$RT_TEST" "$memory_log"
grep -F -q "test result: ok. 1 passed" "$memory_log"
echo "PASS baseline $RT_TEST with fs-memory"
mutate "$PREPARE" \
    'failed to compose rootfs: {e}")))?;
    let mut dispatcher = if plan.page.backend.uses_prepared_launch() {' \
    'failed to compose rootfs: {e}")))?;
    let mut dispatcher = if plan.page.backend.is_x86_cpl0() {'
CARRICK_SOFT_A64_FEATURES=fs-memory run_runtime_mutant M12 lib "$RT_TEST" \
    "test $RT_TEST ... FAILED" \
    "memory-backed soft A64 root must run as PID 1"

# M13: leave the fresh debug dispatcher without a launch identity.
mutate "$RUNNER" \
    '    let proc_argv = config
        .stack_argv()
        .iter()
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    dispatcher.set_executable_identity(config.executable_path, proc_argv, config.envp.clone());

' ''
run_runtime_mutant M13 a64_soft_run "$CLI_DEBUG_CMDLINE" \
    "test $CLI_DEBUG_CMDLINE ... FAILED" \
    "expected debug soft-run to install the fresh dispatcher cmdline"

echo "ALL 13 MUTANTS KILLED"

# 10/10 population runs under CPU load for the host-SIGTERM signal-ingress witness.
export CARRICK_ALLOW_LOAD=1
for _ in $(seq $(($(nproc) * 2))); do
    (while :; do :; done) &
    load_pids+=($!)
done
echo "load: ${#load_pids[@]} busy loops"
sig_ok=0
sig_failed=0
for i in $(seq 1 10); do
    log="$LOG_DIR/sigterm-load-$i.log"
    if venue_runtime a64_soft_run "$CLI_SIGTERM" "$log" \
        && grep -F -q "test result: ok. 1 passed" "$log"; then
        sig_ok=$((sig_ok + 1))
        echo "sigterm load run $i: pass"
    else
        sig_failed=$((sig_failed + 1))
        echo "sigterm load run $i: FAIL (log: $log)" >&2
    fi
done
echo "sigterm population under load: runs=10 ok=$sig_ok failed=$sig_failed"
[ "$sig_failed" -eq 0 ] || exit 1
