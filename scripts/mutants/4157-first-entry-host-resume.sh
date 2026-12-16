#!/usr/bin/env bash
# #4157 single-site removal mutants + 10/10 under-load witnesses for unifying
# FirstEntryContext::of_activation and residency::materialize_zone_at on the
# shared ARM host_resume helper (`materialize_parked_host_ctx`) and releasing
# FirstEntryActivation custody on every early return in `adopt_born_record`.
#
# Runs on Linux x86_64 (local VM) and Linux aarch64 (`soft-a64-dispatch.yml`).
set -euo pipefail
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
cd "$(git rev-parse --show-toplevel)"
[[ -z $(git status --porcelain --untracked-files=no) ]] || { echo 'dirty tree' >&2; exit 2; }

log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4157-first-entry-host-resume.XXXXXX)}
mkdir -p "$log_dir"
repeat=${REPEAT:-10}

aarch64_rs=crates/carrick-runtime/src/vcpu_loop/executor/carrier/aarch64.rs
residency_rs=crates/carrick-runtime/src/vcpu_loop/executor/residency.rs
executor_rs=crates/carrick-runtime/src/vcpu_loop/executor.rs
hogs=()

restore() {
    git restore --source=HEAD -- "$aarch64_rs" "$residency_rs" "$executor_rs"
}
stop_hogs() {
    if (( ${#hogs[@]} )); then
        kill "${hogs[@]}" 2>/dev/null || true
        wait "${hogs[@]}" 2>/dev/null || true
        hogs=()
    fi
    unset CARRICK_ALLOW_LOAD
}
cleanup() {
    stop_hogs
    restore
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_load() {
    export CARRICK_ALLOW_LOAD=1
    for _ in $(seq "$(nproc)"); do
        sh -c 'while :; do :; done' &
        hogs+=("$!")
    done
}

host_os=$(uname -s)
host_arch=$(uname -m)
if [[ "$host_os" == "Linux" ]]; then
    platform_flags=(--no-default-features --features syscall-shim,platform-linux)
else
    platform_flags=()
fi

run_runtime_tests() {
    local logfile=$1
    shift
    RUST_TEST_THREADS=1 cargo test --locked -p carrick-runtime "${platform_flags[@]}" --lib -- --nocapture "$@" \
        > "$logfile" 2>&1
}

echo "=== Baseline (host=${host_os}/${host_arch}, logs=${log_dir}) ==="
run_runtime_tests "$log_dir/baseline.log" \
    serial_host_first_entry \
    adopt_born_record \
    host_birth_without_a_host_thread \
    residency::tests \
    zone_wait_return_tests
echo "baseline focused witnesses: ok"

if (( repeat > 0 )); then
    start_load
    ok=0
    for run in $(seq "$repeat"); do
        if run_runtime_tests "$log_dir/load-$run.log" \
            serial_host_first_entry \
            adopt_born_record \
            host_birth_without_a_host_thread \
            residency::tests \
            zone_wait_return_tests; then
            ok=$((ok + 1))
        fi
    done
    stop_hogs
    echo "loaded focused witnesses: $ok/$repeat"
    [[ "$ok" == "$repeat" ]] || { echo "witnesses failed under load ($ok/$repeat)" >&2; exit 1; }
fi

mutate() {
    python3 -I - "$1" "$aarch64_rs" "$residency_rs" "$executor_rs" <<'PY'
from pathlib import Path
import sys

name, aarch64_path, residency_path, executor_path = sys.argv[1:]
if name == 'M1-omit-host-resume-in-first-entry':
    p = Path(aarch64_path)
    before = "        let native = materialize_parked_host_ctx(parked, &ctx, record)?;"
    after = """        let mut native = ctx.native;
        SyscallEnding::of_parked(parked, &ctx, record)?.apply(&mut native.x[0]);"""
elif name == 'M2-unconditional-rewind-ignoring-position':
    p = Path(aarch64_path)
    before = """    let mut native = ctx.host_resume(disposition).ok_or_else(|| {"""
    after = """    let mut native = match disposition {
        carrick_sched_core::object_wait::ResumeDisposition::OwnerContinuation(
            carrick_sched_core::object_wait::OwnerEntry::Syscall,
        ) => {
            let mut n = ctx.native;
            n.pc = n.pc.checked_sub(carrick_guest_arch::AARCH64_SVC_LEN).ok_or_else(|| "underflow".to_string())?;
            Some(n)
        }
        other => ctx.host_resume(other),
    }.ok_or_else(|| {"""
elif name == 'M3-omit-adopt-custody-release-funnel':
    p = Path(executor_path)
    before = """    if let Some(remaining) = custody {
        let released = zone.release_first_entry_activation(remaining);
        if outcome.is_ok() && !released {
            return Err(NextError::Fatal(
                "first-entry activation could not release custody".into(),
            ));
        }
    }"""
    after = """    if outcome.is_ok()
        && let Some(remaining) = custody
        && !zone.release_first_entry_activation(remaining)
    {
        return Err(NextError::Fatal(
            "first-entry activation could not release custody".into(),
        ));
    }"""
elif name == 'M4-omit-host-resume-in-residency':
    p = Path(residency_path)
    before = """    let ctx = crate::vcpu_loop::executor::carrier::aarch64::materialize_parked_host_ctx(
        rec, &parked, record,
    )
    .map_err(TrapError::Hypervisor)?;"""
    after = """    let ending = crate::vcpu_loop::executor::carrier::aarch64::SyscallEnding::of_parked(
        rec, &parked, record,
    )
    .map_err(TrapError::Hypervisor)?;
    let mut ctx = parked.native;
    ending.apply(&mut ctx.x[0]);"""
elif name == 'M5-omit-host-resume-in-shared-helper':
    p = Path(aarch64_path)
    before = """    let disposition = parked.resume_disposition();
    let mut native = ctx.host_resume(disposition).ok_or_else(|| {
        format!(
            "owned zone continuation cannot resume on host: \\
             record={record:?} disposition={disposition:?} \\
             pc={:#x} pstate={:#x}",
            ctx.native.pc, ctx.native.pstate,
        )
    })?;"""
    after = """    let _ = parked.resume_disposition();
    let mut native = ctx.native;"""
elif name == 'M6-omit-stale-record-custody-consume':
    p = Path(executor_path)
    before = """        let Some(live) = zone.live(record) else {
            if let Some(remaining) = custody.take() {
                let _ = zone.release_first_entry_activation(remaining);
            }
            return Ok(false);
        };"""
    after = """        let Some(live) = zone.live(record) else {
            return Ok(false);
        };"""
else:
    raise SystemExit(f'unknown mutant {name}')

text = p.read_text()
count = text.count(before)
if count != 1:
    raise SystemExit(f'{name}: anchor count {count} in {p}')
p.write_text(text.replace(before, after, 1))
PY
}

expect_red() {
    local mutant=$1
    local tag=$2
    local expected=$3
    shift 3
    local rc=0
    run_runtime_tests "$log_dir/$mutant-$tag.log" "$@" || rc=$?
    if [[ "$rc" == 0 ]] || ! grep -Fq "$expected" "$log_dir/$mutant-$tag.log"; then
        echo "$mutant ($tag): expected red '$expected', got exit $rc" >&2
        exit 1
    fi
    echo "$mutant ($tag): red exit=$rc assertion=$expected"
}

if (( $# == 0 )); then
    set -- \
        M1-omit-host-resume-in-first-entry \
        M2-unconditional-rewind-ignoring-position \
        M3-omit-adopt-custody-release-funnel \
        M4-omit-host-resume-in-residency \
        M5-omit-host-resume-in-shared-helper \
        M6-omit-stale-record-custody-consume
fi

for mutant in "$@"; do
    restore
    mutate "$mutant"
    case "$mutant" in
        M1-omit-host-resume-in-first-entry)
            expect_red "$mutant" pending-rewind \
                "an owner continuation after SVC must rewind to its SVC and keep original x0" \
                serial_host_first_entry_leaves_an_owner_continuation_as_saved
            expect_red "$mutant" service-head-rewind \
                "ServiceHead birth must rewind pc to SVC" \
                serial_host_first_entry_service_head_rewinds_owner_continuation_into_carrier_birth
            expect_red "$mutant" exception-refusal \
                "FirstEntryContext::of_activation must refuse OwnerEntry::Exception" \
                serial_host_first_entry_refuses_exception_owner_continuation_and_releases_custody
            expect_red "$mutant" invalid-pc-pstate \
                "zero pc at syscall: expected Fatal containing" \
                serial_host_first_entry_refuses_invalid_owner_continuation_pc_pstate_and_position
            expect_red "$mutant" concurrent \
                "at least one racing worker must observe the invalid owner continuation refusal" \
                serial_host_first_entry_concurrent_owner_continuation_rewinds_once_under_contention
            ;;
        M2-unconditional-rewind-ignoring-position)
            expect_red "$mutant" first-entry-at-syscall \
                "an owner continuation already at its SVC must not double-rewind" \
                serial_host_first_entry_owner_continuation_at_syscall_does_not_double_rewind
            expect_red "$mutant" residency-at-syscall \
                "owner continuation already at SVC must not double-rewind" \
                a_materialized_owner_continuation_at_syscall_keeps_pc_and_refuses_invalid_resume
            ;;
        M3-omit-adopt-custody-release-funnel)
            expect_red "$mutant" early-returns \
                "missing host thread key must release Claim::Activating" \
                adopt_born_record_early_returns_release_activation_custody
            expect_red "$mutant" exception-and-invalid-arms \
                "adopt_born_record refusal of native-owned birth must release Claim::Activating" \
                serial_host_first_entry_refuses_exception_owner_continuation_and_releases_custody
            expect_red "$mutant" invalid-pc-custody \
                "refusal must release Claim::Activating back to Claim::FirstEntryHost" \
                serial_host_first_entry_refuses_invalid_owner_continuation_pc_pstate_and_position
            expect_red "$mutant" concurrent-custody \
                "refused invalid record must not remain stranded in Claim::Activating" \
                serial_host_first_entry_concurrent_owner_continuation_rewinds_once_under_contention
            ;;
        M4-omit-host-resume-in-residency)
            expect_red "$mutant" residency-rewind \
                "owner continuation after SVC must rewind to SVC and keep original x0" \
                a_materialized_owner_continuation_keeps_its_x0
            expect_red "$mutant" residency-soft-entry \
                "Soft A64 materialize_zone_guest_record must rewind pc to SVC" \
                a_materialized_owner_continuation_at_syscall_keeps_pc_and_refuses_invalid_resume
            expect_red "$mutant" residency-refusals \
                "exception owner: materialize_zone_in must refuse" \
                a_materialized_owner_continuation_refuses_invalid_disposition_pc_pstate_and_position
            ;;
        M5-omit-host-resume-in-shared-helper)
            expect_red "$mutant" shared-first-entry \
                "an owner continuation after SVC must rewind to its SVC and keep original x0" \
                serial_host_first_entry_leaves_an_owner_continuation_as_saved
            expect_red "$mutant" shared-residency \
                "owner continuation after SVC must rewind to SVC and keep original x0" \
                a_materialized_owner_continuation_keeps_its_x0
            expect_red "$mutant" shared-residency-refusals \
                "exception owner: materialize_zone_in must refuse" \
                a_materialized_owner_continuation_refuses_invalid_disposition_pc_pstate_and_position
            ;;
        M6-omit-stale-record-custody-consume)
            expect_red "$mutant" stale-incarnation-ok-false \
                "stale incarnation must return Ok(false), not Fatal" \
                adopt_born_record_early_returns_release_activation_custody
            ;;
    esac
done
restore
echo "ALL #4157 MUTANTS KILLED CLEANLY"
