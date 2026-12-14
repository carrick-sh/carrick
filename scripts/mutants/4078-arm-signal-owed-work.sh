#!/usr/bin/env bash
# Single-site mutant runner for #4078 (Cluster C1: ARM Family::Signal calls
# declined under owed host work must rewind and rerun in ring, never forward
# to the host or capability-refuse rt_sigreturn with ENOSYS):
#
#   M1: delete the `Family::Signal(_)` -> `ForwardReason::RingOwedWorkRerun`
#       classification in `crates/carrick-personality-linux/src/dispatch.rs`.
#   M2: delete the `RingOwedWorkRerun` -> `rerun_declined_for_work` branch in
#       `crates/carrick-personality-linux/src/dispatch.rs::finish`.
#   M3: delete `TrapFrame::rerun_after_owed_work` in
#       `crates/carrick-el1-linux/src/dispatch.rs`.
#   M4: replace `SyscallReturnFrame::rewind_to_syscall` in
#       `TrapFrame::rerun_after_owed_work` with blind `self.elr -= 4; true`
#       (breaks AtSyscall idempotency and corrupt-position refusal).
#   M5: drop the `run.forward_reason == ForwardReason::RingOwedWorkRerun`
#       predicate in `finish()` so every declined ARM call rewinds (killed by
#       the allowed-crossing `lseek` negative witness).
#
# Runs the portable vm-free witnesses on any host, and on Linux aarch64 also
# rebuilds the production EL1 image (`carrick-el1-image`) per mutant and drives
# the real soft AArch64 witness
# `soft_zone.rs::soft_root_rt_sigreturn_under_pending_host_work_rewinds_and_resumes`.
set -uo pipefail
repo=$(git rev-parse --show-toplevel) || exit 2
cd "$repo" || exit 2
base_sha=$(git rev-parse HEAD) || exit 2

personality=$repo/crates/carrick-personality-linux/src/dispatch.rs
el1=$repo/crates/carrick-el1-linux/src/dispatch.rs
out=${LOG_DIR:-${MUTANT_OUT:-$repo/target/mutants-4078}}
mkdir -p "$out"

dirty=$(git status --porcelain -- "$personality" "$el1") || exit 2
if [ -n "$dirty" ]; then
    echo "refusing: uncommitted edits in mutated files; commit them first" >&2
    exit 2
fi

restore() {
    git checkout "$base_sha" -- "$personality" "$el1"
}
cleanup() {
    local rc=$?
    if ! restore; then
        echo "error: failed to restore mutated files to $base_sha" >&2
        rc=1
    fi
    exit "$rc"
}
trap cleanup EXIT

is_linux_arm64=0
if [ "$(uname -s)/$(uname -m)" = "Linux/aarch64" ]; then
    is_linux_arm64=1
fi

build_el1_elf() {
    local log=$1
    if ! cargo build --locked -p carrick-el1-image > "$log" 2>&1; then
        echo "error: cargo build -p carrick-el1-image failed (see $log)" >&2
        tail -n 30 "$log" >&2
        return 1
    fi
    local elf
    elf=$(find "${CARGO_TARGET_DIR:-target}/debug/build" \
        -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
        -type f -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n 1 | cut -d' ' -f2-)
    if [ -z "$elf" ]; then
        echo "error: carrick-el1 ELF not found after build" >&2
        return 1
    fi
    case "$elf" in /*) ;; *) elf="$repo/$elf" ;; esac
    printf '%s\n' "$elf"
}

build_soft_zone_bin() {
    local log=$1
    if ! cargo test --release --locked -p carrick-softcpu-aarch64-host \
        --test soft_zone --no-run > "$log" 2>&1; then
        echo "error: building release soft_zone binary failed (see $log)" >&2
        tail -n 30 "$log" >&2
        return 1
    fi
    local bin
    bin=$(find "${CARGO_TARGET_DIR:-target}/release/deps" -maxdepth 1 \
        -name 'soft_zone-*' -type f -executable -printf '%T@ %p\n' 2>/dev/null \
        | sort -nr | head -n 1 | cut -d' ' -f2-)
    if [ -z "$bin" ]; then
        echo "error: release soft_zone binary not found" >&2
        return 1
    fi
    printf '%s\n' "$bin"
}

run_soft_witness() {
    local bin=$1
    local elf=$2
    local log=$3
    CARRICK_A64_ELF="$elf" "$bin" --ignored --nocapture --exact \
        soft_root_rt_sigreturn_under_pending_host_work_rewinds_and_resumes \
        > "$log" 2>&1
}

replace() {
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case "$1" in
    M1)
        replace \
'                forward_reason: if family == Family::Unported {
                    ForwardReason::Unported
                } else if matches!(family, Family::Signal(_)) {
                    ForwardReason::RingOwedWorkRerun
                } else {
                    ForwardReason::FamilyFallback
                },' \
'                forward_reason: if family == Family::Unported {
                    ForwardReason::Unported
                } else {
                    ForwardReason::FamilyFallback
                },' \
            "$personality"
        ;;
    M2)
        replace \
'    if result == FamilyCompletion::Forward
        && run.forward_reason == ForwardReason::RingOwedWorkRerun
        && rerun_declined_for_work(true, pending)
    {
        return CompletionRoute::WithWork;
    }' \
'    let _ = ForwardReason::RingOwedWorkRerun;' \
            "$personality"
        ;;
    M5)
        replace \
'    if result == FamilyCompletion::Forward
        && run.forward_reason == ForwardReason::RingOwedWorkRerun
        && rerun_declined_for_work(true, pending)
    {
        return CompletionRoute::WithWork;
    }' \
'    let _ = ForwardReason::RingOwedWorkRerun;
    if result == FamilyCompletion::Forward
        && rerun_declined_for_work(true, pending)
    {
        return CompletionRoute::WithWork;
    }' \
            "$personality"
        ;;
    M3)
        replace \
'    fn rerun_after_owed_work(&mut self) -> bool {
        carrick_guest_arch::SyscallReturnFrame::rewind_to_syscall(self).is_some()
    }' \
'    fn rerun_after_owed_work(&mut self) -> bool {
        false
    }' \
            "$el1"
        ;;
    M4)
        replace \
'    fn rerun_after_owed_work(&mut self) -> bool {
        carrick_guest_arch::SyscallReturnFrame::rewind_to_syscall(self).is_some()
    }' \
'    fn rerun_after_owed_work(&mut self) -> bool {
        self.elr = self.elr.wrapping_sub(4);
        true
    }' \
            "$el1"
        ;;
    *)
        echo "unknown mutant $1" >&2
        return 2
        ;;
    esac
    if git diff --quiet -- "$personality" "$el1"; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

echo "host: $(uname -s)/$(uname -m); head $base_sha"

if ! cargo test --locked -p carrick-personality-linux --lib \
    signal_calls_under_owed_work_never_publish_forward_original_on_either_isa \
    -- --nocapture > "$out/baseline-personality.log" 2>&1; then
    echo "baseline personality witness FAILED (see $out/baseline-personality.log)" >&2
    tail -n 30 "$out/baseline-personality.log" >&2
    exit 2
fi
if ! cargo test --locked -p carrick-el1-linux --lib \
    arm_rt_sigreturn_with_pending_host_work_rewinds_and_restores_in_ring \
    -- --nocapture > "$out/baseline-el1.log" 2>&1; then
    echo "baseline el1 witness FAILED (see $out/baseline-el1.log)" >&2
    tail -n 30 "$out/baseline-el1.log" >&2
    exit 2
fi
if ! cargo test --locked -p carrick-el1-linux --lib \
    arm_unported_io_setup_with_pending_host_work_rewinds_and_counts_enosys_once_on_rerun \
    -- --nocapture > "$out/baseline-el1-unported.log" 2>&1; then
    echo "baseline el1 unported witness FAILED (see $out/baseline-el1-unported.log)" >&2
    tail -n 30 "$out/baseline-el1-unported.log" >&2
    exit 2
fi
soft_zone_bin=""
if [ "$is_linux_arm64" -eq 1 ]; then
    soft_zone_bin=$(build_soft_zone_bin "$out/baseline-soft-build.log") || exit 2
    base_elf=$(build_el1_elf "$out/baseline-el1-build.log") || exit 2
    if ! run_soft_witness "$soft_zone_bin" "$base_elf" "$out/baseline-soft.log"; then
        echo "baseline soft_zone witness FAILED (see $out/baseline-soft.log)" >&2
        tail -n 30 "$out/baseline-soft.log" >&2
        exit 2
    fi
    grep -E 'rt_sigreturn under pending_host_work:|test result:' "$out/baseline-soft.log" || true
fi
echo "baseline PASS"

if [ "$#" -gt 0 ]; then
    mutants=("$@")
else
    mutants=(M1 M2 M3 M4 M5)
fi

status=0
for m in "${mutants[@]}"; do
    restore || exit 2
    mutate "$m" || exit 2

    if [ "$m" = "M1" ] || [ "$m" = "M2" ] || [ "$m" = "M5" ]; then
        cargo test --locked -p carrick-personality-linux --lib \
            signal_calls_under_owed_work_never_publish_forward_original_on_either_isa \
            -- --nocapture > "$out/$m-personality.log" 2>&1
        rc=$?
        if [ "$rc" -eq 101 ]; then
            echo "$m personality: KILLED (exit $rc)"
            grep -E 'panicked at|assertion|left:|right:' "$out/$m-personality.log" | head -n 4 || true
        else
            echo "$m personality: SURVIVED or build error (exit $rc)"
            tail -n 20 "$out/$m-personality.log"
            status=1
        fi
    fi

    if [ "$m" != "M5" ]; then
        cargo test --locked -p carrick-el1-linux --lib \
            arm_rt_sigreturn_with_pending_host_work_rewinds_and_restores_in_ring \
            -- --nocapture > "$out/$m-el1.log" 2>&1
        rc=$?
        if [ "$rc" -eq 101 ]; then
            echo "$m el1: KILLED (exit $rc)"
            grep -E 'panicked at|assertion|left:|right:' "$out/$m-el1.log" | head -n 4 || true
        else
            echo "$m el1: SURVIVED or build error (exit $rc)"
            tail -n 20 "$out/$m-el1.log"
            status=1
        fi
    fi

    if [ "$m" = "M3" ]; then
        cargo test --locked -p carrick-el1-linux --lib \
            arm_unported_io_setup_with_pending_host_work_rewinds_and_counts_enosys_once_on_rerun \
            -- --nocapture > "$out/$m-el1-unported.log" 2>&1
        rc=$?
        if [ "$rc" -eq 101 ]; then
            echo "$m el1-unported: KILLED (exit $rc)"
            grep -E 'panicked at|assertion|left:|right:' "$out/$m-el1-unported.log" | head -n 4 || true
        else
            echo "$m el1-unported: SURVIVED or build error (exit $rc)"
            tail -n 20 "$out/$m-el1-unported.log"
            status=1
        fi
    fi

    if [ "$is_linux_arm64" -eq 1 ] && [ "$m" != "M4" ] && [ "$m" != "M5" ]; then
        m_elf=$(build_el1_elf "$out/$m-el1-build.log") || { status=1; continue; }
        run_soft_witness "$soft_zone_bin" "$m_elf" "$out/$m-soft.log"
        rc=$?
        if [ "$rc" -eq 101 ] && grep -qE '0x3000004000|counted_enosys|must not fault off the sigreturn trampoline' "$out/$m-soft.log"; then
            echo "$m soft_zone: KILLED (exit $rc)"
            grep -E 'rt_sigreturn under pending_host_work:|panicked at|assertion|left:|right:' "$out/$m-soft.log" | head -n 5 || true
        else
            echo "$m soft_zone: SURVIVED or unexpected failure (exit $rc)"
            tail -n 30 "$out/$m-soft.log"
            status=1
        fi
    fi
done

exit "$status"
