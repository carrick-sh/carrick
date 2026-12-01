#!/usr/bin/env bash
# #3369 mutants of the x86 core read's live-leaf refusal of a staged relink leaf.
# Each mutant is applied in place in this checkout and restored on exit.
#   X1: X86EngineCore::core_stage1_output skips stable_leaf and falls straight
#       back to syscall_buffer_gpa (pre-fix behavior).
#   X2: X86EngineCore::core_stage1_output treats LeafRead::InFlight as no live
#       output (falls back to hole / reserved zero / identity).
#   X3: X86EngineCore::core_stage1_output ignores a settled private leaf's
#       private_present_output and falls back to syscall_buffer_gpa (misses moved
#       frame after ExposeRelink).
#   X4: X86EngineCore::core_stage1_output uses present_output even for non-private
#       host-mapped leaves (breaks NVMM compact-GPA and KVM high-VA-alias lookups).
#   X5: X86EngineCore::read_core_backing uses numeric `output != va` instead of
#       checking live private leaf domain (breaks exposed private leaf when gpa == va).
set -uo pipefail
repo=$(git rev-parse --show-toplevel) || exit 2
base_sha=$(git -C "$repo" rev-parse HEAD) || exit 2
engine=$repo/crates/carrick-x86/src/engine.rs
out=${MUTANT_OUT:-$repo/target/mutants-3369}
mkdir -p "$out"
dirty=$(git -C "$repo" status --porcelain -- "$engine") || exit 2
if [ -n "$dirty" ]; then
    echo "refusing: uncommitted edits in a mutated file; commit them first" >&2
    exit 2
fi
restore() { git -C "$repo" checkout "$base_sha" -- "$engine"; }
cleanup() {
    local rc=$?
    if ! restore; then
        echo "error: failed to restore mutated files to $base_sha" >&2
        rc=1
    fi
    exit "$rc"
}
trap cleanup EXIT

replace() {
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    X1) replace '        let live_output = match self.vm.stable_leaf(va.raw()) {
            Some(carrick_guest_arch::LeafRead::InFlight) => {
                return Ok(carrick_guest_arch::LeafRead::InFlight);
            }
            Some(carrick_guest_arch::LeafRead::Settled(leaf)) => leaf.private_present_output(va),
            None => None,
        };' '        let live_output: Option<Gpa> = None;' "$engine" ;;
    X2) replace '            Some(carrick_guest_arch::LeafRead::InFlight) => {
                return Ok(carrick_guest_arch::LeafRead::InFlight);
            }' '            Some(carrick_guest_arch::LeafRead::InFlight) => None,' "$engine" ;;
    X3) replace '            Some(carrick_guest_arch::LeafRead::Settled(leaf)) => leaf.private_present_output(va),'         '            Some(carrick_guest_arch::LeafRead::Settled(_)) => None,' "$engine" ;;
    X4) replace '            Some(carrick_guest_arch::LeafRead::Settled(leaf)) => leaf.private_present_output(va),'         '            Some(carrick_guest_arch::LeafRead::Settled(leaf)) => leaf.present_output(va),' "$engine" ;;
    X5) replace '        let host = if is_live_private {'         '        let host = if is_live_private && output.raw() != va.raw() {' "$engine" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$repo" diff --quiet -- "$engine"; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(X1 X2 X3 X4 X5); fi
for m in "${mutants[@]}"; do
    if ! restore; then
        echo "error: restore before $m failed" >&2
        status=1
        break
    fi
    mutate "$m" || { status=1; continue; }
    log=$out/$m.log
    case $m in
    X1 | X2 | X3) (cd "$repo" && cargo test --locked -p carrick-x86 --lib core_read_refuses_a_staged_relink_leaf_under_capture_exclusion) > "$log" 2>&1 ;;
    X4) (cd "$repo" && cargo test --locked -p carrick-x86 --lib core_read_preserves_va_keyed_backing_for_non_private_host_leaves) > "$log" 2>&1 ;;
    X5) (cd "$repo" && cargo test --locked -p carrick-x86 --lib core_read_uses_physical_backing_for_exposed_private_leaf_even_when_gpa_equals_va) > "$log" 2>&1 ;;
    esac
    rc=$?
    if grep -q '^test result: FAILED' "$log" || grep -q '\.\.\. FAILED$' "$log"; then
        echo "$m KILLED ($(grep -c '\.\.\. FAILED$' "$log") failed)"
    elif [ $rc != 0 ]; then
        echo "$m NOT RUN (rc=$rc)"; status=1
    else
        echo "$m SURVIVED"; status=1
    fi
done
exit $status
