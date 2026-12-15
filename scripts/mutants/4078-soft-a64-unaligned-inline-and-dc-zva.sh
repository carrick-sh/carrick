#!/usr/bin/env bash
# Single-site removal mutant runner for #4078 Rank #1a:
# - Shared PhysicalTlb<Regime, Mode, Attr> typed stage-1 memory attribute
# - Normal-only SoftTlbPlane loan gate + Stage1Registers.mair invalidation
# - Slow-path Device-memory alignment check (single-page & cross-page)
# - SCTLR_EL1.A == 0 same-page inline unaligned Scalar/Pair + unconditional
#   span_miss (span > 1) + unconditional AcquireRelease alignment check
# - Inline DC ZVA (DCZID_EL0.BS = 64B, DZP/DZE gating, code-page invalidation)
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "refusing dirty tree before mutant run" >&2
    exit 2
fi

LOG_DIR=${LOG_DIR:-/tmp/4078-rank1a-mutants}
mkdir -p "$LOG_DIR"

TOUCHED=(
    crates/carrick-softmmu/src/physical_tlb.rs
    crates/carrick-softcpu-aarch64/src/mmu.rs
    crates/carrick-softcpu-aarch64/src/handler.rs
    crates/carrick-softcpu-aarch64/src/translate.rs
    crates/carrick-softcpu-aarch64/src/dispatch.rs
    crates/carrick-softcpu-aarch64-host/src/facade.rs
)

restore() {
    git checkout -- "${TOUCHED[@]}"
}
trap restore EXIT

replace_once() {
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, 'r', encoding='utf-8') as f:
    src = f.read()
count = src.count(old)
if count != 1:
    raise SystemExit(f"{path}: expected 1 match for {old!r}, found {count}")
with open(path, 'w', encoding='utf-8') as f:
    f.write(src.replace(old, new, 1))
PY
}

expect_killed() {
    local name="$1"; shift
    local pattern="$1"; shift
    local log="$LOG_DIR/${name}.log"
    echo "=== ${name}: $* ==="
    set +e
    "$@" >"$log" 2>&1
    local rc=$?
    set -e
    echo "${name} rc=${rc}"
    if [[ $rc -eq 0 ]]; then
        echo "MUTANT SURVIVED: ${name} (rc=0)" >&2
        cat "$log" >&2
        exit 1
    fi
    if ! grep -Fq -- "$pattern" "$log"; then
        echo "MUTANT FAILED FOR UNEXPECTED REASON: ${name} (missing: ${pattern})" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    echo "KILLED: ${name} (matched: ${pattern})"
}

IS_ARM64=0
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    IS_ARM64=1
fi

# M1: restore unconditional alignment_miss for all element > 1 (disables inline unaligned access).
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "        let needs_align_check = matches!(op, InlineMemory::AcquireRelease(_)) || policy.align_check;" \
    "        let needs_align_check = true;"
expect_killed M1_force_align_miss_unit \
    "with align_check=false must omit alignment_miss ubfx" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::inline_access_policy_controls_alignment_and_span_guards_per_instruction_class
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M1_force_align_miss_arm64 \
        "unaligned same-page Normal ops with A=0 must hit SoftTlbPlane inline" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M2: ignore SCTLR_EL1.A (policy.align_check) on ordinary Scalar/Pair.
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "        let needs_align_check = matches!(op, InlineMemory::AcquireRelease(_)) || policy.align_check;" \
    "        let needs_align_check = matches!(op, InlineMemory::AcquireRelease(_));"
expect_killed M2_ignore_sctlr_a_unit \
    "with align_check=true must emit alignment_miss ubfx" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::inline_access_policy_controls_alignment_and_span_guards_per_instruction_class
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M2_ignore_sctlr_a_arm64 \
        "with SCTLR_EL1.A=1 must trap to Alignment vector" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M3a: drop Normal-only guard (`mem_type.is_normal()`) when installing SoftTlbPlane loans.
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "        if self.inline_memory && class == AccessClass::Ordinary && mem_type.is_normal() {" \
    "        if self.inline_memory && class == AccessClass::Ordinary {"
expect_killed M3a_loan_device_page_unit \
    "Device page must NEVER request a SoftTlbPlane inline loan" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::measured_memory_refuses_device_inline_loans_and_flushes_on_mair_change
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M3a_loan_device_page_arm64 \
        "must fault on Device memory even with A=0" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M3b: omit MAIR_EL1 from Stage1Registers (stale Normal loan survives MSR MAIR_EL1 Normal->Device).
replace_once crates/carrick-softcpu-aarch64/src/mmu.rs \
    "            mair: cpu.el1.mair.0," \
    "            mair: 0,"
expect_killed M3b_omit_mair_in_regime_unit \
    "MSR MAIR_EL1 change must flush stale Normal INLINE_READ_TLB loan" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::measured_memory_refuses_device_inline_loans_and_flushes_on_mair_change
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M3b_omit_mair_in_regime_arm64 \
        "MSR MAIR_EL1 Normal->Device must flush stale inline loan and fault" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M3c: omit page-1 Device alignment check in slow-path DataAccessor::pieces_checked.
replace_once crates/carrick-softcpu-aarch64/src/handler.rs \
    "        if misaligned && mem_type.is_device() {
            return Err(MemoryAccessError::Alignment {
                access: fault_access,
                address: VirtualAddress(address),
            });
        }" \
    "        let _ = (misaligned, mem_type);"
expect_killed M3c_handler_no_device_align_stage1 \
    "unaligned Device access with A=0 must fault" \
    cargo test --locked -p carrick-softcpu-aarch64 --test stage1 -- --exact el0_unaligned_scalar_and_pair_to_device_memory_raise_alignment_with_a_clear
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M3c_handler_no_device_align_arm64 \
        "must fault on Device memory even with A=0" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M3d: omit page-2 Device alignment check in slow-path DataAccessor::pieces_checked.
replace_once crates/carrick-softcpu-aarch64/src/handler.rs \
    "        if misaligned && next_type.is_device() {
            return Err(MemoryAccessError::Alignment {
                access: fault_access,
                address: VirtualAddress(address),
            });
        }" \
    "        let _ = next_type;"
expect_killed M3d_handler_no_page2_device_align_stage1 \
    "unaligned 8-byte store crossing from Normal into Device page must fault with Alignment" \
    cargo test --locked -p carrick-softcpu-aarch64 --test stage1 -- --exact el0_unaligned_scalar_and_pair_to_device_memory_raise_alignment_with_a_clear
restore

# M3e: omit MMU-off (SCTLR_EL1.M == 0) Device-nGnRnE alignment check in DataAccessor::pieces_checked.
replace_once crates/carrick-softcpu-aarch64/src/handler.rs \
    "        if !mmu::enabled(cpu) {
            if misaligned {
                return Err(MemoryAccessError::Alignment {
                    access: fault_access,
                    address: VirtualAddress(address),
                });
            }
            return Ok(([(address, len), (0, 0)], 1));
        }" \
    "        if !mmu::enabled(cpu) {
            return Ok(([(address, len), (0, 0)], 1));
        }"
expect_killed M3e_handler_no_flat_device_align_handler \
    "unaligned MMU-off access (M=0, A=0) must raise Device Alignment fault" \
    cargo test --locked -p carrick-softcpu-aarch64 --test handler -- --exact mmu_off_unaligned_scalar_pair_and_structure_raise_device_alignment_with_a_clear
restore

# M4: drop unconditional alignment_miss on InlineMemory::AcquireRelease (LDAR/STLR).
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "        let needs_align_check = matches!(op, InlineMemory::AcquireRelease(_)) || policy.align_check;" \
    "        let needs_align_check = policy.align_check;"
expect_killed M4_drop_acquire_release_align_unit \
    "must ALWAYS emit alignment_miss even when SCTLR_EL1.A == 0" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::inline_access_policy_controls_alignment_and_span_guards_per_instruction_class
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M4_drop_acquire_release_align_arm64 \
        "must still fault on misalignment with A=0 on warmed Normal RAM" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M5: revert span_miss guard from `span > 1 && (!needs_align_check || span > element)` to `span > element`.
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "        let span_miss = if !matches!(op, InlineMemory::DataCacheZero(_))
            && span > 1
            && (!needs_align_check || span > element)
        {" \
    "        let span_miss = if !matches!(op, InlineMemory::DataCacheZero(_)) && span > element {"
expect_killed M5_span_only_pair_unit \
    "with align_check=false must emit span_miss" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::inline_access_policy_controls_alignment_and_span_guards_per_instruction_class
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M5_span_only_pair_arm64 \
        "cross" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M5b: pass LeafAccess::Read instead of `access` for page-2 translation in DataAccessor::pieces_checked (drops write-permission check on RO second page).
replace_once crates/carrick-softcpu-aarch64/src/handler.rs \
    "        let (next, next_type) = mmu::translate_with_type(
            cpu,
            memory,
            address.wrapping_add(first as u64),
            access,
            self.class,
        )?;" \
    "        let (next, next_type) = mmu::translate_with_type(
            cpu,
            memory,
            address.wrapping_add(first as u64),
            LeafAccess::Read,
            self.class,
        )?;"
expect_killed M5b_second_page_read_perm_stage1 \
    "cross-page write into RO page 2 must fault with Permission" \
    cargo test --locked -p carrick-softcpu-aarch64 --test stage1 -- --exact el0_unaligned_cross_page_write_into_ro_page_faults_without_partial_write
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M5b_second_page_read_perm_arm64 \
        "RO page 2 write must fault with Permission" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M5c: omit full-pair pieces_checked pre-check before STP write (allows partial write to Page 1 before faulting on RO Page 2).
replace_once crates/carrick-softcpu-aarch64/src/handler.rs \
    "                // Both halves translate and pass Device alignment before either is written.
                data.pieces_checked(cpu, memory, address, 2 * size, step, LeafAccess::Write)?;" \
    "                // Mutant: omitted pre-check before first half."
expect_killed M5c_pair_no_precheck_stage1 \
    "must have zero partial write" \
    cargo test --locked -p carrick-softcpu-aarch64 --test stage1 -- --exact el0_unaligned_cross_page_write_into_ro_page_faults_without_partial_write
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M5c_pair_no_precheck_arm64 \
        "RO: page 1 must have zero partial write" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M6a: refuse DataCacheZero from InlineMemory (disables inline DC ZVA).
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "        Instruction::DataCacheZero(rt) if policy.dze_allowed => {
            Some(InlineMemory::DataCacheZero(rt))
        }" \
    "        Instruction::DataCacheZero(_) => None,"
expect_killed M6a_no_inline_dc_zva_unit \
    "DC ZVA must be admitted inline when DZP=0" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::inline_dc_zva_honours_dze_policy_and_emits_dczid_block_zero
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M6a_no_inline_dc_zva_arm64 \
        "500 DC ZVA iterations must hit INLINE_WRITE_TLB after 1 cold fill" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact inline_dc_zva_honours_dczid_bs_dzp_and_invalidates_translated_code
fi
restore

# M6b: ignore DZP (`policy.dze_allowed`) on inline DC ZVA.
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "        Instruction::DataCacheZero(rt) if policy.dze_allowed => {
            Some(InlineMemory::DataCacheZero(rt))
        }" \
    "        Instruction::DataCacheZero(rt) => Some(InlineMemory::DataCacheZero(rt)),"
expect_killed M6b_ignore_dzp_unit \
    "DC ZVA must be refused inline when DZP=1" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::inline_dc_zva_honours_dze_policy_and_emits_dczid_block_zero
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M6b_ignore_dzp_arm64 \
        "EL0 DC ZVA with DZE=0 must trap with EC=0x18 SYS64 ISS" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact inline_dc_zva_honours_dczid_bs_dzp_and_invalidates_translated_code
fi
restore

# M6c: zero only 32B instead of DC_ZVA_BYTES (64B) in inline DC ZVA.
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "            InlineMemory::DataCacheZero(_) => {
                for off in (0..DC_ZVA_BYTES).step_by(16) {
                    w.push(encode::stp(31, 31, address, off as i32));
                }
            }" \
    "            InlineMemory::DataCacheZero(_) => {
                for off in (0..(DC_ZVA_BYTES / 2)).step_by(16) {
                    w.push(encode::stp(31, 31, address, off as i32));
                }
            }"
expect_killed M6c_wrong_zva_bytes_unit \
    "missing STP XZR, XZR" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::inline_dc_zva_honours_dze_policy_and_emits_dczid_block_zero
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M6c_wrong_zva_bytes_arm64 \
        "(DCZID_EL0.BS=64B) must be zeroed" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact inline_dc_zva_honours_dczid_bs_dzp_and_invalidates_translated_code
fi
restore

# M7 (ARM64 host): allow code-tracked frames into INLINE_WRITE_TLB (breaks DC ZVA SMC invalidation).
if [[ $IS_ARM64 -eq 1 ]]; then
    replace_once crates/carrick-softcpu-aarch64-host/src/facade.rs \
        "            if self.extents.is_code_page(page) {
                return None;
            }" \
        "            let _ = page;"
    expect_killed M7_allow_code_page_write_loan_arm64 \
        "branching to DC-ZVA-zeroed code must take Undefined abort" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact inline_dc_zva_honours_dczid_bs_dzp_and_invalidates_translated_code
    restore
fi

# M8a: drop cached Stage1MemoryType on PhysicalTlb hit (hardcode Normal).
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "            if let Some(hit) =
                self.tlb
                    .probe_with_attr(Stage1Registers::for_cpu(cpu), va, access, mode)
            {
                hit
            }" \
    "            if let Some((pa, _)) =
                self.tlb
                    .probe_with_attr(Stage1Registers::for_cpu(cpu), va, access, mode)
            {
                (pa, Stage1MemoryType::Normal)
            }"
expect_killed M8a_drop_tlb_attr_dispatch \
    "cached PhysicalTlb hit must preserve Stage1MemoryType::Device" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::measured_memory_refuses_device_inline_loans_and_flushes_on_mair_change
if [[ $IS_ARM64 -eq 1 ]]; then
    expect_killed M8a_drop_tlb_attr_arm64 \
        "must fault on Device memory even with A=0" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact unaligned_same_page_inline_memory_enforces_a_bit_normal_only_atomics_and_no_page_split
fi
restore

# M8b: omit regime-change invalidation in shared PhysicalTlb::probe_with_attr.
replace_once crates/carrick-softmmu/src/physical_tlb.rs \
    "        if self.regime.as_ref() != Some(&regime) {
            if self.regime.is_some() {
                self.invalidate();
            }
            self.regime = Some(regime);
        }" \
    "        self.regime = Some(regime);"
expect_killed M8b_physical_tlb_no_regime_invalidate \
    "physical_tlb_preserves_typed_attr_per_plane_and_invalidates_on_regime_or_mode_change" \
    cargo test --locked -p carrick-softmmu --lib -- --exact physical_tlb::tests::physical_tlb_preserves_typed_attr_per_plane_and_invalidates_on_regime_or_mode_change
restore

echo "ALL #4078 RANK #1A SINGLE-SITE MUTANTS KILLED (IS_ARM64=${IS_ARM64})"
