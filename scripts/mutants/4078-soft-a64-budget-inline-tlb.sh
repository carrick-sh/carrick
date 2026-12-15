#!/usr/bin/env bash
# #4078 single-site mutants for shared SoftBlockBudget + soft-a64 direct-mapped
# SoftTlbPlane inline TLB, 4,096-slot TargetTable, and 64K AARCH64_RESIDENCY.
# Proves every production site goes RED when mutated alone.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

files=(
    crates/carrick-softmmu/src/tlb.rs
    crates/carrick-softcpu-aarch64/src/translate.rs
    crates/carrick-softcpu-aarch64/src/dispatch.rs
    crates/carrick-softcpu-aarch64-host/src/facade.rs
    crates/carrick-vmm-soft/src/carrier.rs
)
logs=${LOG_DIR:-/var/tmp/4078-r3/soft-a64-mutants}
mkdir -p "$logs"

git diff --quiet HEAD -- "${files[@]}" || {
    echo "4078-soft-a64-budget-inline-tlb: tracked source dirty before mutant run" >&2
    exit 2
}

restore() {
    git restore --worktree -- "${files[@]}"
}
trap restore EXIT

expect_killed() {
    local name=$1 expected_substr=$2
    shift 2
    local log="$logs/$name.log"
    local rc=0
    echo "=== $name: $* ==="
    "$@" >"$log" 2>&1 || rc=$?
    echo "$name rc=$rc"
    if [[ $rc -ne 101 ]] || ! grep -q '^test result: FAILED' "$log"; then
        echo "MUTANT SURVIVED: $name (rc=$rc)" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    if ! grep -Fq "$expected_substr" "$log"; then
        echo "MUTANT FAILED FOR WRONG REASON: $name (missing: $expected_substr)" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    echo "KILLED: $name (matched: $expected_substr)"
}

replace_once() {
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
assert text.count(old) == 1, f"{path}: expected 1 occurrence of {old!r}, found {text.count(old)}"
open(path, "w").write(text.replace(old, new, 1))
PY
}

# M1: revert SoftAarch64Vcpu default budget back to bounded(400) (100M blocks).
replace_once crates/carrick-softcpu-aarch64-host/src/facade.rs \
    "max_quanta_per_exit: carrick_softmmu::SoftBlockBudget::Unbounded," \
    "max_quanta_per_exit: carrick_softmmu::SoftBlockBudget::bounded(400),"
expect_killed M1_default_budget_100m \
    "soft CPU block budget (100000000) exhausted" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact facade::tests::soft_vcpu_default_budget_runs_past_400_quanta_while_explicit_bound_still_stops
restore

# M2: ignore explicit set_block_bound (negative witness).
replace_once crates/carrick-softcpu-aarch64-host/src/facade.rs \
    "self.max_quanta_per_exit = carrick_softmmu::SoftBlockBudget::bounded(max_quanta_per_exit);" \
    "let _ = max_quanta_per_exit; self.max_quanta_per_exit = carrick_softmmu::SoftBlockBudget::Unbounded;"
expect_killed M2_ignore_set_block_bound \
    "explicit set_block_bound(4, 2) must still enforce its 8-block limit" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact facade::tests::soft_vcpu_default_budget_runs_past_400_quanta_while_explicit_bound_still_stops
restore

# M3: revert CHAIN_INDEX_BITS from 12 (4096 slots) back to 6 (64 slots).
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "pub const CHAIN_INDEX_BITS: u32 = 12;" \
    "pub const CHAIN_INDEX_BITS: u32 = 6;"
expect_killed M3_chain_index_bits_6_unit \
    "chain target table must have at least 4096 slots" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::chain_table_holds_at_least_4096_slots_for_language_runtimes
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M3_chain_index_bits_6_arm64 \
        "128-block loop must only suffer cold table misses" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact chain_table_holds_128_hot_blocks_without_thrashing
fi
restore

# M4: revert AARCH64_RESIDENCY blocks from 64K back to 16K.
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "ResidentBlocks::new(NonZeroUsize::new(64 * 1024).unwrap())," \
    "ResidentBlocks::new(NonZeroUsize::new(16 * 1024).unwrap()),"
expect_killed M4_residency_16k \
    "AARCH64_RESIDENCY must hold at least 64K blocks" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::aarch64_residency_holds_64k_blocks_matching_x86
restore

# M5: omit RunStep::MarkCodePage exit when an untracked RWX frame becomes code (Daybreak P0-1).
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "                            break RunStep::MarkCodePage(frame);" \
    "                            let _ = frame; // mutated: skip RunStep::MarkCodePage"
expect_killed M5_mark_code_page_flush_run_controlled \
    "TARGET must be code-tracked after RunStep::MarkCodePage" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_write_tlb_before_marking_rwx_frame_as_code
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M5_mark_code_page_flush_arm64 \
        "marking_code_revokes_the_inline_store_loan" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test boot_probe -- --exact marking_code_revokes_the_inline_store_loan
fi
restore

# M5b: spuriously exit RunStep::MarkCodePage even when frame is already code-tracked.
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "                            && memory.inner.code_generation(frame).is_none()
                            && tried_mark_frame != Some(frame)" \
    "                            && tried_mark_frame != Some(frame)"
expect_killed M5b_already_code_spurious_flush_run_controlled \
    "control: store to non-code RWX TARGET must populate inline write TLB before jump" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_write_tlb_before_marking_rwx_frame_as_code
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M5b_already_code_spurious_flush_arm64 \
        "cold block on already-tracked CODE2 must NOT spuriously flush populated inline write TLB" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact cold_block_on_already_tracked_code_page_preserves_populated_inline_write_tlb
fi
restore

# M6a / M6b: independently omit read-plane or write-plane flush on TLBI VMALLE1.
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "    fn flush_inline(&mut self) {
        self.inline_read.flush();
        self.inline_write.flush();
    }" \
    "    fn flush_inline(&mut self) {
        // mutated: omit TLBI inline_read.flush()
        self.inline_write.flush();
    }"
expect_killed M6a_tlbi_read_flush_unit \
    "post-TLBI load must observe remapped DATA_B (tlbi-read flush)" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_planes_on_run_end_backing_change_and_regime_switch
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M6a_tlbi_read_flush_arm64 \
        "TLBI VMALLE1 must flush direct-mapped inline read SoftTlbPlane" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact direct_mapped_inline_tlb_hits_across_six_pages_without_thrashing_and_flushes_on_tlbi
fi
restore

replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "    fn flush_inline(&mut self) {
        self.inline_read.flush();
        self.inline_write.flush();
    }" \
    "    fn flush_inline(&mut self) {
        self.inline_read.flush();
        // mutated: omit TLBI inline_write.flush()
    }"
expect_killed M6b_tlbi_write_flush_unit \
    "tlbi-write flush" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_planes_on_run_end_backing_change_and_regime_switch
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M6b_tlbi_write_flush_arm64 \
        "TLBI VMALLE1 must flush direct-mapped inline write SoftTlbPlane" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact direct_mapped_inline_tlb_hits_across_six_pages_without_thrashing_and_flushes_on_tlbi
fi
restore

# M7: omit is_code_page refusal in SoftStage2::inline_ram_page.
replace_once crates/carrick-softcpu-aarch64-host/src/facade.rs \
    "            if self.extents.is_code_page(page) {
                return None;
            }" \
    "            let _ = page;"
expect_killed M7_refuse_code_page_write \
    "code-tracked frame must never receive a writable inline RAM loan" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact facade::tests::inline_ram_page_resolves_pages_and_refuses_readonly_and_code_page_writes
restore

# M8: omit unaligned / null validation in SoftTlbPlane::install_page_4k.
replace_once crates/carrick-softmmu/src/tlb.rs \
    "        if (va_page.raw() & crate::domains::PAGE_OFFSET_MASK_4K) != 0 || host_page.raw() == 0 {
            return None;
        }" \
    "        // mutated: accept unaligned va and null host"
expect_killed M8_install_page_4k_refusal \
    "plane_install_page_4k_translates_extreme_vas_and_refuses_bad_inputs" \
    cargo test --locked -p carrick-softmmu --lib -- --exact tlb::layout_pin_tests::plane_install_page_4k_translates_extreme_vas_and_refuses_bad_inputs
restore

# M9: omit !monitor.is_open() guard on write_tlb in MeasuredMemory::inline_ram.
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "            (allow_write && !monitor.is_open()).then(|| self.inline_write.view())," \
    "            allow_write.then(|| self.inline_write.view()),"
expect_killed M9_monitor_open_write_tlb \
    "assertion failed: bm_open.write_tlb().is_none()" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::measured_memory_refuses_write_tlb_when_monitor_open_or_uncached_and_flushes_on_code_mark
restore

# M10: replace TBNZ invalid-tag bit-0 check with NOP in inline_memory.
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "        w[invalid_miss] = encode::tbnz(temp, 0, slow - invalid_miss);" \
    "        w[invalid_miss] = 0xd503_201f;"
expect_killed M10_tbnz_invalid_check_unit \
    "direct_mapped_inline_tlb_lookup_probes_soft_tlb_plane" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::direct_mapped_inline_tlb_lookup_probes_soft_tlb_plane
restore

# M10b: test bit 1 instead of bit 0 in TBNZ invalid-tag check (proves bit-0 selector is pinned).
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "        w[invalid_miss] = encode::tbnz(temp, 0, slow - invalid_miss);" \
    "        w[invalid_miss] = encode::tbnz(temp, 1, slow - invalid_miss);"
expect_killed M10b_tbnz_wrong_bit_selector \
    "bit-0 selector pinned" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::direct_mapped_inline_tlb_lookup_probes_soft_tlb_plane
restore

# M10c: point TBNZ at the success-path restore (`slow - 3`) instead of the slow-path handler exit.
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "        w[invalid_miss] = encode::tbnz(temp, 0, slow - invalid_miss);" \
    "        w[invalid_miss] = encode::tbnz(temp, 0, (slow - 3) - invalid_miss);"
expect_killed M10c_tbnz_wrong_target_success_path \
    "must be the success-path unconditional skip branch" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::direct_mapped_inline_tlb_lookup_probes_soft_tlb_plane
restore

# M11 / M12: x86-only SoftCarrier budget tests (gated by uname -m so arm64 runs through M13-M18).
if [[ $(uname -m) == x86_64 ]]; then
    # M11: bound x86 SoftCarrier::boot_production_with_topology to 1 block.
    replace_once crates/carrick-vmm-soft/src/carrier.rs \
        "            carrick_softmmu::SoftBlockBudget::Unbounded," \
        "            carrick_softmmu::SoftBlockBudget::bounded(1),"
    expect_killed M11_x86_production_budget_bounded \
        "production SoftCarrier must run unbounded past boot" \
        cargo test --locked -p carrick-vmm-soft --lib -- --exact clock_tests::production_boot_uses_unbounded_budget_while_bounded_boot_stops_at_limit
    restore

    # M12: make x86 SoftCarrier::boot ignore its explicit max_blocks bound.
    replace_once crates/carrick-vmm-soft/src/carrier.rs \
        "            carrick_softmmu::SoftBlockBudget::bounded(max_blocks),
            topology," \
        "            carrick_softmmu::SoftBlockBudget::Unbounded,
            topology,"
    expect_killed M12_x86_runner_ignore_budget \
        "bounded SoftCarrier::boot must stop at StepBudget" \
        cargo test --locked -p carrick-vmm-soft --lib -- --exact clock_tests::production_boot_uses_unbounded_budget_while_bounded_boot_stops_at_limit
    restore
fi

# M13: omit 4 KiB page masking on pa when installing into SoftTlbPlane.
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "            let frame = FrameGpa::new(pa.raw() & !(CODE_PAGE_BYTES - 1));" \
    "            let frame = pa.to_frame_gpa();"
expect_killed M13_unaligned_frame_pa_unit \
    "non-zero page offset read/write must install page-aligned frame into inline_read and inline_write" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_planes_on_run_end_backing_change_and_regime_switch
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M13_unaligned_frame_pa_arm64 \
        "6-page loop must hit direct-mapped SoftTlbPlane after cold fills" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact direct_mapped_inline_tlb_hits_across_six_pages_without_thrashing_and_flushes_on_tlbi
fi
restore

# M14: let InlineRamPage::into_write accept read-only loans (consumer-side P0-1 invariant).
replace_once crates/carrick-softmmu/src/tlb.rs \
    "            InlineRamPageInner::Read(_) => None," \
    "            InlineRamPageInner::Read(page) => Some(PinnedWritePage(page.0, PhantomData)),"
expect_killed M14_write_plane_accepts_read_loan_softmmu \
    "read-only InlineRamPage::into_write must return None" \
    cargo test --locked -p carrick-softmmu --lib -- --exact tlb::layout_pin_tests::inline_leases_enforce_read_write_separation_and_flush_on_drop
expect_killed M14_write_plane_accepts_read_loan_run_controlled \
    "read-only InlineRamPage must NEVER populate write_tlb even from a buggy provider" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_refuses_read_only_inline_ram_page_from_buggy_provider
restore

# M15: omit read-plane flush in InlineReadLease::drop (P0-2 drop-read).
replace_once crates/carrick-softmmu/src/tlb.rs \
    "impl Drop for InlineReadLease<'_, '_> {
    fn drop(&mut self) {
        self.storage.flush();
    }
}" \
    "impl Drop for InlineReadLease<'_, '_> {
    fn drop(&mut self) {
        // mutated: omit read lease drop flush
    }
}"
expect_killed M15_drop_read_flush_unit \
    "Drop of MeasuredMemory/InlineReadLease must flush populated read plane" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::inline_lease_drop_flushes_populated_read_and_write_planes
expect_killed M15_drop_read_flush_run_controlled \
    "run_controlled must flush inline_read before returning (drop-read flush)" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_planes_on_run_end_backing_change_and_regime_switch
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M15_drop_read_flush_arm64 \
        "run_controlled must flush inline_read before returning (drop-read flush)" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact inline_tlb_flushes_across_ttbr0_switch_and_between_runs_on_backing_or_permission_change
fi
restore

# M16: omit write-plane flush in InlineWriteLease::drop (P0-2 drop-write).
replace_once crates/carrick-softmmu/src/tlb.rs \
    "impl Drop for InlineWriteLease<'_, '_> {
    fn drop(&mut self) {
        self.storage.flush();
    }
}" \
    "impl Drop for InlineWriteLease<'_, '_> {
    fn drop(&mut self) {
        // mutated: omit write lease drop flush
    }
}"
expect_killed M16_drop_write_flush_unit \
    "Drop of MeasuredMemory/InlineWriteLease must flush populated write plane" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::inline_lease_drop_flushes_populated_read_and_write_planes
expect_killed M16_drop_write_flush_run_controlled \
    "drop-write flush" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_planes_on_run_end_backing_change_and_regime_switch
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M16_drop_write_flush_arm64 \
        "drop-write flush" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact inline_tlb_flushes_across_ttbr0_switch_and_between_runs_on_backing_or_permission_change
fi
restore

# M17: omit inline_read.flush() in sync_inline_regime (P0-2 regime-read).
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "        if self.inline_regime != Some(key) {
            self.inline_read.flush();
            self.inline_write.flush();" \
    "        if self.inline_regime != Some(key) {
            // mutated: omit regime inline_read.flush()
            self.inline_write.flush();"
expect_killed M17_regime_read_flush_unit \
    "regime switch must flush inline read plane" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::inline_regime_switch_flushes_both_populated_read_and_write_planes
expect_killed M17_regime_read_flush_run_controlled \
    "post-TTBR0 load must observe TABLES_B (regime-read flush)" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_planes_on_run_end_backing_change_and_regime_switch
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M17_regime_read_flush_arm64 \
        "post-TTBR0 load must observe TABLES_B (regime-read flush)" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact inline_tlb_flushes_across_ttbr0_switch_and_between_runs_on_backing_or_permission_change
fi
restore

# M18: omit inline_write.flush() in sync_inline_regime (P0-2 regime-write).
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "        if self.inline_regime != Some(key) {
            self.inline_read.flush();
            self.inline_write.flush();" \
    "        if self.inline_regime != Some(key) {
            self.inline_read.flush();
            // mutated: omit regime inline_write.flush()"
expect_killed M18_regime_write_flush_unit \
    "regime switch must flush inline write plane" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::inline_regime_switch_flushes_both_populated_read_and_write_planes
expect_killed M18_regime_write_flush_run_controlled \
    "regime-write flush" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_planes_on_run_end_backing_change_and_regime_switch
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed M18_regime_write_flush_arm64 \
        "regime-write flush" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact inline_tlb_flushes_across_ttbr0_switch_and_between_runs_on_backing_or_permission_change
fi
restore

# M19 / M20: omit leak-safe acquire flush in InlineReadTlbStorage::lease / InlineWriteTlbStorage::lease (Astra P0-2).
replace_once crates/carrick-softmmu/src/tlb.rs \
    "    pub fn lease<'storage, 'backing>(&'storage mut self) -> InlineReadLease<'storage, 'backing> {
        self.0.flush();
        InlineReadLease {" \
    "    pub fn lease<'storage, 'backing>(&'storage mut self) -> InlineReadLease<'storage, 'backing> {
        // mutated: omit read acquire flush
        InlineReadLease {"
expect_killed M19_acquire_read_flush \
    "re-acquiring InlineReadLease after mem::forget must clear occupied list" \
    cargo test --locked -p carrick-softmmu --lib -- --exact tlb::layout_pin_tests::forgotten_inline_read_and_write_leases_clear_stale_entries_on_reacquire
restore

replace_once crates/carrick-softmmu/src/tlb.rs \
    "    pub fn lease<'storage, 'backing>(&'storage mut self) -> InlineWriteLease<'storage, 'backing> {
        self.0.flush();
        InlineWriteLease {" \
    "    pub fn lease<'storage, 'backing>(&'storage mut self) -> InlineWriteLease<'storage, 'backing> {
        // mutated: omit write acquire flush
        InlineWriteLease {"
expect_killed M20_acquire_write_flush \
    "re-acquiring InlineWriteLease after mem::forget must clear occupied list" \
    cargo test --locked -p carrick-softmmu --lib -- --exact tlb::layout_pin_tests::forgotten_inline_read_and_write_leases_clear_stale_entries_on_reacquire
restore

echo "ALL #4078 SOFT-A64 BUDGET/TLB/CHAIN/RESIDENCY SINGLE-SITE MUTANTS KILLED"
