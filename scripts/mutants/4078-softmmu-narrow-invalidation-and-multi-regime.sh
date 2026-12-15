#!/usr/bin/env bash
# Single-site removal mutants for #4036 + #4038 (shared `carrick-softmmu`
# narrow executable-page invalidation + multi-regime ASID/PCID `SoftTlb`,
# `PhysicalTlb`, and `RegimeChainState` wired into both x86 and AArch64 soft
# CPUs).
#
# Refuses a dirty working tree, restores all mutated files on EXIT/INT/TERM,
# and requires EVERY removal mutant to make its production-entry witness RED.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "4078-softmmu-narrow-invalidation-and-multi-regime: refusing a dirty tree" >&2
    exit 2
fi

files=(
    crates/carrick-softmmu/src/block_cache.rs
    crates/carrick-softmmu/src/physical_tlb.rs
    crates/carrick-softmmu/src/tlb.rs
    crates/carrick-softcpu-x86/src/cpu.rs
    crates/carrick-softcpu-x86/src/mmu.rs
    crates/carrick-softcpu-x86/src/privileged.rs
    crates/carrick-softcpu-aarch64/src/handler.rs
    crates/carrick-softcpu-aarch64/src/mmu.rs
    crates/carrick-softcpu-aarch64/src/dispatch.rs
    crates/carrick-softcpu-aarch64-host/src/lib.rs
)

log_dir=${LOG_DIR:-$(mktemp -d /var/tmp/4078-softmmu-mutants.XXXXXX)}
mkdir -p "$log_dir"
arch=$(uname -m)

restore() {
    git restore --source=HEAD -- "${files[@]}"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

replace_once() {
    local file=$1 old=$2 new=$3
    python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r", encoding="utf-8") as f:
    src = f.read()
count = src.count(old)
if count != 1:
    sys.stderr.write(f"ERROR: expected 1 match in {path}, found {count} for:\n{old}\n")
    sys.exit(2)
with open(path, "w", encoding="utf-8") as f:
    f.write(src.replace(old, new, 1))
PY
}

expect_red() {
    local id=$1 file=$2 old=$3 new=$4
    shift 4
    echo "=== [$id] mutating $file ==="
    replace_once "$file" "$old" "$new"
    local log="$log_dir/${id}.log"
    set +e
    "$@" > "$log" 2>&1
    local ec=$?
    set -e
    restore
    if [[ $ec -eq 0 ]]; then
        echo "SURVIVED [$id]: witness stayed GREEN after removing mechanism! See $log" >&2
        tail -n 25 "$log" >&2
        exit 1
    fi
    if ! grep -Eq '^test .* FAILED$' "$log"; then
        echo "COMPILE_OR_INFRA_ERROR [$id] (exit=$ec): mutant did not reach a runtime test assertion! See $log" >&2
        tail -n 25 "$log" >&2
        exit 1
    fi
    local assertion
    assertion=$(grep -m1 -E '^test .* FAILED$' "$log" || true)
    local panic_line
    panic_line=$(grep -m1 -E 'panicked at|assertion' "$log" || true)
    echo "KILLED [$id] (exit=$ec): $assertion | $panic_line"
}

echo "Running #4036/#4038 removal mutants on arch=$arch (logs in $log_dir)"

# --- Shared neutral carrick-softmmu mutants (both x86_64 and aarch64) ---

expect_red M9_physical_tlb_global_evict \
    crates/carrick-softmmu/src/physical_tlb.rs \
    '&& (entry.global || regime_matches)
                    && match_kind.covers(entry.guest_page.raw(), va.raw(), 12)' \
    '&& regime_matches
                    && match_kind.covers(entry.guest_page.raw(), va.raw(), 12)' \
    cargo test --locked -p carrick-softmmu --lib narrow_evict_va_handles_global_large_pages_and_low56_tbi_while_preserving_other_pages

expect_red M9b_soft_tlb_boot_tag0_isolation \
    crates/carrick-softmmu/src/tlb.rs \
    '// Always allocate a fresh tag on a miss (never reuse boot tag 0), so
        // pre-`select_regime` translations filled under tag 0 can never alias
        // the first `MOV CR3` with `NOFLUSH == 1`.
        let tag = self.alloc_regime_tag(Some(slot_idx));' \
    'let tag = if self.active_regime.is_none() && no_flush { self.active_regime_tag } else { self.alloc_regime_tag(Some(slot_idx)) };' \
    cargo test --locked -p carrick-softmmu --lib soft_tlb_multi_regime_pcid_tagging_never_collides_and_repacks_on_wraparound

expect_red M9c_soft_tlb_wraparound_flush_planes \
    crates/carrick-softmmu/src/tlb.rs \
    'if self.next_regime_tag <= TLB_MAX_REGIME_TAG {
            let tag = self.next_regime_tag;
            self.next_regime_tag += 1;
            return tag;
        }
        self.flush_planes_only();' \
    'if self.next_regime_tag <= TLB_MAX_REGIME_TAG {
            let tag = self.next_regime_tag;
            self.next_regime_tag += 1;
            return tag;
        }' \
    cargo test --locked -p carrick-softmmu --lib soft_tlb_tag_wraparound_flushes_planes_and_prevents_recycled_tag_aliasing

expect_red M10_stale_handle_and_validate_then_mutate \
    crates/carrick-softmmu/src/block_cache.rs \
    'if !self.is_current_handle(handle) {
            return Err(RecordExecPageError::StaleHandle);
        }' \
    'if false && !self.is_current_handle(handle) {
            return Err(RecordExecPageError::StaleHandle);
        }' \
    cargo test --locked -p carrick-softmmu --lib regime_chain_state_enforces_stale_handle_refusal_validate_then_mutate_and_narrow_invalidation

expect_red M11_checked_tlb_gen_plus_one \
    crates/carrick-softmmu/src/block_cache.rs \
    'if previous_gen == 0 || new_gen == 0 || new_gen != previous_gen.wrapping_add(1) {
            return false;
        }' \
    'if previous_gen == 0 || new_gen == 0 {
            return false;
        }' \
    cargo test --locked -p carrick-softmmu --lib regime_chain_state_enforces_stale_handle_refusal_validate_then_mutate_and_narrow_invalidation

# --- AArch64 soft CPU dispatcher mutants (both x86_64 and aarch64) ---

expect_red M6_a64_tlbi_operand_capture \
    crates/carrick-softcpu-aarch64/src/handler.rs \
    'Outcome::Event(Event::Tlbi(TlbiNotice {
                operation: op.operation,
                operand: xt,
            }))' \
    'Outcome::Event(Event::Tlbi(TlbiNotice {
                operation: op.operation,
                operand: 0,
            }))' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib narrow_data_tlbi_vae1_drops_zero_links_while_code_tlbi_invalidates

expect_red M7_a64_ttbr1_sign_extension \
    crates/carrick-softcpu-aarch64/src/mmu.rs \
    'let canonical = (((va_56 as i64) << 8) >> 8) as u64;' \
    'let canonical = va_56;' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib smc_aliased_mapping_shared_code_tlbi_ttbr1_sign_ext_and_2mib_leaf

expect_red M7b_a64_2mib_leaf_shift \
    crates/carrick-softcpu-aarch64/src/mmu.rs \
    'Aarch64Level::L2 => 21,' \
    'Aarch64Level::L2 => 12,' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib smc_aliased_mapping_shared_code_tlbi_ttbr1_sign_ext_and_2mib_leaf

expect_red M7c_a64_1gib_leaf_shift \
    crates/carrick-softcpu-aarch64/src/mmu.rs \
    'Aarch64Level::L1 => 30,' \
    'Aarch64Level::L1 => 21,' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib narrow_tlbi_vae1_invalidates_1gib_l1_block_code_leaf_from_distant_subpage

expect_red M6b_a64_classify_tlbi_vale1 \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    'Op::Vae1 | Op::Vale1 => TlbiScope::VaAsid {' \
    'Op::Vae1 => TlbiScope::VaAsid {' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib tlbi_last_level_all_asid_and_broadcast_variants_invalidate_and_bump_sibling_generation

expect_red M6c_a64_classify_tlbi_vaae1 \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    'Op::Vaae1 | Op::Vaale1 => TlbiScope::VaAllAsid {' \
    'Op::Vaale1 => TlbiScope::VaAllAsid {' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib tlbi_last_level_all_asid_and_broadcast_variants_invalidate_and_bump_sibling_generation

expect_red M6c2_a64_classify_tlbi_vaale1 \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    'Op::Vaae1 | Op::Vaale1 => TlbiScope::VaAllAsid {' \
    'Op::Vaae1 => TlbiScope::VaAllAsid {' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib tlbi_last_level_all_asid_and_broadcast_variants_invalidate_and_bump_sibling_generation

expect_red M6d_a64_classify_tlbi_broadcast_va_asid \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    'Op::Vae1is | Op::Vae1os | Op::Vale1is | Op::Vale1os => TlbiScope::VaAsid {
            va: mmu::decode_tlbi_va(notice.operand),
            asid: mmu::decode_tlbi_asid(notice.operand, tcr),
            broadcast: true,
        },' \
    'Op::Vae1is | Op::Vae1os | Op::Vale1is | Op::Vale1os => TlbiScope::VaAsid {
            va: mmu::decode_tlbi_va(notice.operand),
            asid: mmu::decode_tlbi_asid(notice.operand, tcr),
            broadcast: false,
        },' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib tlbi_last_level_all_asid_and_broadcast_variants_invalidate_and_bump_sibling_generation

expect_red M6e_a64_classify_tlbi_broadcast_va_all_asid \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    'Op::Vaae1is | Op::Vaae1os | Op::Vaale1is | Op::Vaale1os => TlbiScope::VaAllAsid {
            va: mmu::decode_tlbi_va(notice.operand),
            broadcast: true,
        },' \
    'Op::Vaae1is | Op::Vaae1os | Op::Vaale1is | Op::Vaale1os => TlbiScope::VaAllAsid {
            va: mmu::decode_tlbi_va(notice.operand),
            broadcast: false,
        },' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib tlbi_last_level_all_asid_and_broadcast_variants_invalidate_and_bump_sibling_generation

expect_red M6f_a64_classify_tlbi_broadcast_aside1 \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    'Op::Aside1is | Op::Aside1os => TlbiScope::Asid {
            asid: mmu::decode_tlbi_asid(notice.operand, tcr),
            broadcast: true,
        },' \
    'Op::Aside1is | Op::Aside1os => TlbiScope::Asid {
            asid: mmu::decode_tlbi_asid(notice.operand, tcr),
            broadcast: false,
        },' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib tlbi_last_level_all_asid_and_broadcast_variants_invalidate_and_bump_sibling_generation

expect_red M6g_a64_record_broadcast_tlbi_generation \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    'let prev_tlb_gen = memory.inner.tlb_generation();
    memory.inner.record_tlbi();
    let new_tlb_gen = memory.inner.tlb_generation();' \
    'let prev_tlb_gen = memory.inner.tlb_generation();
    let new_tlb_gen = memory.inner.tlb_generation();' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib tlbi_last_level_all_asid_and_broadcast_variants_invalidate_and_bump_sibling_generation

expect_red M6h_a64_record_broadcast_tlbi_fail_closed \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    'let sole_bump = prev_tlb_gen != 0 && new_tlb_gen == prev_tlb_gen.wrapping_add(1);' \
    'let sole_bump = prev_tlb_gen != 0 && new_tlb_gen != 0;' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib tlbi_last_level_all_asid_and_broadcast_variants_invalidate_and_bump_sibling_generation

expect_red M8_a64_narrow_tlbi_chain_invalidate \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    '// global `nG=0` code pages; 0 drops on data pages).
                                                let mask = chain_state.invalidate_va(va, |_| true);
                                                if unlink_executor_slots(executor, mask) {' \
    '// mutant: skip narrow VaAsid chain_state invalidation
                                                let _ = va;
                                                let mask = SlotMask::<A64_REGIME_SLOTS>::empty();
                                                if unlink_executor_slots(executor, mask) {' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib narrow_data_tlbi_vae1_drops_zero_links_while_code_tlbi_invalidates

expect_red M8b_a64_tlbi_aside1_eviction \
    crates/carrick-softcpu-aarch64/src/dispatch.rs \
    'let _ = memory
                                                .tlb
                                                .evict_non_global_where(|r| r.asid() == asid);' \
    'let _ = asid;' \
    cargo test --locked -p carrick-softcpu-aarch64 --lib smc_aliased_mapping_shared_code_tlbi_ttbr1_sign_ext_and_2mib_leaf

# --- x86_64 soft CPU JIT mutants (x86_64 host only) ---

if [[ "$arch" == "x86_64" ]]; then
    expect_red M1_x86_narrow_invlpg_chain_invalidate \
        crates/carrick-softcpu-x86/src/cpu.rs \
        'for &va in pending_vas.pages() {
                let mask = self.chain_state.invalidate_va(va, |_| true);' \
        'for &_va in pending_vas.pages() {
                let mask = SlotMask::<SOFT_TLB_REGIME_SLOTS>::empty();' \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer invlpg_data_page_drops_zero_links_while_code_page_invalidates

    expect_red M2_x86_record_exec_page \
        crates/carrick-softcpu-x86/src/cpu.rs \
        'block.plan.code_pages.iter().all(|page| {
                self.chain_state
                    .record_exec_page(handle, page.va, page.leaf_shift)
                    .is_ok()
            })' \
        '{ let _ = handle; true }' \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer invlpg_data_page_drops_zero_links_while_code_page_invalidates

    expect_red M3_x86_2mib_leaf_shift \
        crates/carrick-softcpu-x86/src/mmu.rs \
        'leaf_shift_from_bytes(resolved.leaf.size),' \
        '12,' \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer narrow_invlpg_handles_2mib_code_leaf_multipage_block_and_lru_pcid_eviction

    expect_red M3b_x86_1gib_leaf_shift \
        crates/carrick-softcpu-x86/src/mmu.rs \
        'if leaf_size_bytes >= (1 << 30) {
        30
    } else if leaf_size_bytes >= (1 << 21) {' \
        'if leaf_size_bytes >= (1 << 30) {
        21
    } else if leaf_size_bytes >= (1 << 21) {' \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer narrow_invlpg_invalidates_1gib_pdpt_code_leaf_from_distant_subpage

    expect_red M4_x86_pcid_noflush_zero_flush \
        crates/carrick-softcpu-x86/src/privileged.rs \
        'let no_flush = pcide && (val & (1 << 63)) != 0;' \
        'let no_flush = pcide;' \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer pcid_noflush_cr3_switches_drop_zero_links_and_isolate_same_va

    expect_red M4b_x86_cr3_pcide0_pge1_preserve_global \
        crates/carrick-softcpu-x86/src/privileged.rs \
        '} else if pge {
                ctx.flush_tlb_non_global();
            } else {' \
        '} else if false && pge {
                ctx.flush_tlb_non_global();
            } else {' \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer cr3_load_with_pcide0_pge1_flushes_non_global_while_preserving_global

    expect_red M9d_x86_soft_tlb_wraparound_flush_planes \
        crates/carrick-softmmu/src/tlb.rs \
        'if self.next_regime_tag <= TLB_MAX_REGIME_TAG {
            let tag = self.next_regime_tag;
            self.next_regime_tag += 1;
            return tag;
        }
        self.flush_planes_only();' \
        'if self.next_regime_tag <= TLB_MAX_REGIME_TAG {
            let tag = self.next_regime_tag;
            self.next_regime_tag += 1;
            return tag;
        }' \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer pcid_6bit_tag_wraparound_flushes_planes_and_prevents_recycled_tag_aliasing

    expect_red M5_x86_aliased_smc_code_epoch_sweep \
        crates/carrick-softmmu/src/block_cache.rs \
        'let c = bound.code_epoch != generation.code_epoch;' \
        'let c = false;' \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer smc_aliased_mapping_and_shared_code_invlpg_invalidate_across_pcids
fi

# --- Native Linux ARM64 HostBlockRunner JIT mutants (aarch64 host only) ---

if [[ "$arch" == "aarch64" ]]; then
    expect_red M12a_a64_host_all_slot_smc_unlink \
        crates/carrick-softcpu-aarch64-host/src/lib.rs \
        'for slot_banks in self.links.iter_mut().flatten() {' \
        'for slot_banks in self.links[self.active_slot].iter_mut() {' \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span native_a64_narrow_tlbi_asid_pooling_and_aliased_smc_across_asids

    expect_red M12b_a64_host_unlink_slot \
        crates/carrick-softcpu-aarch64-host/src/lib.rs \
        'fn unlink_slot(&mut self, slot: usize) -> bool {
        let Some(el_banks) = self.links.get_mut(slot).and_then(Option::as_mut) else {' \
        'fn unlink_slot(&mut self, _slot: usize) -> bool {
        return false;
        #[allow(unreachable_code)]
        let Some(el_banks) = self.links.get_mut(0).and_then(Option::as_mut) else {' \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span native_a64_narrow_tlbi_asid_pooling_and_aliased_smc_across_asids

    expect_red M12c_a64_inline_va_evict \
        crates/carrick-softcpu-aarch64/src/dispatch.rs \
        'fn evict_inline_va(&mut self, va: GuestVa) {
        for slot_banks in self.inline_banks.iter_mut() {
            for bank in slot_banks.iter_mut() {
                bank.evict_va(va);
            }
        }
    }' \
        'fn evict_inline_va(&mut self, _va: GuestVa) {}' \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span native_a64_narrow_tlbi_asid_pooling_and_aliased_smc_across_asids

    expect_red M12d_a64_inline_pool_persists_across_quanta \
        crates/carrick-softcpu-aarch64/src/dispatch.rs \
        'let mut measured = MeasuredMemory {
            inline_banks: &mut self.inline_banks,
            inline_pool: &mut self.inline_pool,' \
        'self.inline_pool.reset();
        let mut measured = MeasuredMemory {
            inline_banks: &mut self.inline_banks,
            inline_pool: &mut self.inline_pool,' \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span native_a64_narrow_tlbi_asid_pooling_and_aliased_smc_across_asids
fi

echo "ALL #4036/#4038 removal mutants KILLED on arch=$arch!"
