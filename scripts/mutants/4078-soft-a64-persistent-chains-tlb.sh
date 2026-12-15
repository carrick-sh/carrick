#!/usr/bin/env bash
# Single-site mutant runner for #4105 (#4078): shared ChainState, persistent
# PhysicalTlb, EL0/EL1 banked SoftTlbPlane & TargetTable, rank-2
# with_inline_session over standalone InlineRunMemory<'run>, and scalar
# BlockFrame vector skip.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "refusing dirty tree before mutant run" >&2
    exit 2
fi

LOG_DIR=${LOG_DIR:-/tmp/4078-persistent-mutants}
mkdir -p "$LOG_DIR"

TOUCHED=(
    crates/carrick-softmmu/src/block_cache.rs
    crates/carrick-softmmu/src/tlb.rs
    crates/carrick-softcpu-x86/src/cpu.rs
    crates/carrick-softcpu-aarch64/src/dispatch.rs
    crates/carrick-softcpu-aarch64/src/translate.rs
    crates/carrick-softcpu-aarch64-host/src/facade.rs
    crates/carrick-softcpu-aarch64-host/src/lib.rs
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

# P1: collapse EL0/EL1 inline TLB bank selection to bank 1 (EL0 collides with EL1).
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "        usize::from(cpu.pstate.el == ExceptionLevel::El1)" \
    "        1"
expect_killed P1_el_inline_bank_collapse \
    "EL1 read bank must stay resident across EL1 -> EL0 -> EL1 transitions" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::inline_regime_switch_flushes_both_populated_read_and_write_planes
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed P1_el_inline_bank_collapse_arm64 \
        "expected exactly 1 cold EL0 read fill" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact persistent_el_banked_chains_and_tlb_survive_svc_eret_and_clean_reentry_but_drop_on_code_write_and_tlbi
fi
restore

# P2a: omit RunStep::MarkCodePage exit when an untracked RWX frame becomes code.
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "                        break RunStep::MarkCodePage(frame);" \
    "                        let _ = frame; // mutated: skip RunStep::MarkCodePage"
expect_killed P2a_skip_mark_code_page_exit \
    "TARGET must be code-tracked after RunStep::MarkCodePage" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact memory::tests::run_controlled_flushes_inline_write_tlb_before_marking_rwx_frame_as_code
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed P2a_skip_mark_code_page_exit_arm64 \
        "expected exactly 1 EL0 cross-bank code-page read flush reload after VBAR activation" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact persistent_el_banked_chains_and_tlb_survive_svc_eret_and_clean_reentry_but_drop_on_code_write_and_tlbi
fi
restore

# P2b: omit carrying cross-bank code-page reload attribution across MarkCodePage re-entry.
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "                    read_code_reload = next_read_reload;
                    write_code_reload = next_write_reload;" \
    "                    let _ = (next_read_reload, next_write_reload);"
expect_killed P2b_omit_code_page_reload_attribution \
    "EL0 read reload after cross-bank MarkCodePage flush must classify as InlineReadCodePageReload" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::code_page_activation_cross_bank_write_flush_classifies_reload_by_cause
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed P2b_omit_code_page_reload_attribution_arm64 \
        "expected exactly 1 cold EL0 read fill" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact persistent_el_banked_chains_and_tlb_survive_svc_eret_and_clean_reentry_but_drop_on_code_write_and_tlbi
fi
restore

# P3a: omit read flush in shared InlineReadLease::drop (backs InlineRunSession).
replace_once crates/carrick-softmmu/src/tlb.rs \
    "impl Drop for InlineReadLease<'_, '_> {
    fn drop(&mut self) {
        self.storage.flush();
    }
}" \
    "impl Drop for InlineReadLease<'_, '_> {
    fn drop(&mut self) {}
}"
expect_killed P3a_session_drop_read_flush \
    "Drop of InlineRunSession/InlineReadLease must flush populated read planes" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::inline_lease_drop_flushes_populated_read_and_write_planes
restore

# P3b: omit write flush in shared InlineWriteLease::drop (backs InlineRunSession).
replace_once crates/carrick-softmmu/src/tlb.rs \
    "impl Drop for InlineWriteLease<'_, '_> {
    fn drop(&mut self) {
        self.storage.flush();
    }
}" \
    "impl Drop for InlineWriteLease<'_, '_> {
    fn drop(&mut self) {}
}"
expect_killed P3b_session_drop_write_flush \
    "Drop of InlineRunSession/InlineWriteLease must flush populated write planes" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::inline_lease_drop_flushes_populated_read_and_write_planes
restore

# P3c: re-derive Copy/Clone on MarkCodePageRequest (allows duplication/FnMut replay).
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "#[derive(Debug, PartialEq, Eq)]
pub struct MarkCodePageRequest<'run> {" \
    "#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkCodePageRequest<'run> {"
expect_killed P3c_mark_code_page_request_copy \
    "MarkCodePageRequest" \
    cargo test --locked -p carrick-softcpu-aarch64 --doc
restore

# P4: skip code_epoch == 0 fail-closed check in shared ChainState::reconcile.
replace_once crates/carrick-softmmu/src/block_cache.rs \
    "        let active = enabled && generation.code_epoch != 0;" \
    "        let active = enabled;"
expect_killed P4_chain_state_zero_epoch \
    "code_epoch == 0 must fail closed as disabled" \
    cargo test --locked -p carrick-softmmu --lib -- --exact block_cache::tests::shared_chain_state_reconciles_keep_drop_causes_and_zero_epoch_fail_closed
restore

# P5 (x86 host): skip unlinking chains on shared ChainState::reconcile DropAll in soft-x86.
if [[ $(uname -s)/$(uname -m) == Linux/x86_64 ]]; then
    replace_once crates/carrick-softcpu-x86/src/cpu.rs \
        "        if let ChainTransition::DropAll(cause) = transition {
            self.unlink_all_chains(cause);
        }" \
        "        let _ = transition;"
    expect_killed P5_x86_chain_reconcile_drop \
        "chain_work_counters_attribute_links_written_drops_by_cause_and_stepping" \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_apic_timer -- --exact chain_work_counters_attribute_links_written_drops_by_cause_and_stepping
    restore
fi

# P6: return constant 1 from SoftStage2::code_epoch (hides host code writes).
replace_once crates/carrick-softcpu-aarch64-host/src/facade.rs \
    "    fn code_epoch(&self) -> u64 {
        self.extents.code_epoch()
    }" \
    "    fn code_epoch(&self) -> u64 {
        1
    }"
expect_killed P6_soft_stage2_code_epoch \
    "host write to a code page between runs must immediately trigger LinkDropCause::Code on next entry" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact facade::tests::soft_vcpu_preserves_chains_and_stage1_tlb_across_el_switches_quanta_and_clean_hvcs
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed P6_soft_stage2_code_epoch_arm64 \
        "host code write between run_controlled calls must drop persistent chains with LinkDropCause::Code" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact persistent_el_banked_chains_and_tlb_survive_svc_eret_and_clean_reentry_but_drop_on_code_write_and_tlbi
fi
restore

# P7: omit bump_tlb_generation in SoftStage2::protect_stage2.
replace_once crates/carrick-softcpu-aarch64-host/src/facade.rs \
    "        self.bump_tlb_generation();
        Ok(())
    }

    /// Retire an exact stage-2 window starting at \`gpa\`." \
    "        Ok(())
    }

    /// Retire an exact stage-2 window starting at \`gpa\`."
expect_killed P7_soft_stage2_protect_tlb_gen \
    "stage-2 permission edit between runs must trigger LinkDropCause::Tlb" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact facade::tests::soft_vcpu_preserves_chains_and_stage1_tlb_across_el_switches_quanta_and_clean_hvcs
restore

# P8: always unlink at end of run_inner (reverts cross-quantum/cross-HVC persistence).
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "                if !end_persist {
                    if chaining && executor.unlink(None) {" \
    "                if true {
                    if chaining && executor.unlink(None) {"
expect_killed P8_end_persist_unlink_unit \
    "Stop::Budget quanta and unchanged-epoch HVC exits must not drop chain links" \
    cargo test --locked -p carrick-softcpu-aarch64-host --lib -- --exact facade::tests::soft_vcpu_preserves_chains_and_stage1_tlb_across_el_switches_quanta_and_clean_hvcs
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed P8_end_persist_unlink_arm64 \
        "EL0 <-> EL1 and Stop::Budget quanta must drop zero chain links" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact persistent_el_banked_chains_and_tlb_survive_svc_eret_and_clean_reentry_but_drop_on_code_write_and_tlbi
fi
restore

# P9: unconditionally copy vectors in BlockFrame::load_from_for (ignoring !simd).
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "    pub fn load_from_for(&mut self, cpu: &CpuState, simd: bool) {
        cpu.copy_gprs_to(&mut self.slots[..31]);
        if simd {" \
    "    pub fn load_from_for(&mut self, cpu: &CpuState, simd: bool) {
        let _ = simd;
        cpu.copy_gprs_to(&mut self.slots[..31]);
        if true {"
expect_killed P9_scalar_vector_copy \
    "scalar load_from_for(false) must not overwrite frame vectors" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::block_frame_scalar_transfer_skips_vectors_while_simd_transfers_them
restore

# P10 (arm64 host): collapse EL0/EL1 TargetTable bank index to 0 in HostBlockRunner::link_block.
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    replace_once crates/carrick-softcpu-aarch64-host/src/lib.rs \
        "            let bank = &mut self.links[usize::from(resident.is_el1())][usize::from(code.simd)];" \
        "            let bank = &mut self.links[0][usize::from(code.simd)];"
    expect_killed P10_arm64_el_target_bank \
        "EL0/EL1 banked TargetTables must chain natively across SVC/ERET and quanta" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact persistent_el_banked_chains_and_tlb_survive_svc_eret_and_clean_reentry_but_drop_on_code_write_and_tlbi
    restore
fi

echo "ALL #4105 PERSISTENT CHAINS/TLB SINGLE-SITE MUTANTS KILLED"
