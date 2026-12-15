#!/usr/bin/env bash
# Single-site removal-mutant runner for #4117: shared ExtentEpoch /
# ExtentViewCursor in carrick-softmmu and per-view refresh_memory in
# carrick-vmm-soft.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "refusing dirty tree before mutant run" >&2
    exit 2
fi

LOG_DIR=${LOG_DIR:-/tmp/4117-extent-epoch-mutants}
mkdir -p "$LOG_DIR"

TOUCHED=(
    crates/carrick-softmmu/src/walker.rs
    crates/carrick-vmm-soft/src/memory.rs
    crates/carrick-vmm-soft/src/carrier.rs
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

# M1: flush SoftTlb on placement_changed (re-introduces spurious add-only flush).
replace_once crates/carrick-vmm-soft/src/carrier.rs \
    "        if memory.refresh()?.invalidated_existing() {" \
    "        if memory.refresh()?.placement_changed() {"
expect_killed M1_flush_on_add_only \
    "pure disjoint slot addition must not spuriously flush vCPU 0 SoftTlb" \
    cargo test --locked -p carrick-vmm-soft --lib -- --exact memory::tests::soft_runner_refresh_memory_is_order_independent_across_siblings
restore

# M2: delete cpu.context_mut().flush_tlb() in SoftRunner::refresh_memory.
replace_once crates/carrick-vmm-soft/src/carrier.rs \
    "            cpu.context_mut().flush_tlb();" \
    "            let _ = cpu;"
expect_killed M2_skip_refresh_flush \
    "runner1 must flush SoftTlb when retiring CHILD_GPA" \
    cargo test --locked -p carrick-vmm-soft --lib -- --exact memory::tests::soft_runner_refresh_memory_is_order_independent_across_siblings
restore

# M3: re-introduce one-shot sibling steal when seq <= published_seq in SoftCarrierMemory::refresh.
replace_once crates/carrick-vmm-soft/src/memory.rs \
    "    pub fn refresh(&mut self) -> Result<ExtentRefresh, TrapError> {
        let epoch = self.vm.sync_extents()?;
        self.extent_cursor
            .observe(epoch)
            .map_err(|error| fail(format!(\"soft extent cursor: {error:?}\")))
    }" \
    "    pub fn refresh(&mut self) -> Result<ExtentRefresh, TrapError> {
        let had_pending = {
            let slots = self.vm.slots();
            slots.retained_seq > slots.published_seq
        };
        let epoch = self.vm.sync_extents()?;
        let observed = if had_pending { epoch } else { self.extent_cursor.seen() };
        self.extent_cursor
            .observe(observed)
            .map_err(|error| fail(format!(\"soft extent cursor: {error:?}\")))
    }"
expect_killed M3_one_shot_sibling_steal \
    "runner0 must ALSO flush SoftTlb on retirement even after sibling runner1 refreshed first" \
    cargo test --locked -p carrick-vmm-soft --lib -- --exact memory::tests::soft_runner_refresh_memory_is_order_independent_across_siblings
restore

# M4: omit retirement_epoch bump in ExtentTable::remove (bump placement only).
replace_once crates/carrick-softmmu/src/walker.rs \
    "        self.clear_code_pages_in_span(old.base.raw(), old.end_gpa());
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[ReclaimItem::Retired(RetiredIdentity::Extent(old))]," \
    "        self.clear_code_pages_in_span(old.base.raw(), old.end_gpa());
        if !self.bump_placement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[ReclaimItem::Retired(RetiredIdentity::Extent(old))],"
expect_killed M4a_remove_no_retirement_epoch_arm \
    "aarch64_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact aarch64_seam::aarch64_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
expect_killed M4b_remove_no_retirement_epoch_vmm_soft \
    "runner1 must flush SoftTlb when retiring CHILD_GPA" \
    cargo test --locked -p carrick-vmm-soft --lib -- --exact memory::tests::soft_runner_refresh_memory_is_order_independent_across_siblings
restore

# M5: omit placement_epoch bump in ExtentTable::install.
replace_once crates/carrick-softmmu/src/walker.rs \
    "        if !self.bump_placement_epoch() {
            return false;
        }
        self.by_base.insert(record.base.raw(), record);" \
    "        self.by_base.insert(record.base.raw(), record);"
expect_killed M5a_install_no_placement_epoch_arm \
    "aarch64_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact aarch64_seam::aarch64_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
expect_killed M5b_install_no_placement_epoch_x86 \
    "x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
restore

# M6a: omit placement_epoch bump in fresh ExtentTable::replace.
replace_once crates/carrick-softmmu/src/walker.rs \
    "        let Some(old) = self.by_base.remove(&record.base.raw()) else {
            if !self.bump_placement_epoch() {
                return Err(ExtentEditError::Exhausted);
            }
            self.by_base.insert(record.base.raw(), record);
            return Ok(None);
        };" \
    "        let Some(old) = self.by_base.remove(&record.base.raw()) else {
            self.by_base.insert(record.base.raw(), record);
            return Ok(None);
        };"
expect_killed M6a_replace_fresh_no_placement_epoch \
    "x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
restore

# M6b: omit retirement_epoch bump in live ExtentTable::replace (bump placement only).
replace_once crates/carrick-softmmu/src/walker.rs \
    "        self.clear_code_pages_in_span(old.base.raw(), old.end_gpa());
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[
                ReclaimItem::Retired(RetiredIdentity::Extent(old)),
                ReclaimItem::Publish(Deferred::Extent(record)),
            ]," \
    "        self.clear_code_pages_in_span(old.base.raw(), old.end_gpa());
        if !self.bump_placement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[
                ReclaimItem::Retired(RetiredIdentity::Extent(old)),
                ReclaimItem::Publish(Deferred::Extent(record)),
            ],"
expect_killed M6b_replace_no_retirement_epoch \
    "x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
restore

# M7: omit placement_epoch bump in ExtentTable::reclaim deferred extent publish.
replace_once crates/carrick-softmmu/src/walker.rs \
    "                            if !self.bump_placement_epoch() {
                                continue;
                            }
                            self.by_base.insert(record.base.raw(), record);" \
    "                            self.by_base.insert(record.base.raw(), record);"
expect_killed M7_reclaim_no_placement_epoch \
    "x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
restore

# M8a: omit retirement_epoch bump in ExtentTable::replace_root_generation.
replace_once crates/carrick-softmmu/src/walker.rs \
    "        let Some(previous) = self.root_generations.remove(&root.address().raw()) else {
            self.root_generations
                .insert(root.address().raw(), generation);
            return Ok(None);
        };
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }" \
    "        let Some(previous) = self.root_generations.remove(&root.address().raw()) else {
            self.root_generations
                .insert(root.address().raw(), generation);
            return Ok(None);
        };"
expect_killed M8a_root_replace_no_retirement_epoch \
    "x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
restore

# M8b: omit retirement_epoch bump in ExtentTable::remove_root_generation.
replace_once crates/carrick-softmmu/src/walker.rs \
    "        let Some(removed) = self.root_generations.remove(&root.address().raw()) else {
            return Ok(None);
        };
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }" \
    "        let Some(removed) = self.root_generations.remove(&root.address().raw()) else {
            return Ok(None);
        };"
expect_killed M8b_root_remove_no_retirement_epoch \
    "x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact x86_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
restore

# M9a: delete ForeignTable refusal in ExtentViewCursor::observe.
replace_once crates/carrick-softmmu/src/walker.rs \
    "        if current.table != self.seen.table {
            return Err(ExtentCursorError::ForeignTable {
                expected: self.seen.table,
                observed: current.table,
            });
        }" \
    "        let _ = current.table;"
expect_killed M9a_skip_foreign_table_refusal \
    "epoch from another ExtentTable must be refused" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact aarch64_seam::aarch64_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
restore

# M9b: delete StaleEpoch refusal in ExtentViewCursor::observe.
replace_once crates/carrick-softmmu/src/walker.rs \
    "        if current.placement < self.seen.placement || current.retirement < self.seen.retirement {
            return Err(ExtentCursorError::StaleEpoch);
        }" \
    "        let _ = (current.placement, current.retirement);"
expect_killed M9b_skip_stale_epoch_refusal \
    "stale earlier epoch must be refused" \
    cargo test --locked -p carrick-softmmu --test softmmu_contract -- --exact aarch64_seam::aarch64_extent_view_cursors_track_additions_removals_and_refuse_foreign_or_stale_epochs
restore

# M10: derive Copy/Clone on ExtentViewCursor (breaks single-view ownership).
replace_once crates/carrick-softmmu/src/walker.rs \
    "#[derive(Debug, PartialEq, Eq)]
pub struct ExtentViewCursor {" \
    "#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentViewCursor {"
expect_killed M10_cursor_copy \
    "ExtentViewCursor" \
    cargo test --locked -p carrick-softmmu --doc
restore

# M11a: wrap placement_epoch instead of making the table terminal on u64::MAX.
replace_once crates/carrick-softmmu/src/walker.rs \
    "    fn bump_placement_epoch(&mut self) -> bool {
        let Some(next) = self.placement_epoch.checked_add(1) else {
            self.make_terminal();
            return false;
        };
        self.placement_epoch = next;
        true
    }" \
    "    fn bump_placement_epoch(&mut self) -> bool {
        self.placement_epoch = self.placement_epoch.wrapping_add(1);
        true
    }"
expect_killed M11a_placement_epoch_wrap \
    "overflowing placement_epoch must refuse" \
    cargo test --locked -p carrick-softmmu --lib -- --exact retirement::tests::extent_epoch_exhaustion_makes_table_terminal_instead_of_wrapping
restore

# M11b: wrap retirement_epoch instead of making the table terminal on u64::MAX.
replace_once crates/carrick-softmmu/src/walker.rs \
    "    fn bump_retirement_epoch(&mut self) -> bool {
        let (Some(next_placement), Some(next_retirement)) = (
            self.placement_epoch.checked_add(1),
            self.retirement_epoch.checked_add(1),
        ) else {
            self.make_terminal();
            return false;
        };
        self.placement_epoch = next_placement;
        self.retirement_epoch = next_retirement;
        true
    }" \
    "    fn bump_retirement_epoch(&mut self) -> bool {
        self.placement_epoch = self.placement_epoch.wrapping_add(1);
        self.retirement_epoch = self.retirement_epoch.wrapping_add(1);
        true
    }"
expect_killed M11b_retirement_epoch_wrap \
    "overflowing retirement_epoch must return Exhausted" \
    cargo test --locked -p carrick-softmmu --lib -- --exact retirement::tests::extent_epoch_exhaustion_makes_table_terminal_instead_of_wrapping
restore

echo "ALL #4117 EXTENT-EPOCH SINGLE-SITE MUTANTS KILLED"
