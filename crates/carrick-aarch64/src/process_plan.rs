//! Carrier-neutral fork process-plan helpers: offline stage-1 gap clearing,
//! `MADV_DONTFORK` omission invalidation, inherited invalid-alias repointing,
//! and bounded delta-indexed overlay-owner lookups.
//!
//! Carrier-specific task state (`HvfTaskState`, `CarrierVmCustody`,
//! `HvpatchFrameInventory`, and HVF probes) stays in the carrier crate until
//! the carrier VM-handle trait lands.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use carrick_hal::TrapError;

/// Compound grain the child frame inventory publishes, and so the grain at
/// which inventory-covered invalid-alias repointing queries it. It is the COW
/// compound, owned by [`CowArmedRanges`]; a second constant here drifted to
/// 2 MiB and made fork fail with `BadAddress` (#3515).
///
/// [`CowArmedRanges`]: crate::frame_inventory::CowArmedRanges
const COMPOUND_SIZE: u64 = crate::frame_inventory::CowArmedRanges::COMPOUND_SIZE;

/// Carrier-private brand authenticating fork process-plan index instances
/// ([`ForkOverlayOwnerIndex`] and [`ForkTranslationOverlayIndex`]).
///
/// # Safety
///
/// [`Self::Seal`] must be a crate-private, non-`Default` token minted only by
/// the owning carrier.
///
/// Safe external crates cannot mint their own brand:
///
/// ```compile_fail,E0200
/// use carrick_aarch64::process_plan::ProcessPlanBrand;
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// impl ProcessPlanBrand for ForeignBrand {
///     type Seal = ForeignSeal;
/// }
/// ```
pub unsafe trait ProcessPlanBrand {
    /// Crate-private, non-`Default` seal minted only by the owning carrier.
    type Seal;
}

/// Read-only view of one fork-source or fork-child mapping descriptor used by
/// the neutral overlay-owner indexes.
pub trait ForkMappingView {
    /// Semantic guest virtual base address.
    fn start(&self) -> u64;
    /// Semantic guest virtual end address (exclusive).
    fn end(&self) -> u64;
    /// Semantic mapping length in bytes.
    fn size(&self) -> usize;
    /// Guest-physical IPA corresponding to [`Self::start`].
    fn ipa(&self) -> u64;
}

/// Remove guest VA holes from the offline child graph. Physical ownership is
/// inherited through the projected aliases and deduplicated inventory, never
/// through an inaccessible boot descriptor's retained output.
pub fn clear_projected_fork_gaps(
    tables: &mut carrick_mmu_core::aarch64::PageTableManager,
    mapping_start: u64,
    mapping_end: u64,
    shares_mm: bool,
    is_carrick_window: bool,
    ranges: &[carrick_hal::ForkProjectionRange],
) -> Result<(), TrapError> {
    if shares_mm || is_carrick_window {
        return Ok(());
    }
    let clear = |tables: &mut carrick_mmu_core::aarch64::PageTableManager, start, end| {
        let len =
            usize::try_from(end - start).map_err(|_| TrapError::MappingTooLarge(end - start))?;
        tables
            .clear_offline_fork_range(start, len)
            .map_err(|error| {
                TrapError::Hypervisor(format!(
                    "clear child fork VMA gap 0x{start:x}..0x{end:x}: {error:?}"
                ))
            })?;
        Ok::<(), TrapError>(())
    };
    let mut cursor = mapping_start;
    let first = ranges.partition_point(|range| range.va.saturating_add(range.len) <= cursor);
    for range in &ranges[first..] {
        if range.va >= mapping_end {
            break;
        }
        if cursor < range.va {
            clear(tables, cursor, range.va.min(mapping_end))?;
        }
        cursor = cursor.max(range.va.saturating_add(range.len).min(mapping_end));
    }
    if cursor < mapping_end {
        clear(tables, cursor, mapping_end)?;
    }
    Ok(())
}

/// Invalidate stage-1 leaves for `MADV_DONTFORK` (`ForkLeafDisposition::Omit`)
/// ranges in a non-shared-MM child.
pub fn invalidate_projected_fork_omissions(
    page_tables: &mut carrick_mmu_core::aarch64::PageTableManager,
    shares_mm: bool,
    ranges: &[carrick_hal::ForkProjectionRange],
) -> Result<(), TrapError> {
    if shares_mm {
        return Ok(());
    }
    for range in ranges
        .iter()
        .filter(|range| range.disposition == carrick_hal::ForkLeafDisposition::Omit)
    {
        let len = usize::try_from(range.len).map_err(|_| {
            TrapError::Hypervisor(format!(
                "hvpatch fork omitted semantic range at VA 0x{:x} is too large: 0x{:x}",
                range.va, range.len
            ))
        })?;
        page_tables.invalidate(range.va, len, None).map_err(|error| {
            TrapError::Hypervisor(format!(
                "invalidate hvpatch child MADV_DONTFORK leaves at semantic VA 0x{:x}+0x{:x}: {error:?}",
                range.va, range.len
            ))
        })?;
    }
    Ok(())
}

/// Compute the semantic IPA that `mapping` produces for guest virtual `address`,
/// or `None` if `address` lies outside `[mapping.start(), mapping.start() + mapping.size())`.
pub fn thread_mapping_semantic_ipa_at<M: ForkMappingView>(
    mapping: &M,
    address: u64,
) -> Option<u64> {
    let offset = address.checked_sub(mapping.start())?;
    if offset >= mapping.size() as u64 {
        return None;
    }
    mapping.ipa().checked_add(offset)
}

/// Fork-source mappings that own inherited inventory extents, indexed by the
/// translation they produce.
///
/// A mapping satisfies `thread_mapping_semantic_ipa_at(overlay, va) ==
/// Some(translated)` only if `overlay.ipa() - overlay.start() == translated - va`
/// and `va` lies inside it. The first half is independent of `va`, so it is an
/// index key; the second half stays an exact per-candidate check, so the
/// predicate is unchanged.
///
/// Construction requires the owning carrier's `&B::Seal`:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::process_plan::{ForkOverlayOwnerIndex, ProcessPlanBrand};
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// unsafe impl ProcessPlanBrand for ForeignBrand {
///     type Seal = ForeignSeal;
/// }
///
/// let _ = ForkOverlayOwnerIndex::<ForeignBrand> {
///     by_delta_and_start: std::collections::BTreeMap::new(),
///     widest_by_delta: std::collections::BTreeMap::new(),
///     _brand: core::marker::PhantomData,
/// };
/// ```
///
/// ```compile_fail,E0308
/// use carrick_aarch64::process_plan::{ForkMappingView, ForkOverlayOwnerIndex, ProcessPlanBrand};
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl ProcessPlanBrand for CarrierBrand {
///     type Seal = CarrierSeal;
/// }
///
/// struct WrongSeal;
/// struct Dummy;
/// impl ForkMappingView for Dummy {
///     fn start(&self) -> u64 { 0 }
///     fn end(&self) -> u64 { 0 }
///     fn size(&self) -> usize { 0 }
///     fn ipa(&self) -> u64 { 0 }
/// }
///
/// let _ = ForkOverlayOwnerIndex::<CarrierBrand>::build(&WrongSeal, &[] as &[Dummy], false, |_| false, |_| {});
/// ```
///
/// ```compile_fail,E0277
/// use carrick_aarch64::process_plan::{ForkOverlayOwnerIndex, ProcessPlanBrand};
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl ProcessPlanBrand for CarrierBrand {
///     type Seal = CarrierSeal;
/// }
///
/// let _: ForkOverlayOwnerIndex<CarrierBrand> = Default::default();
/// ```
#[derive(Debug)]
pub struct ForkOverlayOwnerIndex<B: ProcessPlanBrand> {
    /// `(translation delta, mapping start) -> source mapping indexes`, for the
    /// mappings that own inherited inventory extents. The value is a list
    /// because two source mappings may legitimately share a start and a delta
    /// while differing in size; collapsing them to one index would let the
    /// surviving row be the candidate itself and silently answer "no owner".
    by_delta_and_start: BTreeMap<(u64, u64), Vec<usize>>,
    /// Largest mapping size present per delta, so a query walks back only as
    /// far as a mapping could possibly reach.
    widest_by_delta: BTreeMap<u64, u64>,
    _brand: PhantomData<fn() -> B>,
}

impl<B: ProcessPlanBrand> ForkOverlayOwnerIndex<B> {
    fn empty() -> Self {
        Self {
            by_delta_and_start: BTreeMap::new(),
            widest_by_delta: BTreeMap::new(),
            _brand: PhantomData,
        }
    }

    /// Build once per fork under the owning carrier's seal. Each mapping's
    /// inherited-extent status is computed exactly ONCE here rather than once
    /// per `(candidate, overlay)` pair.
    pub fn build<M: ForkMappingView>(
        _seal: &B::Seal,
        mappings: &[M],
        has_inventory: bool,
        mut has_inherited_extents: impl FnMut(&M) -> bool,
        mut note_rows: impl FnMut(usize),
    ) -> Self {
        note_rows(mappings.len());
        if !has_inventory {
            return Self::empty();
        }
        let mut index = Self::empty();
        for (position, overlay) in mappings.iter().enumerate() {
            if !has_inherited_extents(overlay) {
                continue;
            }
            let delta = overlay.ipa().wrapping_sub(overlay.start());
            index
                .by_delta_and_start
                .entry((delta, overlay.start()))
                .or_default()
                .push(position);
            let widest = index.widest_by_delta.entry(delta).or_insert(0);
            *widest = (*widest).max(overlay.size() as u64);
        }
        index
    }

    /// True when some OTHER source mapping that owns inherited inventory
    /// extents also translates `va` to `translated`.
    pub fn has_overlay_owner<M: ForkMappingView>(
        &self,
        mappings: &[M],
        candidate_index: usize,
        va: u64,
        translated: u64,
        mut note_rows: impl FnMut(usize),
    ) -> bool {
        let delta = translated.wrapping_sub(va);
        let Some(&widest) = self.widest_by_delta.get(&delta) else {
            return false;
        };
        // Only a mapping starting in `[va - widest, va]` can contain `va`, so
        // this is a bounded range walk rather than a pass over the bucket. The
        // delta alone is NOT selective enough: a process whose mappings sit at
        // a constant ipa-to-va offset puts every one of them in one bucket,
        // which is the common case and would restore the linear scan.
        let lower = va.saturating_sub(widest);
        let mut visited = 0usize;
        let mut found = false;
        'search: for (&(_, start), positions) in
            self.by_delta_and_start.range((delta, lower)..=(delta, va))
        {
            debug_assert!(start <= va);
            for &position in positions {
                visited += 1;
                if position != candidate_index
                    && thread_mapping_semantic_ipa_at(&mappings[position], va) == Some(translated)
                {
                    found = true;
                    break 'search;
                }
            }
        }
        note_rows(visited);
        found
    }
}

#[derive(Debug, Clone, Copy)]
struct AliasTranslationSpan {
    start: u64,
    size: usize,
    ipa: u64,
}

/// Overlay owners of one forking process's translations, indexed by the
/// translation they produce.
///
/// Construction requires the owning carrier's `&B::Seal`:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::process_plan::{ForkTranslationOverlayIndex, ProcessPlanBrand};
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// unsafe impl ProcessPlanBrand for ForeignBrand {
///     type Seal = ForeignSeal;
/// }
///
/// let _ = ForkTranslationOverlayIndex::<ForeignBrand> {
///     mappings_by_delta_and_start: std::collections::BTreeMap::new(),
///     mappings_widest_by_delta: std::collections::BTreeMap::new(),
///     aliases_by_delta_and_start: std::collections::BTreeMap::new(),
///     aliases_widest_by_delta: std::collections::BTreeMap::new(),
///     _brand: core::marker::PhantomData,
/// };
/// ```
///
/// ```compile_fail,E0308
/// use carrick_aarch64::process_plan::{
///     ForkMappingView, ForkTranslationOverlayIndex, ProcessPlanBrand,
/// };
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl ProcessPlanBrand for CarrierBrand {
///     type Seal = CarrierSeal;
/// }
///
/// struct WrongSeal;
/// struct Dummy;
/// impl ForkMappingView for Dummy {
///     fn start(&self) -> u64 { 0 }
///     fn end(&self) -> u64 { 0 }
///     fn size(&self) -> usize { 0 }
///     fn ipa(&self) -> u64 { 0 }
/// }
///
/// let _ = ForkTranslationOverlayIndex::<CarrierBrand>::build(
///     &WrongSeal,
///     &[] as &[Dummy],
///     core::iter::empty(),
/// );
/// ```
///
/// ```compile_fail,E0277
/// use carrick_aarch64::process_plan::{ForkTranslationOverlayIndex, ProcessPlanBrand};
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl ProcessPlanBrand for CarrierBrand {
///     type Seal = CarrierSeal;
/// }
///
/// let _: ForkTranslationOverlayIndex<CarrierBrand> = Default::default();
/// ```
#[derive(Debug)]
pub struct ForkTranslationOverlayIndex<B: ProcessPlanBrand> {
    mappings_by_delta_and_start: BTreeMap<(u64, u64), Vec<usize>>,
    mappings_widest_by_delta: BTreeMap<u64, u64>,
    aliases_by_delta_and_start: BTreeMap<(u64, u64), Vec<AliasTranslationSpan>>,
    aliases_widest_by_delta: BTreeMap<u64, u64>,
    _brand: PhantomData<fn() -> B>,
}

impl<B: ProcessPlanBrand> ForkTranslationOverlayIndex<B> {
    /// Build once per fork from the process's mappings and scoped alias spans
    /// `(start, size, ipa)` under the owning carrier's seal.
    pub fn build<M: ForkMappingView>(
        _seal: &B::Seal,
        mappings: &[M],
        aliases: impl IntoIterator<Item = (u64, usize, u64)>,
    ) -> Self {
        let mut index = Self {
            mappings_by_delta_and_start: BTreeMap::new(),
            mappings_widest_by_delta: BTreeMap::new(),
            aliases_by_delta_and_start: BTreeMap::new(),
            aliases_widest_by_delta: BTreeMap::new(),
            _brand: PhantomData,
        };
        for (position, overlay) in mappings.iter().enumerate() {
            let delta = overlay.ipa().wrapping_sub(overlay.start());
            index
                .mappings_by_delta_and_start
                .entry((delta, overlay.start()))
                .or_default()
                .push(position);
            let widest = index.mappings_widest_by_delta.entry(delta).or_insert(0);
            *widest = (*widest).max(overlay.end().saturating_sub(overlay.start()));
        }
        for (start, size, ipa) in aliases {
            let delta = ipa.wrapping_sub(start);
            index
                .aliases_by_delta_and_start
                .entry((delta, start))
                .or_default()
                .push(AliasTranslationSpan { start, size, ipa });
            let widest = index.aliases_widest_by_delta.entry(delta).or_insert(0);
            *widest = (*widest).max(size as u64);
        }
        index
    }

    /// True when some OTHER mapping in `mappings` or an indexed alias row
    /// translates `va` to `translated`.
    pub fn has_overlay_owner<M: ForkMappingView>(
        &self,
        mappings: &[M],
        candidate_index: usize,
        va: u64,
        translated: u64,
    ) -> bool {
        let delta = translated.wrapping_sub(va);
        if let Some(&widest) = self.mappings_widest_by_delta.get(&delta) {
            let lower = va.saturating_sub(widest);
            for (_, positions) in self
                .mappings_by_delta_and_start
                .range((delta, lower)..=(delta, va))
            {
                for &position in positions {
                    let overlay = &mappings[position];
                    if position != candidate_index
                        && va >= overlay.start()
                        && va < overlay.end()
                        && overlay
                            .ipa()
                            .checked_add(va - overlay.start())
                            .is_some_and(|ipa| ipa == translated)
                    {
                        return true;
                    }
                }
            }
        }
        let Some(&widest) = self.aliases_widest_by_delta.get(&delta) else {
            return false;
        };
        let lower = va.saturating_sub(widest);
        self.aliases_by_delta_and_start
            .range((delta, lower)..=(delta, va))
            .flat_map(|(_, aliases)| aliases)
            .any(|alias| {
                va >= alias.start
                    && va < alias.start.saturating_add(alias.size as u64)
                    && alias.ipa.checked_add(va.saturating_sub(alias.start)) == Some(translated)
            })
    }
}

/// The boot-time shared aperture is a physical stage-2 owner, not one dense
/// guest-visible mapping. Linux `MAP_SHARED` sub-allocations install sparse
/// stage-1 leaves anywhere inside it, so the aperture's first VA may be absent
/// even while later leaves are live. Fork copies the parent's stage-1 graph
/// separately; do not treat the missing *base* leaf as a corrupt child graph.
pub fn fork_mapping_requires_base_translation(
    start: u64,
    size: usize,
    is_dynamic_alias: bool,
) -> bool {
    is_dynamic_alias
        || start != carrick_mem::memory::LINUX_SHARED_FILE_BASE
        || size != carrick_mem::memory::LINUX_SHARED_FILE_SIZE as usize
}

/// Project an authenticated inherited alias into an invalid child leaf without
/// making an untouched page accessible.
///
/// Private anonymous mappings can be armed for first touch before `fork`: the
/// leaf is invalid but retains its old output address, while the current alias
/// registry and frame inventory already name the exact live global frame. The
/// child image must retain that authenticated output for its later fault, with
/// every validity and permission bit unchanged.
pub fn repoint_inherited_invalid_alias(
    page_tables: &mut carrick_mmu_core::aarch64::PageTableManager,
    start: u64,
    current_ipa: u64,
    len: usize,
    eligible: bool,
    inventory_covers_compound: impl Fn(u64) -> bool,
) -> Result<bool, carrick_mmu_core::aarch64::PageTableError> {
    use carrick_mmu_core::aarch64::{
        El1PrivateLeafState, el1_private_leaf_state, terminal_descriptor,
        terminal_descriptor_is_retired,
    };
    if !eligible {
        return Ok(false);
    }
    let private_state = |tables: &carrick_mmu_core::aarch64::PageTableManager, va| {
        el1_private_leaf_state(terminal_descriptor(tables.debug_walk(va)))
    };
    let is_retired = |tables: &carrick_mmu_core::aarch64::PageTableManager, va| {
        terminal_descriptor_is_retired(terminal_descriptor(tables.debug_walk(va)))
    };
    const PAGE: u64 = 4 * 1024;
    let pages = (len as u64).div_ceil(PAGE);
    let mut needs_edit = false;
    // Preflight the complete offline edit against the child's planned frame
    // inventory. A covered retained output is an authenticated fork snapshot,
    // even when this older alias row names a different IPA. A missing output
    // may be replaced only by a compound the child will actually inherit.
    // Checking every page keeps one old row from overwriting a newer overlay
    // in the middle of its semantic span.
    for index in 0..pages {
        let offset = index
            .checked_mul(PAGE)
            .ok_or(carrick_mmu_core::aarch64::PageTableError::BadAddress)?;
        let page_va = start
            .checked_add(offset)
            .ok_or(carrick_mmu_core::aarch64::PageTableError::BadAddress)?;
        if private_state(page_tables, page_va) == El1PrivateLeafState::Malformed {
            return Err(carrick_mmu_core::aarch64::PageTableError::BadAddress);
        }
        let target = current_ipa
            .checked_add(offset)
            .ok_or(carrick_mmu_core::aarch64::PageTableError::BadAddress)?;
        let Some(output) = page_tables.translate_retained_output(page_va) else {
            continue;
        };
        if page_tables.translate(page_va).is_some() {
            continue;
        }
        if is_retired(page_tables, page_va) {
            needs_edit = true;
            continue;
        }
        if inventory_covers_compound(carrick_abi::align_down_u64(output, COMPOUND_SIZE)) {
            continue;
        }
        if !inventory_covers_compound(carrick_abi::align_down_u64(target, COMPOUND_SIZE))
            && private_state(page_tables, page_va) != El1PrivateLeafState::Prepared
        {
            return Err(carrick_mmu_core::aarch64::PageTableError::BadAddress);
        }
        needs_edit = true;
    }
    if !needs_edit {
        return Ok(false);
    }
    let mut changed = false;
    for index in 0..pages {
        let page_va = start + index * PAGE;
        let target = current_ipa + index * PAGE;
        let Some(output) = page_tables.translate_retained_output(page_va) else {
            continue;
        };
        if page_tables.translate(page_va).is_none() {
            if is_retired(page_tables, page_va) {
                page_tables.clear_inaccessible_invalid_fork_leaf(page_va)?;
                changed = true;
                continue;
            }
            if inventory_covers_compound(carrick_abi::align_down_u64(output, COMPOUND_SIZE)) {
                continue;
            }
            if inventory_covers_compound(carrick_abi::align_down_u64(target, COMPOUND_SIZE)) {
                if output != target {
                    changed |=
                        page_tables.repoint_preserving_attributes(page_va, target, PAGE, None)?;
                }
            } else if private_state(page_tables, page_va) == El1PrivateLeafState::Prepared {
                page_tables.clear_inaccessible_invalid_fork_leaf(page_va)?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    enum TestBrand {}
    struct TestSeal;
    unsafe impl ProcessPlanBrand for TestBrand {
        type Seal = TestSeal;
    }

    #[derive(Clone, Copy)]
    struct TestMapping {
        start: u64,
        end: u64,
        size: usize,
        ipa: u64,
        inherited: bool,
    }

    impl ForkMappingView for TestMapping {
        fn start(&self) -> u64 {
            self.start
        }
        fn end(&self) -> u64 {
            self.end
        }
        fn size(&self) -> usize {
            self.size
        }
        fn ipa(&self) -> u64 {
            self.ipa
        }
    }

    #[test]
    fn semantic_ipa_lookup_preserves_high_bit_addresses_and_rejects_out_of_bounds() {
        let mapping = TestMapping {
            start: 0x0000_7fff_8000_2000,
            end: 0x0000_7fff_8000_6000,
            size: 0x4000,
            ipa: 0x0000_0008_4000_a000,
            inherited: true,
        };
        assert_eq!(
            thread_mapping_semantic_ipa_at(&mapping, 0x0000_7fff_8000_3123),
            Some(0x0000_0008_4000_b123)
        );
        assert_eq!(
            thread_mapping_semantic_ipa_at(&mapping, 0x0000_7fff_8000_1fff),
            None
        );
        assert_eq!(
            thread_mapping_semantic_ipa_at(&mapping, 0x0000_7fff_8000_6000),
            None
        );
    }

    #[test]
    fn overlay_owner_index_disambiguates_same_start_and_delta_and_excludes_candidate() {
        let va = 0x0000_7f12_3456_0000;
        let ipa = 0x0000_0004_9000_0000;
        let mappings = [
            TestMapping {
                start: va,
                end: va + 0x4000,
                size: 0x4000,
                ipa,
                inherited: true,
            },
            TestMapping {
                start: va,
                end: va + 0x8000,
                size: 0x8000,
                ipa,
                inherited: true,
            },
            TestMapping {
                start: va + 0x10000,
                end: va + 0x14000,
                size: 0x4000,
                ipa: ipa + 0x10000,
                inherited: false,
            },
        ];
        let mut built_rows = 0;
        let index = ForkOverlayOwnerIndex::<TestBrand>::build(
            &TestSeal,
            &mappings,
            true,
            |m| m.inherited,
            |n| built_rows += n,
        );
        assert_eq!(built_rows, 3);

        let mut visited = 0;
        assert!(
            index.has_overlay_owner(&mappings, 0, va + 0x1000, ipa + 0x1000, |n| {
                visited += n;
            })
        );
        assert!(visited >= 1);
        // At va + 0x5000 only mapping[1] covers it, so candidate_index=1 has no other owner.
        assert!(!index.has_overlay_owner(&mappings, 1, va + 0x5000, ipa + 0x5000, |_| {}));
        // Mapping[2] is not inherited, so it never satisfies overlay ownership.
        assert!(!index.has_overlay_owner(&mappings, 0, va + 0x11000, ipa + 0x11000, |_| {}));
    }

    #[test]
    fn translation_overlay_index_matches_both_mappings_and_aliases() {
        let va = 0x0000_5555_1000_0000;
        let ipa = 0x0000_0002_2000_0000;
        let mappings = [TestMapping {
            start: va,
            end: va + 0x4000,
            size: 0x4000,
            ipa,
            inherited: true,
        }];
        let alias_va = 0x0000_6666_0000_0000;
        let alias_ipa = 0x0000_0003_3000_0000;
        let index = ForkTranslationOverlayIndex::<TestBrand>::build(
            &TestSeal,
            &mappings,
            [(alias_va, 0x8000, alias_ipa)],
        );
        assert!(!index.has_overlay_owner(&mappings, 0, va + 0x1000, ipa + 0x1000));
        assert!(index.has_overlay_owner(&mappings, 99, va + 0x1000, ipa + 0x1000));
        assert!(index.has_overlay_owner(&mappings, 0, alias_va + 0x4000, alias_ipa + 0x4000));
        assert!(!index.has_overlay_owner(&mappings, 0, alias_va + 0x8000, alias_ipa + 0x8000));
    }

    #[test]
    fn base_translation_requirement_exempts_only_static_shared_file_aperture() {
        assert!(!fork_mapping_requires_base_translation(
            carrick_mem::memory::LINUX_SHARED_FILE_BASE,
            carrick_mem::memory::LINUX_SHARED_FILE_SIZE as usize,
            false,
        ));
        assert!(fork_mapping_requires_base_translation(
            carrick_mem::memory::LINUX_SHARED_FILE_BASE,
            carrick_mem::memory::LINUX_SHARED_FILE_SIZE as usize,
            true,
        ));
        assert!(fork_mapping_requires_base_translation(
            carrick_mem::memory::LINUX_SHARED_FILE_BASE + 4096,
            carrick_mem::memory::LINUX_SHARED_FILE_SIZE as usize,
            false,
        ));
    }
    /// The child frame inventory publishes compounds at the HVPatch COW grain
    /// (16 KiB). Pinned as a literal so a drift in either the neutral
    /// repoint path or the inventory grain is caught here (#3515).
    const INVENTORY_COMPOUND: u64 = 0x4000;

    fn offline_image() -> carrick_mmu_core::aarch64::PageTableManager {
        let mut page_tables = carrick_mmu_core::aarch64::PageTableManager::new(
            carrick_mem::memory::stage1_hvpatch_page_tables(),
            carrick_mem::memory::LINUX_PAGE_TABLES_BASE,
            carrick_mem::memory::AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        page_tables.declare_offline_private_image();
        page_tables
    }

    fn map_untouched_block(
        page_tables: &mut carrick_mmu_core::aarch64::PageTableManager,
        va: u64,
        ipa: u64,
    ) {
        page_tables
            .map_private_aliased(
                va,
                ipa,
                0x20_0000,
                carrick_mmu_core::aarch64::UserLeafAccess {
                    writable: true,
                    executable: true,
                },
                None,
            )
            .expect("map parent block");
        page_tables
            .set_prot_none(va, 0x20_0000, None)
            .expect("arm untouched parent block");
    }

    #[test]
    fn inventory_compound_grain_is_the_cow_compound() {
        assert_eq!(
            crate::frame_inventory::CowArmedRanges::COMPOUND_SIZE,
            INVENTORY_COMPOUND
        );
    }

    /// #3515: an untouched alias inside an invalid parent block repoints to
    /// the child's inventoried compound. The inventory is queried with
    /// 16 KiB compound bases; a 2 MiB-aligned query misses it and fails the
    /// fork with `BadAddress`.
    #[test]
    fn fork_repoints_untouched_alias_inside_invalid_parent_block() {
        let mut page_tables = offline_image();
        let block_va = carrick_mem::memory::LINUX_MMAP_BASE + 0x20_0000;
        let old_ipa = carrick_mem::memory::LINUX_HVPATCH_GLOBAL_FRAME_BASE + 0x40_0000;
        let child_ipa = old_ipa + 0x20_0000;
        let alias_va = block_va + 0x77_000;
        let alias_ipa = child_ipa + 0x77_000;
        map_untouched_block(&mut page_tables, block_va, old_ipa);

        let queried = std::cell::RefCell::new(Vec::new());
        assert!(
            repoint_inherited_invalid_alias(
                &mut page_tables,
                alias_va,
                alias_ipa,
                0x4000,
                true,
                |compound| {
                    queried.borrow_mut().push(compound);
                    compound >= carrick_abi::align_down_u64(alias_ipa, INVENTORY_COMPOUND)
                        && compound < alias_ipa + 0x4000
                },
            )
            .expect("repoint fork child alias")
        );
        assert!(
            queried
                .borrow()
                .iter()
                .all(|compound| compound % INVENTORY_COMPOUND == 0
                    && *compound
                        >= carrick_abi::align_down_u64(old_ipa + 0x77_000, INVENTORY_COMPOUND)),
            "inventory queries must name 16 KiB compounds near the alias: {:#x?}",
            queried.borrow()
        );
        assert_eq!(page_tables.translate(alias_va), None);
        assert_eq!(
            page_tables.translate_retained_output(alias_va),
            Some(alias_ipa)
        );
        assert_eq!(
            page_tables.translate_retained_output(alias_va + 0x3fff),
            Some(alias_ipa + 0x3fff),
            "the complete inherited alias span must be projected"
        );
        assert_eq!(
            page_tables.translate_retained_output(alias_va - 0x1000),
            Some(old_ipa + 0x76_000),
            "unprojected neighbor retains its parent snapshot output"
        );
    }

    /// #3515: an older alias row visited after a newer COW overlay must keep
    /// the overlay the child inventory already covers.
    #[test]
    fn fork_keeps_inventoried_overlay_when_older_alias_row_is_visited_later() {
        let mut page_tables = offline_image();
        let va = carrick_mem::memory::LINUX_MMAP_BASE + 0x40_0000;
        let old_ipa = carrick_mem::memory::LINUX_HVPATCH_GLOBAL_FRAME_BASE + 0x40_0000;
        let overlay_ipa = old_ipa + 0x20_0000;
        map_untouched_block(&mut page_tables, va, overlay_ipa);
        let alias_va = va + 0x77_000;
        assert_eq!(
            page_tables.translate_retained_output(alias_va),
            Some(overlay_ipa + 0x77_000)
        );

        let changed = repoint_inherited_invalid_alias(
            &mut page_tables,
            alias_va,
            old_ipa + 0x77_000,
            0x4000,
            true,
            |compound| {
                compound >= carrick_abi::align_down_u64(overlay_ipa + 0x77_000, INVENTORY_COMPOUND)
                    && compound < overlay_ipa + 0x7b_000
            },
        )
        .expect("older alias must not replace an inventoried overlay");
        assert!(!changed);
        assert_eq!(
            page_tables.translate_retained_output(alias_va),
            Some(overlay_ipa + 0x77_000),
            "the child must retain the parent's snapshot output"
        );
    }

    /// #3515: the preflight names the uninventoried second 16 KiB compound
    /// and leaves the image untouched. A 2 MiB grain would treat both
    /// compounds as one and accept the edit.
    #[test]
    fn fork_repoint_refuses_second_uninventoried_compound_before_editing() {
        let mut page_tables = offline_image();
        let va = carrick_mem::memory::LINUX_MMAP_BASE + 0x60_0000;
        let old_ipa = carrick_mem::memory::LINUX_HVPATCH_GLOBAL_FRAME_BASE + 0x80_0000;
        let target_ipa = old_ipa + 0x20_0000;
        map_untouched_block(&mut page_tables, va, old_ipa);
        let first = va + 0x70_000;
        let target_first = target_ipa + 0x70_000;
        let first_compound = carrick_abi::align_down_u64(target_first, INVENTORY_COMPOUND);
        assert_eq!(
            repoint_inherited_invalid_alias(
                &mut page_tables,
                first,
                target_first,
                0x8000,
                true,
                |compound| compound == first_compound
                    || compound == carrick_abi::align_down_u64(target_first, 0x20_0000),
            ),
            Err(carrick_mmu_core::aarch64::PageTableError::BadAddress),
            "the second compound has no child inventory publication"
        );
        assert_eq!(
            page_tables.translate_retained_output(first),
            Some(old_ipa + 0x70_000)
        );
        assert_eq!(
            page_tables.translate_retained_output(first + 0x4000),
            Some(old_ipa + 0x74_000),
            "preflight must leave the offline image unchanged"
        );
    }
}
