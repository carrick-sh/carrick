//! Carrier-neutral sparse-materialization predicates, host-page allocation
//! layout math, residency census aggregation, and sealed stage-1 import
//! descriptor rollback ownership.
//!
//! Carrier-specific custody (`CarrierVmCustody`, `HvfVmState`, host mapping
//! creation, and stage-2 lease registration) stays in the carrier crate until
//! the carrier VM-handle trait lands.

use std::collections::BTreeSet;
use std::marker::PhantomData;
use std::num::NonZeroU64;
use std::sync::Arc;

use carrick_fatal::carrick_fatal;
use carrick_hal::TrapError;

/// Carrier-private brand authenticating sparse-materialization custody values
/// such as [`ImportDescriptorUndo`].
///
/// Each carrier defines an uninhabited brand type and a crate-private,
/// non-`Default` seal type so no external crate can mint or mutate another
/// carrier's rollback owners.
///
/// # Safety
///
/// Implementors must guarantee that:
/// 1. [`Self::Seal`] is a crate-private, non-`Default` token minted only by the
///    owning carrier.
/// 2. [`Self::import_undo_state`] returns the exact live
///    [`crate::Stage1Authority`] and paired
///    [`carrick_mmu_core::aarch64::HostArenaResolver`] from carrier-owned state
///    such that the resolver returns valid host pointers for every page-table
///    arena touched by that authority for as long as the returned `Arc` is
///    retained, and the caller holds pre-admission mutation/publication
///    authority.
///
/// Safe external crates cannot mint their own brand:
///
/// ```compile_fail,E0200
/// use std::sync::Arc;
/// use carrick_aarch64::sparse_materialization::SparseMaterializationBrand;
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// impl SparseMaterializationBrand for ForeignBrand {
///     type Seal = ForeignSeal;
///     type State = ();
///     fn import_undo_state(
///         _: &(),
///     ) -> Option<(
///         carrick_aarch64::Stage1Authority,
///         Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
///     )> {
///         None
///     }
/// }
/// ```
pub unsafe trait SparseMaterializationBrand {
    /// Crate-private, non-`Default` seal minted only by the owning carrier.
    type Seal;
    /// Carrier-owned MM state from which the paired stage-1 authority and live
    /// arena resolver are extracted by construction.
    type State: ?Sized;

    /// Extract the paired stage-1 authority and live arena resolver from
    /// carrier-owned state.
    fn import_undo_state(
        state: &Self::State,
    ) -> Option<(
        crate::Stage1Authority,
        Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
    )>;
}

/// Pure alignment helper matching the HVF stage-2 backend's exact overflow and
/// zero-alignment error behavior.
fn align_up(value: u64, alignment: u64) -> Result<u64, TrapError> {
    if alignment == 0 {
        return Err(TrapError::Hypervisor(
            "cannot align a guest mapping to zero bytes".to_owned(),
        ));
    }
    let remainder = value % alignment;
    if remainder == 0 {
        Ok(value)
    } else {
        value
            .checked_add(alignment - remainder)
            .ok_or(TrapError::MappingOverflow {
                guest_start: value,
                mapped_size: alignment,
            })
    }
}

/// Whether `lease` is still present in the current MM-local alias set.
pub fn frame_grant_local_lease_is_current(
    lease: (u64, u64, u64),
    mut aliases: impl Iterator<Item = (u64, u64, u64)>,
) -> bool {
    aliases.any(|alias| alias == lease)
}

/// Whether every replaced frame-grant predecessor lease is accounted for by
/// either retirement (with an inventory ledger) or retention.
pub fn frame_grant_predecessors_are_accounted_for(
    replaced: &BTreeSet<(u64, u64)>,
    retired: &BTreeSet<(u64, u64)>,
    retained: &BTreeSet<(u64, u64)>,
    has_inventory: bool,
) -> bool {
    (retired.is_empty() || has_inventory)
        && replaced
            .iter()
            .all(|lease| retired.contains(lease) || retained.contains(lease))
}

/// Validate that an EL1 frame-grant request matches the faulting identity, is
/// page-aligned and bounded, covers `fault_va`, and authorizes the requested
/// access bits.
pub fn frame_grant_request_is_valid(
    identity: carrick_hal::FrameCowIdentity,
    request: carrick_hal::El1FrameGrantRequest,
) -> bool {
    let Some(end) = request.semantic_base.checked_add(request.len) else {
        return false;
    };
    let access_allowed = match request.access {
        1 => request.permissions != 0,
        2 => request.permissions & 2 != 0,
        4 => request.permissions & 4 != 0,
        _ => false,
    };
    identity.mm != 0
        && identity.asid != 0
        && request.mm_key == identity.mm
        && request.semantic_base.is_multiple_of(4096)
        && request.len != 0
        && request.len <= carrick_el1_abi::EL1_FRAME_GRANT_TARGET_SIZE
        && request.len.is_multiple_of(4096)
        && request.semantic_base <= request.fault_va
        && request.fault_va < end
        && request.permissions != 0
        && request.permissions & !7 == 0
        && access_allowed
}

/// Whether the live MM owner handle and physical root still match the selected
/// transfer target.
pub fn transfer_root_is_current(
    owner: Option<carrick_el1_abi::El1MmHandle>,
    live_root: Option<u64>,
    selected: carrick_el1_abi::El1MmHandle,
    selected_root: u64,
) -> bool {
    owner == Some(selected) && live_root == Some(selected_root)
}

/// Host-backing allocation geometry for a sparse guest extent.
///
/// Fields are private so callers cannot forge an unvalidated layout.
///
/// ```compile_fail,E0451
/// use carrick_aarch64::sparse_materialization::AllocationLayout;
///
/// let _ = AllocationLayout {
///     offset: 0,
///     length: 4096,
///     alignment: 4096,
/// };
/// ```
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct AllocationLayout {
    offset: u64,
    length: u64,
    alignment: u64,
}

impl AllocationLayout {
    /// Byte offset of the semantic start inside the physical host allocation.
    pub const fn offset(self) -> u64 {
        self.offset
    }

    /// Physical host allocation length in bytes.
    pub const fn length(self) -> u64 {
        self.length
    }

    /// Required IPA alignment in bytes.
    pub const fn alignment(self) -> u64 {
        self.alignment
    }
}

/// Compute host-page (or 2 MiB block-congruent) physical allocation geometry
/// for an anonymous sparse guest extent `[start, end)`.
pub fn allocation_layout(
    start: u64,
    end: u64,
    block_congruence: bool,
    stage2_page_size: u64,
) -> Result<AllocationLayout, TrapError> {
    if start >= end
        || !start.is_multiple_of(4096)
        || !end.is_multiple_of(4096)
        || !stage2_page_size.is_power_of_two()
    {
        return Err(TrapError::Hypervisor(
            "invalid sparse allocation range".to_owned(),
        ));
    }
    // Single-page demand allocation needs only host-page congruence. Using
    // the VA's 2 MiB offset here allocates up to 2 MiB for each 4 KiB fault.
    // Bulk anonymous mappings retain their existing block congruence.
    let alignment = if block_congruence {
        2 * 1024 * 1024
    } else {
        stage2_page_size
    };
    let offset = start & (alignment - 1);
    let length = align_up(
        offset
            .checked_add(end - start)
            .ok_or_else(|| TrapError::Hypervisor("sparse allocation overflow".to_owned()))?,
        stage2_page_size,
    )?;
    Ok(AllocationLayout {
        offset,
        length,
        alignment,
    })
}

/// Compute host-page allocation geometry for a sparse private-file view
/// `[start, end)` backed at file `offset`.
pub fn file_view_allocation_layout(
    start: u64,
    end: u64,
    offset: u64,
    stage2_page_size: u64,
) -> Result<AllocationLayout, TrapError> {
    if start >= end
        || !start.is_multiple_of(4096)
        || !end.is_multiple_of(4096)
        || !offset.is_multiple_of(4096)
        || !stage2_page_size.is_power_of_two()
    {
        return Err(TrapError::Hypervisor(
            "invalid sparse private-file view range".to_owned(),
        ));
    }
    // The host view is aligned around the file offset, not the semantic VA.
    // Stage-1 maps the guest's 4 KiB VA to this independently aligned IPA.
    let delta = offset & (stage2_page_size - 1);
    let length = align_up(
        delta
            .checked_add(end - start)
            .ok_or_else(|| TrapError::Hypervisor("private file view overflow".to_owned()))?,
        stage2_page_size,
    )?;
    Ok(AllocationLayout {
        offset: delta,
        length,
        alignment: stage2_page_size,
    })
}

/// Classification bucket for one occupied host-residency row during a grant
/// refusal census.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ResidencyCensusClass {
    Live,
    DeadMm,
    StaleBacking,
    Unapplied,
    Unknown,
}

/// Snapshot the occupied host-residency table for `mm`, delegating per-row
/// carrier-custody checks to `classify`.
pub fn residency_census(
    mm: NonZeroU64,
    generation: u64,
    mut classify: impl FnMut(carrick_el1_abi::FrameGrantResidencyIdentity, bool) -> ResidencyCensusClass,
) -> (u64, u64, u64, u64, u64, u64) {
    let Some(view) = carrick_hal::host_residency::current_host_residency() else {
        return (generation, 0, 0, 0, 0, 0);
    };
    let table = view.table();
    let mut counts = [0_u64; 5];
    let zone = carrick_el1_abi::zone_tables();
    table.inspect_occupied(
        |row, committed| {
            let Some(zone) = zone else {
                return ResidencyCensusClass::Unknown;
            };
            let Some(row_mm) = NonZeroU64::new(row.mm_key) else {
                return ResidencyCensusClass::Unknown;
            };
            let Some(entry) = zone.space_entry(row_mm) else {
                return ResidencyCensusClass::DeadMm;
            };
            // The grant carries only the refusing MM's inventory and
            // stage-1 authority. Never use it to judge another live MM.
            if row_mm != mm || zone.spaces.active_editor(entry.index()).is_some() {
                return ResidencyCensusClass::Unknown;
            }
            let Ok(source) = entry.live_notifications() else {
                return ResidencyCensusClass::Unknown;
            };
            use carrick_sched_core::spaces::notification::SpaceWaitCause;
            let before =
                [SpaceWaitCause::Editor, SpaceWaitCause::Gate].map(|cause| source.observe(cause));
            let classification = classify(row, committed);
            let after =
                [SpaceWaitCause::Editor, SpaceWaitCause::Gate].map(|cause| source.observe(cause));
            if before != after
                || zone.spaces.active_editor(entry.index()).is_some()
                || !source.is_live()
            {
                return ResidencyCensusClass::Unknown;
            }
            classification
        },
        |class| counts[class.unwrap_or(ResidencyCensusClass::Unknown) as usize] += 1,
    );
    let [live, dead_mm, stale_backing, unapplied, unknown] = counts;
    (generation, live, dead_mm, stale_backing, unapplied, unknown)
}

/// Owns only a freshly acquired loader journal on the retained stage-1
/// authority. All import acquisition uses the same atomic fresh claim; this
/// non-clone owner is installed before source copying or physical publication.
///
/// Construction and settlement require the owning carrier's `&B::Seal`:
///
/// ```compile_fail,E0451
/// use std::sync::Arc;
/// use carrick_aarch64::sparse_materialization::{
///     ImportDescriptorUndo, SparseMaterializationBrand,
/// };
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// unsafe impl SparseMaterializationBrand for ForeignBrand {
///     type Seal = ForeignSeal;
///     type State = ();
///     fn import_undo_state(
///         _: &(),
///     ) -> Option<(
///         carrick_aarch64::Stage1Authority,
///         Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
///     )> {
///         None
///     }
/// }
///
/// fn forge(
///     tables: carrick_aarch64::Stage1Authority,
///     resolver: Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
/// ) -> ImportDescriptorUndo<ForeignBrand> {
///     ImportDescriptorUndo {
///         tables,
///         resolver,
///         active: true,
///         _brand: core::marker::PhantomData,
///     }
/// }
/// ```
///
/// ```compile_fail,E0308
/// use std::sync::Arc;
/// use carrick_aarch64::sparse_materialization::{
///     ImportDescriptorUndo, SparseMaterializationBrand,
/// };
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl SparseMaterializationBrand for CarrierBrand {
///     type Seal = CarrierSeal;
///     type State = ();
///     fn import_undo_state(
///         _: &(),
///     ) -> Option<(
///         carrick_aarch64::Stage1Authority,
///         Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
///     )> {
///         None
///     }
/// }
///
/// struct WrongSeal;
///
/// fn cross_brand_begin() {
///     let _ = ImportDescriptorUndo::<CarrierBrand>::begin(&WrongSeal, &());
/// }
/// ```
///
/// ```compile_fail,E0308
/// use std::sync::Arc;
/// use carrick_aarch64::sparse_materialization::{
///     ImportDescriptorUndo, SparseMaterializationBrand,
/// };
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl SparseMaterializationBrand for CarrierBrand {
///     type Seal = CarrierSeal;
///     type State = ();
///     fn import_undo_state(
///         _: &(),
///     ) -> Option<(
///         carrick_aarch64::Stage1Authority,
///         Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
///     )> {
///         None
///     }
/// }
///
/// struct WrongSeal;
///
/// fn cross_brand_commit(undo: &mut ImportDescriptorUndo<CarrierBrand>) {
///     undo.commit(&WrongSeal);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use std::sync::Arc;
/// use carrick_aarch64::sparse_materialization::{
///     ImportDescriptorUndo, SparseMaterializationBrand,
/// };
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl SparseMaterializationBrand for CarrierBrand {
///     type Seal = CarrierSeal;
///     type State = ();
///     fn import_undo_state(
///         _: &(),
///     ) -> Option<(
///         carrick_aarch64::Stage1Authority,
///         Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
///     )> {
///         None
///     }
/// }
///
/// struct WrongSeal;
///
/// fn cross_brand_rollback(undo: &mut ImportDescriptorUndo<CarrierBrand>) {
///     undo.rollback(&WrongSeal);
/// }
/// ```
pub struct ImportDescriptorUndo<B: SparseMaterializationBrand> {
    tables: crate::Stage1Authority,
    resolver: Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
    active: bool,
    _brand: PhantomData<fn() -> B>,
}

impl<B: SparseMaterializationBrand> ImportDescriptorUndo<B> {
    /// Atomically claim a fresh loader journal on the carrier-owned stage-1
    /// authority extracted from `state` under the owning carrier's seal.
    ///
    /// Both the stage-1 authority and its paired arena resolver come from
    /// [`SparseMaterializationBrand::import_undo_state`] by construction,
    /// never from a caller-supplied resolver argument.
    pub fn begin(_seal: &B::Seal, state: &B::State) -> Result<Self, TrapError> {
        let failure =
            || TrapError::Hypervisor("import requires an unclaimed loader journal".into());
        let (tables, resolver) = B::import_undo_state(state).ok_or_else(failure)?;
        tables.edit(
            || Err(failure()),
            |editor| {
                if !editor.begin_fresh_undo().map_err(|error| {
                    TrapError::Hypervisor(format!("import fresh undo: {error:?}"))
                })? {
                    return Err(failure());
                }
                Ok(())
            },
        )?;
        Ok(Self {
            tables,
            resolver,
            active: true,
            _brand: PhantomData,
        })
    }

    /// Borrow the retained stage-1 authority under the owning carrier's seal.
    pub fn tables(&self, _seal: &B::Seal) -> &crate::Stage1Authority {
        &self.tables
    }

    /// Borrow the retained arena resolver under the owning carrier's seal.
    pub fn resolver(
        &self,
        _seal: &B::Seal,
    ) -> &Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync> {
        &self.resolver
    }

    /// Commit the active loader journal so drop no longer rolls it back.
    pub fn commit(&mut self, _seal: &B::Seal) {
        self.tables.commit_undo();
        self.active = false;
    }

    /// Explicitly roll back the active loader journal under the owning
    /// carrier's seal.
    pub fn rollback(&mut self, _seal: &B::Seal) {
        self.rollback_inner();
    }

    fn rollback_inner(&mut self) {
        if !self.active {
            return;
        }
        // SAFETY: this owner retains the exact resolver and fresh journal;
        // its caller still holds pre-admission mutation/publication authority.
        unsafe { self.tables.rollback_undo(&self.resolver) }.unwrap_or_else(|error| {
            carrick_fatal!(
                "hvpatch::user_transfer",
                "import descriptor rollback failed before physical release: {error:?}"
            )
        });
        self.active = false;
    }
}

impl<B: SparseMaterializationBrand> Drop for ImportDescriptorUndo<B> {
    fn drop(&mut self) {
        self.rollback_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_STAGE2_PAGE_SIZE: u64 = carrick_guest_mem::HOST_PAGE_GRANULE;

    #[test]
    fn transfer_grant_rejects_recycled_root_with_stale_owner_incarnation() {
        let mm = carrick_el1_abi::ReservationMm::new(7).unwrap();
        let carrier = NonZeroU64::new(3).unwrap();
        // Test-only construction of successive admitted identities at the
        // same physical table base. Production handles come from EL1 bind.
        let old = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                carrier,
                mm,
                NonZeroU64::new(11).unwrap(),
            )
        };
        let current = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                carrier,
                mm,
                NonZeroU64::new(12).unwrap(),
            )
        };
        assert!(!transfer_root_is_current(
            Some(current),
            Some(0x4000),
            old,
            0x4000
        ));
        assert!(transfer_root_is_current(
            Some(current),
            Some(0x4000),
            current,
            0x4000
        ));
    }

    #[test]
    fn a_live_physical_owner_without_an_mm_alias_is_not_a_grant_predecessor() {
        let lease = (0x8000, 16384, 7);
        assert!(!frame_grant_local_lease_is_current(
            lease,
            std::iter::empty()
        ));
        assert!(!frame_grant_local_lease_is_current(
            lease,
            [(0x8000, 16384, 8)].into_iter()
        ));
        assert!(frame_grant_local_lease_is_current(
            lease,
            [lease].into_iter()
        ));
    }

    #[test]
    fn partial_frame_grant_keeps_authenticated_predecessor_fragments() {
        let replaced = BTreeSet::from([(0x8000, 16384)]);
        let none = BTreeSet::new();
        assert!(frame_grant_predecessors_are_accounted_for(
            &replaced, &none, &replaced, false,
        ));
        assert!(!frame_grant_predecessors_are_accounted_for(
            &replaced, &none, &none, false,
        ));
        assert!(frame_grant_predecessors_are_accounted_for(
            &replaced, &replaced, &none, true,
        ));
        assert!(!frame_grant_predecessors_are_accounted_for(
            &replaced, &replaced, &none, false,
        ));
    }

    #[test]
    fn frame_grant_backend_accepts_copyout_without_a_mailbox_claim() {
        let identity = carrick_hal::FrameCowIdentity {
            linux_pid: 7,
            linux_tid: 8,
            mm: 9,
            asid: 10,
            root_generation: 10,
        };
        let request = carrick_hal::El1FrameGrantRequest {
            mm_key: 9,
            fault_va: 0x4000,
            access: 2,
            semantic_base: 0x4000,
            len: 4096,
            permissions: 3,
        };
        assert!(frame_grant_request_is_valid(identity, request));
    }

    #[test]
    fn frame_grant_backend_accepts_only_one_exact_coherent_mm_span() {
        let identity = carrick_hal::FrameCowIdentity {
            linux_pid: 7,
            linux_tid: 8,
            mm: 9,
            asid: 10,
            root_generation: 10,
        };
        let request = carrick_hal::El1FrameGrantRequest {
            mm_key: identity.mm,
            fault_va: 0x4000_4123,
            access: 2,
            semantic_base: 0x4000_0000,
            len: 0x20_0000,
            permissions: 3,
        };
        assert!(frame_grant_request_is_valid(identity, request));
        for invalid in [
            carrick_hal::El1FrameGrantRequest {
                mm_key: 12,
                ..request
            },
            carrick_hal::El1FrameGrantRequest {
                fault_va: request.semantic_base + request.len,
                ..request
            },
            carrick_hal::El1FrameGrantRequest {
                semantic_base: request.semantic_base + 1,
                ..request
            },
            carrick_hal::El1FrameGrantRequest { len: 0, ..request },
            carrick_hal::El1FrameGrantRequest {
                len: carrick_el1_abi::EL1_FRAME_GRANT_TARGET_SIZE + 4096,
                ..request
            },
            carrick_hal::El1FrameGrantRequest {
                access: 4,
                ..request
            },
        ] {
            assert!(!frame_grant_request_is_valid(identity, invalid));
        }
    }

    #[test]
    fn anonymous_first_touch_never_allocates_a_block_of_padding() {
        for page in (0..512_u32).rev() {
            let start = u64::from(page) * 4096;
            let layout =
                allocation_layout(start, start + 4096, false, TEST_STAGE2_PAGE_SIZE).unwrap();
            assert_eq!(
                layout.length(),
                TEST_STAGE2_PAGE_SIZE,
                "4 KiB fault at {start:#x}"
            );
            assert_eq!(layout.alignment(), TEST_STAGE2_PAGE_SIZE);
            assert_eq!(layout.offset(), start % TEST_STAGE2_PAGE_SIZE);
        }
    }

    #[test]
    fn bulk_anonymous_views_preserve_block_congruence() {
        const TWO_MIB: u64 = 2 * 1024 * 1024;
        for start in [0, 4096, TWO_MIB - 4096, TWO_MIB] {
            let layout =
                allocation_layout(start, start + 3 * TWO_MIB, true, TEST_STAGE2_PAGE_SIZE).unwrap();
            assert_eq!(layout.alignment(), TWO_MIB);
            assert_eq!(layout.offset(), start % TWO_MIB);
            assert!(layout.length() >= layout.offset() + 3 * TWO_MIB);
            assert!(layout.length() < layout.offset() + 3 * TWO_MIB + TEST_STAGE2_PAGE_SIZE);
        }
    }

    #[test]
    fn file_view_layout_is_one_host_mapping_with_semantic_delta() {
        for (start, offset, semantic_len, expected_len) in [
            (0, 0, 4096, TEST_STAGE2_PAGE_SIZE),
            (4096, 4096, 4096, TEST_STAGE2_PAGE_SIZE),
            (3 * 4096, 3 * 4096, 8192, 2 * TEST_STAGE2_PAGE_SIZE),
            (
                TEST_STAGE2_PAGE_SIZE,
                0,
                5 * 4096,
                2 * TEST_STAGE2_PAGE_SIZE,
            ),
            (0, 4096, 4096, TEST_STAGE2_PAGE_SIZE),
            (4096, 0, 4096, TEST_STAGE2_PAGE_SIZE),
            (8192, 12288, 8192, 2 * TEST_STAGE2_PAGE_SIZE),
        ] {
            let layout = file_view_allocation_layout(
                start,
                start + semantic_len,
                offset,
                TEST_STAGE2_PAGE_SIZE,
            )
            .unwrap();
            assert_eq!(layout.offset(), offset & (TEST_STAGE2_PAGE_SIZE - 1));
            assert_eq!(layout.length(), expected_len);
            assert_eq!(layout.alignment(), TEST_STAGE2_PAGE_SIZE);
        }
        assert!(file_view_allocation_layout(0, 4096, 1, TEST_STAGE2_PAGE_SIZE).is_err());
    }

    #[test]
    fn sparse_allocation_rejects_invalid_semantic_ranges() {
        for (start, end) in [(0, 0), (4096, 0), (1, 4096), (0, 4097)] {
            assert!(allocation_layout(start, end, false, TEST_STAGE2_PAGE_SIZE).is_err());
        }
        assert!(allocation_layout(0, 4096, false, 0).is_err());
        assert!(allocation_layout(0, 4096, false, 3000).is_err());
    }

    #[test]
    fn import_descriptor_undo_extracts_resolver_from_carrier_state_and_rolls_back_on_drop() {
        struct TestArenaResolver {
            base: u64,
            bytes: parking_lot::Mutex<Vec<u8>>,
        }

        // SAFETY: `bytes` is never resized and remains alive as long as `Arc<Self>` is held.
        unsafe impl carrick_mmu_core::aarch64::HostArenaResolver for TestArenaResolver {
            fn host_ptr_for_range(&self, base: u64, len: usize) -> Option<*mut u8> {
                let offset = usize::try_from(base.checked_sub(self.base)?).ok()?;
                let mut guard = self.bytes.lock();
                (offset.checked_add(len)? <= guard.len())
                    .then(|| guard.as_mut_ptr().wrapping_add(offset))
            }

            fn publish_user_executable(
                &self,
                _output: u64,
                _len: u64,
            ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
                Ok(())
            }

            fn host_ptr_for_base(&self, base: u64) -> Option<*mut u8> {
                self.host_ptr_for_range(base, 0)
            }

            fn host_const_ptr_for_range(&self, base: u64, len: usize) -> Option<*const u8> {
                self.host_ptr_for_range(base, len).map(|p| p.cast_const())
            }

            fn host_const_ptr_for_base(&self, base: u64) -> Option<*const u8> {
                self.host_const_ptr_for_range(base, 0)
            }
        }

        struct TestCarrierState {
            tables: crate::Stage1Authority,
            live_resolver:
                Option<Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>>,
        }

        enum TestBrand {}
        struct TestSeal;

        // SAFETY: test-local brand pairing `TestCarrierState::tables` with its
        // own `live_resolver`.
        unsafe impl SparseMaterializationBrand for TestBrand {
            type Seal = TestSeal;
            type State = TestCarrierState;

            fn import_undo_state(
                state: &TestCarrierState,
            ) -> Option<(
                crate::Stage1Authority,
                Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
            )> {
                let resolver = state.live_resolver.clone()?;
                Some((state.tables.clone(), resolver))
            }
        }

        let base = carrick_mem::memory::LINUX_PAGE_TABLES_BASE;
        let backing = carrick_mem::memory::stage1_hvpatch_page_tables();
        let table_size = backing.len();
        let manager = carrick_mmu_core::aarch64::PageTableManager::new(
            backing,
            base,
            carrick_mem::memory::AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        let tables = crate::Stage1Authority::new_with_manager(Some(manager));

        // Without a live resolver in carrier state, `begin` is refused.
        let missing_resolver_state = TestCarrierState {
            tables: tables.clone(),
            live_resolver: None,
        };
        assert!(
            ImportDescriptorUndo::<TestBrand>::begin(&TestSeal, &missing_resolver_state).is_err()
        );

        // With a live resolver in carrier state, `begin` claims a fresh journal,
        // rejects a second overlapping claim, and rolls back on drop.
        let resolver: Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync> =
            Arc::new(TestArenaResolver {
                base,
                bytes: parking_lot::Mutex::new(vec![0u8; table_size]),
            });
        let state = TestCarrierState {
            tables: tables.clone(),
            live_resolver: Some(resolver),
        };
        {
            let undo = ImportDescriptorUndo::<TestBrand>::begin(&TestSeal, &state)
                .expect("fresh undo claim succeeds");
            assert!(ImportDescriptorUndo::<TestBrand>::begin(&TestSeal, &state).is_err());
            undo.tables(&TestSeal)
                .edit(
                    || Err(TrapError::Hypervisor("missing".into())),
                    |editor| {
                        editor
                            .map_private_aliased(
                                0x0000_0000_0040_0000,
                                0x0000_0004_0040_0000,
                                4096,
                                carrick_mmu_core::aarch64::UserLeafAccess {
                                    writable: true,
                                    executable: false,
                                },
                            )
                            .map_err(|e| TrapError::Hypervisor(format!("{e:?}")))
                    },
                )
                .expect("map under undo journal");
        }
        // Dropping `undo` rolled back the journal, so a new claim succeeds.
        let mut second = ImportDescriptorUndo::<TestBrand>::begin(&TestSeal, &state)
            .expect("journal released after rollback on drop");
        second.commit(&TestSeal);
    }
}
