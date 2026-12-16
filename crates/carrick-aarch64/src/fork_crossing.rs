//! The AArch64 half of the shared fork-stock crossing (#3948 L6a-1, #4102).
//!
//! [`serve_fork_stock_crossing`](carrick_hal::fork_stock::crossing::serve_fork_stock_crossing)
//! owns the order and the authority checks of a fork-stock crossing, and a
//! carrier supplies its custody steps through
//! [`ForkStockCrossing`](carrick_hal::fork_stock::crossing::ForkStockCrossing).
//! On AArch64 the crossing's wire record lies on the stopped CPU's EL1
//! stack in the retained ABI region, its execution is the lane installed
//! under `TTBR0`, and its answer is the X0 `METADATA_GRANT_*` word. Those
//! are ISA mechanics every AArch64 carrier (HVF, soft) shares, so they live
//! here once:
//!
//! - [`StoppedForkCrossing`] authenticates the stopped lane, reads the
//!   record's tag and its typed wire records, and refuses a routed record
//!   that names no authenticated execution, with no custody step;
//! - [`ForkStockReply`] is the X0 answer;
//! - [`fork_custody_in_retained_region`] bounds a custody array in the
//!   retained bootstrap metadata and heap.
//!
//! A carrier keeps only its custody steps (loan, reserve, settle, the
//! descriptor settlement and the vfork lifecycle loan) over its own stage 2
//! and frame pool. Until #4102's L6a-1 moved them, these lived in
//! `carrick-vmm-hvf`'s `metadata_grant.rs`, where no other AArch64 carrier
//! could reach them.

use carrick_el1_abi::{
    ForkStockExchange, ForkStockRefusal, ForkStockSettlement, METADATA_GRANT_ERR_DENIED,
    METADATA_GRANT_ERR_INVALID, METADATA_GRANT_SUCCESS, NativeDescriptorSettlement,
    VforkLifecycleExchange,
};
use carrick_hal::fork_stock::GrantExecution;
use carrick_hal::fork_stock::crossing::{ForkStockRoute, ForkStockServed};

use crate::stopped_abi::{RetainedAbiRegion, abi_stack_ptr, abi_stack_record, stopped_execution};

/// The X0 answer of one AArch64 fork-stock crossing: `SUCCESS`, `DENIED`
/// or `INVALID`, and nothing else. No other crate can mint another word:
///
/// ```compile_fail,E0423
/// let _ = carrick_aarch64::fork_crossing::ForkStockReply(5);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkStockReply(u64);

impl ForkStockReply {
    /// The custody step served the record.
    pub const SUCCESS: Self = Self(METADATA_GRANT_SUCCESS);
    /// The record was answered with a typed refusal, or no live VM serves it.
    pub const DENIED: Self = Self(METADATA_GRANT_ERR_DENIED);
    /// No complete record, or a tag no route names: a malformed crossing.
    pub const INVALID: Self = Self(METADATA_GRANT_ERR_INVALID);

    /// `SUCCESS` for an accepted custody step, else `DENIED`.
    pub fn answered(accepted: bool) -> Self {
        if accepted {
            Self::SUCCESS
        } else {
            Self::DENIED
        }
    }

    /// The `METADATA_GRANT_*` word the carrier writes to X0.
    pub fn word(self) -> u64 {
        self.0
    }
}

impl ForkStockServed for ForkStockReply {
    fn settled(&self) -> bool {
        self.0 == METADATA_GRANT_SUCCESS
    }
}

/// Whether a custody array of `bytes` at `offset` in the retained EL1
/// region lies in the retained bootstrap metadata or the adjacent heap.
///
/// The EL1 allocator starts in retained bootstrap metadata, then uses the
/// adjacent heap. A fork before heap expansion may select either range; an
/// ABI stack or a fixed record below the bootstrap metadata never holds one.
pub fn fork_custody_in_retained_region(offset: usize, bytes: usize) -> bool {
    offset >= carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize
        && offset
            .checked_add(bytes)
            .is_some_and(|end| end <= carrick_el1_abi::EL1_REGION_SIZE as usize)
}

/// Retain the parent's custody rows a `Reserve` names (op 3, #4102 L6a-2
/// PR 3): `count` [`carrick_el1_abi::PortalForkCustody`] rows at kernel
/// `address`, in the retained bootstrap metadata and heap of `region` or in
/// one retained dynamic metadata mapping of `venue`, each retained through
/// `custody`. Every AArch64 carrier's reserve walks its rows here; until
/// this slice HVF walked them in `retain_fork_custody_rows`.
///
/// A refusal is `Invalid` for a malformed array or row and `Inventory` for a
/// row the carrier cannot retain. Every retention taken before a refusal
/// goes to `give_back`, in order, so a carrier whose retentions hold linear
/// pins (soft A64) returns each one under the borrow its crossing holds; a
/// carrier whose retentions release on drop passes `drop`.
pub fn retain_custody_rows<F: crate::fork::ForkCustody>(
    venue: &(impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized),
    region: RetainedAbiRegion<'_>,
    request: carrick_el1_abi::PortalForkRequest,
    address: carrick_guest_arch::KernelVa,
    count: u64,
    custody: &F,
    mut give_back: impl FnMut(F::Retention),
) -> Result<Vec<F::Retention>, ForkStockRefusal> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let count = usize::try_from(count).map_err(|_| ForkStockRefusal::Invalid)?;
    let row_bytes = core::mem::size_of::<[u64; 4]>();
    let bytes = count
        .checked_mul(row_bytes)
        .ok_or(ForkStockRefusal::Invalid)?;
    if !address
        .raw()
        .is_multiple_of(core::mem::align_of::<[u64; 4]>() as u64)
    {
        return Err(ForkStockRefusal::Invalid);
    }
    let rows = if address.raw() >= carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE {
        let (host, base, _) = venue
            .retained_metadata(address, bytes)
            .ok_or(ForkStockRefusal::Invalid)?;
        let offset =
            usize::try_from(address.raw() - base).map_err(|_| ForkStockRefusal::Invalid)?;
        // SAFETY: the venue answered one retained mapping covering the whole
        // custody array.
        unsafe { host.as_ptr().add(offset).cast::<[u64; 4]>() }
    } else {
        let offset = address
            .raw()
            .checked_sub(carrick_el1_abi::EL1_REGION_BASE)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| fork_custody_in_retained_region(*offset, bytes))
            .ok_or(ForkStockRefusal::Invalid)?;
        region
            .record_ptr::<[u64; 4]>(offset)
            .ok_or(ForkStockRefusal::Invalid)?
    };
    if !rows
        .addr()
        .is_multiple_of(core::mem::align_of::<[u64; 4]>())
    {
        return Err(ForkStockRefusal::Invalid);
    }
    let mut retained = Vec::new();
    if retained.try_reserve_exact(count).is_err() {
        return Err(ForkStockRefusal::NoMemory);
    }
    for index in 0..count {
        // SAFETY: the synchronous stopped-CPU crossing exclusively retains
        // the aligned array in the checked retained region or dynamic
        // metadata mapping.
        let words = unsafe { *rows.add(index) };
        let refusal = match carrick_el1_abi::PortalForkCustody::decode(words) {
            None => ForkStockRefusal::Invalid,
            Some(selected) => match custody.retain(request, selected) {
                Ok(Some(row)) => {
                    retained.push(row);
                    continue;
                }
                Ok(None) | Err(_) => ForkStockRefusal::Inventory,
            },
        };
        retained.into_iter().for_each(&mut give_back);
        return Err(refusal);
    }
    Ok(retained)
}

/// Resolve the retained EL1 frame-grant residency table in `region`, pinning
/// any dynamic metadata extents through `resolver`. Every AArch64 carrier
/// (HVF, soft) resolves its residency table here before releasing a retired
/// child MM or exec predecessor.
pub fn resolve_custody_residency<R: carrick_core_abi::MetadataExtentResolver>(
    region: RetainedAbiRegion<'_>,
    resolver: &R,
) -> Option<Box<carrick_el1_abi::ResolvedResidencyTable<R::Pin>>> {
    let pointer = region.record_ptr::<carrick_el1_abi::FrameGrantResidencyTable>(
        carrick_el1_abi::EL1_FRAME_GRANT_RESIDENCY_OFFSET as usize,
    )?;
    let bootstrap_host =
        region.record_ptr::<u8>(carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize)?;
    let bootstrap_host = core::ptr::NonNull::new(bootstrap_host)?;
    let mut resolved = Box::new(carrick_el1_abi::ResolvedResidencyTable::new());
    // SAFETY: `pointer` and `bootstrap_host` belong to the retained EL1
    // region for `'region`, and `resolver` pins any dynamic extents for the
    // carrier's live generation.
    unsafe {
        resolved
            .refresh(
                &*pointer,
                resolver,
                Some((
                    carrick_el1_abi::EL1_BOOTSTRAP_METADATA_BASE,
                    carrick_el1_abi::EL1_BOOTSTRAP_METADATA_SIZE as usize,
                    bootstrap_host,
                )),
            )
            .ok()?;
    }
    Some(resolved)
}

/// Reclaim quarantined children from `stock` on AArch64: once a quarantined
/// child MM is no longer published in `zone.spaces` and absent from every
/// zone slot, clear its quarantined table frames and lifecycle record, retire
/// its inventory and residency rows, settle its owed returns in `region`'s
/// [`carrick_core::mm::reservation::RetiredReservationTable`], and pass its
/// physical custody to `sink`.
///
/// Every AArch64 carrier (HVF, soft) drives quarantine reclaim here; until
/// this slice HVF kept its own copy in `metadata_grant.rs`. Callers treat
/// [`carrick_hal::fork_stock::ForkStockServiceError::BrokenRelease`] as a
/// carrier-ending invariant breach (#3132), never a guest refusal or deferred
/// retry.
///
/// Safe code cannot call this directly because it zeroes table frames and
/// lifecycle records through `venue`'s raw host pointers:
///
/// ```compile_fail,E0133
/// use carrick_aarch64::fork_crossing::reclaim_fork_stock;
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_core_abi::MetadataExtentResolver;
/// use carrick_el1_abi::ZoneTables;
/// use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
/// use carrick_hal::fork_stock::{
///     ChildAddressTags, ForkCustodySink, ForkStock, ForkTableLedger, ReclaimExecution,
/// };
/// fn probe<T: ChildAddressTags, C, S: ForkCustodySink<C>>(
///     stock: &mut ForkStock<T, C>,
///     ledger: &mut impl ForkTableLedger,
///     venue: &impl ForkFrameVenue,
///     resolver: &impl MetadataExtentResolver,
///     region: RetainedAbiRegion<'_>,
///     zone: &ZoneTables,
///     execution: ReclaimExecution,
///     sink: &mut S,
/// ) {
///     let _ = reclaim_fork_stock(
///         stock, ledger, venue, resolver, None, region, zone, execution, sink,
///     );
/// }
/// ```
///
/// # Safety
///
/// `venue` must retain `stock`'s read-write table arenas and lifecycle extent
/// for the whole call, and the caller must hold `stock`'s exclusion over
/// those frames and lifecycle records while `reclaim_fork_stock` clears them.
#[allow(clippy::too_many_arguments)]
pub unsafe fn reclaim_fork_stock<
    T: carrick_hal::fork_stock::ChildAddressTags,
    C,
    S: carrick_hal::fork_stock::ForkCustodySink<C>,
>(
    stock: &mut carrick_hal::fork_stock::ForkStock<T, C>,
    ledger: &mut impl carrick_hal::fork_stock::ForkTableLedger,
    venue: &(impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized),
    resolver: &impl carrick_core_abi::MetadataExtentResolver,
    inventory: Option<&dyn carrick_hal::PhysicalFrameInventory>,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    execution: carrick_hal::fork_stock::ReclaimExecution,
    sink: &mut S,
) -> Result<usize, carrick_hal::fork_stock::ForkStockServiceError> {
    use carrick_hal::fork_stock::{ForkStockServiceError, SlotAbsence};
    if !stock.has_quarantine() {
        return Ok(0);
    }
    let inventory = inventory.ok_or(ForkStockServiceError::OccupancyUnavailable)?;
    let resolved_residency =
        resolve_custody_residency(region, resolver).ok_or(ForkStockServiceError::InvalidRecord)?;
    let residency = resolved_residency
        .view()
        .ok_or(ForkStockServiceError::InvalidRecord)?;
    let returns = region
        .retired_reservations()
        .ok_or(ForkStockServiceError::InvalidRecord)?;
    stock.reclaim(
        ledger,
        execution,
        |mm| {
            // The shared guest owner frees this entry only after root retirement.
            if zone.spaces.find(mm.raw()).is_some() {
                return None;
            }
            SlotAbsence::scan(
                mm,
                (0..carrick_sched_core::ZONE_SLOTS)
                    .filter_map(carrick_guest_arch::SlotId::from_index)
                    .map(|slot| zone.installed_space(slot)),
            )
        },
        |pages| {
            // SAFETY: `stock` issues only quarantined tables of a retired MM
            // after every slot published its absence; caller retains `venue`.
            unsafe { carrick_hal::fork_stock::frame_venue::clear_tables(venue, pages) }
        },
        |life| {
            // SAFETY: `stock`'s read-write lifecycle extent is retained by
            // `venue` under the caller's stock exclusion.
            unsafe { carrick_hal::fork_stock::frame_venue::lifecycle_window(venue, life) }
                .is_some_and(|window| window.clear(life))
        },
        |absence| {
            carrick_hal::fork_stock::release_unpublished_child_mm(
                &zone.spaces,
                inventory,
                &residency,
                returns,
                absence,
            )
        },
        sink,
    )
}

/// Retain one aligned ring-owned record of type `T` at kernel virtual
/// `address`: in the retained bootstrap/heap slice of `region` (no dynamic
/// pin needed) or in a granted dynamic metadata extent pinned via
/// `pin_dynamic(address, size, align)`.
pub fn retain_ring_record<T, P>(
    region: RetainedAbiRegion<'_>,
    address: carrick_guest_arch::KernelVa,
    pin_dynamic: impl FnOnce(u64, usize, usize) -> Option<(core::ptr::NonNull<u8>, P)>,
) -> Option<(core::ptr::NonNull<T>, Option<P>)> {
    let size = core::mem::size_of::<T>();
    let align = core::mem::align_of::<T>();
    if address.raw() < carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE {
        let offset = address
            .raw()
            .checked_sub(carrick_el1_abi::EL1_REGION_BASE)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| fork_custody_in_retained_region(*offset, size))?;
        let pointer = region.record_ptr::<T>(offset)?;
        return Some((core::ptr::NonNull::new(pointer)?, None));
    }
    let (pointer, pin) = pin_dynamic(address.raw(), size, align)?;
    if !pointer.as_ptr().addr().is_multiple_of(align) {
        return None;
    }
    Some((pointer.cast::<T>(), Some(pin)))
}

/// Settle one native child's op-3 descriptor settlement record on AArch64:
/// validates the request's MM against `execution`, retains the `PortalGrantSlot`
/// (bootstrap or dynamic extent), authenticates the slot window's exact
/// `(carrier, mm, incarnation, generation)`, and settles physical + table
/// custody through [`carrick_hal::fork_stock::ForkStock::settle_child_descriptor_reply`] under the
/// sealed `ChildIncarnation`.
///
/// Updates `settlement` in place (`accept` on `Ok(true)`, `refuse` on
/// `Ok(false)` or `Err`).
#[allow(clippy::too_many_arguments)]
pub fn serve_child_descriptor_settlement<
    T: carrick_hal::fork_stock::ChildAddressTags,
    C: carrick_hal::physical_grants::NativeSupplyCustody,
    P,
>(
    stock: &mut carrick_hal::fork_stock::ForkStock<T, C>,
    ledger: &mut impl carrick_hal::fork_stock::ForkTableLedger,
    region: RetainedAbiRegion<'_>,
    execution: GrantExecution,
    settlement: &mut NativeDescriptorSettlement,
    pin_dynamic: impl FnOnce(u64, usize, usize) -> Option<(core::ptr::NonNull<u8>, P)>,
    release: impl FnOnce(
        &C::Backing,
    ) -> Result<
        carrick_hal::physical_grants::PhysicalGrantRelease,
        carrick_hal::TrapError,
    >,
) -> Result<bool, carrick_hal::TrapError> {
    let accepted = (|| -> Result<bool, carrick_hal::TrapError> {
        let Some((owner, generation, reply_address)) = settlement.request() else {
            return Ok(false);
        };
        if execution.binding.mm.raw() != owner.mm().raw() {
            return Ok(false);
        }
        let Some((reply_ptr, _pin)) = retain_ring_record::<carrick_el1_abi::PortalGrantSlot, P>(
            region,
            reply_address,
            pin_dynamic,
        ) else {
            return Ok(false);
        };
        // SAFETY: `retain_ring_record` retains the complete aligned atomic
        // `PortalGrantSlot` for the duration of this synchronous crossing.
        let reply = unsafe { reply_ptr.as_ref() };
        let Some(window) = reply.window() else {
            return Ok(false);
        };
        if window.operation.carrier != owner.carrier()
            || window.operation.mm != owner.mm()
            || window.operation.incarnation != owner.incarnation()
            || window.operation.sequence != generation
        {
            return Ok(false);
        }
        stock.settle_child_descriptor_reply(ledger, execution, owner, generation, reply, release)
    })();
    match accepted {
        Ok(true) => Ok(settlement.accept()),
        Ok(false) => {
            settlement.refuse();
            Ok(false)
        }
        Err(error) => {
            settlement.refuse();
            Err(error)
        }
    }
}

/// Serve op 14 (`GRANT_OP_ROOT_FORK_SEED`) on AArch64: authenticates `cpu`
/// and `ttbr0`, retains the `RootForkSeed` record (bootstrap or dynamic
/// extent), invokes `serve(capability, record)`, re-authenticates the stopped
/// execution, and hands the returned root executable seed to `bind_executable`.
#[allow(clippy::too_many_arguments)]
pub fn serve_root_fork_seed<P>(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    claimed_cpu: u64,
    ttbr0: u64,
    pin_dynamic: impl FnOnce(u64, usize, usize) -> Option<(core::ptr::NonNull<u8>, P)>,
    serve: impl FnOnce(
        carrick_core_abi::service::ExecCapabilityId,
        &mut carrick_core_abi::service::RootForkSeed,
    ) -> Option<
        Option<std::sync::Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
    >,
    bind_executable: impl FnOnce(
        GrantExecution,
        Option<std::sync::Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
    ),
) -> [u64; 4] {
    let refused = [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    if claimed_cpu != u64::from(cpu.raw()) || stopped_execution(region, cpu, ttbr0).is_none() {
        return refused;
    }
    let Some((record_ptr, _pin)) = retain_ring_record::<carrick_core_abi::service::RootForkSeed, P>(
        region,
        address,
        pin_dynamic,
    ) else {
        return [METADATA_GRANT_ERR_INVALID, 0, 0, 0];
    };
    // SAFETY: `retain_ring_record` retains the complete aligned ring-owned
    // `RootForkSeed` exclusively owned by this synchronously stopped CPU.
    let record = unsafe { &mut *record_ptr.as_ptr() };
    let Some(capability) = record.requested() else {
        return [METADATA_GRANT_ERR_INVALID, 0, 0, 0];
    };
    let Some(executable) = serve(capability, record) else {
        return refused;
    };
    let Some(execution) = stopped_execution(region, cpu, ttbr0) else {
        return refused;
    };
    bind_executable(execution, executable);
    [METADATA_GRANT_SUCCESS, 0, 0, 0]
}

/// Classification of an op-6 (`GRANT_OP_COW_SUPPLY`) crossing on AArch64.
#[derive(Debug)]
pub enum CowSupplyDecision {
    /// Authenticated live native child: caller answers
    /// `METADATA_GRANT_ERR_NATIVE_SERVICE` so EL1 routes the fault to native
    /// service.
    NativeChild,
    /// Authenticated non-child (root) selection on this carrier.
    Root {
        execution: GrantExecution,
        window: carrick_el1_abi::PortalGrantWindow,
    },
    /// Unauthenticated, mismatched, or missing COW selection.
    Denied,
}

/// Authenticate and classify one op-6 (`GRANT_OP_COW_SUPPLY`) crossing on
/// AArch64 using `stock.is_live_child_operation` (sealed `ChildIncarnation`,
/// zero bare `child_owner` lookup).
#[allow(clippy::too_many_arguments)]
pub fn classify_native_cow_supply<T: carrick_hal::fork_stock::ChildAddressTags, C>(
    stock: &carrick_hal::fork_stock::ForkStock<T, C>,
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    ttbr0: u64,
    address: u64,
    claimed_cpu: u64,
) -> CowSupplyDecision {
    if claimed_cpu != u64::from(cpu.raw()) {
        return CowSupplyDecision::Denied;
    }
    let Some(execution) = stopped_execution(region, cpu, ttbr0) else {
        return CowSupplyDecision::Denied;
    };
    let Some(pointer) = region.record_ptr::<carrick_el1_abi::MmPortalSlots>(
        carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize,
    ) else {
        return CowSupplyDecision::Denied;
    };
    // SAFETY: the retained ABI mapping owns this atomic portal record while
    // the stopped CPU owns its slot's selection.
    let slots = unsafe { &*pointer };
    let Some(slot) = slots.grant(cpu.raw() as usize) else {
        return CowSupplyDecision::Denied;
    };
    let mm = execution.binding.mm.raw();
    let Some((_, window)) = slot.pending_cow_fault_selection(mm, address) else {
        return CowSupplyDecision::Denied;
    };
    if slots.carrier() != Some(window.operation.carrier)
        || window.operation.carrier != stock.carrier()
        || window.fault_page != address & !4095
    {
        return CowSupplyDecision::Denied;
    }
    if stock.is_live_child_operation(execution, window.operation) {
        return CowSupplyDecision::NativeChild;
    }
    CowSupplyDecision::Root { execution, window }
}

pub use carrick_sched_core::{AARCH64_ROOT_ADDRESS_MASK, ExcludedEditor, WakeEffects};

/// Result of running a step under exclusive editor access on an AArch64 MM.
pub enum ArmExcludedOutcome<R> {
    /// Editor exclusion was acquired, `f` ran, and the exclusion was released.
    Served(R),
    /// Another holder held the editor across the observed revision ("not now").
    Wait(carrick_core_abi::PortalOwnerWait),
}

/// Settle one excluded AArch64 MM's COW completions (`settle_cow`) and, when
/// `child_root_and_loan` identifies a live native child, its ring-owned owed
/// returns through [`carrick_hal::return_settlement::settle_cow_then_returns`]
/// (#1482 P0-3). Every editor exclusion in this module calls this before
/// proceeding.
#[allow(clippy::too_many_arguments)]
pub fn settle_arm_exclusion<V, C, R, L>(
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    venue: &V,
    lock: &carrick_hal::return_settlement::SettlementLock,
    excluded: &carrick_sched_core::ExcludedEditor<'_>,
    deliver: &dyn for<'a> Fn(
        &'a carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'a,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
    settle_cow: C,
    reclaim_retired: R,
    child_root_and_loan: L,
) -> Result<Option<carrick_hal::return_settlement::PauseSettlement>, carrick_hal::TrapError>
where
    V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized,
    C: FnOnce(&carrick_sched_core::ExcludedEditor<'_>) -> Result<(), carrick_hal::TrapError>,
    R: FnOnce(&carrick_sched_core::ExcludedEditor<'_>) -> Result<(), carrick_hal::TrapError>,
    L: FnOnce(carrick_el1_abi::ReservationMm) -> Option<(carrick_guest_arch::RootGpa, bool)>,
{
    use carrick_core::mm::owed_returns::{
        OwedTerminalRefusal, RetiredTerminal, clear_retired_terminals, owed_retired_terminals,
    };
    use carrick_core_abi::service::refusal::BrokenReason;
    use carrick_el1_abi::{OwedReturnRetirement, ReturnJournal, ReturnSettlementRequest};
    use carrick_hal::return_settlement::{
        CowSettled, ExclusionSettlement, PauseSettlement, ReturnJournalAccess,
        ReturnSettlementError, pause_settlement, settle_cow_then_returns,
        settle_ring_owned_returns,
    };
    use carrick_mmu_core::owner_mmu::Aarch64Mmu;
    use core::sync::atomic::{AtomicU64, Ordering};

    struct ArmRootJournal<'a> {
        table: &'a ArmAbsentSourceTable,
        release: carrick_sched_core::spaces::notification::SpaceReleaseVenue<
            'a,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
        index: usize,
        mm: carrick_el1_abi::ReservationMm,
    }
    impl ReturnJournalAccess for ArmRootJournal<'_> {
        type Error = carrick_core::mm::reservation::Refusal;
        fn with_journal<Out>(
            &self,
            step: impl FnOnce(&mut dyn ReturnJournal) -> Result<Out, Self::Error>,
        ) -> Result<Out, Self::Error> {
            let mut journal =
                carrick_core::mm::reservation::RootReleaseVenue::new(self.table, self.release)?
                    .lock_returns(self.index, self.mm)?;
            step(&mut journal)
        }
    }

    struct ArmOwedReturns<'a, V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized> {
        venue: &'a V,
        root: u64,
        failed: bool,
    }
    impl<V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized> ArmOwedReturns<'_, V> {
        fn word(&self, pa: u64) -> Option<&AtomicU64> {
            let pointer = carrick_hal::fork_stock::frame_venue::physical_ptr::<AtomicU64>(
                self.venue,
                carrick_guest_arch::FrameGpa::new(pa),
            )
            .ok()?;
            // SAFETY: physical custody resolved an aligned word of a retained
            // table page; descriptor words are accessed atomically.
            Some(unsafe { &*pointer })
        }
    }
    impl<V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized> OwedReturnRetirement
        for ArmOwedReturns<'_, V>
    {
        type Prepared = Vec<RetiredTerminal>;
        type Error = OwedTerminalRefusal;
        fn prepare(
            &mut self,
            request: &ReturnSettlementRequest,
        ) -> Result<Self::Prepared, Self::Error> {
            let mut terminals = Vec::new();
            for owed in request.iter() {
                owed_retired_terminals::<Aarch64Mmu>(
                    &|pa| self.word(pa).map(|word| word.load(Ordering::Acquire)),
                    self.root,
                    owed.range.start(),
                    owed.range.len(),
                    &mut |terminal| terminals.push(terminal),
                )?;
            }
            Ok(terminals)
        }
        fn apply(&mut self, terminals: Self::Prepared) {
            self.failed = !clear_retired_terminals(
                &|pa, current, new| {
                    self.word(pa).map(|word| {
                        word.compare_exchange(current, new, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    })
                },
                &terminals,
            );
        }
    }

    struct ArmExclusion<'a, V: ?Sized, C, R, L> {
        region: RetainedAbiRegion<'a>,
        zone: &'a carrick_el1_abi::ZoneTables,
        venue: &'a V,
        lock: &'a carrick_hal::return_settlement::SettlementLock,
        deliver: &'a dyn for<'z> Fn(
            &'z carrick_el1_abi::ZoneTables,
            carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                'z,
                carrick_el1_abi::Aarch64ParkedContext,
            >,
        ),
        settle_cow: Option<C>,
        reclaim_retired: Option<R>,
        child_root_and_loan: Option<L>,
    }
    impl<V, C, R, L> ExclusionSettlement for ArmExclusion<'_, V, C, R, L>
    where
        V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized,
        C: FnOnce(&carrick_sched_core::ExcludedEditor<'_>) -> Result<(), carrick_hal::TrapError>,
        R: FnOnce(&carrick_sched_core::ExcludedEditor<'_>) -> Result<(), carrick_hal::TrapError>,
        L: FnOnce(carrick_el1_abi::ReservationMm) -> Option<(carrick_guest_arch::RootGpa, bool)>,
    {
        type Error = carrick_hal::TrapError;
        type Returns = Option<PauseSettlement>;

        fn settle_cow_completions(
            &mut self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            if let Some(settle_cow) = self.settle_cow.take() {
                settle_cow(excluded)?;
            }
            Ok(())
        }

        fn reclaim_retired_holders(
            &mut self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            if let Some(reclaim_retired) = self.reclaim_retired.take() {
                reclaim_retired(excluded)?;
            }
            Ok(())
        }

        fn settle_owed_returns(
            &mut self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
            cow: &CowSettled<'_>,
        ) -> Result<Option<PauseSettlement>, carrick_hal::TrapError> {
            let Some(mm) = carrick_el1_abi::ReservationMm::new(excluded.key()) else {
                return Ok(None);
            };
            let Some(table_ptr) = self.region.record_ptr::<ArmAbsentSourceTable>(
                carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize,
            ) else {
                return Ok(None);
            };
            let Some(index) = self.zone.spaces.find(mm.raw()) else {
                return Ok(None);
            };
            let Some((root, loan_pending)) = self
                .child_root_and_loan
                .take()
                .and_then(|lookup| lookup(mm))
            else {
                return Ok(None);
            };
            let guard = self.lock.lock(excluded);
            let deliver = self.deliver;
            let forward = |zone: &carrick_el1_abi::ZoneTables,
                           _: carrick_sched_core::Waker,
                           effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                '_,
                carrick_el1_abi::Aarch64ParkedContext,
            >| deliver(zone, effects);
            let release = carrick_sched_core::spaces::notification::SpaceReleaseVenue {
                zone: self.zone,
                waker: carrick_sched_core::Waker::Host,
                deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
                    &forward,
                ),
            };
            // SAFETY: `table_ptr` belongs to `self.region` and matches
            // `RetiredReservationTable` layout (asserted at compile time).
            let journal = ArmRootJournal {
                table: unsafe { &*table_ptr },
                release,
                index: index.index(),
                mm,
            };
            let mut backend = ArmOwedReturns {
                venue: self.venue,
                root: root.address().raw(),
                failed: false,
            };
            let outcome = settle_ring_owned_returns(
                excluded,
                cow,
                &guard,
                loan_pending,
                &journal,
                &mut backend,
            );
            if backend.failed {
                return Err(carrick_hal::TrapError::ServiceBroken {
                    reason: BrokenReason::OwedReturnChangedUnderExclusion,
                    detail: format!("ARM native owed return of MM {}", mm.raw()),
                });
            }
            pause_settlement(&outcome).map(Some).ok_or_else(|| {
                let reason = match &outcome {
                    Err(ReturnSettlementError::Backend(refusal)) => refusal.broken(),
                    _ => BrokenReason::OwedReturnLiveTerminal,
                };
                carrick_hal::TrapError::ServiceBroken {
                    reason,
                    detail: format!("ARM native owed return of MM {}: {outcome:?}", mm.raw()),
                }
            })
        }
    }

    settle_cow_then_returns(
        &mut ArmExclusion {
            region,
            zone,
            venue,
            lock,
            deliver,
            settle_cow: Some(settle_cow),
            reclaim_retired: Some(reclaim_retired),
            child_root_and_loan: Some(child_root_and_loan),
        },
        excluded,
    )
}

/// Contend for exclusive editor access on `handle`'s MM space in `zone` using
/// the shared `ContentionSource` ("not now" returns `ArmExcludedOutcome::Wait`,
/// never an errno or fatal), settle COW completions and owed returns through
/// [`settle_arm_exclusion`], run `f` under `&ExcludedEditor`, and release the
/// exclusion (delivering any woken space waiters). Shared by HVF and soft A64.
#[allow(clippy::too_many_arguments)]
pub fn with_arm_mm_excluded_contending<R>(
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    venue: &(impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized),
    lock: &carrick_hal::return_settlement::SettlementLock,
    handle: carrick_el1_abi::El1MmHandle,
    deliver: &dyn for<'a> Fn(
        &'a carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'a,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
    settle_cow: impl FnOnce(
        &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<(), carrick_hal::TrapError>,
    child_root_and_loan: impl FnOnce(
        carrick_el1_abi::ReservationMm,
    ) -> Option<(carrick_guest_arch::RootGpa, bool)>,
    f: impl FnOnce(&carrick_sched_core::ExcludedEditor<'_>) -> Result<R, carrick_hal::TrapError>,
) -> Result<ArmExcludedOutcome<R>, carrick_hal::TrapError> {
    use carrick_core_abi::wait::{PortalWaitAuthority, ReleaseTicketPortalExt};
    use carrick_sched_core::refusal::{
        Attempt, ContentionSource, InvariantKind, Refusal, ReleaseCause, Settled,
    };
    use carrick_sched_core::spaces::notification::{
        ExclusionRefusal, SpaceAccess, SpaceReleaseVenue, SpaceWaitCause, SpaceWakeDelivery,
    };

    let stale = || carrick_hal::TrapError::Hypervisor("ARM MM editor exclusion mismatch".into());
    let mm = core::num::NonZeroU64::new(handle.mm().raw()).ok_or_else(stale)?;
    let entry = zone.space_entry(mm).ok_or_else(stale)?;
    let source = entry
        .notifications(handle.incarnation())
        .map_err(|_| stale())?;
    let index = zone.spaces.find(handle.mm().raw()).ok_or_else(stale)?;
    let forward = |zone: &carrick_el1_abi::ZoneTables,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| deliver(zone, effects);
    let access = SpaceAccess::notified(SpaceReleaseVenue {
        zone,
        waker: carrick_sched_core::Waker::Host,
        deliver: SpaceWakeDelivery::Captured(&forward),
    });
    let exclusion =
        match source.contend(
            || match access.try_exclude_editor(index, handle.mm().raw()) {
                Ok(exclusion) => Ok(exclusion),
                Err(ExclusionRefusal::Busy) => Err(Attempt::Contended(ReleaseCause::Space(
                    SpaceWaitCause::Editor,
                ))),
                Err(ExclusionRefusal::Stale) => {
                    Err(Attempt::<()>::Settled(Settled::Invariant(InvariantKind {
                        domain: "arm_native_service_exclusion",
                        code: 1,
                    })))
                }
            },
        ) {
            Ok(exclusion) => exclusion,
            Err(Refusal::Contended(ticket)) => {
                // SAFETY: `zone` belongs to the retained carrier region that
                // authenticated `handle`.
                let authority = unsafe { PortalWaitAuthority::from_retained_zone(zone, handle) };
                let wait = ticket.into_portal_wait(&authority).map_err(|_| stale())?;
                return Ok(ArmExcludedOutcome::Wait(wait));
            }
            Err(Refusal::Invariant(_)) | Err(Refusal::Guest(())) => return Err(stale()),
        };
    let _ = settle_arm_exclusion(
        region,
        zone,
        venue,
        lock,
        exclusion.proof(),
        deliver,
        settle_cow,
        |_| Ok(()),
        child_root_and_loan,
    )?;
    let result = f(exclusion.proof())?;
    drop(exclusion);
    Ok(ArmExcludedOutcome::Served(result))
}

/// Non-blocking single-attempt editor exclusion on `mm_raw` in `zone` (for
/// synchronous stopped-CPU crossings such as op 6 and root EL0 COW faults).
/// Settles COW completions and owed returns through [`settle_arm_exclusion`].
/// Returns `Ok(None)` if `mm_raw` is absent or currently busy.
#[allow(clippy::too_many_arguments)]
pub fn with_arm_mm_excluded_now<R>(
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    venue: &(impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized),
    lock: &carrick_hal::return_settlement::SettlementLock,
    mm_raw: u64,
    deliver: &dyn for<'a> Fn(
        &'a carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'a,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
    settle_cow: impl FnOnce(
        &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<(), carrick_hal::TrapError>,
    child_root_and_loan: impl FnOnce(
        carrick_el1_abi::ReservationMm,
    ) -> Option<(carrick_guest_arch::RootGpa, bool)>,
    f: impl FnOnce(&carrick_sched_core::ExcludedEditor<'_>) -> Result<R, carrick_hal::TrapError>,
) -> Result<Option<R>, carrick_hal::TrapError> {
    let Some(index) = zone.spaces.find(mm_raw) else {
        return Ok(None);
    };
    let forward = |zone: &carrick_el1_abi::ZoneTables,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| deliver(zone, effects);
    let access = carrick_sched_core::spaces::notification::SpaceAccess::notified(
        carrick_sched_core::spaces::notification::SpaceReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
                &forward,
            ),
        },
    );
    let Ok(exclusion) = access.try_exclude_editor(index, mm_raw) else {
        return Ok(None);
    };
    let _ = settle_arm_exclusion(
        region,
        zone,
        venue,
        lock,
        exclusion.proof(),
        deliver,
        settle_cow,
        |_| Ok(()),
        child_root_and_loan,
    )?;
    let result = f(exclusion.proof())?;
    drop(exclusion);
    Ok(Some(result))
}

/// Number of split page tables the first EL1 COW write at `va` under `root`
/// must link: walks the live stage-1 tree through `venue` and returns `Some`
/// only when the terminal is an EL1-private, COW-armed, Linux-writable page or
/// block. Shared by HVF and soft A64.
pub fn arm_cow_fault_split(
    venue: &(impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized),
    root: carrick_guest_arch::RootGpa,
    va: u64,
) -> Option<usize> {
    use carrick_mmu_core::aarch64::descriptor_txn::guest_cow::{
        is_guest_cow_write_leaf, split_tables_for_level,
    };
    use core::sync::atomic::{AtomicU64, Ordering};

    let mut table = root.address().raw();
    for (level, shift) in [39u64, 30, 21, 12].into_iter().enumerate() {
        let pointer = carrick_hal::fork_stock::frame_venue::physical_ptr::<AtomicU64>(
            venue,
            carrick_guest_arch::FrameGpa::new(table + ((va >> shift) & 511) * 8),
        )
        .ok()?;
        // SAFETY: retained stock/root tables under active MM editor exclusion;
        // every descriptor word is read atomically.
        let descriptor = unsafe { &*pointer }.load(Ordering::Acquire);
        if level == 3 || descriptor & 3 != 3 {
            return is_guest_cow_write_leaf(level, descriptor)
                .then(|| split_tables_for_level(level));
        }
        table = descriptor & 0x0000_ffff_ffff_f000;
    }
    None
}

struct ArmAbsentSourceGeometry;
impl carrick_core::mm::reservation::ReservationGeometry for ArmAbsentSourceGeometry {
    const RESERVATIONS_OFFSET: usize = carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize;
    const ZONE_OFFSET: usize = carrick_el1_abi::EL1_ZONE_OFFSET as usize;
    const BOOTSTRAP_BASE: u64 = carrick_el1_abi::EL1_BOOTSTRAP_METADATA_BASE;
    const BOOTSTRAP_SIZE: u64 = carrick_el1_abi::EL1_BOOTSTRAP_METADATA_SIZE;
    const USER_VA_END: u64 = carrick_guest_arch::AARCH64_USER_VA_END;
    const ROOT_HINT_VENUE: carrick_core_abi::AnonymousHintVenue =
        carrick_core_abi::AnonymousHintVenue::Host;
    fn authorizes_identity_write(address: u64, len: u64) -> bool {
        carrick_el1_abi::CarrickIdentityWriteRange::authorizes(address, len)
    }
    fn authorizes_internal_read(address: u64, len: u64) -> bool {
        carrick_el1_abi::CarrickInternalReadRange::authorizes(address, len)
    }
}

struct ArmAbsentSourcePolicy;
impl carrick_core::mm::reservation::ReservationPolicy for ArmAbsentSourcePolicy {
    fn validates_layout(_: carrick_core_abi::Layout) -> bool {
        false
    }
    fn external_anonymous_aperture(
        _: carrick_core_abi::Layout,
        _: carrick_core_abi::ReservationRange,
        _: u64,
        _: carrick_core_abi::AnonymousHintVenue,
    ) -> bool {
        false
    }
    fn active_value(_: carrick_core_abi::ReservationPolicyPayload) -> u64 {
        0
    }
    fn apply_value(_: &mut carrick_core_abi::ReservationPolicyPayload, _: u64) {}
    fn admits_charges(
        _: carrick_core_abi::ReservationPolicyPayload,
        _: carrick_core::mm::reservation::Charges,
        _: carrick_core::mm::reservation::Charges,
        _: carrick_core::mm::reservation::Charges,
    ) -> Result<(), carrick_core::mm::reservation::Refusal> {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn update_limits(_: &mut carrick_core_abi::ReservationPolicyPayload, _: u64, _: u64) {}
    fn update_external_charges(_: &mut carrick_core_abi::ReservationPolicyPayload, _: u64, _: u64) {
    }
    fn authenticates_maintenance(
        _: carrick_core_abi::Layout,
        _: carrick_core_abi::ReservationRequest,
        _: u64,
    ) -> bool {
        false
    }
    fn validates_attributes(
        _: &carrick_core_abi::ReservationNodeData,
        _: carrick_core_abi::ReservationNodeFlags,
    ) -> bool {
        false
    }
    fn inherits(_: &carrick_core_abi::ReservationNodeData) -> bool {
        false
    }
    fn place<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        _: carrick_core::mm::reservation::Placement,
        _: carrick_guest_arch::GuestLen,
    ) -> Result<carrick_core_abi::ReservationRange, carrick_core::mm::reservation::Refusal> {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn mmap<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        _: carrick_core::mm::reservation::Placement,
        _: carrick_guest_arch::GuestLen,
        _: carrick_core_abi::ReservationProtection,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn mmap_private_file<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        _: carrick_core::mm::reservation::Placement,
        _: carrick_guest_arch::GuestLen,
        _: carrick_core_abi::ReservationProtection,
        _: carrick_core_abi::HostBackingIdentity,
        _: carrick_core_abi::FileMapSharing,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn mremap<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        _: carrick_core_abi::ReservationRange,
        _: carrick_guest_arch::GuestLen,
        _: carrick_core::mm::reservation::MoveTarget,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn brk<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        _: carrick_guest_arch::UserVa,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn root_editable(_: &carrick_core_abi::ReservationNodeData) -> bool {
        false
    }
    fn flags(_: &carrick_core_abi::ReservationNodeData) -> carrick_core_abi::ReservationNodeFlags {
        const EMPTY: carrick_core_abi::ReservationNodeFlags =
            match carrick_core_abi::ReservationNodeFlags::from_bits(0) {
                Some(flags) => flags,
                None => unreachable!(),
            };
        EMPTY
    }
    fn protection(
        _: &carrick_core_abi::ReservationNodeData,
    ) -> carrick_core_abi::ReservationProtection {
        carrick_core_abi::ReservationProtection::NONE
    }
    fn protection_ceiling(
        _: &carrick_core_abi::ReservationNodeData,
    ) -> carrick_core_abi::ReservationProtection {
        carrick_core_abi::ReservationProtection::NONE
    }
    fn charged_data(_: &carrick_core_abi::ReservationNodeData) -> u64 {
        0
    }
    fn charged_locked(_: &carrick_core_abi::ReservationNodeData) -> u64 {
        0
    }
    fn charges_within(
        _: &carrick_core_abi::ReservationNodeData,
        _: u64,
        _: u64,
    ) -> carrick_core::mm::reservation::Charges {
        carrick_core::mm::reservation::Charges::default()
    }
    fn mapping(
        _: &carrick_core_abi::ReservationNodeData,
        _: carrick_core_abi::ReservationGeneration,
    ) -> Result<carrick_core::mm::reservation::Mapping, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn same_mapping(
        _: &carrick_core_abi::ReservationNodeData,
        _: &carrick_core_abi::ReservationNodeData,
    ) -> bool {
        false
    }
    fn charges_data(
        _: carrick_core_abi::ReservationNodeFlags,
        _: carrick_core_abi::ReservationProtection,
    ) -> bool {
        false
    }
}

type ArmAbsentSourceTable = carrick_core::mm::reservation::SharedReservations<
    ArmAbsentSourcePolicy,
    ArmAbsentSourceGeometry,
>;
const _: () = assert!(
    core::mem::size_of::<ArmAbsentSourceTable>()
        == core::mem::size_of::<carrick_core::mm::reservation::RetiredReservationTable>()
);
const _: () = assert!(
    core::mem::align_of::<ArmAbsentSourceTable>()
        == core::mem::align_of::<carrick_core::mm::reservation::RetiredReservationTable>()
);
const _: () = assert!(
    ArmAbsentSourceTable::LAYOUT_HASH
        == carrick_core::mm::reservation::RetiredReservationTable::LAYOUT_HASH
);

/// Classify a native child file-fault whose host byte source is no longer
/// retained by the carrier (`Rerun` on sibling unmap race, `Wait` on held
/// reservation root, or `Err` on broken invariant if the mapping incarnation is
/// still live). Personality-neutral and shared by every AArch64 carrier.
pub fn answer_arm_absent_file_source<R: carrick_core_abi::MetadataExtentResolver>(
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    owner: carrick_el1_abi::El1MmHandle,
    resolver: &R,
    deliver: &dyn for<'z> Fn(
        &'z carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'z,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
    window: carrick_el1_abi::PortalGrantWindow,
) -> Result<carrick_core::mm::reservation::AbsentFileSourceAnswer, carrick_hal::TrapError> {
    let stale = || carrick_hal::TrapError::Hypervisor("absent file source root mismatch".into());
    let table_ptr = region
        .record_ptr::<ArmAbsentSourceTable>(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
        .ok_or_else(stale)?;
    let bootstrap = region
        .record_ptr::<u8>(carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize)
        .and_then(core::ptr::NonNull::new)
        .ok_or_else(stale)?;
    let forward = |zone: &carrick_el1_abi::ZoneTables,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| deliver(zone, effects);
    let release = carrick_sched_core::spaces::notification::SpaceReleaseVenue {
        zone,
        waker: carrick_sched_core::Waker::Host,
        deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(&forward),
    };
    // SAFETY: `table_ptr` and `bootstrap` belong to `region`, which shares the
    // exact layout of `RetiredReservationTable` (asserted at compile time),
    // and `zone` is the retained carrier region's authenticated zone table.
    unsafe {
        carrick_core::mm::reservation::answer_absent_file_source(
            &*table_ptr,
            release,
            owner,
            resolver,
            bootstrap,
            window,
        )
    }
    .map_err(|kind| carrick_hal::TrapError::Hypervisor(format!("{} ({})", kind.domain, kind.code)))
}

/// Serve op 10 (`GRANT_OP_CHILD_RECLAIM`) on AArch64: authenticates the
/// retired terminal binding and maintenance (`idle_ttbr`) root, then drives
/// [`reclaim_fork_stock`].
///
/// Safe code cannot call this directly because it clears quarantined table
/// frames and lifecycle records through `venue`'s raw host pointers:
///
/// ```compile_fail,E0133
/// use carrick_aarch64::fork_crossing::serve_child_reclaim;
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_core_abi::MetadataExtentResolver;
/// use carrick_guest_arch::CpuId;
/// use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
/// use carrick_hal::fork_stock::{ChildAddressTags, ForkCustodySink, ForkStock, ForkTableLedger};
/// fn probe<T: ChildAddressTags, C, S: ForkCustodySink<C>>(
///     stock: &mut ForkStock<T, C>,
///     ledger: &mut impl ForkTableLedger,
///     venue: &impl ForkFrameVenue,
///     resolver: &impl MetadataExtentResolver,
///     region: RetainedAbiRegion<'_>,
///     cpu: CpuId,
///     sink: &mut S,
/// ) {
///     let _ = serve_child_reclaim(
///         stock, ledger, venue, resolver, None, region, cpu, [0; 3], 0, sink,
///     );
/// }
/// ```
///
/// # Safety
///
/// Same as [`reclaim_fork_stock`]: `venue` retains `stock`'s read-write table
/// arenas and lifecycle extent for the duration of the call under `stock`'s
/// exclusion.
#[allow(clippy::too_many_arguments)]
pub unsafe fn serve_child_reclaim<
    T: carrick_hal::fork_stock::ChildAddressTags,
    C,
    S: carrick_hal::fork_stock::ForkCustodySink<C>,
>(
    stock: &mut carrick_hal::fork_stock::ForkStock<T, C>,
    ledger: &mut impl carrick_hal::fork_stock::ForkTableLedger,
    venue: &(impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized),
    resolver: &impl carrick_core_abi::MetadataExtentResolver,
    inventory: Option<&dyn carrick_hal::PhysicalFrameInventory>,
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    args: [u64; 3],
    ttbr0: u64,
    sink: &mut S,
) -> Result<[u64; 4], carrick_hal::fork_stock::ForkStockServiceError> {
    let denied = [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    if args[2] != u64::from(cpu.raw()) {
        return Ok(denied);
    }
    let Some(binding) = crate::stopped_abi::retired_child_binding(region, cpu) else {
        return Ok(denied);
    };
    let Some((_, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        return Ok(denied);
    };
    let idle = zone.spaces.idle_ttbr();
    if idle == 0
        || (ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK)
            != (idle & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK)
        || args[0] != binding.mm.raw()
    {
        return Ok(denied);
    }
    let root = |raw| {
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
            raw & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
        ))
    };
    let Some(execution) = root(ttbr0).zip(root(idle)).and_then(|(live, idle)| {
        carrick_hal::fork_stock::ReclaimExecution::maintenance_root(live, idle)
    }) else {
        return Ok(denied);
    };
    // SAFETY: caller upholds `reclaim_fork_stock`'s venue and stock exclusion contract.
    match unsafe {
        reclaim_fork_stock(
            stock, ledger, venue, resolver, inventory, region, zone, execution, sink,
        )
    } {
        Ok(count) => Ok([METADATA_GRANT_SUCCESS, count as u64, 0, 0]),
        Err(broken @ carrick_hal::fork_stock::ForkStockServiceError::BrokenRelease(_)) => {
            Err(broken)
        }
        Err(_) => Ok(denied),
    }
}

/// Serve op 7 (`GRANT_OP_WAIT_CHANNEL_WAKE`) on AArch64: authenticates the
/// retired terminal binding and maintenance (`idle_ttbr`) root, then calls
/// `wake(mm, address)`.
pub fn serve_wait_channel_wake(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    args: [u64; 3],
    ttbr0: u64,
    wake: impl FnOnce(carrick_el1_abi::EntryMmKey, core::num::NonZeroU64) -> Option<u32>,
) -> [u64; 4] {
    let denied = [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    if args[2] != u64::from(cpu.raw()) {
        return denied;
    }
    if crate::stopped_abi::retired_child_binding(region, cpu).is_none() {
        return denied;
    }
    let Some((_, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        return denied;
    };
    let idle = zone.spaces.idle_ttbr();
    if idle == 0
        || (ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK)
            != (idle & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK)
    {
        return denied;
    }
    let Some(address) = core::num::NonZeroU64::new(args[1]) else {
        return denied;
    };
    match wake(carrick_el1_abi::EntryMmKey::from_raw(args[0]), address) {
        Some(count) => [METADATA_GRANT_SUCCESS, u64::from(count), 0, 0],
        None => denied,
    }
}

/// Serve op 5 (`GRANT_OP_CHILD_RETIRE`) on AArch64: authenticates the
/// `PendingRetirement` terminal binding and live `ttbr0` root directly
/// (never via a bare `child_root` side lookup), excludes the MM's editor,
/// runs carrier hooks (`on_excluded`, `before_retire`), quarantines the child
/// via [`carrick_hal::fork_stock::ForkStock::retire_child`] (full `ChildIncarnation` authentication),
/// and accepts terminal state in `zone`.
#[allow(clippy::too_many_arguments)]
pub fn serve_child_retire(
    region: RetainedAbiRegion<'_>,
    venue: &(impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized),
    lock: &carrick_hal::return_settlement::SettlementLock,
    cpu: carrick_guest_arch::CpuId,
    args: [u64; 3],
    ttbr0: u64,
    deliver: &dyn for<'z> Fn(
        &'z carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'z,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
    on_excluded: impl FnOnce(
        RetainedAbiRegion<'_>,
        GrantExecution,
        &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<(), carrick_hal::TrapError>,
    before_retire: impl FnOnce(
        RetainedAbiRegion<'_>,
        &carrick_el1_abi::ZoneTables,
        GrantExecution,
    ) -> bool,
    retire_in_stock: impl FnOnce(
        GrantExecution,
        &mut carrick_el1_abi::NativeChildRetire,
    ) -> Result<(), carrick_hal::fork_stock::ForkStockServiceError>,
) -> Result<[u64; 4], carrick_hal::TrapError> {
    let denied = [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    if args[1] != u64::from(cpu.raw()) {
        return Ok(denied);
    }
    let Some(binding) = crate::stopped_abi::pending_retirement_child_binding(region, cpu) else {
        return Ok(denied);
    };
    let Some((task, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        return Ok(denied);
    };
    let Some(mm_nonzero) = core::num::NonZeroU64::new(binding.mm.raw()) else {
        return Ok(denied);
    };
    let Some(root) = carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
        ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
    )) else {
        return Ok(denied);
    };
    let Some(generation) = task.root_generation() else {
        return Ok(denied);
    };
    let execution = GrantExecution::new(
        cpu,
        binding,
        carrick_guest_arch::AddressContext {
            root,
            mm: carrick_guest_arch::MmGeneration::new(mm_nonzero),
            generation,
        },
    );
    let Some(pointer) = abi_stack_ptr::<carrick_el1_abi::NativeChildRetire>(
        region,
        cpu,
        carrick_guest_arch::KernelVa::new(args[0]),
    ) else {
        return Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
    };
    let Some(index) = zone.spaces.find(binding.mm.raw()) else {
        return Ok(denied);
    };
    let forward = |zone: &carrick_el1_abi::ZoneTables,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| deliver(zone, effects);
    let access = carrick_sched_core::spaces::notification::SpaceAccess::notified(
        carrick_sched_core::spaces::notification::SpaceReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
                &forward,
            ),
        },
    );
    let Ok(exclusion) = access.try_exclude_editor(index, binding.mm.raw()) else {
        return Ok(denied);
    };
    let _ = settle_arm_exclusion(
        region,
        zone,
        venue,
        lock,
        exclusion.proof(),
        deliver,
        |excluded| on_excluded(region, execution, excluded),
        |_| Ok(()),
        |_| Some((execution.context.root, false)),
    )?;
    drop(exclusion);
    if !before_retire(region, zone, execution) {
        return Ok(denied);
    }
    // SAFETY: the synchronous crossing retains the stopped CPU's aligned
    // `NativeChildRetire` wire record exclusively.
    let retire = unsafe { &mut *pointer };
    if retire_in_stock(execution, retire).is_err() {
        return Ok(denied);
    }
    let Some(slot) = carrick_guest_arch::SlotId::from_index(cpu.raw() as usize) else {
        return Ok(denied);
    };
    let identity = carrick_sched_core::ThreadIdentity {
        tid: execution.binding.task.raw(),
        generation: execution.binding.generation.raw(),
        mm: execution.binding.mm.raw(),
        serial: execution.binding.thread_generation.raw(),
        ..Default::default()
    };
    if !zone.accept_terminal(slot, identity) {
        return Ok(denied);
    }
    Ok([METADATA_GRANT_SUCCESS, 0, 0, 0])
}

/// The wire records a fork-stock crossing names. Each is a `repr(C)` array
/// of words every bit pattern of which is valid, so a view of guest bytes
/// as one is sound. Sealed: no other type is read off a stopped stack here.
trait CrossingRecord: sealed::Sealed {}

mod sealed {
    pub trait Sealed {}
    impl Sealed for carrick_el1_abi::ForkStockExchange {}
    impl Sealed for carrick_el1_abi::ForkStockSettlement {}
    impl Sealed for carrick_el1_abi::NativeDescriptorSettlement {}
    impl Sealed for carrick_el1_abi::VforkLifecycleExchange {}
}

impl CrossingRecord for ForkStockExchange {}
impl CrossingRecord for ForkStockSettlement {}
impl CrossingRecord for NativeDescriptorSettlement {}
impl CrossingRecord for VforkLifecycleExchange {}

/// One stopped AArch64 CPU's fork-stock crossing: its record address on
/// that CPU's EL1 stack, the CPU the guest named, and the `TTBR0` it trapped
/// under.
///
/// Every view of the record borrows the crossing mutably, so one custody
/// step holds at most one live view of it. The views are the four wire
/// records a crossing names; no other type is read off the stopped stack:
///
/// ```compile_fail,E0624
/// fn read(crossing: &mut carrick_aarch64::fork_crossing::StoppedForkCrossing<'_>) {
///     let _ = crossing.record::<&'static str>();
/// }
/// ```
#[derive(Debug)]
pub struct StoppedForkCrossing<'a> {
    region: RetainedAbiRegion<'a>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    requested_cpu: u64,
    ttbr0: u64,
}

impl<'a> StoppedForkCrossing<'a> {
    /// The crossing `cpu` trapped with: the record at `address`, the CPU
    /// the guest named in its request (`requested_cpu`), and the CPU's
    /// `TTBR0`.
    ///
    /// Safe code cannot build one, so it cannot hold two crossings over one
    /// record and alias their views:
    ///
    /// ```compile_fail,E0133
    /// use carrick_aarch64::fork_crossing::StoppedForkCrossing;
    /// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
    /// fn forge<'a>(
    ///     region: RetainedAbiRegion<'a>,
    ///     cpu: carrick_guest_arch::CpuId,
    ///     address: carrick_guest_arch::KernelVa,
    /// ) -> StoppedForkCrossing<'a> {
    ///     StoppedForkCrossing::new(region, cpu, address, u64::from(cpu.raw()), 0)
    /// }
    /// ```
    ///
    /// Nor can it take the region back out of a crossing to read the record
    /// beside a live view:
    ///
    /// ```compile_fail,E0599
    /// fn leak(crossing: &carrick_aarch64::fork_crossing::StoppedForkCrossing<'_>) {
    ///     let _ = crossing.region();
    /// }
    /// ```
    ///
    /// One crossing holds at most one live view of its record:
    ///
    /// ```compile_fail,E0499
    /// fn alias(crossing: &mut carrick_aarch64::fork_crossing::StoppedForkCrossing<'_>) {
    ///     let exchange = crossing.exchange();
    ///     let settlement = crossing.settlement();
    ///     drop((exchange, settlement));
    /// }
    /// ```
    ///
    /// # Safety
    ///
    /// `cpu` is synchronously stopped in this crossing for as long as the
    /// crossing lives, and `region` is the retained EL1 region its stack
    /// lies in. No other access to the wire record at `address` on `cpu`'s
    /// stack (another crossing, a stopped-stack reader, the guest) may
    /// overlap a view this crossing returns.
    pub unsafe fn new(
        region: RetainedAbiRegion<'a>,
        cpu: carrick_guest_arch::CpuId,
        address: carrick_guest_arch::KernelVa,
        requested_cpu: u64,
        ttbr0: u64,
    ) -> Self {
        Self {
            region,
            cpu,
            address,
            requested_cpu,
            ttbr0,
        }
    }

    /// The stopped CPU.
    pub fn cpu(&self) -> carrick_guest_arch::CpuId {
        self.cpu
    }

    /// The stopped CPU's authenticated execution: only when the guest named
    /// this CPU, and only for the issued lane whose installed MM's live
    /// root is `TTBR0`.
    pub fn execution(&self) -> Option<GrantExecution> {
        (self.requested_cpu == u64::from(self.cpu.raw()))
            .then(|| stopped_execution(self.region, self.cpu, self.ttbr0))
            .flatten()
    }

    /// The record's first word, if a complete aligned word lies on this
    /// CPU's own stack at the crossing's address.
    pub fn tag(&self) -> Option<u64> {
        abi_stack_record::<u64>(self.region, self.cpu, self.address).copied()
    }

    /// The answer to a crossing whose record is missing or whose tag no
    /// route names: a malformed crossing, with no record written.
    pub fn unrouted(&self) -> ForkStockReply {
        ForkStockReply::INVALID
    }

    /// The crossing's complete record of type `T`, exclusively retained on
    /// the stopped CPU's stack for the synchronous crossing.
    fn record<T: CrossingRecord>(&mut self) -> Option<&mut T> {
        let pointer = abi_stack_ptr::<T>(self.region, self.cpu, self.address)?;
        // SAFETY: `new`'s contract keeps `cpu` stopped and every other access
        // to this record off it while a view lives; `T` is a sealed all-words
        // wire record, and `&mut self` keeps this the crossing's only view.
        Some(unsafe { &mut *pointer })
    }

    /// The fork loan record.
    pub fn exchange(&mut self) -> Option<&mut ForkStockExchange> {
        self.record()
    }

    /// The reserve, commit or abort settlement record.
    pub fn settlement(&mut self) -> Option<&mut ForkStockSettlement> {
        self.record()
    }

    /// A native child's descriptor settlement record.
    pub fn descriptor_settlement(&mut self) -> Option<&mut NativeDescriptorSettlement> {
        self.record()
    }

    /// A borrowing vfork child's lifecycle loan record.
    pub fn vfork_exchange(&mut self) -> Option<&mut VforkLifecycleExchange> {
        self.record()
    }

    /// Refuse a routed record that names no authenticated execution, with
    /// no custody step: each record answers a typed `Stale` refusal (a
    /// descriptor settlement its own refusal), and the crossing `DENIED`.
    /// A route whose record is missing is `INVALID`.
    pub fn refuse_unauthenticated(&mut self, route: ForkStockRoute) -> ForkStockReply {
        match route {
            ForkStockRoute::Loan => {
                let Some(exchange) = self.exchange() else {
                    return ForkStockReply::INVALID;
                };
                carrick_hal::fork_stock::crossing::report_fork_stock_refusal(
                    exchange.request().map(|r| (r.binding, r.context)),
                    None,
                    "NoLiveExecution",
                );
                exchange.refuse(ForkStockRefusal::Stale);
            }
            ForkStockRoute::Descriptor => {
                let Some(settlement) = self.descriptor_settlement() else {
                    return ForkStockReply::INVALID;
                };
                settlement.refuse();
            }
            ForkStockRoute::Reserve | ForkStockRoute::Settle(_) => {
                let Some(settlement) = self.settlement() else {
                    return ForkStockReply::INVALID;
                };
                if route == ForkStockRoute::Reserve {
                    carrick_hal::fork_stock::crossing::report_fork_stock_refusal(
                        None,
                        None,
                        "Reserve: NoLiveExecution",
                    );
                }
                settlement.refuse(ForkStockRefusal::Stale);
            }
            ForkStockRoute::Vfork(_) => {
                let Some(record) = self.vfork_exchange() else {
                    return ForkStockReply::INVALID;
                };
                record.refuse(ForkStockRefusal::Stale);
            }
        }
        ForkStockReply::DENIED
    }

    /// Publish a settled loan's release: the loan no longer names the
    /// parent, and a settlement doorbell the ring refused `ForkLoanPending`
    /// parks on exactly the parent MM's `PendingEdit` release (#1369 slice
    /// 3, L1). The release goes through the zone of this crossing's own
    /// retained region, and `deliver` completes the wakes it owes (the
    /// carrier's host object-wake venue). Every ARM carrier publishes it
    /// here, once the shared protocol settled the loan. `false` when the
    /// parent has no live notification source: nothing can be parked on
    /// it.
    pub fn publish_settled(
        &self,
        execution: GrantExecution,
        deliver: &dyn for<'z> Fn(
            &'z carrick_el1_abi::ZoneTables,
            carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                'z,
                carrick_el1_abi::Aarch64ParkedContext,
            >,
        ),
    ) -> bool {
        use carrick_sched_core::spaces::notification::{
            SpaceReleaseVenue, SpaceWaitCause, SpaceWakeDelivery,
        };
        let Some((_, zone)) = crate::stopped_abi::stopped_records(self.region, self.cpu) else {
            return false;
        };
        let Some(parent) = core::num::NonZeroU64::new(execution.binding.mm.raw()) else {
            return false;
        };
        let forward = |zone: &carrick_el1_abi::ZoneTables,
                       _: carrick_sched_core::Waker,
                       effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| deliver(zone, effects);
        zone.publish_space_release(
            parent,
            SpaceWaitCause::PendingEdit,
            SpaceReleaseVenue {
                zone,
                waker: carrick_sched_core::Waker::Host,
                deliver: SpaceWakeDelivery::Captured(&forward),
            },
        )
    }
}

/// Carrier-neutral view of a prepared AArch64 native-exec successor staged in
/// [`carrick_hal::exec_owner::ExecPreparations`]. Both HVF and soft A64
/// implement this trait so ops 11–13 (`GRANT_OP_EXEC_ADOPT`,
/// `GRANT_OP_EXEC_SETTLE`, `GRANT_OP_EXEC_CANCEL`) run through one shared
/// crossing implementation.
pub trait ArmPreparedExecSuccessor<C> {
    fn root(&self) -> carrick_guest_arch::RootGpa;
    fn entry(&self) -> u64;
    fn stack_pointer(&self) -> u64;
    fn consume(self) -> (C, carrick_hal::asid::AsidGeneration);
}

/// Validate a sealed native-exec preparation against its ring manifest and
/// stopped execution without consuming it.
pub fn arm_validate_exec_preparation<P, C>(
    owner: &carrick_hal::exec_owner::ExecPreparations<P>,
    carrier: core::num::NonZeroU64,
    receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    manifest: &carrick_core_abi::service::ExecSuccessorManifest,
    execution: GrantExecution,
) -> Option<carrick_core_abi::service::ExecSuccessorManifestView>
where
    P: ArmPreparedExecSuccessor<C>,
{
    let (claim, prepared) = owner.sealed(receipt)?;
    let view = manifest.open(claim.identity(), receipt)?;
    if !claim.names_execution(carrier, execution)
        || prepared.root() != view.root
        || prepared.entry() != view.entry.raw()
        || prepared.stack_pointer() != view.stack_pointer.raw()
    {
        return None;
    }
    Some(view)
}

/// Consume a sealed native-exec preparation authenticated against `manifest`
/// and `execution`.
pub fn arm_take_exec_preparation<P, C>(
    owner: &mut carrick_hal::exec_owner::ExecPreparations<P>,
    carrier: core::num::NonZeroU64,
    receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    manifest: &carrick_core_abi::service::ExecSuccessorManifest,
    execution: GrantExecution,
) -> Option<(P, carrick_core_abi::service::ExecSuccessorManifestView)>
where
    P: ArmPreparedExecSuccessor<C>,
{
    let (claim, _) = owner.sealed(receipt)?;
    let view = manifest.open(claim.identity(), receipt)?;
    if !claim.names_execution(carrier, execution) {
        return None;
    }
    let predecessor = carrick_el1_abi::ReservationMm::new(execution.binding.mm.raw())?;
    let adoption = owner.adopt(receipt, predecessor).ok()?;
    Some((adoption.data, view))
}

/// Cancel a sealed native-exec preparation only when it names `execution`'s
/// exact MM incarnation on `carrier`, returning its retained successor payload
/// so the caller can release it linearly outside the owner's lock.
pub fn arm_cancel_exec_preparation<P>(
    owner: &mut carrick_hal::exec_owner::ExecPreparations<P>,
    carrier: core::num::NonZeroU64,
    receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    execution: GrantExecution,
) -> Option<P> {
    if !owner
        .sealed(receipt)
        .is_some_and(|(claim, _)| claim.predecessor_is(carrier, execution))
    {
        return None;
    }
    owner.cancel(receipt).ok().map(|(data, _, _)| data)
}

/// Route a native-exec settlement through the exec owner on a root-custody
/// ARM lane (HVF or soft A64).
pub fn arm_route_exec_settlement<P>(
    owner: &mut carrick_hal::exec_owner::ExecPreparations<P>,
    predecessor: carrick_el1_abi::ReservationMm,
    successor: carrick_el1_abi::ReservationMm,
    effects: carrick_el1_abi::ExecCommitEffects,
) -> Option<carrick_hal::exec_owner::SettledExec> {
    use carrick_hal::exec_owner::{ExecSettleLane, ExecSettlement};
    match owner.settle(predecessor, successor, effects, ExecSettleLane::RootCustody) {
        Ok(ExecSettlement::Child(settled)) => Some(settled),
        Ok(ExecSettlement::Root(root)) => Some(root.consume()),
        Ok(ExecSettlement::NotHere) | Err(_) => None,
    }
}

/// Serve op 13 (`GRANT_OP_EXEC_CANCEL`) on any AArch64 carrier (HVF, soft).
/// Validates the stopped execution and cancels the sealed preparation; any
/// cancelled successor payload is handed to `release_cancelled` so callers
/// with linear stage-2 ownership (soft) release every window before returning.
#[allow(clippy::too_many_arguments)]
pub fn serve_exec_cancel<P>(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    claimed_cpu: u64,
    ttbr0: u64,
    cancel: impl FnOnce(carrick_core_abi::service::ExecAdoptionReceipt, GrantExecution) -> Option<P>,
    release_cancelled: impl FnOnce(P),
) -> [u64; 4] {
    let refused = [carrick_el1_abi::METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    if claimed_cpu != u64::from(cpu.raw()) {
        return refused;
    }
    let Some(pointer) =
        abi_stack_ptr::<carrick_el1_abi::NativeExecCancellation>(region, cpu, address)
    else {
        return [carrick_el1_abi::METADATA_GRANT_ERR_INVALID, 0, 0, 0];
    };
    // SAFETY: the stopped CPU exclusively retains its aligned crossing record.
    let request = unsafe { &mut *pointer };
    let Some(receipt) = request.request() else {
        return [carrick_el1_abi::METADATA_GRANT_ERR_INVALID, 0, 0, 0];
    };
    let Some(execution) = crate::stopped_abi::stopped_execution(region, cpu, ttbr0) else {
        request.refuse();
        return refused;
    };
    let Some(cancelled) = cancel(receipt, execution) else {
        request.refuse();
        return refused;
    };
    release_cancelled(cancelled);
    if !request.accept() {
        return [carrick_el1_abi::METADATA_GRANT_ERR_INVALID, 0, 0, 0];
    }
    [carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0]
}

/// Serve op 11 (`GRANT_OP_EXEC_ADOPT`) on any AArch64 carrier (HVF, soft).
///
/// Validates the stopped execution, retains the ring's
/// [`carrick_core_abi::service::ExecSuccessorManifest`], binds the successor's
/// initial root in `zone.spaces`, consumes the sealed preparation, and commits
/// the ownership transfer through the carrier's fork stock. Every refusal path
/// after consumption releases the taken preparation or physical custody
/// linearly so nothing leaks on failure.
#[allow(clippy::too_many_arguments)]
pub fn serve_exec_adopt<P, C, Pin>(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    claimed_cpu: u64,
    ttbr0: u64,
    carrier: core::num::NonZeroU64,
    retain_manifest: impl FnOnce(
        carrick_guest_arch::KernelVa,
    ) -> Option<(
        core::ptr::NonNull<carrick_core_abi::service::ExecSuccessorManifest>,
        Pin,
    )>,
    validate_preparation: impl FnOnce(
        carrick_core_abi::service::ExecAdoptionReceipt,
        &carrick_core_abi::service::ExecSuccessorManifest,
        GrantExecution,
    )
        -> Option<carrick_core_abi::service::ExecSuccessorManifestView>,
    take_preparation: impl FnOnce(
        carrick_core_abi::service::ExecAdoptionReceipt,
        &carrick_core_abi::service::ExecSuccessorManifest,
        GrantExecution,
    )
        -> Option<(P, carrick_core_abi::service::ExecSuccessorManifestView)>,
    commit_stock: impl FnOnce(
        GrantExecution,
        carrick_el1_abi::El1MmHandle,
        carrick_guest_arch::RootGpa,
        carrick_hal::asid::AsidGeneration,
        C,
        carrick_el1_abi::ExecPredecessorCustody,
    ) -> Result<
        carrick_hal::fork_stock::ExecCommit<carrick_hal::asid::AsidGeneration>,
        Box<C>,
    >,
    record_predecessor: impl FnOnce(
        carrick_hal::fork_stock::ExecPredecessorReceipt<carrick_hal::asid::AsidGeneration>,
    ),
    record_borrowed: impl FnOnce(
        carrick_hal::fork_stock::BorrowedExecCommit<carrick_hal::asid::AsidGeneration>,
    ),
    release_unadopted: impl FnOnce(P),
    release_refused_physical: impl FnOnce(C, carrick_hal::asid::AsidGeneration),
) -> Result<[u64; 4], carrick_hal::TrapError>
where
    P: ArmPreparedExecSuccessor<C>,
{
    let refused = [carrick_el1_abi::METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    if claimed_cpu != u64::from(cpu.raw()) {
        return Ok(refused);
    }
    let Some(pointer) = abi_stack_ptr::<carrick_el1_abi::NativeExecAdoption>(region, cpu, address)
    else {
        return Ok([carrick_el1_abi::METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
    };
    // SAFETY: the stopped CPU exclusively retains its aligned crossing record.
    let request = unsafe { &mut *pointer };
    let Some(request) = request.claim() else {
        return Ok([carrick_el1_abi::METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
    };
    let receipt = request.receipt();
    let manifest_address = request.manifest();
    let predecessor_custody = request.predecessor();
    let Some(execution) = crate::stopped_abi::stopped_execution(region, cpu, ttbr0) else {
        request.refuse();
        return Ok(refused);
    };
    let Some((manifest_ptr, _manifest_pin)) = retain_manifest(manifest_address) else {
        request.refuse();
        return Ok(refused);
    };
    // SAFETY: `retain_manifest` pins the complete aligned ring-owned record
    // through this synchronous crossing.
    let manifest = unsafe { manifest_ptr.as_ref() };
    let Some(successor) = validate_preparation(receipt, manifest, execution) else {
        request.refuse();
        return Ok(refused);
    };
    let Some((_, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        request.refuse();
        return Ok(refused);
    };
    let Some(index) = zone.spaces.find(successor.successor_mm.raw()) else {
        request.refuse();
        return Ok(refused);
    };
    let expected_ttbr = (u64::from(successor.asid.raw()) << 48) | successor.root.address().raw();
    if !zone.spaces.bind_initial_root(
        index,
        successor.successor_mm.raw(),
        expected_ttbr,
        expected_ttbr,
    ) || zone
        .spaces
        .closed_grant(index, successor.successor_mm.raw())
        .is_none_or(|grant| grant.ttbr0 != expected_ttbr || grant.ttbr1 != expected_ttbr)
    {
        request.refuse();
        return Ok(refused);
    }
    let Some((prepared, consumed_successor)) = take_preparation(receipt, manifest, execution)
    else {
        request.refuse();
        return Ok(refused);
    };
    if consumed_successor != successor {
        release_unadopted(prepared);
        request.refuse();
        return Ok(refused);
    }
    let (physical, asid) = prepared.consume();
    // SAFETY: the ring's reservation/retirement owner chose and published this
    // exact closed successor incarnation before crossing. The sealed manifest
    // binds the chosen incarnation to both this receipt and the stopped
    // predecessor while the checks above authenticate the host-retained root,
    // ASID, and MM key.
    let successor_handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            successor.successor_mm,
            successor.root_generation,
        )
    };
    match commit_stock(
        execution,
        successor_handle,
        successor.root,
        asid,
        physical,
        predecessor_custody,
    ) {
        Ok(carrick_hal::fork_stock::ExecCommit::Replaced(receipt)) => {
            record_predecessor(receipt);
            request.accept();
            Ok([carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0])
        }
        Ok(carrick_hal::fork_stock::ExecCommit::Borrowed(commit)) => {
            record_borrowed(commit);
            request.accept();
            Ok([carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0])
        }
        Err(physical) => {
            release_refused_physical(*physical, asid);
            request.refuse();
            Ok(refused)
        }
    }
}

/// Settle one retained native-exec predecessor MM after the ring has removed
/// its reservation owner and every scheduler slot published its absence.
/// Shared between op 12 (`GRANT_OP_EXEC_SETTLE`) and op 5 teardown on both
/// HVF and soft A64.
///
/// Safe code cannot call this directly because it clears quarantined table
/// pages through `venue`'s raw host pointers:
///
/// ```compile_fail,E0133
/// use carrick_aarch64::fork_crossing::settle_arm_exec_predecessor;
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_core_abi::MetadataExtentResolver;
/// use carrick_el1_abi::ZoneTables;
/// use carrick_hal::PhysicalFrameInventory;
/// use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
/// use carrick_hal::fork_stock::{
///     ChildAddressTags, ExecPredecessorReceipt, ForkCustodySink, ForkStock, ForkTableLedger,
/// };
/// fn call<
///     Tag: ChildAddressTags,
///     C,
///     L: ForkTableLedger,
///     V: ForkFrameVenue + ?Sized,
///     S: ForkCustodySink<C>,
///     R: MetadataExtentResolver,
/// >(
///     stock: &mut ForkStock<Tag, C>,
///     ledger: &mut L,
///     venue: &V,
///     sink: &mut S,
///     resolver: &R,
///     inventory: &dyn PhysicalFrameInventory,
///     region: RetainedAbiRegion<'_>,
///     zone: &ZoneTables,
///     receipt: ExecPredecessorReceipt<Tag::Tag>,
/// ) {
///     let _ = settle_arm_exec_predecessor(
///         stock, ledger, venue, sink, resolver, inventory, region, zone, receipt,
///     );
/// }
/// ```
///
/// # Safety
/// Every table page in `stock` must belong to the carrier `venue` resolves.
#[allow(clippy::too_many_arguments)]
pub unsafe fn settle_arm_exec_predecessor<Tag, C, L, V, S, R>(
    stock: &mut carrick_hal::fork_stock::ForkStock<Tag, C>,
    ledger: &mut L,
    venue: &V,
    sink: &mut S,
    resolver: &R,
    inventory: &dyn carrick_hal::PhysicalFrameInventory,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    receipt: carrick_hal::fork_stock::ExecPredecessorReceipt<Tag::Tag>,
) -> Result<bool, carrick_hal::fork_stock::ForkStockServiceError>
where
    Tag: carrick_hal::fork_stock::ChildAddressTags,
    L: carrick_hal::fork_stock::ForkTableLedger,
    V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized,
    S: carrick_hal::fork_stock::ForkCustodySink<C>,
    R: carrick_core_abi::MetadataExtentResolver,
{
    use carrick_hal::fork_stock::SlotAbsence;
    let predecessor = receipt.predecessor();
    if zone.spaces.find(predecessor.raw()).is_some() {
        return Ok(false);
    }
    let Some(absence) = SlotAbsence::scan(
        predecessor,
        (0..carrick_sched_core::ZONE_SLOTS)
            .filter_map(carrick_guest_arch::SlotId::from_index)
            .map(|slot| zone.installed_space(slot)),
    ) else {
        return Ok(false);
    };
    let Some(resolved_residency) = resolve_custody_residency(region, resolver) else {
        return Ok(false);
    };
    let Some(residency) = resolved_residency.view() else {
        return Ok(false);
    };
    let Some(returns) = region.retired_reservations() else {
        return Ok(false);
    };
    stock
        .settle_exec_predecessor(
            ledger,
            receipt,
            absence,
            |pages| {
                // SAFETY: the stock owner issues only quarantined tables of a
                // retired MM after every slot published its absence.
                unsafe { carrick_hal::fork_stock::frame_venue::clear_tables(venue, pages) }
            },
            |_, absence| {
                carrick_hal::fork_stock::release_unpublished_child_mm(
                    &zone.spaces,
                    inventory,
                    &residency,
                    returns,
                    absence,
                )
            },
            sink,
        )
        .map(|()| true)
}

/// Serve op 12 (`GRANT_OP_EXEC_SETTLE`) on any AArch64 carrier (HVF, soft).
/// Validates the stopped successor execution and commit effects, routes
/// settlement through the exec owner, and dispatches either direct predecessor
/// retirement or borrowed-vfork settlement + quarantine drain.
#[allow(clippy::too_many_arguments)]
pub fn serve_exec_settle(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    predecessor_raw: u64,
    successor_raw: u64,
    claimed_cpu: u64,
    effects_raw: u64,
    ttbr0: u64,
    find_predecessor: impl FnOnce(
        carrick_el1_abi::ReservationMm,
        carrick_el1_abi::ReservationMm,
    ) -> Option<
        carrick_hal::fork_stock::ExecPredecessorReceipt<carrick_hal::asid::AsidGeneration>,
    >,
    route_settlement: impl FnOnce(
        carrick_el1_abi::ReservationMm,
        carrick_el1_abi::ReservationMm,
        carrick_el1_abi::ExecCommitEffects,
    ) -> Option<carrick_hal::exec_owner::SettledExec>,
    settle_predecessor: impl FnOnce(
        &carrick_el1_abi::ZoneTables,
        carrick_hal::fork_stock::ExecPredecessorReceipt<carrick_hal::asid::AsidGeneration>,
    ) -> bool,
    settle_borrowed: impl FnOnce(
        &carrick_el1_abi::ZoneTables,
        GrantExecution,
        carrick_el1_abi::ReservationMm,
        carrick_el1_abi::ReservationMm,
        carrick_el1_abi::ExecCommitEffects,
        &mut dyn FnMut(
            carrick_el1_abi::ReservationMm,
            carrick_el1_abi::ReservationMm,
            carrick_el1_abi::ExecCommitEffects,
        ) -> Option<carrick_hal::exec_owner::SettledExec>,
    ) -> Result<bool, carrick_hal::TrapError>,
) -> Result<[u64; 4], carrick_hal::TrapError> {
    let denied = [carrick_el1_abi::METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    if claimed_cpu != u64::from(cpu.raw()) {
        return Ok(denied);
    }
    let Some(predecessor) = carrick_el1_abi::ReservationMm::new(predecessor_raw) else {
        return Ok(denied);
    };
    let Some(successor) = carrick_el1_abi::ReservationMm::new(successor_raw) else {
        return Ok(denied);
    };
    let Some(effects) = carrick_el1_abi::ExecCommitEffects::from_bits(effects_raw) else {
        return Ok(denied);
    };
    let Some(execution) = crate::stopped_abi::stopped_execution(region, cpu, ttbr0) else {
        return Ok(denied);
    };
    if execution.binding.mm.raw() != successor.raw()
        || execution.context.mm.raw().get() != successor.raw()
    {
        return Ok(denied);
    }
    let Some((_, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        return Ok(denied);
    };
    let mut route_once = Some(route_settlement);
    let mut call_route = |p, s, e| route_once.take().and_then(|f| f(p, s, e));
    let Some(receipt) = find_predecessor(predecessor, successor) else {
        return Ok(
            if settle_borrowed(
                zone,
                execution,
                predecessor,
                successor,
                effects,
                &mut call_route,
            )? {
                [carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0]
            } else {
                denied
            },
        );
    };
    if call_route(predecessor, successor, effects).is_none() {
        return Ok(denied);
    }
    Ok(if settle_predecessor(zone, receipt) {
        [carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0]
    } else {
        denied
    })
}

#[cfg(test)]
#[path = "fork_crossing_tests.rs"]
mod tests;
