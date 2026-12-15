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
/// custody through [`ForkStock::settle_child_descriptor_reply`] under the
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
    let Some(binding) = crate::stopped_abi::terminal_child_binding(
        region,
        cpu,
        carrick_sched_core::TerminalPhase::Retired,
    ) else {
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
    if crate::stopped_abi::terminal_child_binding(
        region,
        cpu,
        carrick_sched_core::TerminalPhase::Retired,
    )
    .is_none()
    {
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
/// via [`ForkStock::retire_child`] (full `ChildIncarnation` authentication),
/// and accepts terminal state in `zone`.
#[allow(clippy::too_many_arguments)]
pub fn serve_child_retire(
    region: RetainedAbiRegion<'_>,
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
    let Some(binding) = crate::stopped_abi::terminal_child_binding(
        region,
        cpu,
        carrick_sched_core::TerminalPhase::PendingRetirement,
    ) else {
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
    on_excluded(exclusion.proof())?;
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

#[cfg(test)]
#[path = "fork_crossing_tests.rs"]
mod tests;
