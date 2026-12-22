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

use crate::stopped_abi::{RetainedAbiRegion, StoppedAbiCrossing, abi_stack_ptr, stopped_execution};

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

/// Lifetime-bound resolved EL1 frame-grant residency table whose bootstrap
/// pointers cannot outlive the [`RetainedAbiRegion<'a>`] that backs them
/// (#4170 P0-5).
///
/// An escaping `RetainedCustodyResidency` cannot outlive its `RetainedAbiRegion<'a>`:
/// ```compile_fail
/// use carrick_aarch64::fork_crossing::{RetainedCustodyResidency, resolve_custody_residency};
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_core_abi::MetadataExtentResolver;
///
/// fn escape<'a, R: MetadataExtentResolver>(
///     region: RetainedAbiRegion<'a>,
///     resolver: &R,
/// ) -> Option<RetainedCustodyResidency<'static, R::Pin>> {
///     resolve_custody_residency(region, resolver)
/// }
/// ```
pub struct RetainedCustodyResidency<'a, P: carrick_core_abi::PinnedMetadataExtent> {
    resolved: Box<carrick_el1_abi::ResolvedResidencyTable<P>>,
    _region: core::marker::PhantomData<RetainedAbiRegion<'a>>,
}

impl<P: carrick_core_abi::PinnedMetadataExtent> RetainedCustodyResidency<'_, P> {
    /// Borrow the resolved residency table bound to this retained region.
    pub fn view(
        &self,
    ) -> Option<carrick_el1_abi::FrameGrantResidencyTable<carrick_core_abi::ResidencyRows<'_>>>
    {
        self.resolved.view()
    }
}

/// Resolve the retained EL1 frame-grant residency table in `region`, pinning
/// any dynamic metadata extents through `resolver` and binding the returned
/// [`RetainedCustodyResidency<'a, _>`] to `region`'s lifetime `'a` (#4170 P0-5).
/// Every AArch64 carrier (HVF, soft) resolves its residency table here before
/// releasing a retired child MM or exec predecessor.
pub fn resolve_custody_residency<'a, R: carrick_core_abi::MetadataExtentResolver>(
    region: RetainedAbiRegion<'a>,
    resolver: &R,
) -> Option<RetainedCustodyResidency<'a, R::Pin>> {
    let pointer = region.record_ptr::<carrick_el1_abi::FrameGrantResidencyTable>(
        carrick_el1_abi::EL1_FRAME_GRANT_RESIDENCY_OFFSET as usize,
    )?;
    let bootstrap_host =
        region.record_ptr::<u8>(carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize)?;
    let bootstrap_host = core::ptr::NonNull::new(bootstrap_host)?;
    let mut resolved = Box::new(carrick_el1_abi::ResolvedResidencyTable::new());
    // SAFETY: `pointer` and `bootstrap_host` belong to the retained EL1
    // region for `'a`, `RetainedCustodyResidency<'a, R::Pin>` binds its
    // lifetime to `'a`, and `resolver` pins any dynamic extents for the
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
    Some(RetainedCustodyResidency {
        resolved,
        _region: core::marker::PhantomData,
    })
}

/// Release an unpublished ARM child MM's COW pool records, frame inventory,
/// residency rows, and owed returns once `spaces.unpublished(mm)` proves no
/// EL1 editor can exist (#4170 P0-1).
fn release_unpublished_arm_child_mm(
    region: RetainedAbiRegion<'_>,
    spaces: &carrick_sched_core::AddressSpaces,
    inventory: &dyn carrick_hal::PhysicalFrameInventory,
    residency: &carrick_el1_abi::FrameGrantResidencyTable<
        impl carrick_el1_abi::FrameGrantResidencyAccess,
    >,
    returns: &dyn carrick_core_abi::mm::RetiredReturns,
    absence: &carrick_hal::fork_stock::SlotAbsence,
) -> carrick_core_abi::mm::ReleaseOutcome {
    match spaces.unpublished(absence.mm().raw()) {
        Some(absent) => {
            if let Some(pool) = region.cow_grant_pool() {
                pool.release_mm(&absent);
            }
            carrick_hal::fork_stock::release_child_mm(inventory, residency, returns, &absent)
        }
        None => carrick_core_abi::mm::ReleaseOutcome::NotNow(
            carrick_core_abi::mm::ReleaseWait::Unpublish,
        ),
    }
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
                .is_some_and(|window| window.clear(life).is_cleared())
        },
        |absence| {
            release_unpublished_arm_child_mm(
                region,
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

mod sealed_ring_record {
    pub trait ReadSealed {}
    pub trait WriteSealed {}
    impl ReadSealed for carrick_el1_abi::PortalGrantSlot {}
    impl ReadSealed for carrick_core_abi::service::ExecSuccessorManifest {}
    impl WriteSealed for carrick_core_abi::service::RootForkSeed {}
    impl WriteSealed for carrick_el1_abi::NativeChildRetire {}
    impl WriteSealed for carrick_el1_abi::NativeExecCancellation {}
    impl WriteSealed for carrick_el1_abi::NativeExecAdoption {}
}

/// Sealed set of atomic/immutable ring-owned wire records that may be retained
/// read-only across a synchronous crossing.
pub trait RingReadRecord: sealed_ring_record::ReadSealed {}
impl RingReadRecord for carrick_el1_abi::PortalGrantSlot {}
impl RingReadRecord for carrick_core_abi::service::ExecSuccessorManifest {}

/// Sealed set of ring-owned wire records that may be retained exclusively
/// (`&mut`) across a synchronously stopped CPU's crossing.
pub trait RingWriteRecord: sealed_ring_record::WriteSealed {}
impl RingWriteRecord for carrick_core_abi::service::RootForkSeed {}
impl RingWriteRecord for carrick_el1_abi::NativeChildRetire {}
impl RingWriteRecord for carrick_el1_abi::NativeExecCancellation {}
impl RingWriteRecord for carrick_el1_abi::NativeExecAdoption {}

/// Lifetime-bound dynamic metadata extent pin proving immutable read access to
/// `len` bytes starting at `ptr` for `'a`. Safe code cannot forge one:
///
/// ```compile_fail,E0133
/// use core::ptr::NonNull;
/// use carrick_aarch64::fork_crossing::DynamicRingRead;
/// fn forge() -> DynamicRingRead<'static, ()> {
///     DynamicRingRead::new(NonNull::dangling(), 64, ())
/// }
/// ```
pub struct DynamicRingRead<'a, P> {
    ptr: core::ptr::NonNull<u8>,
    len: usize,
    pin: P,
    _borrow: core::marker::PhantomData<&'a [u8]>,
}

impl<'a, P> DynamicRingRead<'a, P> {
    /// # Safety
    /// `ptr` must point to a pinned, readable allocation of at least `len`
    /// initialized bytes that stays valid for the lifetime of `pin` and `'a`,
    /// with no conflicting mutable access while this read lease lives.
    pub unsafe fn new(ptr: core::ptr::NonNull<u8>, len: usize, pin: P) -> Self {
        Self {
            ptr,
            len,
            pin,
            _borrow: core::marker::PhantomData,
        }
    }
}

/// Lifetime-bound dynamic metadata extent pin proving exclusive read-write
/// access to `len` bytes starting at `ptr` for `'a`. Safe code cannot forge one:
///
/// ```compile_fail,E0133
/// use core::ptr::NonNull;
/// use carrick_aarch64::fork_crossing::DynamicRingWrite;
/// fn forge() -> DynamicRingWrite<'static, ()> {
///     DynamicRingWrite::new(NonNull::dangling(), 64, ())
/// }
/// ```
pub struct DynamicRingWrite<'a, P> {
    ptr: core::ptr::NonNull<u8>,
    len: usize,
    pin: P,
    _borrow: core::marker::PhantomData<&'a mut [u8]>,
}

impl<'a, P> DynamicRingWrite<'a, P> {
    /// # Safety
    /// `ptr` must point to a pinned, exclusively owned read-write allocation of
    /// at least `len` initialized bytes that stays valid and unaliased for the
    /// lifetime of `pin` and `'a`.
    pub unsafe fn new(ptr: core::ptr::NonNull<u8>, len: usize, pin: P) -> Self {
        Self {
            ptr,
            len,
            pin,
            _borrow: core::marker::PhantomData,
        }
    }
}

/// Sealed, non-`Copy`, lifetime-bound read lease over one aligned ring-owned
/// record `T`. Safe code cannot forge one from a raw pointer:
///
/// ```compile_fail,E0133
/// use core::ptr::NonNull;
/// use carrick_aarch64::fork_crossing::RetainedRingRead;
/// use carrick_el1_abi::PortalGrantSlot;
/// fn forge() -> Option<RetainedRingRead<'static, PortalGrantSlot, ()>> {
///     RetainedRingRead::new(NonNull::dangling(), None)
/// }
/// ```
pub struct RetainedRingRead<'a, T: RingReadRecord, P = ()> {
    ptr: core::ptr::NonNull<T>,
    _pin: Option<P>,
    _borrow: core::marker::PhantomData<&'a T>,
}

impl<'a, T: RingReadRecord, P> RetainedRingRead<'a, T, P> {
    /// # Safety
    /// `ptr` must point to an initialized, aligned `T` valid for shared atomic
    /// reads for `'a` and the lifetime of `pin`.
    pub unsafe fn new(ptr: core::ptr::NonNull<T>, pin: Option<P>) -> Option<Self> {
        if !ptr
            .as_ptr()
            .addr()
            .is_multiple_of(core::mem::align_of::<T>())
        {
            return None;
        }
        Some(Self {
            ptr,
            _pin: pin,
            _borrow: core::marker::PhantomData,
        })
    }
}

impl<T: RingReadRecord, P> AsRef<T> for RetainedRingRead<'_, T, P> {
    fn as_ref(&self) -> &T {
        // SAFETY: `RetainedRingRead::new` / `retain_ring_read` proved alignment,
        // initialization, lifetime, and pin retention.
        unsafe { self.ptr.as_ref() }
    }
}

/// Sealed, non-`Copy`, lifetime-bound exclusive lease over one aligned
/// ring-owned record `T`. Safe code cannot forge one from a raw pointer, and
/// cannot hold two overlapping mutable loans from it:
///
/// ```compile_fail,E0133
/// use core::ptr::NonNull;
/// use carrick_aarch64::fork_crossing::RetainedRingWrite;
/// use carrick_core_abi::service::RootForkSeed;
/// fn forge() -> Option<RetainedRingWrite<'static, RootForkSeed, ()>> {
///     RetainedRingWrite::new(NonNull::dangling(), None)
/// }
/// ```
///
/// ```compile_fail,E0499
/// use carrick_aarch64::fork_crossing::RetainedRingWrite;
/// use carrick_core_abi::service::RootForkSeed;
/// fn alias(record: &mut RetainedRingWrite<'_, RootForkSeed, ()>) {
///     let a = record.as_mut();
///     let b = record.as_mut();
///     let _ = (a, b);
/// }
/// ```
pub struct RetainedRingWrite<'a, T: RingWriteRecord, P = ()> {
    ptr: core::ptr::NonNull<T>,
    _pin: Option<P>,
    _borrow: core::marker::PhantomData<&'a mut T>,
}

impl<'a, T: RingWriteRecord, P> RetainedRingWrite<'a, T, P> {
    /// # Safety
    /// `ptr` must point to an initialized, aligned, exclusively owned `T` valid
    /// for mutable access for `'a` and the lifetime of `pin`, with no other
    /// live reference aliasing it.
    pub unsafe fn new(ptr: core::ptr::NonNull<T>, pin: Option<P>) -> Option<Self> {
        if !ptr
            .as_ptr()
            .addr()
            .is_multiple_of(core::mem::align_of::<T>())
        {
            return None;
        }
        Some(Self {
            ptr,
            _pin: pin,
            _borrow: core::marker::PhantomData,
        })
    }
}

impl<T: RingWriteRecord, P> AsRef<T> for RetainedRingWrite<'_, T, P> {
    fn as_ref(&self) -> &T {
        // SAFETY: constructed exclusively for `'a` with pin retained.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T: RingWriteRecord, P> AsMut<T> for RetainedRingWrite<'_, T, P> {
    fn as_mut(&mut self) -> &mut T {
        // SAFETY: exclusive `&mut self` prevents overlapping mutable loans.
        unsafe { self.ptr.as_mut() }
    }
}

/// Retain one aligned ring-owned record of sealed type `T` read-only at kernel
/// virtual `address`: either in the retained bootstrap/heap slice of `region`
/// or via an `unsafe`-constructed [`DynamicRingRead`] pin. Unsealed types
/// cannot be retained:
///
/// ```compile_fail,E0277
/// use carrick_aarch64::fork_crossing::retain_ring_read;
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_guest_arch::KernelVa;
/// fn bad(region: RetainedAbiRegion<'_>) {
///     let _ = retain_ring_read::<u64, ()>(region, KernelVa::new(0), |_, _, _| None);
/// }
/// ```
pub fn retain_ring_read<'a, T: RingReadRecord, P>(
    region: RetainedAbiRegion<'a>,
    address: carrick_guest_arch::KernelVa,
    pin_dynamic: impl FnOnce(u64, usize, usize) -> Option<DynamicRingRead<'a, P>>,
) -> Option<RetainedRingRead<'a, T, P>> {
    let size = core::mem::size_of::<T>();
    let align = core::mem::align_of::<T>();
    if address.raw() < carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE {
        let offset = address
            .raw()
            .checked_sub(carrick_el1_abi::EL1_REGION_BASE)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| fork_custody_in_retained_region(*offset, size))?;
        let pointer = region.record_ptr::<T>(offset)?;
        // SAFETY: `region` retains the initialized ABI mapping for `'a` and `T`
        // is sealed to atomic ring-owned records safe for shared read access.
        return unsafe { RetainedRingRead::new(core::ptr::NonNull::new(pointer)?, None) };
    }
    let pinned = pin_dynamic(address.raw(), size, align)?;
    if pinned.len < size {
        return None;
    }
    // SAFETY: `DynamicRingRead::new` upheld pin validity, size, and lifetime `'a`.
    unsafe { RetainedRingRead::new(pinned.ptr.cast::<T>(), Some(pinned.pin)) }
}

/// Retain one aligned ring-owned record of sealed type `T` for exclusive write
/// access across a synchronously stopped CPU's crossing. Safe code cannot call
/// this directly (preventing aliased `&mut T` loans on the same region):
///
/// ```compile_fail,E0133
/// use carrick_aarch64::fork_crossing::retain_ring_write;
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_core_abi::service::RootForkSeed;
/// use carrick_guest_arch::KernelVa;
/// fn bad(region: RetainedAbiRegion<'_>) {
///     let _ = retain_ring_write::<RootForkSeed, ()>(region, KernelVa::new(0), |_, _, _| None);
/// }
/// ```
///
/// # Safety
/// The caller must guarantee exclusive mutable access to the target record at
/// `address` for `'a` (no other host or guest lane accesses it concurrently).
pub unsafe fn retain_ring_write<'a, T: RingWriteRecord, P>(
    region: RetainedAbiRegion<'a>,
    address: carrick_guest_arch::KernelVa,
    pin_dynamic: impl FnOnce(u64, usize, usize) -> Option<DynamicRingWrite<'a, P>>,
) -> Option<RetainedRingWrite<'a, T, P>> {
    let size = core::mem::size_of::<T>();
    let align = core::mem::align_of::<T>();
    if address.raw() < carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE {
        let offset = address
            .raw()
            .checked_sub(carrick_el1_abi::EL1_REGION_BASE)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| fork_custody_in_retained_region(*offset, size))?;
        let pointer = region.record_ptr::<T>(offset)?;
        // SAFETY: caller upheld exclusive access to this stopped crossing's record.
        return unsafe { RetainedRingWrite::new(core::ptr::NonNull::new(pointer)?, None) };
    }
    let pinned = pin_dynamic(address.raw(), size, align)?;
    if pinned.len < size {
        return None;
    }
    // SAFETY: `DynamicRingWrite::new` and caller upheld exclusive access for `'a`.
    unsafe { RetainedRingWrite::new(pinned.ptr.cast::<T>(), Some(pinned.pin)) }
}

/// Settle one AArch64 op-3 descriptor settlement record (shared by HVF and soft
/// A64): validates the request's MM against `execution`, retains the
/// `PortalGrantSlot` via a sealed [`RetainedRingRead`] lease, authenticates the
/// slot window's exact `(carrier, mm, incarnation, generation)`, lets
/// `try_root_reply` settle a carrier-retained root publication if present, and
/// otherwise settles native child physical + table custody through
/// [`carrick_hal::fork_stock::ForkStock::settle_child_descriptor_reply`] under
/// the sealed `ChildIncarnation`.
///
/// Updates `settlement` in place (`accept` on `Ok(true)`, `refuse` on
/// `Ok(false)` or `Err`).
#[allow(clippy::too_many_arguments)]
pub fn serve_descriptor_settlement<
    'a,
    T: carrick_hal::fork_stock::ChildAddressTags,
    C: carrick_hal::physical_grants::NativeSupplyCustody,
    P,
>(
    execution: GrantExecution,
    settlement: &mut NativeDescriptorSettlement,
    retain_reply: impl FnOnce(
        carrick_guest_arch::KernelVa,
    ) -> Option<RetainedRingRead<'a, carrick_el1_abi::PortalGrantSlot, P>>,
    try_root_reply: impl FnOnce(
        carrick_el1_abi::El1MmHandle,
        carrick_guest_arch::KernelVa,
        carrick_el1_abi::PortalGrantWindow,
        &carrick_el1_abi::PortalGrantSlot,
    ) -> Result<Option<bool>, carrick_hal::TrapError>,
    settle_child: impl FnOnce(
        carrick_el1_abi::El1MmHandle,
        core::num::NonZeroU64,
        &carrick_el1_abi::PortalGrantSlot,
    ) -> Result<bool, carrick_hal::TrapError>,
) -> Result<bool, carrick_hal::TrapError> {
    let _ = core::marker::PhantomData::<(T, C)>;
    let accepted = (|| -> Result<bool, carrick_hal::TrapError> {
        let Some((owner, generation, reply_address)) = settlement.request() else {
            return Ok(false);
        };
        if execution.binding.mm.raw() != owner.mm().raw() {
            return Ok(false);
        }
        let Some(reply_lease) = retain_reply(reply_address) else {
            return Ok(false);
        };
        let reply = reply_lease.as_ref();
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
        if let Some(root_result) = try_root_reply(owner, reply_address, window, reply)? {
            return Ok(root_result);
        }
        settle_child(owner, generation, reply)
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

/// Convenience wrapper over [`serve_descriptor_settlement`] for carriers that
/// hold a direct `&mut ForkStock` and have no separate root reply ledger.
#[allow(clippy::too_many_arguments)]
pub fn serve_child_descriptor_settlement<
    'a,
    T: carrick_hal::fork_stock::ChildAddressTags,
    C: carrick_hal::physical_grants::NativeSupplyCustody,
    P,
>(
    stock: &mut carrick_hal::fork_stock::ForkStock<T, C>,
    ledger: &mut impl carrick_hal::fork_stock::ForkTableLedger,
    execution: GrantExecution,
    settlement: &mut NativeDescriptorSettlement,
    retain_reply: impl FnOnce(
        carrick_guest_arch::KernelVa,
    ) -> Option<RetainedRingRead<'a, carrick_el1_abi::PortalGrantSlot, P>>,
    release: impl FnOnce(
        &C::Backing,
    ) -> Result<
        carrick_hal::physical_grants::PhysicalGrantRelease,
        carrick_hal::TrapError,
    >,
) -> Result<bool, carrick_hal::TrapError> {
    serve_descriptor_settlement::<T, C, P>(
        execution,
        settlement,
        retain_reply,
        |_, _, _, _| Ok(None),
        |owner, generation, reply| {
            stock
                .settle_child_descriptor_reply(ledger, execution, owner, generation, reply, release)
        },
    )
}

/// Serve op 14 (`GRANT_OP_ROOT_FORK_SEED`) on AArch64: authenticates `cpu`
/// and `ttbr0`, retains the `RootForkSeed` record through a sealed
/// [`RetainedRingWrite`] lease (safe code cannot supply an unverified pointer),
/// invokes `serve(capability, record)`, re-authenticates the stopped execution,
/// and hands the returned root executable seed to `bind_executable`.
#[allow(clippy::too_many_arguments)]
pub fn serve_root_fork_seed<'a, P>(
    region: RetainedAbiRegion<'a>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    claimed_cpu: u64,
    ttbr0: u64,
    retain_record: impl FnOnce(
        carrick_guest_arch::KernelVa,
    ) -> Option<
        RetainedRingWrite<'a, carrick_core_abi::service::RootForkSeed, P>,
    >,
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
    let Some(mut record_lease) = retain_record(address) else {
        return [METADATA_GRANT_ERR_INVALID, 0, 0, 0];
    };
    let record = record_lease.as_mut();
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

/// Positively authenticated root COW supply request minted ONLY by
/// [`classify_native_cow_supply`] after verifying carrier, MM, live zone
/// notification incarnation == `window.operation.incarnation`, non-child /
/// non-quarantine status in `ForkStock`, and carrier-positive root ownership.
///
/// Safe code cannot forge one without passing through classification:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::fork_crossing::AuthenticatedRootCow;
/// fn forge() -> AuthenticatedRootCow<()> {
///     AuthenticatedRootCow {
///         execution: todo!(),
///         handle: todo!(),
///         window: todo!(),
///         auth: (),
///     }
/// }
/// ```
/// Linear (non-`Copy`, non-`Clone`):
/// ```compile_fail,E0382
/// use carrick_aarch64::fork_crossing::AuthenticatedRootCow;
/// fn clone_root(token: AuthenticatedRootCow<()>) {
///     let _a = token.into_parts();
///     let _b = token.into_parts();
/// }
/// ```
#[must_use]
#[derive(Debug)]
pub struct AuthenticatedRootCow<R = ()> {
    execution: GrantExecution,
    handle: carrick_el1_abi::El1MmHandle,
    window: carrick_el1_abi::PortalGrantWindow,
    auth: R,
}

impl<R> AuthenticatedRootCow<R> {
    pub const fn execution(&self) -> GrantExecution {
        self.execution
    }
    pub const fn handle(&self) -> carrick_el1_abi::El1MmHandle {
        self.handle
    }
    pub const fn root(&self) -> carrick_guest_arch::RootGpa {
        self.execution.context.root
    }
    pub const fn window(&self) -> carrick_el1_abi::PortalGrantWindow {
        self.window
    }
    pub fn auth(&self) -> &R {
        &self.auth
    }
    pub fn into_parts(
        self,
    ) -> (
        GrantExecution,
        carrick_el1_abi::El1MmHandle,
        carrick_el1_abi::PortalGrantWindow,
        R,
    ) {
        (self.execution, self.handle, self.window, self.auth)
    }
}

/// Classification of an op-6 (`GRANT_OP_COW_SUPPLY`) crossing on AArch64.
#[derive(Debug)]
pub enum CowSupplyDecision<R = ()> {
    /// Authenticated live native child: caller answers
    /// `METADATA_GRANT_ERR_NATIVE_SERVICE` so EL1 routes the fault to native
    /// service.
    NativeChild,
    /// Positively authenticated root selection on this carrier.
    Root(AuthenticatedRootCow<R>),
    /// Unauthenticated, stale, quarantined, mismatched, or missing COW selection.
    Denied,
}

/// Sealed carrier authenticator for root guest COW supply in
/// [`classify_native_cow_supply`].
///
/// External safe code cannot implement this trait as a no-op (`E0200`) or
/// supply an arbitrary closure (`E0277`) to mint [`AuthenticatedRootCow`].
/// Carriers that register root MMs in `ForkStock::register_root` use the
/// built-in [`RegisteredStockRootAuthenticator`]; carriers with a separate
/// root COW state table (HVF `guest_cow_state`) provide an `unsafe impl`
/// attesting positive root authentication.
///
/// ```compile_fail,E0200
/// use carrick_aarch64::fork_crossing::NativeRootCowAuthenticator;
/// use carrick_el1_abi::El1MmHandle;
/// use carrick_hal::fork_stock::{ChildAddressTags, ForkStock, GrantExecution};
/// struct Forged;
/// impl NativeRootCowAuthenticator for Forged {
///     type Proof = ();
///     fn authenticate_root<T: ChildAddressTags, C>(
///         &mut self,
///         _: &ForkStock<T, C>,
///         _: GrantExecution,
///         _: El1MmHandle,
///     ) -> Option<()> {
///         Some(())
///     }
/// }
/// ```
///
/// # Safety
/// `authenticate_root` must return `Some(_)` ONLY when `(execution, handle)`
/// names a live, non-quarantined root address space owned by this carrier that
/// is authorized for native guest COW supply (never an unregistered, stale,
/// child, or quarantined MM).
pub unsafe trait NativeRootCowAuthenticator {
    type Proof;

    fn authenticate_root<T: carrick_hal::fork_stock::ChildAddressTags, C>(
        &mut self,
        stock: &carrick_hal::fork_stock::ForkStock<T, C>,
        execution: GrantExecution,
        handle: carrick_el1_abi::El1MmHandle,
    ) -> Option<Self::Proof>;
}

/// Concrete [`NativeRootCowAuthenticator`] that positively authenticates root
/// COW requests against [`carrick_hal::fork_stock::ForkStock::is_live_registered_root`].
#[derive(Debug, Default)]
pub struct RegisteredStockRootAuthenticator;

// SAFETY: positively authenticates exact carrier, MM, root GPA, and
// generation against `ForkStock::is_live_registered_root` (which rejects
// unregistered, stale, child, and quarantined MMs).
unsafe impl NativeRootCowAuthenticator for RegisteredStockRootAuthenticator {
    type Proof = ();

    fn authenticate_root<T: carrick_hal::fork_stock::ChildAddressTags, C>(
        &mut self,
        stock: &carrick_hal::fork_stock::ForkStock<T, C>,
        execution: GrantExecution,
        handle: carrick_el1_abi::El1MmHandle,
    ) -> Option<()> {
        stock
            .is_live_registered_root_execution(handle, execution)
            .then_some(())
    }
}

/// Authenticate and classify one op-6 (`GRANT_OP_COW_SUPPLY`) crossing on
/// AArch64 (shared by HVF and soft A64).
///
/// Enforces:
/// 1. Exact carrier, CPU, stopped execution, fault page, MM, and
///    `window.operation.incarnation == execution.context.generation.raw()`.
/// 2. Live child requests route to [`CowSupplyDecision::NativeChild`].
/// 3. Stale child incarnations, mismatched child roots, or quarantined children
///    (`stock.has_child_or_quarantine`) are strictly [`CowSupplyDecision::Denied`]
///    and never fall through to root authority (#4145 P0-2).
/// 4. Root requests require positive authentication from a sealed
///    [`NativeRootCowAuthenticator`] (never an arbitrary safe closure).
///
/// External safe code cannot forge [`AuthenticatedRootCow`] by passing a
/// closure (`E0277`):
///
/// ```compile_fail,E0277
/// use carrick_aarch64::fork_crossing::{classify_native_cow_supply, CowSupplyDecision};
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_guest_arch::CpuId;
/// use carrick_hal::fork_stock::{ChildAddressTags, ForkStock};
/// fn forge<T: ChildAddressTags, C>(
///     stock: &ForkStock<T, C>,
///     region: RetainedAbiRegion<'_>,
/// ) {
///     let mut cb = |_, _| Some(());
///     if let CowSupplyDecision::Root(token) = classify_native_cow_supply(
///         stock,
///         region,
///         CpuId::new(0),
///         0,
///         0,
///         0,
///         &mut cb,
///     ) {
///         let _ = token.into_parts();
///     }
/// }
/// ```
#[allow(clippy::too_many_arguments)]
pub fn classify_native_cow_supply<
    T: carrick_hal::fork_stock::ChildAddressTags,
    C,
    A: NativeRootCowAuthenticator + ?Sized,
>(
    stock: &carrick_hal::fork_stock::ForkStock<T, C>,
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    ttbr0: u64,
    address: u64,
    claimed_cpu: u64,
    authenticator: &mut A,
) -> CowSupplyDecision<A::Proof> {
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
        || window.operation.mm.raw() != mm
    {
        return CowSupplyDecision::Denied;
    }
    if window.operation.incarnation == execution.context.generation.raw()
        && stock.is_live_child_operation(execution, window.operation)
    {
        return CowSupplyDecision::NativeChild;
    }
    if stock.has_child_or_quarantine(window.operation.mm) {
        return CowSupplyDecision::Denied;
    }
    // Root MMs carry their live `ReservationRoot` (`epoch + 1`) incarnation in
    // `window.operation.incarnation` (distinct from `asid_generation` after
    // root exec or across runs). Authenticate it positively against the live
    // zone space notification source BEFORE calling `authenticator`.
    let Some((_, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        return CowSupplyDecision::Denied;
    };
    let Some(mm_nz) = core::num::NonZeroU64::new(window.operation.mm.raw()) else {
        return CowSupplyDecision::Denied;
    };
    let Some(entry) = zone.space_entry(mm_nz) else {
        return CowSupplyDecision::Denied;
    };
    if entry.notifications(window.operation.incarnation).is_err() {
        return CowSupplyDecision::Denied;
    }
    // SAFETY: `window.operation` matched `slots.carrier()`, `stock.carrier()`,
    // `execution.binding.mm`, and the live admitted `SpaceEntry` notification
    // incarnation on this stopped carrier lane.
    let handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            window.operation.carrier,
            window.operation.mm,
            window.operation.incarnation,
        )
    };
    match authenticator.authenticate_root(stock, execution, handle) {
        Some(auth) => CowSupplyDecision::Root(AuthenticatedRootCow {
            execution,
            handle,
            window,
            auth,
        }),
        None => CowSupplyDecision::Denied,
    }
}

pub use carrick_sched_core::{AARCH64_ROOT_ADDRESS_MASK, ExcludedEditor, WakeEffects};

/// Result of running a step under exclusive editor access on an AArch64 MM.
#[derive(Debug, PartialEq, Eq)]
pub enum ArmExcludedOutcome<R> {
    /// Editor exclusion was acquired, `f` ran, and the exclusion was released.
    Served(R),
    /// Another holder held the editor across the observed revision ("not now").
    Wait(carrick_core_abi::PortalOwnerWait),
}

struct ArmRootJournal<'a> {
    table: &'a ArmAbsentSourceTable,
    release: carrick_sched_core::spaces::notification::SpaceReleaseVenue<
        'a,
        carrick_el1_abi::Aarch64ParkedContext,
    >,
    index: usize,
    mm: carrick_el1_abi::ReservationMm,
}
impl carrick_hal::return_settlement::ReturnJournalAccess for ArmRootJournal<'_> {
    type Error = carrick_core::mm::reservation::Refusal;
    fn with_journal<Out>(
        &self,
        step: impl FnOnce(&mut dyn carrick_el1_abi::ReturnJournal) -> Result<Out, Self::Error>,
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
    fn word(&self, pa: u64) -> Option<&core::sync::atomic::AtomicU64> {
        let pointer = carrick_hal::fork_stock::frame_venue::physical_ptr::<
            core::sync::atomic::AtomicU64,
        >(self.venue, carrick_guest_arch::FrameGpa::new(pa))
        .ok()?;
        // SAFETY: physical custody resolved an aligned word of a retained
        // table page; descriptor words are accessed atomically.
        Some(unsafe { &*pointer })
    }
}
impl<V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized>
    carrick_el1_abi::OwedReturnRetirement for ArmOwedReturns<'_, V>
{
    type Prepared = Vec<carrick_core::mm::owed_returns::RetiredTerminal>;
    type Error = carrick_core::mm::owed_returns::OwedTerminalRefusal;
    fn prepare(
        &mut self,
        request: &carrick_el1_abi::ReturnSettlementRequest,
    ) -> Result<Self::Prepared, Self::Error> {
        use carrick_core::mm::owed_returns::owed_retired_terminals;
        use carrick_mmu_core::owner_mmu::Aarch64Mmu;
        use core::sync::atomic::Ordering;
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
        use carrick_core::mm::owed_returns::clear_retired_terminals;
        use core::sync::atomic::Ordering;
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

/// Sealed carrier settlement venue required by
/// [`with_arm_mm_excluded_contending`], [`settle_arm_exclusion`],
/// [`serve_return_settlement`], and [`serve_child_retire`].
///
/// External safe code cannot supply no-op settlement callbacks to obtain an
/// `&ExcludedEditor`: implementing this trait requires an `unsafe impl`
/// (`E0200`) attesting that all three settlement steps delegate to the
/// carrier's real COW grant pool, quarantine reclaim, and `ForkStock` loan
/// table (#4170 Round 6 P0-1).
///
/// ```compile_fail,E0200
/// use carrick_aarch64::fork_crossing::ArmExclusionSettlementVenue;
/// use carrick_el1_abi::ReservationMm;
/// use carrick_guest_arch::RootGpa;
/// use carrick_hal::TrapError;
/// use carrick_sched_core::ExcludedEditor;
/// struct Noop;
/// impl ArmExclusionSettlementVenue for Noop {
///     fn settle_cow_completions(&mut self, _: &ExcludedEditor<'_>) -> Result<(), TrapError> { Ok(()) }
///     fn reclaim_retired_holders(&mut self, _: &ExcludedEditor<'_>) -> Result<(), TrapError> { Ok(()) }
///     fn child_root_and_loan(&mut self, _: ReservationMm) -> Option<(RootGpa, bool)> { None }
/// }
/// ```
///
/// # Safety
/// Implementations must uphold the settled-exclusion invariant before
/// [`with_arm_mm_excluded_contending`] exposes `&ExcludedEditor`:
/// 1. `settle_cow_completions` settles every completed COW grant of the
///    excluded MM in the carrier's real `CowGrantPool` / `ForkStock`.
/// 2. `reclaim_retired_holders` drains every reclaimable quarantined holder
///    and permitted exec predecessor under the active excluded MM.
/// 3. `child_root_and_loan` returns the exact live (non-quarantined) child
///    root GPA and real `ForkStock::loan_names(mm)` pending-loan flag (`None`
///    only when `mm` is not a live child).
pub unsafe trait ArmExclusionSettlementVenue {
    fn settle_cow_completions(
        &mut self,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<(), carrick_hal::TrapError>;

    fn reclaim_retired_holders(
        &mut self,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<(), carrick_hal::TrapError>;

    fn child_root_and_loan(
        &mut self,
        mm: carrick_el1_abi::ReservationMm,
    ) -> Option<(carrick_guest_arch::RootGpa, bool)>;
}

struct ArmExclusion<'a, V: ?Sized, S: ?Sized> {
    zone_state: Option<(RetainedAbiRegion<'a>, &'a carrick_el1_abi::ZoneTables)>,
    venue: &'a V,
    lock: &'a carrick_hal::return_settlement::SettlementLock,
    deliver: &'a dyn for<'z> Fn(
        &'z carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'z,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
    settlement: &'a mut S,
}
impl<V, S> carrick_hal::return_settlement::ExclusionSettlement for ArmExclusion<'_, V, S>
where
    V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized,
    S: ArmExclusionSettlementVenue + ?Sized,
{
    type Error = carrick_hal::TrapError;
    type Returns = Option<carrick_hal::return_settlement::PauseSettlement>;

    fn settle_cow_completions(
        &mut self,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<(), carrick_hal::TrapError> {
        self.settlement.settle_cow_completions(excluded)
    }

    fn reclaim_retired_holders(
        &mut self,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<(), carrick_hal::TrapError> {
        self.settlement.reclaim_retired_holders(excluded)
    }

    fn settle_owed_returns(
        &mut self,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
        cow: &carrick_hal::return_settlement::CowSettled<'_>,
    ) -> Result<Option<carrick_hal::return_settlement::PauseSettlement>, carrick_hal::TrapError>
    {
        use carrick_core_abi::service::refusal::BrokenReason;
        use carrick_hal::return_settlement::{
            ReturnSettlementError, pause_settlement, settle_ring_owned_returns,
        };
        let Some((region, zone)) = self.zone_state else {
            return Ok(None);
        };
        let Some(mm) = carrick_el1_abi::ReservationMm::new(excluded.key()) else {
            return Ok(None);
        };
        let Some(table_ptr) = region
            .record_ptr::<ArmAbsentSourceTable>(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
        else {
            return Ok(None);
        };
        let Some(index) = zone.spaces.find(mm.raw()) else {
            return Ok(None);
        };
        let Some((root, loan_pending)) = self.settlement.child_root_and_loan(mm) else {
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
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
                &forward,
            ),
        };
        // SAFETY: `table_ptr` belongs to `region` and matches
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
        let outcome =
            settle_ring_owned_returns(excluded, cow, &guard, loan_pending, &journal, &mut backend);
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

/// Private proof that an AArch64 MM's EL1 editor is excluded AND its COW
/// completions, retired fork holders, and owed returns have already been
/// settled through the module-private concrete [`ArmExclusion`] venue (#4170).
///
/// Module-private and non-`Copy`/non-`Clone`: external crates cannot name it,
/// clone it, or forge one with a no-op `ExclusionSettlement` venue.
#[must_use]
struct SettledArmExclusion<'a> {
    exclusion: carrick_sched_core::spaces::notification::SpaceExclusion<
        'a,
        carrick_el1_abi::Aarch64ParkedContext,
    >,
}

impl SettledArmExclusion<'_> {
    fn proof(&self) -> &carrick_sched_core::ExcludedEditor<'_> {
        self.exclusion.proof()
    }
}

#[derive(Debug)]
enum ArmExclusionError<E> {
    Refused(carrick_sched_core::spaces::notification::ExclusionRefusal),
    Settlement(E),
}

/// The one AArch64 editor-exclusion site in this crate: excludes `key` on
/// `index` and runs [`carrick_hal::return_settlement::settle_cow_then_returns`]
/// over the module-private concrete [`ArmExclusion`] venue before returning
/// [`SettledArmExclusion`]. Any settlement error drops `exclusion`, lowering
/// the gate before returning.
fn try_settled_arm_exclusion<'a, V, S>(
    access: carrick_sched_core::spaces::notification::SpaceAccess<
        'a,
        carrick_el1_abi::Aarch64ParkedContext,
    >,
    index: carrick_sched_core::spaces::SpaceIndex,
    key: u64,
    venue: &mut ArmExclusion<'_, V, S>,
) -> Result<
    (
        SettledArmExclusion<'a>,
        Option<carrick_hal::return_settlement::PauseSettlement>,
    ),
    ArmExclusionError<carrick_hal::TrapError>,
>
where
    V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized,
    S: ArmExclusionSettlementVenue + ?Sized,
{
    let exclusion = access
        .try_exclude_editor(index, key)
        .map_err(ArmExclusionError::Refused)?;
    let settled = carrick_hal::return_settlement::settle_cow_then_returns(venue, exclusion.proof())
        .map_err(ArmExclusionError::Settlement)?;
    Ok((SettledArmExclusion { exclusion }, settled))
}

/// Settle one excluded AArch64 MM's COW completions, retired holders, and —
/// when `zone_state` provides a live retained ABI region + zone and
/// `settlement` identifies a live native child — its ring-owned owed returns
/// through [`carrick_hal::return_settlement::settle_cow_then_returns`]
/// (#1482 P0-3). Passing `zone_state = None` still settles COW completions and
/// retired holders (for VM-free root settlement).
///
/// Requires a sealed [`ArmExclusionSettlementVenue`] (external safe no-op
/// closures are rejected with `E0061`):
/// ```compile_fail,E0061
/// use carrick_aarch64::fork_crossing::settle_arm_exclusion;
/// use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
/// use carrick_hal::return_settlement::SettlementLock;
/// use carrick_sched_core::ExcludedEditor;
/// fn forge(excluded: &ExcludedEditor<'_>, venue: &impl ForkFrameVenue, lock: &SettlementLock) {
///     let _ = settle_arm_exclusion(excluded, None, venue, lock, &|_, _| {}, |_| Ok(()), |_| Ok(()), |_| None);
/// }
/// ```
#[allow(clippy::too_many_arguments)]
pub fn settle_arm_exclusion<V, S>(
    excluded: &carrick_sched_core::ExcludedEditor<'_>,
    zone_state: Option<(RetainedAbiRegion<'_>, &carrick_el1_abi::ZoneTables)>,
    venue: &V,
    lock: &carrick_hal::return_settlement::SettlementLock,
    deliver: &dyn for<'a> Fn(
        &'a carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'a,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
    settlement: &mut S,
) -> Result<Option<carrick_hal::return_settlement::PauseSettlement>, carrick_hal::TrapError>
where
    V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized,
    S: ArmExclusionSettlementVenue + ?Sized,
{
    carrick_hal::return_settlement::settle_cow_then_returns(
        &mut ArmExclusion {
            zone_state,
            venue,
            lock,
            deliver,
            settlement,
        },
        excluded,
    )
}

/// Contend for exclusive editor access on `handle`'s MM space in `zone` using
/// the shared `ContentionSource` ("not now" returns `ArmExcludedOutcome::Wait`,
/// never an errno or fatal), settle COW completions, retired holders, and owed
/// returns atomically via the module-private `try_settled_arm_exclusion` over
/// a sealed [`ArmExclusionSettlementVenue`], run `f` under `&ExcludedEditor`,
/// and release the exclusion (delivering any woken space waiters).
///
/// The single ARM editor-exclusion owner shared by HVF and soft A64 (#4145 P0-3, P0-8).
///
/// External crates cannot mint a settled exclusion with no-op closures
/// (`E0061`) or a safe unsealed struct (`E0277`), and cannot name the
/// module-private `SettledArmExclusion` / `try_settled_arm_exclusion` (`E0603`)
/// or removed HAL constructor (`E0432`):
///
/// ```compile_fail,E0061
/// use carrick_aarch64::fork_crossing::with_arm_mm_excluded_contending;
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_el1_abi::{El1MmHandle, ZoneTables};
/// use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
/// use carrick_hal::return_settlement::SettlementLock;
/// fn forge_closures(
///     region: RetainedAbiRegion<'_>,
///     zone: &ZoneTables,
///     venue: &impl ForkFrameVenue,
///     lock: &SettlementLock,
///     handle: El1MmHandle,
/// ) {
///     let _ = with_arm_mm_excluded_contending(
///         region,
///         zone,
///         venue,
///         lock,
///         handle,
///         &|_, _| {},
///         |_| Ok(()),
///         |_| Ok(()),
///         |_| None,
///         |excluded| Ok(excluded.key()),
///     );
/// }
/// ```
///
/// ```compile_fail,E0277
/// use carrick_aarch64::fork_crossing::with_arm_mm_excluded_contending;
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_el1_abi::{El1MmHandle, ZoneTables};
/// use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
/// use carrick_hal::return_settlement::SettlementLock;
/// struct Noop;
/// fn forge_unsealed(
///     region: RetainedAbiRegion<'_>,
///     zone: &ZoneTables,
///     venue: &impl ForkFrameVenue,
///     lock: &SettlementLock,
///     handle: El1MmHandle,
/// ) {
///     let mut noop = Noop;
///     let _ = with_arm_mm_excluded_contending(
///         region,
///         zone,
///         venue,
///         lock,
///         handle,
///         &|_, _| {},
///         &mut noop,
///         |excluded| Ok(excluded.key()),
///     );
/// }
/// ```
///
/// ```compile_fail,E0603
/// use carrick_aarch64::fork_crossing::{SettledArmExclusion, try_settled_arm_exclusion};
/// use carrick_hal::return_settlement::{CowSettled, ExclusionSettlement};
/// use carrick_sched_core::spaces::SpaceIndex;
/// use carrick_sched_core::spaces::notification::SpaceAccess;
/// struct Noop;
/// impl ExclusionSettlement for Noop {
///     type Error = ();
///     type Returns = ();
///     fn settle_cow_completions(&mut self, _: &carrick_sched_core::ExcludedEditor<'_>) -> Result<(), ()> { Ok(()) }
///     fn reclaim_retired_holders(&mut self, _: &carrick_sched_core::ExcludedEditor<'_>) -> Result<(), ()> { Ok(()) }
///     fn settle_owed_returns(&mut self, _: &carrick_sched_core::ExcludedEditor<'_>, _: &CowSettled<'_>) -> Result<(), ()> { Ok(()) }
/// }
/// fn forge<'a>(
///     access: SpaceAccess<'a, carrick_el1_abi::Aarch64ParkedContext>,
///     index: SpaceIndex,
///     key: u64,
/// ) -> Option<SettledArmExclusion<'a>> {
///     let _ = try_settled_arm_exclusion(access, index, key, &mut Noop);
///     None
/// }
/// ```
///
/// ```compile_fail,E0432
/// use carrick_hal::return_settlement::{
///     CowSettled, ExclusionSettlement, SettledSpaceExclusion, try_settled_exclusion,
/// };
/// use carrick_sched_core::spaces::SpaceIndex;
/// use carrick_sched_core::spaces::notification::SpaceAccess;
/// struct Noop;
/// impl ExclusionSettlement for Noop {
///     type Error = ();
///     type Returns = ();
///     fn settle_cow_completions(&mut self, _: &carrick_sched_core::ExcludedEditor<'_>) -> Result<(), ()> { Ok(()) }
///     fn reclaim_retired_holders(&mut self, _: &carrick_sched_core::ExcludedEditor<'_>) -> Result<(), ()> { Ok(()) }
///     fn settle_owed_returns(&mut self, _: &carrick_sched_core::ExcludedEditor<'_>, _: &CowSettled<'_>) -> Result<(), ()> { Ok(()) }
/// }
/// fn forge<'a>(
///     access: SpaceAccess<'a>,
///     index: SpaceIndex,
///     key: u64,
/// ) -> Option<SettledSpaceExclusion<'a>> {
///     let _ = try_settled_exclusion(access, index, key, &mut Noop);
///     None
/// }
/// ```
#[allow(clippy::too_many_arguments)]
pub fn with_arm_mm_excluded_contending<R, S: ArmExclusionSettlementVenue + ?Sized>(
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
    settlement: &mut S,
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
    let mut exclusion_venue = ArmExclusion {
        zone_state: Some((region, zone)),
        venue,
        lock,
        deliver,
        settlement,
    };
    let exclusion = match source.contend(|| {
        match try_settled_arm_exclusion(access, index, handle.mm().raw(), &mut exclusion_venue) {
            Ok((exclusion, _)) => Ok(exclusion),
            Err(ArmExclusionError::Refused(ExclusionRefusal::Busy)) => Err(Attempt::Contended(
                ReleaseCause::Space(SpaceWaitCause::Editor),
            )),
            Err(ArmExclusionError::Refused(ExclusionRefusal::Stale)) => {
                Err(Attempt::Settled(Settled::Invariant(InvariantKind {
                    domain: "arm_native_service_exclusion",
                    code: 1,
                })))
            }
            Err(ArmExclusionError::Settlement(error)) => {
                Err(Attempt::Settled(Settled::Guest(error)))
            }
        }
    }) {
        Ok(exclusion) => exclusion,
        Err(Refusal::Contended(ticket)) => {
            // SAFETY: `zone` belongs to the retained carrier region that
            // authenticated `handle`.
            let authority = unsafe { PortalWaitAuthority::from_retained_zone(zone, handle) };
            let wait = ticket.into_portal_wait(&authority).map_err(|_| stale())?;
            return Ok(ArmExcludedOutcome::Wait(wait));
        }
        Err(Refusal::Guest(error)) => return Err(error),
        Err(Refusal::Invariant(_)) => return Err(stale()),
    };
    let result = f(exclusion.proof())?;
    drop(exclusion);
    Ok(ArmExcludedOutcome::Served(result))
}

/// Publish one release cause on `mm`'s live notification source in `zone`. An
/// MM with no live notification source has no waiter to wake. Shared by HVF
/// and soft A64.
pub fn publish_arm_space_release(
    zone: &carrick_el1_abi::ZoneTables,
    mm: carrick_el1_abi::ReservationMm,
    cause: carrick_sched_core::spaces::notification::SpaceWaitCause,
    deliver: &dyn for<'a> Fn(
        &'a carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'a,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
) -> bool {
    let Some(source) = core::num::NonZeroU64::new(mm.raw())
        .and_then(|mm| zone.space_entry(mm))
        .and_then(|entry| entry.live_notifications().ok())
    else {
        return true;
    };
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
    release.publish(source.reserve(cause));
    true
}

/// Serve op 15 (`GRANT_OP_RETURN_SETTLE`) on AArch64 (shared by HVF and soft
/// A64, #4145 P0-5 / P0-8): authenticates the stopped child MM and root, runs
/// bounded-pause exclusion settlement over a sealed
/// [`ArmExclusionSettlementVenue`], drains the shared owed-return table if
/// full, and ALWAYS runs the exit epilogue (`release_return_settlement` +
/// `SpaceWaitCause::Reservations` release).
///
/// External safe code cannot supply no-op settlement closures (`E0061`):
/// ```compile_fail,E0061
/// use carrick_aarch64::fork_crossing::serve_return_settlement;
/// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
/// use carrick_guest_arch::CpuId;
/// use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
/// use carrick_hal::return_settlement::SettlementLock;
/// fn forge(region: RetainedAbiRegion<'_>, venue: &impl ForkFrameVenue, lock: &SettlementLock) {
///     let _ = serve_return_settlement(
///         region, venue, lock, CpuId::new(0), [0; 3], 0, &|_, _| {}, |_, _, _| false,
///         |_| Ok(()), |_| Ok(()), |_| None,
///     );
/// }
/// ```
#[allow(clippy::too_many_arguments)]
pub fn serve_return_settlement<V, S>(
    region: RetainedAbiRegion<'_>,
    venue: &V,
    lock: &carrick_hal::return_settlement::SettlementLock,
    cpu: carrick_guest_arch::CpuId,
    args: [u64; 3],
    ttbr0: u64,
    deliver: &dyn for<'a> Fn(
        &'a carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'a,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
    is_own_child: impl FnOnce(
        carrick_el1_abi::ExecutionBinding,
        carrick_el1_abi::ReservationMm,
        carrick_guest_arch::RootGpa,
    ) -> bool,
    settlement: &mut S,
) -> Result<[u64; 4], carrick_hal::TrapError>
where
    V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized,
    S: ArmExclusionSettlementVenue + ?Sized,
{
    use carrick_el1_abi::{
        METADATA_GRANT_ERR_DENIED, METADATA_GRANT_SUCCESS, SettlementClaim,
        SettlementDoorbellAnswer, SettlementDoorbellReply,
    };
    use carrick_hal::return_settlement::{
        DrainOutcome, HolderRevisions, OwedReturnDrain, OwnSettled, PauseSettlement,
        SettlementDoorbellService, drain_owed_return_table, service_settlement_doorbell,
        settle_in_bounded_pauses,
    };
    use carrick_sched_core::spaces::notification::{
        ExclusionRefusal, SpaceAccess, SpaceReleaseVenue, SpaceWaitCause, SpaceWakeDelivery,
    };

    let Some((task, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    };
    let binding = carrick_core::entry::binding(&task.execution, &task.mm);
    let (Some(mm), Some(claim)) = (
        carrick_el1_abi::ReservationMm::new(args[0]),
        u32::try_from(args[2])
            .ok()
            .and_then(|slot| SettlementClaim::from_wire(slot, args[1])),
    ) else {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    };
    let live_root = carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
        ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
    ));
    let own = binding.mm.raw() == mm.raw()
        && live_root.is_some_and(|root| is_own_child(binding, mm, root));

    let settlement = core::cell::RefCell::new(settlement);
    let settle_mm = |target: carrick_el1_abi::ReservationMm| -> Result<SettlementDoorbellReply, carrick_hal::TrapError> {
        let Some(index) = zone.spaces.find(target.raw()) else {
            return Ok(SettlementDoorbellReply::Stale);
        };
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
        settle_in_bounded_pauses::<carrick_hal::TrapError>(|| {
            let mut settlement_ref = settlement.borrow_mut();
            let mut exclusion_venue = ArmExclusion {
                zone_state: Some((region, zone)),
                venue,
                lock,
                deliver,
                settlement: &mut **settlement_ref,
            };
            match try_settled_arm_exclusion(access, index, target.raw(), &mut exclusion_venue) {
                Ok((exclusion, settled)) => {
                    drop(exclusion);
                    Ok(settled.unwrap_or(PauseSettlement::answer(
                        SettlementDoorbellReply::Reservations,
                    )))
                }
                Err(ArmExclusionError::Refused(ExclusionRefusal::Busy)) => {
                    Ok(PauseSettlement::answer(SettlementDoorbellReply::Editor))
                }
                Err(ArmExclusionError::Refused(ExclusionRefusal::Stale)) => {
                    Ok(PauseSettlement::answer(SettlementDoorbellReply::Stale))
                }
                Err(ArmExclusionError::Settlement(error)) => Err(error),
            }
        })
    };

    struct ArmDrain<'a, S> {
        table: &'a ArmAbsentSourceTable,
        zone: &'a carrick_el1_abi::ZoneTables,
        settle_mm: &'a S,
    }
    impl<S> OwedReturnDrain for ArmDrain<'_, S>
    where
        S: Fn(
            carrick_el1_abi::ReservationMm,
        ) -> Result<SettlementDoorbellReply, carrick_hal::TrapError>,
    {
        type Error = carrick_hal::TrapError;
        fn table_full(&self) -> bool {
            self.table.owed_return_table_full()
        }
        fn observe(&mut self, holder: carrick_el1_abi::ReservationMm) -> Option<HolderRevisions> {
            let source = self
                .zone
                .space_entry(core::num::NonZeroU64::new(holder.raw())?)?
                .live_notifications()
                .ok()?;
            Some(HolderRevisions {
                editor: source.observe(SpaceWaitCause::Editor).revision(),
                reservations: source.observe(SpaceWaitCause::Reservations).revision(),
                pending_edit: source.observe(SpaceWaitCause::PendingEdit).revision(),
            })
        }
        fn settle(
            &mut self,
            holder: carrick_el1_abi::ReservationMm,
        ) -> Result<SettlementDoorbellReply, carrick_hal::TrapError> {
            (self.settle_mm)(holder)
        }
    }

    struct ArmDoorbell<'a, S> {
        region: RetainedAbiRegion<'a>,
        zone: &'a carrick_el1_abi::ZoneTables,
        deliver: &'a dyn for<'z> Fn(
            &'z carrick_el1_abi::ZoneTables,
            carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                'z,
                carrick_el1_abi::Aarch64ParkedContext,
            >,
        ),
        settle_mm: &'a S,
    }
    impl<S> SettlementDoorbellService for ArmDoorbell<'_, S>
    where
        S: Fn(
            carrick_el1_abi::ReservationMm,
        ) -> Result<SettlementDoorbellReply, carrick_hal::TrapError>,
    {
        type Error = carrick_hal::TrapError;
        fn settle_own(
            &mut self,
            mm: carrick_el1_abi::ReservationMm,
        ) -> Result<SettlementDoorbellReply, carrick_hal::TrapError> {
            (self.settle_mm)(mm)
        }
        fn drain_table(
            &mut self,
            mm: carrick_el1_abi::ReservationMm,
            _: OwnSettled,
        ) -> Result<SettlementDoorbellAnswer, carrick_hal::TrapError> {
            let Some(table_ptr) = self.region.record_ptr::<ArmAbsentSourceTable>(
                carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize,
            ) else {
                return Ok(SettlementDoorbellReply::Settled.into());
            };
            // SAFETY: `region` retains the carrier's reservation table for the crossing.
            let table = unsafe { &*table_ptr };
            if !table.owed_return_table_full() {
                return Ok(SettlementDoorbellReply::Settled.into());
            }
            let mut holders = Vec::new();
            table.owed_return_holders(mm, &mut |holder| holders.push(holder));
            let outcome = drain_owed_return_table(
                &mut ArmDrain {
                    table,
                    zone: self.zone,
                    settle_mm: self.settle_mm,
                },
                &holders,
            )?;
            Ok(match outcome {
                DrainOutcome::Wait(wait) => SettlementDoorbellAnswer::Holder(wait),
                DrainOutcome::Room | DrainOutcome::Retiring => {
                    SettlementDoorbellReply::Settled.into()
                }
            })
        }
        fn release(
            &mut self,
            mm: carrick_el1_abi::ReservationMm,
            claim: SettlementClaim,
        ) -> Result<(), carrick_hal::TrapError> {
            let Some(table_ptr) = self.region.record_ptr::<ArmAbsentSourceTable>(
                carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize,
            ) else {
                return Err(carrick_hal::TrapError::Hypervisor(
                    "settlement claim release failed: reservation table absent".into(),
                ));
            };
            // SAFETY: `region` retains the carrier's atomic reservation table.
            let table = unsafe { &*table_ptr };
            if !table.release_return_settlement(claim) {
                return Ok(());
            }
            if publish_arm_space_release(self.zone, mm, SpaceWaitCause::Reservations, self.deliver)
            {
                Ok(())
            } else {
                Err(carrick_hal::TrapError::Hypervisor(
                    "settlement claim release failed".into(),
                ))
            }
        }
    }

    let answer = service_settlement_doorbell(
        &mut ArmDoorbell {
            region,
            zone,
            deliver,
            settle_mm: &settle_mm,
        },
        mm,
        claim,
        own,
    )?;
    let [word, holder, revision] = answer.to_words();
    Ok([METADATA_GRANT_SUCCESS, word, holder, revision])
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

/// Outcome of op 5 (`GRANT_OP_CHILD_RETIRE`) on any AArch64 carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildRetireOutcome {
    /// Crossing completed after immediate editor exclusion (wire reply is
    /// `SUCCESS`, `DENIED`, or `INVALID`).
    Served([u64; 4]),
    /// An active EL1 `SpaceEditor` contended at op 5: the child was quarantined
    /// and terminal acceptance committed cleanly without polling, denial, or
    /// guest `fatal()`, deferring `CowGrantPool::release_mm` until
    /// `reclaim_fork_stock` observes `spaces.unpublished(mm)` (#4170 P0-1).
    QuarantinedDeferredPoolRelease,
}

impl ChildRetireOutcome {
    /// Encode the crossing reply registers (`X0..X3`) for HVC #6.
    pub const fn wire_reply(self) -> [u64; 4] {
        match self {
            Self::Served(reply) => reply,
            Self::QuarantinedDeferredPoolRelease => [METADATA_GRANT_SUCCESS, 0, 0, 0],
        }
    }
}

/// Serve op 5 (`GRANT_OP_CHILD_RETIRE`) on any AArch64 carrier (HVF, soft):
///
/// 1. Authenticates the stopped CPU's pending-retirement binding, root, and
///    wire [`carrick_el1_abi::NativeChildRetire`] record under exclusive
///    [`StoppedAbiCrossing`] authority BEFORE any destructive action (minting
///    [`carrick_hal::fork_stock::AuthenticatedChildRetire`], which exclusively
///    borrows that exact wire record so record substitution at commit is
///    unrepresentable, #4145 P0-1 & P0-4).
/// 2. Attempts immediate editor exclusion through
///    [`with_arm_mm_excluded_contending`] with the real pending-loan state
///    (`loan_pending`):
///    - When no editor is held, settles already-completed COW receipts and
///      unrelated quarantine, then commits retirement FIRST (`commit_retire` →
///      [`carrick_hal::fork_stock::CommittedChildRetire`]). Only AFTER commit
///      succeeds does `release_pool` release unused READY `CowGrantPool`
///      records; any refusal leaves both the COW pool and
///      `ExecPredecessorCustody` byte-identical (#4170 Round 3 P0-3).
///    - When an editor is still held (`ArmExcludedOutcome::Wait`), NEVER polls
///      the host and NEVER denies/fatals the already-`PendingRetirement` guest:
///      commits retirement (`commit_retire` → `CommittedChildRetire`) and
///      defers `CowGrantPool::release_mm` to [`reclaim_fork_stock`] once
///      `spaces.unpublished(mm)` proves no EL1 editor can exist (#4170 P0-1).
/// 3. Strictly AFTER `commit_retire` has produced
///    [`carrick_hal::fork_stock::CommittedChildRetire`],
///    abandons any unsettled exec row and drains/defers any owed exec
///    predecessor keyed on the committed child's exact
///    `(StockId, ChildIncarnation, El1MmHandle)` (#4170 Round 3 P0-2 & P0-3).
///
/// Requires a sealed [`ArmExclusionSettlementVenue`]: external safe code cannot
/// supply an unsealed settlement venue (`E0277`):
///
/// ```compile_fail,E0277
/// use carrick_aarch64::fork_crossing::serve_child_retire;
/// use carrick_aarch64::stopped_abi::StoppedAbiCrossing;
/// use carrick_hal::fork_stock::ForkStockServiceError;
/// use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
/// use carrick_hal::return_settlement::SettlementLock;
/// struct Noop;
/// fn forge(
///     crossing: &mut StoppedAbiCrossing<'_>,
///     venue: &impl ForkFrameVenue,
///     lock: &SettlementLock,
/// ) {
///     let mut noop = Noop;
///     let _ = serve_child_retire(
///         crossing,
///         venue,
///         lock,
///         [0; 3],
///         0,
///         &|_, _| {},
///         |_, _| Err(ForkStockServiceError::StaleExecution),
///         &mut noop,
///         |_, _, _| {},
///         |_, _, _| {},
///         |_| {},
///         |_| Err(ForkStockServiceError::StaleExecution),
///     );
/// }
/// ```
#[allow(clippy::too_many_arguments)]
pub fn serve_child_retire<S: ArmExclusionSettlementVenue + ?Sized>(
    crossing: &mut StoppedAbiCrossing<'_>,
    venue: &(impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized),
    lock: &carrick_hal::return_settlement::SettlementLock,
    args: [u64; 3],
    ttbr0: u64,
    deliver: &dyn for<'z> Fn(
        &'z carrick_el1_abi::ZoneTables,
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            'z,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    ),
    authenticate_retire: impl for<'r> FnOnce(
        GrantExecution,
        &'r mut carrick_el1_abi::NativeChildRetire,
    ) -> Result<
        carrick_hal::fork_stock::AuthenticatedChildRetire<'r>,
        carrick_hal::fork_stock::ForkStockServiceError,
    >,
    settlement: &mut S,
    release_pool: impl FnOnce(
        RetainedAbiRegion<'_>,
        &carrick_hal::fork_stock::CommittedChildRetire,
        &carrick_sched_core::ExcludedEditor<'_>,
    ),
    settle_predecessor: impl FnOnce(
        RetainedAbiRegion<'_>,
        &carrick_el1_abi::ZoneTables,
        &carrick_hal::fork_stock::CommittedChildRetire,
    ),
    abandon_settling: impl FnOnce(&carrick_hal::fork_stock::CommittedChildRetire),
    commit_retire: impl FnOnce(
        carrick_hal::fork_stock::AuthenticatedChildRetire<'_>,
    ) -> Result<
        carrick_hal::fork_stock::CommittedChildRetire,
        carrick_hal::fork_stock::ForkStockServiceError,
    >,
) -> Result<ChildRetireOutcome, carrick_hal::TrapError> {
    let denied = [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    let region = crossing.region();
    let cpu = crossing.cpu();
    if args[1] != u64::from(cpu.raw()) {
        return Ok(ChildRetireOutcome::Served(denied));
    }
    let Some(slot) = carrick_guest_arch::SlotId::from_index(cpu.raw() as usize) else {
        return Ok(ChildRetireOutcome::Served(denied));
    };
    let Some(binding) = crate::stopped_abi::pending_retirement_child_binding(region, cpu) else {
        return Ok(ChildRetireOutcome::Served(denied));
    };
    let Some((task, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        return Ok(ChildRetireOutcome::Served(denied));
    };
    let Some(mm_nonzero) = core::num::NonZeroU64::new(binding.mm.raw()) else {
        return Ok(ChildRetireOutcome::Served(denied));
    };
    let Some(root) = carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
        ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
    )) else {
        return Ok(ChildRetireOutcome::Served(denied));
    };
    let Some(generation) = task.root_generation() else {
        return Ok(ChildRetireOutcome::Served(denied));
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
    let Some(retire) = crossing.stack_record_mut::<carrick_el1_abi::NativeChildRetire>(
        carrick_guest_arch::KernelVa::new(args[0]),
    ) else {
        return Ok(ChildRetireOutcome::Served([
            METADATA_GRANT_ERR_INVALID,
            0,
            0,
            0,
        ]));
    };
    if zone.spaces.find(binding.mm.raw()).is_none() {
        return Ok(ChildRetireOutcome::Served(denied));
    }
    // Authenticate the live child execution and wire record BEFORE taking any
    // destructive action. `auth` exclusively owns `retire` until commit or
    // explicit deferral/refusal.
    let auth = match authenticate_retire(execution, retire) {
        Ok(auth) => auth,
        Err(_) => return Ok(ChildRetireOutcome::Served(denied)),
    };
    let handle = auth.owner();
    let mut auth = Some(auth);
    let mut commit_retire = Some(commit_retire);

    let excluded_outcome = with_arm_mm_excluded_contending(
        region,
        zone,
        venue,
        lock,
        handle,
        deliver,
        settlement,
        |excluded| {
            // Commit retirement BEFORE releasing READY COW pool grants so any
            // refusal leaves both the COW pool and predecessor custody intact.
            let (Some(auth), Some(commit)) = (auth.take(), commit_retire.take()) else {
                return Ok(None);
            };
            let Ok(committed) = commit(auth) else {
                return Ok(None);
            };
            release_pool(region, &committed, excluded);
            Ok(Some(committed))
        },
    )?;
    let (committed, deferred_pool_release) = match excluded_outcome {
        ArmExcludedOutcome::Served(Some(committed)) => (committed, false),
        ArmExcludedOutcome::Served(None) => return Ok(ChildRetireOutcome::Served(denied)),
        ArmExcludedOutcome::Wait(_) => {
            let (Some(auth), Some(commit)) = (auth.take(), commit_retire.take()) else {
                return Ok(ChildRetireOutcome::Served(denied));
            };
            let Ok(committed) = commit(auth) else {
                return Ok(ChildRetireOutcome::Served(denied));
            };
            (committed, true)
        }
    };
    // Post-commit cleanup only: `committed` proves the child is quarantined
    // and its wire record accepted before predecessor custody transitions.
    abandon_settling(&committed);
    settle_predecessor(region, zone, &committed);
    let identity = carrick_sched_core::ThreadIdentity {
        tid: execution.binding.task.raw(),
        generation: execution.binding.generation.raw(),
        mm: execution.binding.mm.raw(),
        serial: execution.binding.thread_generation.raw(),
        ..Default::default()
    };
    if !zone.accept_terminal(slot, identity) {
        return Ok(ChildRetireOutcome::Served(denied));
    }
    Ok(if deferred_pool_release {
        ChildRetireOutcome::QuarantinedDeferredPoolRelease
    } else {
        ChildRetireOutcome::Served([METADATA_GRANT_SUCCESS, 0, 0, 0])
    })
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
        let pointer = abi_stack_ptr::<u64>(self.region, self.cpu, self.address)?;
        // SAFETY: `self` exclusively holds `self.cpu`'s stopped stack for `&self`.
        Some(unsafe { *pointer })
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
///
/// External safe code cannot implement this trait to fabricate a staged
/// successor (`E0200`):
///
/// ```compile_fail,E0200
/// use carrick_aarch64::fork_crossing::ArmPreparedExecSuccessor;
/// use carrick_guest_arch::RootGpa;
/// use carrick_hal::asid::AsidGeneration;
/// struct Fake;
/// impl ArmPreparedExecSuccessor<()> for Fake {
///     fn root(&self) -> RootGpa { todo!() }
///     fn entry(&self) -> u64 { 0 }
///     fn stack_pointer(&self) -> u64 { 0 }
///     fn consume(self) -> ((), AsidGeneration) { todo!() }
/// }
/// ```
///
/// # Safety
/// Implementations must represent a real carrier-prepared stage-1 exec
/// successor whose `root()`, `entry()`, `stack_pointer()`, and `consume()`
/// physical/ASID custody match the sealed manifest.
pub unsafe trait ArmPreparedExecSuccessor<C> {
    fn root(&self) -> carrick_guest_arch::RootGpa;
    fn entry(&self) -> u64;
    fn stack_pointer(&self) -> u64;
    fn consume(self) -> (C, carrick_hal::asid::AsidGeneration);
}

/// Linear proof minted ONLY by [`arm_validate_exec_preparation`] after
/// validating a sealed [`carrick_hal::exec_owner::ExecPreparations`] entry
/// against its ring-retained [`carrick_core_abi::service::ExecSuccessorManifest`]
/// and stopped execution. Required by [`serve_exec_adopt`] before minting the
/// successor's [`carrick_el1_abi::El1MmHandle`].
///
/// Safe external code cannot construct one (`E0451`) or use it twice (`E0382`):
///
/// ```compile_fail,E0451
/// use carrick_aarch64::fork_crossing::ValidatedArmExecSuccessor;
/// fn forge() -> ValidatedArmExecSuccessor {
///     ValidatedArmExecSuccessor {
///         carrier: todo!(),
///         receipt: todo!(),
///         execution: todo!(),
///         view: todo!(),
///     }
/// }
/// ```
///
/// ```compile_fail,E0382
/// use carrick_aarch64::fork_crossing::ValidatedArmExecSuccessor;
/// fn dup(v: ValidatedArmExecSuccessor) {
///     let _a = v;
///     let _b = v;
/// }
/// ```
#[must_use]
#[derive(Debug)]
pub struct ValidatedArmExecSuccessor {
    carrier: core::num::NonZeroU64,
    receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    execution: GrantExecution,
    view: carrick_core_abi::service::ExecSuccessorManifestView,
}

impl ValidatedArmExecSuccessor {
    pub const fn view(&self) -> carrick_core_abi::service::ExecSuccessorManifestView {
        self.view
    }
}

/// Validate a sealed native-exec preparation against its ring manifest and
/// stopped execution without consuming it, minting [`ValidatedArmExecSuccessor`].
pub fn arm_validate_exec_preparation<P, C>(
    owner: &carrick_hal::exec_owner::ExecPreparations<P>,
    carrier: core::num::NonZeroU64,
    receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    manifest: &carrick_core_abi::service::ExecSuccessorManifest,
    execution: GrantExecution,
) -> Option<ValidatedArmExecSuccessor>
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
    Some(ValidatedArmExecSuccessor {
        carrier,
        receipt,
        execution,
        view,
    })
}

/// Consume a sealed native-exec preparation authenticated against `manifest`
/// and `execution`, returning its staged successor payload, authenticated
/// manifest view, and linear owner-branded [`carrick_hal::exec_owner::AdoptedExecCustody`].
pub fn arm_take_exec_preparation<P, C>(
    owner: &mut carrick_hal::exec_owner::ExecPreparations<P>,
    carrier: core::num::NonZeroU64,
    receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    manifest: &carrick_core_abi::service::ExecSuccessorManifest,
    execution: GrantExecution,
) -> Option<(
    P,
    carrick_core_abi::service::ExecSuccessorManifestView,
    carrick_hal::exec_owner::AdoptedExecCustody,
)>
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
    Some((adoption.data, view, adoption.custody))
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

/// Consume a native-exec settlement through the exec owner on a root-custody
/// ARM lane (HVF or soft A64) once authenticated.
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

/// Serve op 13 (`GRANT_OP_EXEC_CANCEL`) on any AArch64 carrier (HVF, soft)
/// under exclusive [`StoppedAbiCrossing`] authority (#4145 P0-1).
/// Validates the stopped execution and cancels the sealed preparation; any
/// cancelled successor payload is handed to `release_cancelled` so callers
/// with linear stage-2 ownership release every window before returning.
#[allow(clippy::too_many_arguments)]
pub fn serve_exec_cancel<P>(
    crossing: &mut StoppedAbiCrossing<'_>,
    address: carrick_guest_arch::KernelVa,
    claimed_cpu: u64,
    ttbr0: u64,
    cancel: impl FnOnce(carrick_core_abi::service::ExecAdoptionReceipt, GrantExecution) -> Option<P>,
    release_cancelled: impl FnOnce(P),
) -> [u64; 4] {
    let refused = [carrick_el1_abi::METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    let region = crossing.region();
    let cpu = crossing.cpu();
    if claimed_cpu != u64::from(cpu.raw()) {
        return refused;
    }
    let Some(request) =
        crossing.stack_record_mut::<carrick_el1_abi::NativeExecCancellation>(address)
    else {
        return [carrick_el1_abi::METADATA_GRANT_ERR_INVALID, 0, 0, 0];
    };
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

/// Serve op 11 (`GRANT_OP_EXEC_ADOPT`) on any AArch64 carrier (HVF, soft)
/// under exclusive [`StoppedAbiCrossing`] authority (#4145 P0-1, P0-6).
///
/// Validates the stopped execution, retains the ring's
/// [`carrick_core_abi::service::ExecSuccessorManifest`] via a sealed
/// [`RetainedRingRead`] lease, requires a [`ValidatedArmExecSuccessor`] minted
/// by [`arm_validate_exec_preparation`] (binding exact `carrier`, `receipt`,
/// and `execution` before minting the successor `El1MmHandle`), validates the
/// closed successor space (`can_bind_initial_root`) and stock preconditions
/// (`validate_stock`) BEFORE mutating `zone.spaces` or consuming the
/// preparation. Acquires an exclusive [`carrick_sched_core::InitialRootBinding`]
/// from `try_bind_initial_root` so a losing binder can NEVER unbind a winner's
/// roots; any late refusal after winning binds unwinds through that linear
/// binding, `abort_adopted`, and linear physical/ASID release.
///
/// External safe code cannot supply an arbitrary `ExecSuccessorManifestView`
/// closure to mint `El1MmHandle` (`E0308`):
///
/// ```compile_fail,E0308
/// use core::num::NonZeroU64;
/// use carrick_aarch64::fork_crossing::{ArmPreparedExecSuccessor, serve_exec_adopt};
/// use carrick_aarch64::stopped_abi::StoppedAbiCrossing;
/// use carrick_core_abi::service::ExecSuccessorManifestView;
/// use carrick_guest_arch::KernelVa;
/// fn forge<P: ArmPreparedExecSuccessor<C>, C>(
///     crossing: &mut StoppedAbiCrossing<'_>,
///     forged: ExecSuccessorManifestView,
/// ) {
///     let _ = serve_exec_adopt::<P, C, ()>(
///         crossing,
///         KernelVa::new(0),
///         0,
///         0,
///         NonZeroU64::MIN,
///         |_| None,
///         |_, _, _| Some(forged),
///         |_, _, _| Ok(()),
///         |_, _, _| None,
///         |_| {},
///         |_, _, _, _, _, _| unreachable!(),
///         |_, _| Ok(()),
///         |_, _| Ok(()),
///         drop,
///         |_, _| {},
///     );
/// }
/// ```
#[allow(clippy::too_many_arguments)]
pub fn serve_exec_adopt<'a, P, C, Pin>(
    crossing: &mut StoppedAbiCrossing<'a>,
    address: carrick_guest_arch::KernelVa,
    claimed_cpu: u64,
    ttbr0: u64,
    carrier: core::num::NonZeroU64,
    retain_manifest: impl FnOnce(
        carrick_guest_arch::KernelVa,
    ) -> Option<
        RetainedRingRead<'a, carrick_core_abi::service::ExecSuccessorManifest, Pin>,
    >,
    validate_preparation: impl FnOnce(
        carrick_core_abi::service::ExecAdoptionReceipt,
        &carrick_core_abi::service::ExecSuccessorManifest,
        GrantExecution,
    ) -> Option<ValidatedArmExecSuccessor>,
    validate_stock: impl FnOnce(
        GrantExecution,
        carrick_el1_abi::El1MmHandle,
        carrick_el1_abi::ExecPredecessorCustody,
    ) -> Result<(), carrick_hal::fork_stock::ForkStockServiceError>,
    take_preparation: impl FnOnce(
        carrick_core_abi::service::ExecAdoptionReceipt,
        &carrick_core_abi::service::ExecSuccessorManifest,
        GrantExecution,
    ) -> Option<(
        P,
        carrick_core_abi::service::ExecSuccessorManifestView,
        carrick_hal::exec_owner::AdoptedExecCustody,
    )>,
    abort_adopted: impl FnOnce(carrick_core_abi::service::ExecAdoptionReceipt),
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
        carrick_hal::exec_owner::AdoptedExecCustody,
        carrick_hal::fork_stock::ExecPredecessorReceipt<carrick_hal::asid::AsidGeneration>,
    ) -> Result<(), carrick_hal::TrapError>,
    record_borrowed: impl FnOnce(
        carrick_hal::exec_owner::AdoptedExecCustody,
        carrick_hal::fork_stock::BorrowedExecCommit<carrick_hal::asid::AsidGeneration>,
    ) -> Result<(), carrick_hal::TrapError>,
    release_unadopted: impl FnOnce(P),
    release_refused_physical: impl FnOnce(C, carrick_hal::asid::AsidGeneration),
) -> Result<[u64; 4], carrick_hal::TrapError>
where
    P: ArmPreparedExecSuccessor<C>,
{
    let refused = [carrick_el1_abi::METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    let region = crossing.region();
    let cpu = crossing.cpu();
    if claimed_cpu != u64::from(cpu.raw()) {
        return Ok(refused);
    }
    let Some(raw_request) =
        crossing.stack_record_mut::<carrick_el1_abi::NativeExecAdoption>(address)
    else {
        return Ok([carrick_el1_abi::METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
    };
    let Some(request) = raw_request.claim() else {
        return Ok([carrick_el1_abi::METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
    };
    let receipt = request.receipt();
    let manifest_address = request.manifest();
    let predecessor_custody = request.predecessor();
    let Some(execution) = crate::stopped_abi::stopped_execution(region, cpu, ttbr0) else {
        request.refuse();
        return Ok(refused);
    };
    let Some(manifest_lease) = retain_manifest(manifest_address) else {
        request.refuse();
        return Ok(refused);
    };
    let manifest = manifest_lease.as_ref();
    let Some(validated) = validate_preparation(receipt, manifest, execution) else {
        request.refuse();
        return Ok(refused);
    };
    if validated.carrier != carrier
        || validated.receipt != receipt
        || validated.execution != execution
    {
        request.refuse();
        return Ok(refused);
    }
    let successor = validated.view;
    let Some((_, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        request.refuse();
        return Ok(refused);
    };
    let Some(index) = zone.spaces.find(successor.successor_mm.raw()) else {
        request.refuse();
        return Ok(refused);
    };
    let expected_ttbr = (u64::from(successor.asid.raw()) << 48) | successor.root.address().raw();
    if !zone.spaces.can_bind_initial_root(
        index,
        successor.successor_mm.raw(),
        expected_ttbr,
        expected_ttbr,
    ) {
        request.refuse();
        return Ok(refused);
    }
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
    // Validate stock replacement preconditions BEFORE binding the initial root
    // or consuming the sealed preparation (#4145 P0-6).
    if validate_stock(execution, successor_handle, predecessor_custody).is_err() {
        request.refuse();
        return Ok(refused);
    }
    let Some(initial_binding) = zone.spaces.try_bind_initial_root(
        index,
        successor.successor_mm.raw(),
        expected_ttbr,
        expected_ttbr,
    ) else {
        // Did not win `try_bind_initial_root`: no `InitialRootBinding` token is
        // minted, so the winner's `(ttbr0, ttbr1)` stay untouched.
        request.refuse();
        return Ok(refused);
    };
    if zone
        .spaces
        .closed_grant(index, successor.successor_mm.raw())
        .is_none_or(|grant| grant.ttbr0 != expected_ttbr || grant.ttbr1 != expected_ttbr)
    {
        let _ = initial_binding.unbind();
        request.refuse();
        return Ok(refused);
    }
    let Some((prepared, consumed_successor, adopted_custody)) =
        take_preparation(receipt, manifest, execution)
    else {
        let _ = initial_binding.unbind();
        request.refuse();
        return Ok(refused);
    };
    if consumed_successor != successor {
        let _ = initial_binding.unbind();
        abort_adopted(receipt);
        release_unadopted(prepared);
        request.refuse();
        return Ok(refused);
    }
    let (physical, asid) = prepared.consume();
    match commit_stock(
        execution,
        successor_handle,
        successor.root,
        asid,
        physical,
        predecessor_custody,
    ) {
        Ok(carrick_hal::fork_stock::ExecCommit::Replaced(stock_receipt)) => {
            if let Err(error) = record_predecessor(adopted_custody, stock_receipt) {
                let _ = initial_binding.unbind();
                request.refuse();
                return Err(error);
            }
            initial_binding.commit();
            request.accept();
            Ok([carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0])
        }
        Ok(carrick_hal::fork_stock::ExecCommit::Borrowed(commit)) => {
            if let Err(error) = record_borrowed(adopted_custody, commit) {
                let _ = initial_binding.unbind();
                request.refuse();
                return Err(error);
            }
            initial_binding.commit();
            request.accept();
            Ok([carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0])
        }
        Err(physical) => {
            let _ = initial_binding.unbind();
            abort_adopted(receipt);
            release_refused_physical(*physical, asid);
            request.refuse();
            Ok(refused)
        }
    }
}

/// Why a native-exec predecessor cannot be released right now ("not now",
/// never fatal; the permitted receipt stays in
/// [`carrick_hal::fork_stock::ExecPredecessorCustody`] and retries on the next
/// drain after the blocking publication, slot occupancy, or release wait
/// clears, #4145 P0-7, #4170 P0-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecPredecessorWait {
    /// Predecessor space is still published in `ZoneTables::spaces`.
    SpaceStillPublished,
    /// At least one scheduler slot still reports `predecessor` installed.
    SlotStillOccupied,
    /// `ForkStock::settle_exec_predecessor` returned `ReleaseNotNow` (e.g. an
    /// active transfer pin or unsettled owed return still retains the MM).
    Release(carrick_core_abi::mm::ReleaseWait),
}

/// Typed linear result of attempting to release one release-permitted
/// native-exec predecessor. `Released` consumes the linear
/// [`carrick_hal::fork_stock::PermittedExecPredecessor`]; `NotNow` and
/// `Refused` return it so the caller parks it back in
/// [`carrick_hal::fork_stock::ExecPredecessorCustody::defer_permitted`].
#[must_use = "re-park a deferred or refused `PermittedExecPredecessor` in `ExecPredecessorCustody`"]
#[derive(Debug, PartialEq, Eq)]
pub enum ExecPredecessorRelease<T> {
    Released,
    NotNow(
        carrick_hal::fork_stock::PermittedExecPredecessor<T>,
        ExecPredecessorWait,
    ),
    Refused(carrick_hal::fork_stock::PermittedExecPredecessor<T>),
}

/// Typed outcome of op 12 (`GRANT_OP_EXEC_SETTLE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecSettleOutcome {
    /// Exec settlement committed and the predecessor's physical resources were
    /// reclaimed immediately (`X0 = SUCCESS, X1 = 0`).
    Settled,
    /// Exec settlement committed cleanly, and the predecessor receipt remains
    /// queued in `release_permitted` for the next drain because a transient
    /// publication, occupied slot, or transfer pin answered `NotNow`
    /// (`X0 = SUCCESS, X1 = 1` — distinct from `Settled` and never `Denied`,
    /// sharing [`carrick_hal::fork_stock::ExecPredecessorCustody`] with x86
    /// CPL0, #4170 P0-2 / P0-3).
    Deferred(ExecPredecessorWait),
    /// Unauthenticated crossing, unknown exec, or short commit effects
    /// (`X0 = DENIED`).
    Denied,
}

impl ExecSettleOutcome {
    pub const fn wire_reply(self) -> [u64; 4] {
        match self {
            Self::Settled => [carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0],
            Self::Deferred(_) => [carrick_el1_abi::METADATA_GRANT_SUCCESS, 1, 0, 0],
            Self::Denied => [carrick_el1_abi::METADATA_GRANT_ERR_DENIED, 0, 0, 0],
        }
    }
}

/// Result of settling one release-permitted exec predecessor through
/// [`settle_arm_exec_predecessor`]: returns the linear token on error so the
/// caller never loses custody.
pub type ExecPredecessorSettleResult<T> = Result<
    ExecPredecessorRelease<T>,
    (
        carrick_hal::fork_stock::PermittedExecPredecessor<T>,
        carrick_hal::fork_stock::ForkStockServiceError,
    ),
>;

/// Settle one release-permitted native-exec predecessor MM after the ring has
/// removed its reservation owner and every scheduler slot published its
/// absence. Shared between op 12 (`GRANT_OP_EXEC_SETTLE`) and op 5 teardown on
/// both HVF and soft A64.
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
///     ChildAddressTags, ForkCustodySink, ForkStock, ForkTableLedger, PermittedExecPredecessor,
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
///     permitted: PermittedExecPredecessor<Tag::Tag>,
/// ) {
///     let _ = settle_arm_exec_predecessor(
///         stock, ledger, venue, sink, resolver, inventory, region, zone, permitted,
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
    permitted: carrick_hal::fork_stock::PermittedExecPredecessor<Tag::Tag>,
) -> ExecPredecessorSettleResult<Tag::Tag>
where
    Tag: carrick_hal::fork_stock::ChildAddressTags,
    L: carrick_hal::fork_stock::ForkTableLedger,
    V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized,
    S: carrick_hal::fork_stock::ForkCustodySink<C>,
    R: carrick_core_abi::MetadataExtentResolver,
{
    use carrick_hal::fork_stock::{ForkStockServiceError, SlotAbsence};
    let predecessor = permitted.predecessor();
    if zone.spaces.find(predecessor.raw()).is_some() {
        return Ok(ExecPredecessorRelease::NotNow(
            permitted,
            ExecPredecessorWait::SpaceStillPublished,
        ));
    }
    let Some(absence) = SlotAbsence::scan(
        predecessor,
        (0..carrick_sched_core::ZONE_SLOTS)
            .filter_map(carrick_guest_arch::SlotId::from_index)
            .map(|slot| zone.installed_space(slot)),
    ) else {
        return Ok(ExecPredecessorRelease::NotNow(
            permitted,
            ExecPredecessorWait::SlotStillOccupied,
        ));
    };
    let Some(resolved_residency) = resolve_custody_residency(region, resolver) else {
        return Ok(ExecPredecessorRelease::Refused(permitted));
    };
    let Some(residency) = resolved_residency.view() else {
        return Ok(ExecPredecessorRelease::Refused(permitted));
    };
    let Some(returns) = region.retired_reservations() else {
        return Ok(ExecPredecessorRelease::Refused(permitted));
    };
    match stock.settle_exec_predecessor(
        ledger,
        permitted,
        absence,
        |pages| {
            // SAFETY: the stock owner issues only quarantined tables of a
            // retired MM after every slot published its absence.
            unsafe { carrick_hal::fork_stock::frame_venue::clear_tables(venue, pages) }
        },
        |_, absence| {
            release_unpublished_arm_child_mm(
                region,
                &zone.spaces,
                inventory,
                &residency,
                returns,
                absence,
            )
        },
        sink,
    ) {
        Ok(()) => Ok(ExecPredecessorRelease::Released),
        Err((permitted, ForkStockServiceError::ReleaseNotNow(wait))) => Ok(
            ExecPredecessorRelease::NotNow(permitted, ExecPredecessorWait::Release(wait)),
        ),
        Err((permitted, error)) => Err((permitted, error)),
    }
}

/// Serve op 12 (`GRANT_OP_EXEC_SETTLE`) on any AArch64 carrier (HVF, soft).
///
/// Shares [`carrick_hal::fork_stock::ExecPredecessorCustody`] with x86 CPL0:
/// validates pending custody before mutating, commits `ExecPreparations::settle`
/// ONCE to mint a sealed [`carrick_hal::exec_owner::SettledExec`], spends it
/// either on a borrowed vfork exec (`settle_borrowed`) or to promote the exact
/// matching adopted predecessor into an opaque linear
/// [`carrick_hal::fork_stock::PermittedExecPredecessor`] (`permit_predecessor`),
/// and attempts physical release (`settle_predecessor`). On transient `NotNow`,
/// parks the returned linear token via `defer_predecessor` and answers
/// [`ExecSettleOutcome::Deferred`] (`X0 = SUCCESS, X1 = 1`, never `DENIED`).
#[allow(clippy::too_many_arguments)]
pub fn serve_exec_settle(
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    predecessor_raw: u64,
    successor_raw: u64,
    claimed_cpu: u64,
    effects_raw: u64,
    ttbr0: u64,
    has_pending_exec: impl FnOnce(
        carrick_el1_abi::ReservationMm,
        carrick_el1_abi::ReservationMm,
    ) -> bool,
    complete_settlement: impl FnOnce(
        carrick_el1_abi::ReservationMm,
        carrick_el1_abi::ReservationMm,
        carrick_el1_abi::ExecCommitEffects,
    ) -> Option<carrick_hal::exec_owner::SettledExec>,
    settle_borrowed: impl FnOnce(
        &carrick_el1_abi::ZoneTables,
        GrantExecution,
        carrick_hal::exec_owner::SettledExec,
        carrick_el1_abi::ExecCommitEffects,
    ) -> Result<
        Result<bool, carrick_hal::exec_owner::SettledExec>,
        carrick_hal::TrapError,
    >,
    permit_predecessor: impl FnOnce(
        carrick_hal::exec_owner::SettledExec,
    ) -> Option<
        carrick_hal::fork_stock::PermittedExecPredecessor<carrick_hal::asid::AsidGeneration>,
    >,
    settle_predecessor: impl FnOnce(
        &carrick_el1_abi::ZoneTables,
        carrick_hal::fork_stock::PermittedExecPredecessor<carrick_hal::asid::AsidGeneration>,
    ) -> ExecPredecessorRelease<carrick_hal::asid::AsidGeneration>,
    defer_predecessor: impl FnOnce(
        carrick_hal::fork_stock::PermittedExecPredecessor<carrick_hal::asid::AsidGeneration>,
    ),
) -> Result<ExecSettleOutcome, carrick_hal::TrapError> {
    if claimed_cpu != u64::from(cpu.raw()) {
        return Ok(ExecSettleOutcome::Denied);
    }
    let Some(predecessor) = carrick_el1_abi::ReservationMm::new(predecessor_raw) else {
        return Ok(ExecSettleOutcome::Denied);
    };
    let Some(successor) = carrick_el1_abi::ReservationMm::new(successor_raw) else {
        return Ok(ExecSettleOutcome::Denied);
    };
    let Some(effects) = carrick_el1_abi::ExecCommitEffects::from_bits(effects_raw) else {
        return Ok(ExecSettleOutcome::Denied);
    };
    let Some(execution) = crate::stopped_abi::stopped_execution(region, cpu, ttbr0) else {
        return Ok(ExecSettleOutcome::Denied);
    };
    if execution.binding.mm.raw() != successor.raw()
        || execution.context.mm.raw().get() != successor.raw()
    {
        return Ok(ExecSettleOutcome::Denied);
    }
    let Some((_, zone)) = crate::stopped_abi::stopped_records(region, cpu) else {
        return Ok(ExecSettleOutcome::Denied);
    };
    if !has_pending_exec(predecessor, successor) {
        return Ok(ExecSettleOutcome::Denied);
    }
    let Some(settled) = complete_settlement(predecessor, successor, effects) else {
        return Ok(ExecSettleOutcome::Denied);
    };
    let settled = match settle_borrowed(zone, execution, settled, effects)? {
        Ok(borrowed_ok) => {
            return Ok(if borrowed_ok {
                ExecSettleOutcome::Settled
            } else {
                ExecSettleOutcome::Denied
            });
        }
        Err(settled) => settled,
    };
    let Some(permitted) = permit_predecessor(settled) else {
        return Ok(ExecSettleOutcome::Denied);
    };
    match settle_predecessor(zone, permitted) {
        ExecPredecessorRelease::Released => Ok(ExecSettleOutcome::Settled),
        ExecPredecessorRelease::NotNow(permitted, wait) => {
            defer_predecessor(permitted);
            Ok(ExecSettleOutcome::Deferred(wait))
        }
        ExecPredecessorRelease::Refused(permitted) => {
            defer_predecessor(permitted);
            Ok(ExecSettleOutcome::Denied)
        }
    }
}

/// Attempt physical release of one release-permitted exec predecessor,
/// re-parking the linear token through `defer` on either `NotNow` or `Refused`
/// so subsequent drains retry until released once (#4170 Round-4 P0-3).
/// Returns `true` if released, `false` if deferred.
pub fn settle_or_defer_arm_exec_predecessor<T>(
    permitted: carrick_hal::fork_stock::PermittedExecPredecessor<T>,
    attempt: impl FnOnce(
        carrick_hal::fork_stock::PermittedExecPredecessor<T>,
    ) -> ExecPredecessorRelease<T>,
    defer: impl FnOnce(carrick_hal::fork_stock::PermittedExecPredecessor<T>),
) -> bool {
    match attempt(permitted) {
        ExecPredecessorRelease::Released => true,
        ExecPredecessorRelease::NotNow(token, _) => {
            defer(token);
            false
        }
        ExecPredecessorRelease::Refused(token) => {
            defer(token);
            false
        }
    }
}

/// Drain every release-permitted exec predecessor token from `permitted`,
/// re-parking any token whose physical release still answers `NotNow` or
/// `Refused` through `defer` so subsequent drains retry until released once
/// (#4170 P0-2 / P0-3). Returns `(released, deferred)`.
pub fn drain_arm_exec_predecessors<T>(
    permitted: Vec<carrick_hal::fork_stock::PermittedExecPredecessor<T>>,
    mut attempt: impl FnMut(
        carrick_hal::fork_stock::PermittedExecPredecessor<T>,
    ) -> ExecPredecessorRelease<T>,
    mut defer: impl FnMut(carrick_hal::fork_stock::PermittedExecPredecessor<T>),
) -> (usize, usize) {
    let mut released = 0usize;
    let mut deferred = 0usize;
    for token in permitted {
        if settle_or_defer_arm_exec_predecessor(token, &mut attempt, &mut defer) {
            released += 1;
        } else {
            deferred += 1;
        }
    }
    (released, deferred)
}

/// Shared ARM child COW fault refill orchestration (HVF + soft A64, #4170 P0-4):
/// settles completed COW grants for the live child, inspects its stage-1 root
/// via [`arm_cow_fault_split`] to determine required split tables, computes the
/// exact refill count via [`carrick_hal::physical_grants::NativePhysicalGrants::cow_refill_count`],
/// publishes each missing COW grant through
/// [`carrick_hal::fork_stock::ForkStock::publish_native_cow_grant`], and reports
/// whether the pool now carries a ready grant serving `split_tables`.
///
/// Returns `Ok(None)` when `handle` is no longer a live non-quarantined child
/// in `stock` (refusal).
#[allow(clippy::too_many_arguments)]
pub fn supply_arm_child_cow_grants<T, C, L, V>(
    stock: &mut carrick_hal::fork_stock::ForkStock<T, C>,
    ledger: &mut L,
    venue: &V,
    handle: carrick_el1_abi::El1MmHandle,
    pool: &carrick_el1_abi::CowGrantPool,
    admission: carrick_el1_abi::CowSupplyAdmission,
    excluded: &carrick_sched_core::ExcludedEditor<'_>,
    fault_page: u64,
    mut allocate: impl FnMut(
        carrick_hal::GuestFrameOwner,
        std::sync::Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
    ) -> Result<
        (
            u64,
            carrick_hal::physical_grants::UnpublishedPhysicalGrant<C::Backing>,
        ),
        carrick_hal::TrapError,
    >,
    mut release_unused: impl FnMut(
        &C::Backing,
    ) -> Result<
        carrick_hal::physical_grants::PhysicalGrantRelease,
        carrick_hal::TrapError,
    >,
) -> Result<Option<bool>, carrick_hal::TrapError>
where
    T: carrick_hal::fork_stock::ChildAddressTags,
    C: carrick_hal::physical_grants::NativePreparedSupplyCustody,
    C::Backing: Send + 'static,
    L: carrick_hal::fork_stock::ForkTableLedger,
    V: carrick_hal::fork_stock::frame_venue::ForkFrameVenue + ?Sized,
{
    if stock.child_owner(handle.mm()) != Some(handle) || stock.is_quarantined(handle.mm()) {
        return Ok(None);
    }
    let Some(root) = stock.child_root(handle.mm()) else {
        return Err(carrick_hal::TrapError::Hypervisor(
            "native COW supply missing child root".into(),
        ));
    };
    stock.settle_native_cow_grants(ledger, handle, root, pool, excluded)?;
    // A first write into an armed block needs one grant carrying its split
    // tables (#2276); a page write refills table-less grants.
    let split_tables = arm_cow_fault_split(venue, root, fault_page).unwrap_or(0);
    let refill = carrick_hal::physical_grants::NativePhysicalGrants::<C::Backing>::cow_refill_count(
        pool,
        handle.mm().raw(),
        split_tables,
    );
    for _ in 0..refill {
        stock.publish_native_cow_grant(
            ledger,
            handle,
            root,
            pool,
            admission,
            excluded,
            split_tables,
            &mut allocate,
            &mut release_unused,
        )?;
    }
    let supplied = pool
        .ready(handle.mm().raw())
        .any(|grant| grant.serves(split_tables));
    Ok(Some(supplied))
}

/// Verdict of staging one ARM child backing-fault reply (#4170 P0-4).
#[derive(Debug)]
pub enum ArmChildBackingStage {
    /// Child handle/root is stale or quarantined: refuse the fault service.
    Refused,
    /// Fault page lies at or past the truncated/EOF publication length: deliver SIGBUS.
    Eof,
    /// Authenticated child staged (or `None` when the reservation window was already replaced).
    Staged(Option<carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn>),
}

/// Shared ARM child backing-reply staging orchestration (HVF + soft A64, #4170
/// P0-4): verifies live non-quarantined child ownership, computes bounded
/// `publication_len` and EOF, derives `data_len` and inventory permissions from
/// `window.protection`, and delegates to
/// [`carrick_hal::fork_stock::ForkStock::stage_native_backing_reply`].
#[allow(clippy::too_many_arguments)]
pub fn stage_arm_child_backing_reply<T, C, L>(
    stock: &mut carrick_hal::fork_stock::ForkStock<T, C>,
    ledger: &mut L,
    handle: carrick_el1_abi::El1MmHandle,
    root: carrick_guest_arch::RootGpa,
    reply_slot: &carrick_el1_abi::PortalGrantSlot,
    window: carrick_el1_abi::PortalGrantWindow,
    bytes: Option<&[u8]>,
    allocate: impl FnOnce(
        carrick_hal::GuestFrameOwner,
        std::sync::Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
        u64,
        carrick_hal::MemPerms,
        Option<&[u8]>,
    ) -> Result<
        carrick_hal::physical_grants::UnpublishedPhysicalGrant<C::Backing>,
        carrick_hal::TrapError,
    >,
    release_unused: impl FnOnce(
        &C::Backing,
    ) -> Result<
        carrick_hal::physical_grants::PhysicalGrantRelease,
        carrick_hal::TrapError,
    >,
) -> Result<ArmChildBackingStage, carrick_hal::TrapError>
where
    T: carrick_hal::fork_stock::ChildAddressTags,
    C: carrick_hal::physical_grants::NativePreparedSupplyCustody,
    C::Backing: Send + 'static,
    L: carrick_hal::fork_stock::ForkTableLedger,
{
    let publication_len = bytes.map_or(window.range.len(), |bytes| bytes.len() as u64);
    stage_arm_child_backing_reply_with_len(
        stock,
        ledger,
        handle,
        root,
        reply_slot,
        window,
        publication_len,
        bytes,
        allocate,
        release_unused,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn stage_arm_child_backing_reply_with_len<T, C, L>(
    stock: &mut carrick_hal::fork_stock::ForkStock<T, C>,
    ledger: &mut L,
    handle: carrick_el1_abi::El1MmHandle,
    root: carrick_guest_arch::RootGpa,
    reply_slot: &carrick_el1_abi::PortalGrantSlot,
    window: carrick_el1_abi::PortalGrantWindow,
    publication_len: u64,
    bytes: Option<&[u8]>,
    allocate: impl FnOnce(
        carrick_hal::GuestFrameOwner,
        std::sync::Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
        u64,
        carrick_hal::MemPerms,
        Option<&[u8]>,
    ) -> Result<
        carrick_hal::physical_grants::UnpublishedPhysicalGrant<C::Backing>,
        carrick_hal::TrapError,
    >,
    release_unused: impl FnOnce(
        &C::Backing,
    ) -> Result<
        carrick_hal::physical_grants::PhysicalGrantRelease,
        carrick_hal::TrapError,
    >,
) -> Result<ArmChildBackingStage, carrick_hal::TrapError>
where
    T: carrick_hal::fork_stock::ChildAddressTags,
    C: carrick_hal::physical_grants::NativePreparedSupplyCustody,
    C::Backing: Send + 'static,
    L: carrick_hal::fork_stock::ForkTableLedger,
{
    stage_arm_child_backing_reply_inner(
        stock,
        ledger,
        handle,
        root,
        reply_slot,
        window,
        publication_len,
        bytes,
        false,
        allocate,
        release_unused,
    )
}

/// Stage a `DescriptorOp::MapAlias` reply for a shared file window page
/// (`GrantPages::SharedWindow`, #1338, #4275).
#[allow(clippy::too_many_arguments)]
pub fn stage_arm_child_window_reply<T, C, L>(
    stock: &mut carrick_hal::fork_stock::ForkStock<T, C>,
    ledger: &mut L,
    handle: carrick_el1_abi::El1MmHandle,
    root: carrick_guest_arch::RootGpa,
    reply_slot: &carrick_el1_abi::PortalGrantSlot,
    window: carrick_el1_abi::PortalGrantWindow,
    publication_len: u64,
    allocate: impl FnOnce(
        carrick_hal::GuestFrameOwner,
        std::sync::Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
        u64,
        carrick_hal::MemPerms,
    ) -> Result<
        carrick_hal::physical_grants::UnpublishedPhysicalGrant<C::Backing>,
        carrick_hal::TrapError,
    >,
    release_unused: impl FnOnce(
        &C::Backing,
    ) -> Result<
        carrick_hal::physical_grants::PhysicalGrantRelease,
        carrick_hal::TrapError,
    >,
) -> Result<ArmChildBackingStage, carrick_hal::TrapError>
where
    T: carrick_hal::fork_stock::ChildAddressTags,
    C: carrick_hal::physical_grants::NativePreparedSupplyCustody,
    C::Backing: Send + 'static,
    L: carrick_hal::fork_stock::ForkTableLedger,
{
    stage_arm_child_backing_reply_inner(
        stock,
        ledger,
        handle,
        root,
        reply_slot,
        window,
        publication_len,
        None,
        true,
        |owner, rollback, data_len, perms, _| allocate(owner, rollback, data_len, perms),
        release_unused,
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_arm_child_backing_reply_inner<T, C, L>(
    stock: &mut carrick_hal::fork_stock::ForkStock<T, C>,
    ledger: &mut L,
    handle: carrick_el1_abi::El1MmHandle,
    root: carrick_guest_arch::RootGpa,
    reply_slot: &carrick_el1_abi::PortalGrantSlot,
    window: carrick_el1_abi::PortalGrantWindow,
    publication_len: u64,
    bytes: Option<&[u8]>,
    is_window: bool,
    allocate: impl FnOnce(
        carrick_hal::GuestFrameOwner,
        std::sync::Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
        u64,
        carrick_hal::MemPerms,
        Option<&[u8]>,
    ) -> Result<
        carrick_hal::physical_grants::UnpublishedPhysicalGrant<C::Backing>,
        carrick_hal::TrapError,
    >,
    release_unused: impl FnOnce(
        &C::Backing,
    ) -> Result<
        carrick_hal::physical_grants::PhysicalGrantRelease,
        carrick_hal::TrapError,
    >,
) -> Result<ArmChildBackingStage, carrick_hal::TrapError>
where
    T: carrick_hal::fork_stock::ChildAddressTags,
    C: carrick_hal::physical_grants::NativePreparedSupplyCustody,
    C::Backing: Send + 'static,
    L: carrick_hal::fork_stock::ForkTableLedger,
{
    if stock.child_owner(handle.mm()) != Some(handle)
        || stock.child_root(handle.mm()) != Some(root)
        || stock.is_quarantined(handle.mm())
    {
        return Ok(ArmChildBackingStage::Refused);
    }
    if window.fault_page >= window.range.start() + publication_len {
        return Ok(ArmChildBackingStage::Eof);
    }
    let data_len = publication_len.next_multiple_of(carrick_el1_abi::COW_GRANT_SIZE);
    let executable = window
        .protection
        .permits(carrick_el1_abi::ReservationProtection::EXECUTE);
    let inventory_perms = carrick_hal::MemPerms {
        read: true,
        write: window
            .protection
            .permits(carrick_el1_abi::ReservationProtection::WRITE),
        exec: executable,
    };
    let staged = if is_window {
        stock.stage_native_window_backing_reply(
            ledger,
            handle,
            root,
            reply_slot,
            window,
            publication_len,
            |owner, rollback| allocate(owner, rollback, data_len, inventory_perms, bytes),
            release_unused,
        )?
    } else {
        stock.stage_native_backing_reply(
            ledger,
            handle,
            root,
            reply_slot,
            window,
            publication_len,
            |owner, rollback| allocate(owner, rollback, data_len, inventory_perms, bytes),
            release_unused,
        )?
    };
    Ok(ArmChildBackingStage::Staged(staged))
}

#[cfg(test)]
#[path = "fork_crossing_tests.rs"]
mod tests;
