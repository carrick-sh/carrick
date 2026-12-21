//! Host engine for servicing in-guest EL1 metadata extent grant (`HVC #6`) requests.

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod native_service;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod return_settlement;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use carrick_hal::native_exec::NativeExecRegistrationError;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use native_service::NativeService;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use native_service::settle_native_cow;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use return_settlement::settle_native_exclusion_in;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub type NativeExecParts = carrick_hal::native_exec::NativeExecParts<crate::trap::GuestMappingPlan>;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub type NativeExecServiceRegistration =
    carrick_hal::native_exec::NativeExecServiceRegistration<crate::trap::GuestMappingPlan>;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) type NativeExecServiceDirectory =
    carrick_hal::native_exec::NativeExecServiceDirectory<crate::trap::GuestMappingPlan>;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use native_service::{NativeRootReplyLedger, NativeRootWaitLedger};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn take_native_service(
    custody: &Arc<crate::trap::CarrierVmCustody>,
    cpu: carrick_guest_arch::CpuId,
) -> Result<Option<NativeService>, TrapError> {
    native_service::take(custody, cpu)
}

use crate::host_mapping::{HostMappingKind, OwnedHostMapping};
use carrick_core_abi::NativeRootExit;
use carrick_el1_abi::{
    EL1_DYNAMIC_METADATA_BASE, EL1_DYNAMIC_METADATA_EXTENT_SIZE, EL1_DYNAMIC_METADATA_SIZE,
    ForkStockRefusal, GRANT_OP_FORK_STOCK, GRANT_OP_ROOT_EXIT, METADATA_GRANT_ERR_ALIGNMENT,
    METADATA_GRANT_ERR_DENIED, METADATA_GRANT_ERR_INVALID, METADATA_GRANT_ERR_NOT_FOUND,
    METADATA_GRANT_OP_ALLOC, METADATA_GRANT_OP_FREE, METADATA_GRANT_SUCCESS,
};
use carrick_el1_abi::{
    MetadataExtent, MetadataExtentResolver, MetadataResolutionError, PinnedMetadataExtent,
};
use carrick_hal::TrapError;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

// The stopped-CPU ABI readers are shared with the soft carrier.
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
use carrick_aarch64::stopped_abi::root_execution; // the root-terminal witness
// The AArch64 half of the fork-stock crossing is shared with the soft
// carrier (#4102 L6a-1).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use carrick_aarch64::fork_crossing::{
    ForkStockReply, StoppedForkCrossing, fork_custody_in_retained_region,
};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use carrick_aarch64::stopped_abi::{
    RetainedAbiRegion, StoppedAbiCrossing, diagnostic_stack_record, root_stack_record,
    stopped_execution, stopped_records,
};

/// Runtime-owned handback venue for an already enrolled parent wait.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub trait NativeWaitChannelWake: std::fmt::Debug + Send + Sync {
    fn complete_mm_wake(
        &self,
        zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
        effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >,
    );
    /// Publish an enrolled physical producer's exact owner release through
    /// the runtime's retained zone venue, including release-before-park.
    fn complete_physical_release(&self, handle: carrick_el1_abi::El1MmHandle) -> bool;
    fn wake(&self, mm: carrick_el1_abi::EntryMmKey, address: core::num::NonZeroU64) -> Option<u32>;
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn service_terminal_operation(
    custody: &Arc<crate::trap::CarrierVmCustody>,
    generation: Option<crate::trap::CarrierVmGeneration>,
    cpu: carrick_guest_arch::CpuId,
    op: u64,
    args: [u64; 3],
    ttbr0: u64,
) -> Result<[u64; 4], TrapError> {
    use carrick_el1_abi::{
        GRANT_OP_CHILD_RECLAIM, GRANT_OP_CHILD_RETIRE, METADATA_GRANT_ERR_DENIED,
    };
    if !request_has_live_vm(custody, generation) {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    }
    let Some(region) = retained_abi_region(custody) else {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    };
    if op == GRANT_OP_CHILD_RECLAIM {
        let Some(live_generation) = custody.live_generation() else {
            return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
        };
        let mut stock = custody.fork_stock.lock();
        let inventory = stock.inventory();
        let mut ledger = crate::fork_stock::fork_table_accounting(custody);
        let resolver = HostMetadataExtentResolver {
            custody,
            generation: live_generation,
        };
        let mut sink = carrick_hal::fork_stock::DropReleases::new(stock.owner.carrier());
        // SAFETY: `custody.ledger()` retains the stock's read-write table
        // arenas and lifecycle extent under `stock`'s lock.
        let reply = match unsafe {
            carrick_aarch64::fork_crossing::serve_child_reclaim(
                &mut stock.owner,
                &mut ledger,
                custody.ledger(),
                &resolver,
                inventory.as_deref(),
                region,
                cpu,
                args,
                ttbr0,
                &mut sink,
            )
        } {
            Ok(mut reply) => {
                if reply[0] == METADATA_GRANT_SUCCESS
                    && let Some((_, zone)) = stopped_records(region, cpu)
                {
                    let (predecessors_released, _) = drain_native_exec_predecessors_locked(
                        custody,
                        &mut stock,
                        &mut ledger,
                        region,
                        zone,
                    );
                    reply[1] = reply[1].saturating_add(predecessors_released as u64);
                }
                reply
            }
            Err(carrick_hal::fork_stock::ForkStockServiceError::BrokenRelease(broken)) => {
                broken_release_ends_the_carrier("fork quarantine", broken);
            }
            Err(_) => [METADATA_GRANT_ERR_DENIED, 0, 0, 0],
        };
        return Ok(reply);
    }
    if op != GRANT_OP_CHILD_RETIRE {
        let wake = custody.native_wait_channel_wake.lock().clone();
        return Ok(carrick_aarch64::fork_crossing::serve_wait_channel_wake(
            region,
            cpu,
            args,
            ttbr0,
            |mm, address| wake.as_ref().and_then(|wake| wake.wake(mm, address)),
        ));
    }
    let Some(wake) = custody.native_wait_channel_wake.lock().clone() else {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    };
    let deliver = |zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| wake.complete_mm_wake(zone, effects);
    if !request_has_live_vm(custody, generation) {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    }
    let mut settlement = return_settlement::HvfExclusionSettlement::new(
        custody,
        carrick_el1_abi::cow_grant_pool_host(),
        carrick_el1_abi::zone_tables().map(|zone| (region, zone)),
    );
    // SAFETY: `cpu` is synchronously stopped at its op-5 crossing and
    // exclusively owns its stack-resident `NativeChildRetire` record.
    let mut crossing = unsafe { StoppedAbiCrossing::new(region, cpu) };
    let outcome = carrick_aarch64::fork_crossing::serve_child_retire(
        &mut crossing,
        custody.ledger(),
        &custody.return_settlement,
        args,
        ttbr0,
        &deliver,
        |execution, retire| {
            custody
                .fork_stock
                .lock()
                .owner
                .authenticate_child_retire(execution, retire)
        },
        &mut settlement,
        |_region, _committed, excluded| {
            if let Some(pool) = carrick_el1_abi::cow_grant_pool_host() {
                pool.release_mm(excluded);
            }
        },
        |region, zone, committed| {
            let adopted = custody
                .native_exec_predecessors
                .lock()
                .permit_for_retiring_child(committed);
            if let Some(permitted) = adopted {
                carrick_aarch64::fork_crossing::settle_or_defer_arm_exec_predecessor(
                    permitted,
                    |permitted| settle_native_exec_predecessor(custody, region, zone, permitted),
                    |permitted| {
                        custody
                            .native_exec_predecessors
                            .lock()
                            .defer_permitted(permitted);
                    },
                );
            }
        },
        |committed| {
            custody
                .native_exec_preparations
                .lock()
                .abandon_settling_incarnation(
                    committed.owner().mm(),
                    committed.owner().incarnation(),
                );
        },
        |auth| {
            custody
                .fork_stock
                .lock()
                .owner
                .commit_authenticated_child_retire(auth)
        },
    )?;
    Ok(outcome.wire_reply())
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn settle_native_exec_predecessor_locked(
    custody: &crate::trap::CarrierVmCustody,
    stock: &mut crate::fork_stock::ForkStockHostCustody,
    ledger: &mut impl carrick_hal::fork_stock::ForkTableLedger,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
    permitted: carrick_hal::fork_stock::PermittedExecPredecessor<carrick_hal::asid::AsidGeneration>,
) -> carrick_aarch64::fork_crossing::ExecPredecessorRelease<carrick_hal::asid::AsidGeneration> {
    use carrick_aarch64::fork_crossing::ExecPredecessorRelease;
    let Some(generation) = custody.live_generation() else {
        return ExecPredecessorRelease::Refused(permitted);
    };
    let Some(inventory) = stock.inventory() else {
        return ExecPredecessorRelease::Refused(permitted);
    };
    let resolver = HostMetadataExtentResolver {
        custody,
        generation,
    };
    let mut sink = carrick_hal::fork_stock::DropReleases::new(stock.owner.carrier());
    // SAFETY: all stock table pages belong to `custody.ledger()`.
    let settled = unsafe {
        carrick_aarch64::fork_crossing::settle_arm_exec_predecessor(
            &mut stock.owner,
            ledger,
            custody.ledger(),
            &mut sink,
            &resolver,
            &*inventory,
            region,
            zone,
            permitted,
        )
    };
    match settled {
        Ok(outcome) => outcome,
        Err((
            _permitted,
            carrick_hal::fork_stock::ForkStockServiceError::BrokenRelease(broken),
        )) => {
            broken_release_ends_the_carrier("exec predecessor", broken);
        }
        Err((permitted, _)) => ExecPredecessorRelease::Refused(permitted),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn settle_native_exec_predecessor(
    custody: &crate::trap::CarrierVmCustody,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
    permitted: carrick_hal::fork_stock::PermittedExecPredecessor<carrick_hal::asid::AsidGeneration>,
) -> carrick_aarch64::fork_crossing::ExecPredecessorRelease<carrick_hal::asid::AsidGeneration> {
    let mut stock = custody.fork_stock.lock();
    let mut ledger = crate::fork_stock::fork_table_accounting(custody);
    settle_native_exec_predecessor_locked(custody, &mut stock, &mut ledger, region, zone, permitted)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn drain_native_exec_predecessors_locked(
    custody: &crate::trap::CarrierVmCustody,
    stock: &mut crate::fork_stock::ForkStockHostCustody,
    ledger: &mut impl carrick_hal::fork_stock::ForkTableLedger,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
) -> (usize, usize) {
    let permitted = custody.native_exec_predecessors.lock().take_permitted();
    if permitted.is_empty() {
        return (0, 0);
    }
    carrick_aarch64::fork_crossing::drain_arm_exec_predecessors(
        permitted,
        |receipt| {
            settle_native_exec_predecessor_locked(custody, stock, ledger, region, zone, receipt)
        },
        |receipt| {
            custody
                .native_exec_predecessors
                .lock()
                .defer_permitted(receipt)
        },
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn drain_native_exec_predecessors(
    custody: &crate::trap::CarrierVmCustody,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
) -> (usize, usize) {
    let permitted = custody.native_exec_predecessors.lock().take_permitted();
    if permitted.is_empty() {
        return (0, 0);
    }
    carrick_aarch64::fork_crossing::drain_arm_exec_predecessors(
        permitted,
        |receipt| settle_native_exec_predecessor(custody, region, zone, receipt),
        |receipt| {
            custody
                .native_exec_predecessors
                .lock()
                .defer_permitted(receipt)
        },
    )
}

pub const MAX_DYNAMIC_EXTENT_SLOTS: usize = 128;

/// Guest allocator grants and returns. Carrier-retained ABI storage has its
/// own lifetime authority and is excluded from this allocator population.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct MetadataGrantStats {
    pub grants_requested: u64,
    pub grants_succeeded: u64,
    pub grants_denied: u64,
    pub returns_completed: u64,
    pub bytes_granted: u64,
    pub bytes_returned: u64,
    /// Synchronous allocator ALLOC/FREE traps, excluding process crossings.
    pub inline_hvc_traps: u64,
}

pub use carrick_hal::retained_metadata::RetainedMetadataBacking;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use carrick_hal::retained_metadata::RetainedMetadataMapper as _;

#[derive(::core::fmt::Debug)]
enum MetadataBacking {
    Allocated(OwnedHostMapping),
    Retained(Arc<dyn RetainedMetadataBacking>),
}
// SAFETY: this wrapper shares only ownership and raw addresses, never Rust
// references to the bytes. All access requires the metadata consumer's locks;
// the final Arc drops the mapping after every pin has released ownership.
unsafe impl Send for MetadataBacking {}
unsafe impl Sync for MetadataBacking {}
impl MetadataBacking {
    fn as_ptr(&self) -> *mut u8 {
        match self {
            Self::Allocated(mapping) => mapping.as_ptr(),
            Self::Retained(owner) => owner.host_base().as_mut_ptr(),
        }
    }
    fn len(&self) -> usize {
        match self {
            Self::Allocated(mapping) => mapping.len(),
            Self::Retained(owner) => owner.mapped_len(),
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct MetadataPublication {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    identity: crate::trap::CarrierStage2RecordIdentity,
}

#[derive(::core::fmt::Debug)]
struct GrantedSlotRecord {
    backing: Arc<MetadataBacking>,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    identity: crate::trap::CarrierStage2RecordIdentity,
    num_slots: usize,
    token: u64,
    generation: u64,
}

// SAFETY: each variant owns stable, synchronized storage for its entire lifetime.
unsafe impl RetainedMetadataBacking for MetadataBacking {
    fn host_base(&self) -> carrick_guest_mem::HostVa {
        carrick_guest_mem::HostVa::new(self.as_ptr() as usize)
    }
    fn mapped_len(&self) -> usize {
        self.len()
    }
}

/// A pin retains the exact mapping even after VM teardown removes its grant
/// record. Ordinary grant return is refused before stage-2 unmap while pinned.
pub struct HostMetadataExtentPin {
    extent: MetadataExtent,
    base: core::ptr::NonNull<u8>,
    _backing: Arc<MetadataBacking>,
}

// SAFETY: `Arc<MetadataBacking>` retains the stable host mapping until drop;
// concurrent metadata readers/writers synchronize through atomic ABI fields.
unsafe impl Send for HostMetadataExtentPin {}
unsafe impl Sync for HostMetadataExtentPin {}

// SAFETY: the Arc owns the mapped bytes. Normal return checks outstanding pins;
// VM destruction can remove stage-2 mappings but cannot destroy this host owner.
unsafe impl PinnedMetadataExtent for HostMetadataExtentPin {
    fn extent(&self) -> MetadataExtent {
        self.extent
    }
    fn host_base(&self) -> core::ptr::NonNull<u8> {
        self.base
    }
}

/// Bound to the custody object and exact live generation that issued grants.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub struct HostMetadataExtentResolver<'a> {
    pub(crate) custody: &'a crate::trap::CarrierVmCustody,
    pub(crate) generation: crate::trap::CarrierVmGeneration,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl MetadataExtentResolver for HostMetadataExtentResolver<'_> {
    type Pin = HostMetadataExtentPin;
    fn pin(&self, extent: MetadataExtent) -> Result<Self::Pin, MetadataResolutionError> {
        if !request_has_live_vm(self.custody, Some(self.generation)) {
            return Err(MetadataResolutionError::StaleOwner);
        }
        metadata_aperture(self.custody)
            .lock()
            .pin_extent(extent, self.generation.0)
    }
}

/// Exact carrier control mapping and dynamic-extent resolver lifetime.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(::core::clone::Clone)]
pub struct CarrierMetadataAccess {
    carrier: Arc<crate::trap::PersistentCarrierMappings>,
    generation: crate::trap::CarrierVmGeneration,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl CarrierMetadataAccess {
    pub(crate) fn new(carrier: Arc<crate::trap::PersistentCarrierMappings>) -> Option<Self> {
        let generation = carrier.custody.live_generation()?;
        let access = Self {
            carrier,
            generation,
        };
        let region = access.region().ok()?;
        carrick_hal::host_residency::install_host_residency_resolver(
            region.as_ptr() as usize,
            Arc::new(
                carrick_hal::host_residency::WeakHostMetadataPinResolver::new(
                    &access.carrier,
                    generation,
                ),
            ),
        );
        Some(access)
    }

    pub fn install_completion_wake(
        &self,
        wake: Arc<dyn carrick_el1_abi::MetadataCompletionWake>,
    ) -> Result<(), MetadataResolutionError> {
        self.region()?;
        *self.carrier.custody.metadata_completion.lock() = Some(wake);
        Ok(())
    }

    pub fn install_native_wait_channel_wake(
        &self,
        wake: Arc<dyn NativeWaitChannelWake>,
    ) -> Result<(), MetadataResolutionError> {
        self.region()?;
        *self.carrier.custody.native_wait_channel_wake.lock() = Some(wake);
        Ok(())
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_sched_core::ZoneNamespaceSource for CarrierMetadataAccess {
    fn record_namespace_ids(
        &self,
        control_slot: u64,
        lifecycle_page: u64,
    ) -> Result<Option<carrick_sched_core::ZoneNamespaceIds>, carrick_sched_core::ParkedSnapshotBusy>
    {
        if lifecycle_page == 0 {
            return Ok(None);
        }
        if self.carrier.custody.live_generation() != Some(self.generation) {
            return Ok(None);
        }
        let Some(region) = retained_abi_region(&self.carrier.custody) else {
            return Ok(None);
        };
        let Ok((control_ptr, _control_pin)) =
            native_service::retain_ring_record::<carrick_el1_abi::ThreadControlSlot>(
                &self.carrier.custody,
                region,
                carrick_guest_arch::KernelVa::new(control_slot),
            )
        else {
            return Ok(None);
        };
        if !control_ptr.as_ptr().is_aligned()
            || self.carrier.custody.live_generation() != Some(self.generation)
        {
            return Ok(None);
        }
        let Ok((page_ptr, _page_pin)) =
            native_service::retain_ring_record::<carrick_el1_abi::ThreadLifecyclePage>(
                &self.carrier.custody,
                region,
                carrick_guest_arch::KernelVa::new(lifecycle_page),
            )
        else {
            return Ok(None);
        };
        if !page_ptr.as_ptr().is_aligned()
            || self.carrier.custody.live_generation() != Some(self.generation)
        {
            return Ok(None);
        }
        // SAFETY: `retain_ring_record` proved bounds and retained backing for
        // `page_ptr` and `control_ptr` (held live by `_page_pin`/`_control_pin`
        // or the retained ABI region), alignment was verified above, and the
        // accessors perform only atomic loads.
        let page = unsafe { page_ptr.as_ref() };
        let control = unsafe { control_ptr.as_ref() };
        let Some(namespace) = page.visible_namespace() else {
            return Ok(None);
        };
        let Some(member) = control.visible_tid().and_then(core::num::NonZeroU32::new) else {
            return Ok(None);
        };
        let group = page.root_identity().map(|id| id.pid());
        let credentials = control.credentials()?;
        if self.carrier.custody.live_generation() != Some(self.generation) {
            return Ok(None);
        }
        Ok(Some(carrick_sched_core::ZoneNamespaceIds {
            namespace,
            member,
            group,
            credentials,
        }))
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_aarch64::persistent::Aarch64CarrierMetadata for CarrierMetadataAccess {
    fn carrier_identity(&self) -> core::num::NonZeroU64 {
        self.carrier.custody.transfer_carrier
    }

    fn guest_cow_settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
        Some(Arc::new(crate::trap::CarrierGuestCowSettlement::new(
            Arc::clone(&self.carrier),
        )))
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_hal::retained_metadata::RetainedMetadataMapper for CarrierMetadataAccess {
    type Extent = RetainedMetadataMapping;

    /// Map the existing ABI storage into the carrier's EL1-only metadata
    /// aperture. Stage-1 already covers this aperture; stage-2 publication and
    /// its inventory entry commit together before the extent is returned.
    fn map_retained(
        &self,
        backing: Arc<dyn RetainedMetadataBacking>,
    ) -> Result<RetainedMetadataMapping, MetadataResolutionError> {
        let extent = metadata_aperture(&self.carrier.custody)
            .lock()
            .install_retained_using(
                &self.carrier.custody,
                self.generation,
                backing,
                map_metadata_backing,
            )?;
        Ok(RetainedMetadataMapping {
            access: self.clone(),
            extent,
        })
    }

    /// The returned address is borrowed from this retained carrier mapping.
    fn region(&self) -> Result<core::ptr::NonNull<u8>, MetadataResolutionError> {
        if self.carrier.custody.live_generation() != Some(self.generation) {
            return Err(MetadataResolutionError::StaleOwner);
        }
        self.carrier
            .host_pointer(
                carrick_el1_abi::EL1_REGION_BASE,
                carrick_el1_abi::EL1_REGION_SIZE as usize,
            )
            .ok_or(MetadataResolutionError::StaleOwner)
    }
}

/// Authority to retire one retained mapping in its exact carrier. Dropping
/// this handle cannot release live backing: custody keeps it through VM
/// destruction. Consumers pin the extent while any EL1 reference can reach it.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub struct RetainedMetadataMapping {
    access: CarrierMetadataAccess,
    extent: MetadataExtent,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_hal::retained_metadata::RetainedMetadataExtent for RetainedMetadataMapping {
    type Pin = HostMetadataExtentPin;

    fn pin(&self) -> Result<HostMetadataExtentPin, MetadataResolutionError> {
        self.access.pin(self.extent)
    }

    /// Pins exclude retirement; failed unmaps keep the mapping and its backing
    /// available for another retirement attempt.
    fn try_retire(self) -> Result<(), Self> {
        let status =
            if request_has_live_vm(&self.access.carrier.custody, Some(self.access.generation)) {
                metadata_aperture(&self.access.carrier.custody)
                    .lock()
                    .retire_retained_using(self.extent, self.access.generation.0, |record| {
                        retire_metadata_record_using(
                            &self.access.carrier.custody,
                            record.identity,
                            |ipa, len| {
                                let rc = unsafe { crate::trap::inventory_stage2_unmap(ipa, len) };
                                if rc == 0 {
                                    Ok(())
                                } else {
                                    Err(crate::trap::CarrierStage2BackendError::HvReturn(rc.raw()))
                                }
                            },
                        )
                    })
            } else {
                METADATA_GRANT_ERR_DENIED
            };
        if status == METADATA_GRANT_SUCCESS {
            Ok(())
        } else {
            Err(self)
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl MetadataExtentResolver for CarrierMetadataAccess {
    type Pin = HostMetadataExtentPin;
    fn pin(&self, extent: MetadataExtent) -> Result<Self::Pin, MetadataResolutionError> {
        HostMetadataExtentResolver {
            custody: &self.carrier.custody,
            generation: self.generation,
        }
        .pin(extent)
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_hal::host_residency::HostMetadataPinOwner for crate::trap::PersistentCarrierMappings {
    type Generation = crate::trap::CarrierVmGeneration;

    fn pin_dynamic_in(
        &self,
        generation: crate::trap::CarrierVmGeneration,
        extent: MetadataExtent,
    ) -> Result<carrick_hal::host_residency::DynamicResidencyPin, MetadataResolutionError> {
        HostMetadataExtentResolver {
            custody: &self.custody,
            generation,
        }
        .pin(extent)
        .map(carrick_hal::host_residency::DynamicResidencyPin::new)
    }
}

// Backing ownership moves only under its carrier aperture lock; access is synchronized by
// the guest allocator and the record is retained until stage-2 unmap succeeds.
unsafe impl Send for GrantedSlotRecord {}

#[derive(::core::fmt::Debug)]
pub(crate) struct HostApertureState {
    occupied_bitmap: [u64; 2],
    slots: [Option<GrantedSlotRecord>; MAX_DYNAMIC_EXTENT_SLOTS],
}

impl HostApertureState {
    pub(crate) const fn new() -> Self {
        Self {
            occupied_bitmap: [0; 2],
            slots: [const { None }; MAX_DYNAMIC_EXTENT_SLOTS],
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn install_retained_using(
        &mut self,
        custody: &crate::trap::CarrierVmCustody,
        generation: crate::trap::CarrierVmGeneration,
        backing: Arc<dyn RetainedMetadataBacking>,
        map: impl FnOnce(crate::trap::CarrierStage2RecordSpec) -> carrick_aarch64::stage2::Stage2Status,
    ) -> Result<MetadataExtent, MetadataResolutionError> {
        if !request_has_live_vm(custody, Some(generation)) {
            return Err(MetadataResolutionError::StaleOwner);
        }
        self.install_backing_using(
            MetadataBacking::Retained(backing),
            generation.0,
            |host, ipa, len, token| {
                publish_backing_using(custody, generation, host, ipa, len, token, map)
            },
        )
        // `begin_destroy` can end this generation between the check above
        // and the stage-2 record's admission, which then refuses it, and
        // the slot code reports any refusal as `Busy`. A generation never
        // lives again once it is destroying, so a refusal it no longer
        // outlives is that stale generation, never a missing slot (never
        // the shared provider's ENOMEM, #3085).
        .map_err(|error| {
            if request_has_live_vm(custody, Some(generation)) {
                error
            } else {
                MetadataResolutionError::StaleOwner
            }
        })
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn install_backing_using(
        &mut self,
        backing: MetadataBacking,
        generation: u64,
        publish: impl FnOnce(
            usize,
            u64,
            usize,
            u64,
        ) -> Result<MetadataPublication, MetadataResolutionError>,
    ) -> Result<MetadataExtent, MetadataResolutionError> {
        let granule = 16384;
        let len = backing.len();
        let host = backing.as_ptr() as usize;
        if len == 0
            || len > EL1_DYNAMIC_METADATA_SIZE as usize
            || !len.is_multiple_of(granule)
            || host == 0
            || !host.is_multiple_of(granule)
            || host.checked_add(len).is_none()
        {
            return Err(MetadataResolutionError::InvalidExtent);
        }
        let token = reserve_metadata_token(&NEXT_TOKEN).ok_or(MetadataResolutionError::Busy)?;
        let count = len.div_ceil(EL1_DYNAMIC_METADATA_EXTENT_SIZE);
        let slot = self
            .find_and_reserve_slots(count)
            .ok_or(MetadataResolutionError::Busy)?;
        let ipa = EL1_DYNAMIC_METADATA_BASE + (slot * EL1_DYNAMIC_METADATA_EXTENT_SIZE) as u64;
        let MetadataPublication {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            identity,
        } = match publish(host, ipa, len, token) {
            Ok(identity) => identity,
            Err(_) => {
                self.unreserve_slots(slot, count);
                return Err(MetadataResolutionError::Busy);
            }
        };
        self.commit_grant(
            slot,
            GrantedSlotRecord {
                backing: Arc::new(backing),
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                identity,
                num_slots: count,
                token,
                generation,
            },
        );
        MetadataExtent::new(ipa, len as u64, token).ok_or(MetadataResolutionError::InvalidExtent)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn install_fork_lifecycle_using(
        &mut self,
        generation: u64,
        publish: impl FnOnce(
            usize,
            u64,
            usize,
            u64,
        ) -> Result<MetadataPublication, MetadataResolutionError>,
    ) -> Result<MetadataExtent, MetadataResolutionError> {
        // Fork slots keep these bytes reachable for the carrier lifetime.
        // They are retained ABI storage, not a grant the guest allocator can
        // admit or return. The existing aperture owner keeps the exact token
        // and backing until retained retirement or successful VM destruction.
        let backing = MetadataBacking::Retained(Arc::new(MetadataBacking::Allocated(
            allocate_metadata_backing(EL1_DYNAMIC_METADATA_EXTENT_SIZE)
                .map_err(|_| MetadataResolutionError::Busy)?,
        )));
        self.install_backing_using(backing, generation, publish)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn commit_grant(&mut self, slot: usize, record: GrantedSlotRecord) {
        if matches!(record.backing.as_ref(), MetadataBacking::Allocated(_)) {
            GRANTS_SUCCEEDED.fetch_add(1, Ordering::Relaxed);
            BYTES_GRANTED.fetch_add(record.backing.len() as u64, Ordering::Relaxed);
        }
        self.slots[slot] = Some(record);
    }

    fn pin_extent(
        &self,
        extent: MetadataExtent,
        generation: u64,
    ) -> Result<HostMetadataExtentPin, MetadataResolutionError> {
        let offset = extent
            .base()
            .checked_sub(EL1_DYNAMIC_METADATA_BASE)
            .filter(|offset| offset.is_multiple_of(EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64))
            .ok_or(MetadataResolutionError::InvalidExtent)?;
        let slot = usize::try_from(offset / EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64)
            .map_err(|_| MetadataResolutionError::InvalidExtent)?;
        let record = self
            .slots
            .get(slot)
            .and_then(Option::as_ref)
            .ok_or(MetadataResolutionError::StaleOwner)?;
        if record.generation != generation || record.token != extent.token() {
            return Err(MetadataResolutionError::StaleOwner);
        }
        if record.backing.len() as u64 != extent.len() {
            return Err(MetadataResolutionError::InvalidExtent);
        }
        Ok(HostMetadataExtentPin {
            extent,
            base: core::ptr::NonNull::new(record.backing.as_ptr())
                .ok_or(MetadataResolutionError::InvalidExtent)?,
            _backing: Arc::clone(&record.backing),
        })
    }

    fn return_extent_using(
        &mut self,
        slot: usize,
        size: usize,
        token: u64,
        generation: u64,
        unmap: impl FnOnce(&GrantedSlotRecord) -> bool,
    ) -> u64 {
        if self
            .slots
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|record| matches!(record.backing.as_ref(), MetadataBacking::Retained(_)))
        {
            return METADATA_GRANT_ERR_DENIED;
        }
        let status = self.retire_extent_using(slot, size, token, generation, unmap);
        if status == METADATA_GRANT_SUCCESS {
            RETURNS_COMPLETED.fetch_add(1, Ordering::Relaxed);
            BYTES_RETURNED.fetch_add(size as u64, Ordering::Relaxed);
        }
        status
    }

    fn retire_retained_using(
        &mut self,
        extent: MetadataExtent,
        generation: u64,
        unmap: impl FnOnce(&GrantedSlotRecord) -> bool,
    ) -> u64 {
        let Some(offset) = extent.base().checked_sub(EL1_DYNAMIC_METADATA_BASE) else {
            return METADATA_GRANT_ERR_INVALID;
        };
        if !offset.is_multiple_of(EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64) {
            return METADATA_GRANT_ERR_INVALID;
        }
        let Ok(slot) = usize::try_from(offset / EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64) else {
            return METADATA_GRANT_ERR_INVALID;
        };
        if !self
            .slots
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|record| matches!(record.backing.as_ref(), MetadataBacking::Retained(_)))
        {
            return METADATA_GRANT_ERR_NOT_FOUND;
        }
        let Ok(size) = usize::try_from(extent.len()) else {
            return METADATA_GRANT_ERR_INVALID;
        };
        self.retire_extent_using(slot, size, extent.token(), generation, unmap)
    }

    fn retire_extent_using(
        &mut self,
        slot: usize,
        size: usize,
        token: u64,
        generation: u64,
        unmap: impl FnOnce(&GrantedSlotRecord) -> bool,
    ) -> u64 {
        let Some(record) = self.slots.get(slot).and_then(Option::as_ref) else {
            return METADATA_GRANT_ERR_NOT_FOUND;
        };
        if record.backing.len() != size || record.token != token || record.generation != generation
        {
            return METADATA_GRANT_ERR_INVALID;
        }
        if Arc::strong_count(&record.backing) != 1 {
            return METADATA_GRANT_ERR_DENIED;
        }
        if !unmap(record) {
            return METADATA_GRANT_ERR_DENIED;
        }
        let count = record.num_slots;
        self.slots[slot] = None;
        self.unreserve_slots(slot, count);
        METADATA_GRANT_SUCCESS
    }

    /// Called only after the exact VM generation has been destroyed by HVF.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn release_destroyed_vm(
        &mut self,
        generation: u64,
        mut retire: impl FnMut(crate::trap::CarrierStage2RecordIdentity),
    ) {
        for i in 0..self.slots.len() {
            if let Some(record) = &self.slots[i]
                && record.generation == generation
            {
                let count = record.num_slots;
                retire(record.identity);
                self.slots[i] = None;
                self.unreserve_slots(i, count);
            }
        }
    }

    fn is_slot_occupied(&self, slot: usize) -> bool {
        if slot < 64 {
            (self.occupied_bitmap[0] & (1u64 << slot)) != 0
        } else if slot < 128 {
            (self.occupied_bitmap[1] & (1u64 << (slot - 64))) != 0
        } else {
            true
        }
    }

    /// Atomically find and reserve `num_slots` contiguous unoccupied slots.
    fn find_and_reserve_slots(&mut self, num_slots: usize) -> Option<usize> {
        if num_slots == 0 || num_slots > MAX_DYNAMIC_EXTENT_SLOTS {
            return None;
        }
        let max_start = MAX_DYNAMIC_EXTENT_SLOTS - num_slots;
        for start in 0..=max_start {
            let mut all_free = true;
            for s in start..start + num_slots {
                if self.is_slot_occupied(s) {
                    all_free = false;
                    break;
                }
            }
            if all_free {
                self.reserve_slots(start, num_slots);
                return Some(start);
            }
        }
        None
    }

    fn reserve_slots(&mut self, start: usize, num_slots: usize) {
        for s in start..start + num_slots {
            if s < 64 {
                self.occupied_bitmap[0] |= 1u64 << s;
            } else if s < 128 {
                self.occupied_bitmap[1] |= 1u64 << (s - 64);
            }
        }
    }

    fn unreserve_slots(&mut self, start: usize, num_slots: usize) {
        for s in start..start + num_slots {
            if s < 64 {
                self.occupied_bitmap[0] &= !(1u64 << s);
            } else if s < 128 {
                self.occupied_bitmap[1] &= !(1u64 << (s - 64));
            }
        }
    }
}

static GRANTS_REQUESTED: AtomicU64 = AtomicU64::new(0);
static GRANTS_SUCCEEDED: AtomicU64 = AtomicU64::new(0);
static GRANTS_DENIED: AtomicU64 = AtomicU64::new(0);
static RETURNS_COMPLETED: AtomicU64 = AtomicU64::new(0);
static BYTES_GRANTED: AtomicU64 = AtomicU64::new(0);
static BYTES_RETURNED: AtomicU64 = AtomicU64::new(0);
static INLINE_HVC_TRAPS: AtomicU64 = AtomicU64::new(0);

static FAILPOINT_DENY_NEXT: AtomicBool = AtomicBool::new(false);
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

fn reserve_metadata_token(counter: &AtomicU64) -> Option<u64> {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |token| {
            if token == 0 || token == u64::MAX {
                None
            } else {
                Some(token + 1)
            }
        })
        .ok()
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn metadata_aperture(custody: &crate::trap::CarrierVmCustody) -> &Mutex<HostApertureState> {
    &custody.metadata_aperture
}

fn allocate_metadata_backing(size: usize) -> Result<OwnedHostMapping, std::io::Error> {
    OwnedHostMapping::map_shared_anon(size, HostMappingKind::SharedAnon)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn publish_metadata_mapping_using(
    custody: &crate::trap::CarrierVmCustody,
    spec: crate::trap::CarrierStage2RecordSpec,
    map: impl FnOnce(crate::trap::CarrierStage2RecordIdentity) -> carrick_aarch64::stage2::Stage2Status,
) -> Result<crate::trap::CarrierStage2RecordIdentity, TrapError> {
    custody.publish_stage2_record_using(spec, map)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn retire_metadata_record_using(
    custody: &crate::trap::CarrierVmCustody,
    identity: crate::trap::CarrierStage2RecordIdentity,
    unmap: impl FnOnce(u64, usize) -> Result<(), crate::trap::CarrierStage2BackendError>,
) -> bool {
    use crate::trap::CarrierStage2RetireOutcome;
    match custody.retire_stage2_record_using(identity, unmap) {
        CarrierStage2RetireOutcome::RetiredUnmapped
        | CarrierStage2RetireOutcome::TerminalizedByVmDestroy => {
            custody.remove_terminal_stage2_record(identity).is_some()
        }
        _ => false,
    }
}

/// Install carrier-lifetime fork storage through the aperture's existing owner.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn install_fork_lifecycle(
    custody: &crate::trap::CarrierVmCustody,
    generation: crate::trap::CarrierVmGeneration,
) -> Result<MetadataExtent, MetadataResolutionError> {
    if !request_has_live_vm(custody, Some(generation)) {
        return Err(MetadataResolutionError::StaleOwner);
    }
    metadata_aperture(custody)
        .lock()
        .install_fork_lifecycle_using(generation.0, |host, ipa, len, token| {
            publish_backing_using(
                custody,
                generation,
                host,
                ipa,
                len,
                token,
                map_metadata_backing,
            )
        })
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn map_metadata_backing(
    spec: crate::trap::CarrierStage2RecordSpec,
) -> carrick_aarch64::stage2::Stage2Status {
    // SAFETY: the aperture owner retains the validated backing and reservation
    // through the inventory's rollback-capable stage-2 publication.
    unsafe {
        crate::trap::inventory_stage2_map(
            spec.host_addr as *mut std::ffi::c_void,
            spec.ipa,
            spec.len,
            spec.perms,
        )
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn publish_backing_using(
    custody: &crate::trap::CarrierVmCustody,
    generation: crate::trap::CarrierVmGeneration,
    host: usize,
    ipa: u64,
    len: usize,
    token: u64,
    map: impl FnOnce(crate::trap::CarrierStage2RecordSpec) -> carrick_aarch64::stage2::Stage2Status,
) -> Result<MetadataPublication, MetadataResolutionError> {
    let spec = crate::trap::CarrierStage2RecordSpec {
        vm_generation: generation,
        ipa,
        len,
        host_addr: host,
        mapped: true,
        backend_map_installed: true,
        release_ipa: false,
        perms: 3,
        logical_owner: Some(crate::trap::CarrierLogicalOwner {
            id: token,
            generation: token,
        }),
    };
    publish_metadata_mapping_using(custody, spec, |_| map(spec))
        .map(|identity| MetadataPublication { identity })
        .map_err(|_| MetadataResolutionError::Busy)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn note_inline_metadata_trap(op: u64) {
    // Process custody shares HVC #6 with the legacy allocator operations.
    // Only synchronous allocator operations violate the mailbox contract.
    if matches!(op, METADATA_GRANT_OP_ALLOC | METADATA_GRANT_OP_FREE) {
        INLINE_HVC_TRAPS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Return a snapshot of metadata grant counters.
pub fn metadata_grant_stats() -> MetadataGrantStats {
    MetadataGrantStats {
        grants_requested: GRANTS_REQUESTED.load(Ordering::Relaxed),
        grants_succeeded: GRANTS_SUCCEEDED.load(Ordering::Relaxed),
        grants_denied: GRANTS_DENIED.load(Ordering::Relaxed),
        returns_completed: RETURNS_COMPLETED.load(Ordering::Relaxed),
        bytes_granted: BYTES_GRANTED.load(Ordering::Relaxed),
        bytes_returned: BYTES_RETURNED.load(Ordering::Relaxed),
        inline_hvc_traps: INLINE_HVC_TRAPS.load(Ordering::Relaxed),
    }
}

/// Arm failpoint to deny the next metadata extent allocation request.
pub fn arm_deny_next_metadata_grant() {
    FAILPOINT_DENY_NEXT.store(true, Ordering::SeqCst);
}

/// Reset diagnostic counters and failpoints. Live backing belongs to its carrier
/// and is never unmapped by a process-wide diagnostic reset.
pub fn reset_metadata_grant_state() {
    GRANTS_REQUESTED.store(0, Ordering::Relaxed);
    GRANTS_SUCCEEDED.store(0, Ordering::Relaxed);
    GRANTS_DENIED.store(0, Ordering::Relaxed);
    RETURNS_COMPLETED.store(0, Ordering::Relaxed);
    BYTES_GRANTED.store(0, Ordering::Relaxed);
    BYTES_RETURNED.store(0, Ordering::Relaxed);
    INLINE_HVC_TRAPS.store(0, Ordering::Relaxed);
    FAILPOINT_DENY_NEXT.store(false, Ordering::SeqCst);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn request_has_live_vm(
    custody: &crate::trap::CarrierVmCustody,
    generation: Option<crate::trap::CarrierVmGeneration>,
) -> bool {
    generation.is_some() && custody.live_generation() == generation
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn service_metadata_operation(
    custody: &crate::trap::CarrierVmCustody,
    generation: Option<crate::trap::CarrierVmGeneration>,
    cpu: carrick_guest_arch::CpuId,
    active_execution: Option<(crate::fork_stock::GrantExecution, &NativeRootExit)>,
    op: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> Result<[u64; 4], TrapError> {
    let generation = generation
        .filter(|_| request_has_live_vm(custody, generation))
        .ok_or_else(|| TrapError::Hypervisor("metadata request from a stale VM generation".into()))?
        .0;
    let aperture = metadata_aperture(custody);

    if op == METADATA_GRANT_OP_ALLOC {
        GRANTS_REQUESTED.fetch_add(1, Ordering::Relaxed);

        // 1. Check test failpoint denial
        if FAILPOINT_DENY_NEXT.swap(false, Ordering::SeqCst) {
            GRANTS_DENIED.fetch_add(1, Ordering::Relaxed);
            return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
        }

        let Ok(requested_size) = usize::try_from(arg1) else {
            return Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
        };
        if requested_size == 0 || requested_size > EL1_DYNAMIC_METADATA_SIZE as usize {
            return Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
        }
        let extent_quantum = EL1_DYNAMIC_METADATA_EXTENT_SIZE;
        let num_slots = requested_size.div_ceil(extent_quantum);
        let Some(extent_size) = num_slots.checked_mul(extent_quantum) else {
            return Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
        };

        // 2. Find and atomically reserve contiguous aperture slots
        let slot_idx = {
            let mut state = aperture.lock();
            state.find_and_reserve_slots(num_slots)
        };

        let Some(slot_idx) = slot_idx else {
            GRANTS_DENIED.fetch_add(1, Ordering::Relaxed);
            return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
        };

        let Some(ipa) = (slot_idx as u64)
            .checked_mul(EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64)
            .and_then(|offset| EL1_DYNAMIC_METADATA_BASE.checked_add(offset))
        else {
            {
                let mut state = aperture.lock();
                state.unreserve_slots(slot_idx, num_slots);
            }
            GRANTS_DENIED.fetch_add(1, Ordering::Relaxed);
            return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
        };
        let Some(extent_end) = ipa.checked_add(extent_size as u64) else {
            aperture.lock().unreserve_slots(slot_idx, num_slots);
            return Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
        };
        if extent_end > EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE {
            aperture.lock().unreserve_slots(slot_idx, num_slots);
            GRANTS_DENIED.fetch_add(1, Ordering::Relaxed);
            return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
        }

        // 3. Use host-page-aligned MAP_SHARED backing so HVF and the host
        // always observe the same VM object; guest privacy is stage-1 owned.
        let backing = match allocate_metadata_backing(extent_size) {
            Ok(backing) => backing,
            Err(_) => {
                aperture.lock().unreserve_slots(slot_idx, num_slots);
                GRANTS_DENIED.fetch_add(1, Ordering::Relaxed);
                return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
            }
        };

        // 4. Map into stage-2 with Read/Write permissions (strictly non-executable)
        let permissions = 0b011; // HV_MEMORY_READ | HV_MEMORY_WRITE
        let Some(token) = reserve_metadata_token(&NEXT_TOKEN) else {
            aperture.lock().unreserve_slots(slot_idx, num_slots);
            GRANTS_DENIED.fetch_add(1, Ordering::Relaxed);
            return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
        };
        let spec = crate::trap::CarrierStage2RecordSpec {
            vm_generation: crate::trap::CarrierVmGeneration(generation),
            ipa,
            len: extent_size,
            host_addr: backing.as_ptr() as usize,
            mapped: true,
            backend_map_installed: true,
            release_ipa: false,
            perms: permissions,
            logical_owner: Some(crate::trap::CarrierLogicalOwner {
                id: token,
                generation: token,
            }),
        };
        let mut state = aperture.lock();
        let publication = publish_metadata_mapping_using(custody, spec, |_| unsafe {
            crate::trap::inventory_stage2_map(
                backing.as_ptr().cast(),
                ipa,
                extent_size,
                permissions,
            )
        });
        let identity = match publication {
            Ok(identity) => identity,
            Err(_) => {
                state.unreserve_slots(slot_idx, num_slots);
                GRANTS_DENIED.fetch_add(1, Ordering::Relaxed);
                return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
            }
        };
        state.commit_grant(
            slot_idx,
            GrantedSlotRecord {
                backing: Arc::new(MetadataBacking::Allocated(backing)),
                identity,
                num_slots,
                token,
                generation,
            },
        );
        drop(state);

        Ok([METADATA_GRANT_SUCCESS, ipa, extent_size as u64, token])
    } else if op == METADATA_GRANT_OP_FREE {
        let ipa = arg1;
        let Ok(size) = usize::try_from(arg2) else {
            return Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
        };
        let token = arg3;

        // Validate IPA bounds, alignment, and non-zero token
        if !(EL1_DYNAMIC_METADATA_BASE..EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE)
            .contains(&ipa)
            || !ipa.is_multiple_of(EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64)
            || token == 0
        {
            return Ok([METADATA_GRANT_ERR_ALIGNMENT, 0, 0, 0]);
        }

        let slot_idx = ((ipa - EL1_DYNAMIC_METADATA_BASE)
            / (EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64)) as usize;
        if slot_idx >= MAX_DYNAMIC_EXTENT_SLOTS {
            return Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
        }

        let status =
            aperture
                .lock()
                .return_extent_using(slot_idx, size, token, generation, |record| {
                    retire_metadata_record_using(custody, record.identity, |ipa, size| {
                        let rc = unsafe { crate::trap::inventory_stage2_unmap(ipa, size) };
                        if rc == 0 {
                            Ok(())
                        } else {
                            Err(crate::trap::CarrierStage2BackendError::HvReturn(rc.raw()))
                        }
                    })
                });
        Ok([status, 0, 0, 0])
    } else if op == GRANT_OP_ROOT_EXIT {
        let record_va = carrick_guest_arch::KernelVa::new(arg1);
        if !record_va.raw().is_multiple_of(64) {
            return Ok([METADATA_GRANT_ERR_ALIGNMENT, 0, 0, 0]);
        }
        // Foreign or out-of-range guest-supplied CPU index is refused immediately.
        if arg2 != 0 && arg2 != cpu.raw() as u64 {
            return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
        }
        let Some((execution, root_exit)) =
            active_execution.filter(|(execution, _)| execution.cpu == cpu)
        else {
            return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
        };
        let mut fork_stock = custody.fork_stock.lock();
        match fork_stock.service_root_exit(execution, root_exit) {
            Ok(status) => Ok([METADATA_GRANT_SUCCESS, status.raw() as u64, 0, 0]),
            Err(_) => Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]),
        }
    } else {
        Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0])
    }
}

#[cfg(all(
    feature = "metadata-grant-test-support",
    target_os = "macos",
    target_arch = "aarch64"
))]
mod delayed_owner {
    use super::*;
    use std::sync::{atomic::AtomicBool, mpsc};

    #[derive(::core::fmt::Debug)]
    pub enum Observation {
        OwnerClaimed,
        Contended { parked: u32 },
    }
    struct Gate {
        minimum_bytes: u64,
        active: AtomicBool,
        events: mpsc::Sender<Observation>,
        release: Mutex<mpsc::Receiver<()>>,
        owner: Mutex<Option<std::thread::JoinHandle<()>>>,
    }
    static GATE: Mutex<Option<Arc<Gate>>> = Mutex::new(None);

    pub struct Probe {
        pub events: mpsc::Receiver<Observation>,
        release: mpsc::Sender<()>,
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            let _ = self.release.send(());
            let gate = GATE.lock().take();
            if let Some(gate) = gate
                && let Some(owner) = gate.owner.lock().take()
            {
                let _ = owner.join();
            }
        }
    }
    pub fn arm(minimum_bytes: u64) -> Probe {
        let (events, receiver) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let gate = Arc::new(Gate {
            minimum_bytes,
            active: AtomicBool::new(false),
            events,
            release: Mutex::new(released),
            owner: Mutex::new(None),
        });
        *GATE.lock() = Some(gate);
        Probe {
            events: receiver,
            release,
        }
    }
    pub(super) fn defer(
        request: carrick_el1_abi::MetadataGrantRequest,
        mailbox: &carrick_el1_abi::MetadataGrantMailbox,
        custody: &crate::trap::CarrierVmCustody,
        generation: Option<crate::trap::CarrierVmGeneration>,
    ) -> bool {
        let gate = GATE.lock().clone();
        let Some(gate) = gate.filter(|gate| {
            request.op == METADATA_GRANT_OP_ALLOC
                && request.arg1 >= gate.minimum_bytes
                && !gate.active.swap(true, Ordering::AcqRel)
        }) else {
            return false;
        };
        let access = match crate::trap::persistent_carrier_cell().lock().as_ref() {
            Some(crate::trap::PersistentCarrierCellEntry::Published(spec)) => {
                spec.reservation_metadata_access()
            }
            _ => None,
        };
        let Some(access) = access.filter(|access| {
            core::ptr::eq(access.carrier.custody.as_ref(), custody)
                && Some(access.generation) == generation
        }) else {
            gate.active.store(false, Ordering::Release);
            return false;
        };
        let request_generation = mailbox.request_generation();
        // Once the observer sees this owner it may release and drop the probe.
        // Keep teardown behind publication of the worker it must join.
        let mut owner_slot = gate.owner.lock();
        let _ = gate.events.send(Observation::OwnerClaimed);
        loser(mailbox);
        // Test-only custody: defer completion without holding an executor or
        // trap/engine ownership while the remaining records enroll.
        let owner_gate = Arc::clone(&gate);
        let owner = std::thread::spawn(move || {
            let _ = owner_gate
                .release
                .lock()
                .recv_timeout(std::time::Duration::from_secs(20));
            if let Ok(region) = access.region() {
                // SAFETY: exact live-generation access retains the whole ABI
                // mapping until completion; the mailbox contains only atomics.
                let mailbox = unsafe {
                    &*region
                        .as_ptr()
                        .add(carrick_el1_abi::EL1_METADATA_MAILBOX_OFFSET as usize)
                        .cast::<carrick_el1_abi::MetadataGrantMailbox>()
                };
                let _ = complete_metadata_request(
                    &access.carrier.custody,
                    Some(access.generation),
                    mailbox,
                    request_generation,
                    request,
                );
            }
        });
        *owner_slot = Some(owner);
        true
    }
    pub(super) fn loser(mailbox: &carrick_el1_abi::MetadataGrantMailbox) {
        let gate = GATE.lock().clone();
        if let Some(gate) = gate
            && gate.active.load(Ordering::Acquire)
            && mailbox.state.load(Ordering::Acquire)
                == carrick_el1_abi::METADATA_MAILBOX_HOST_WORKING
        {
            let parked = carrick_el1_abi::zone_tables()
                .and_then(|zone| {
                    zone.object_queue_census(carrick_el1_abi::METADATA_WAIT_QUEUE_INDEX)
                })
                .map_or(0, |census| census.waiters);
            let _ = gate.events.send(Observation::Contended { parked });
        }
    }
}
#[cfg(all(
    feature = "metadata-grant-test-support",
    target_os = "macos",
    target_arch = "aarch64"
))]
pub use delayed_owner::{
    Observation as MetadataDelayObservation, Probe as MetadataDelayProbe,
    arm as arm_delayed_metadata_request,
};

/// Service one shared request after EL1 has unwound to its ordinary
/// pending-host-work boundary. Returns whether this boundary claimed work.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn service_pending_metadata_request(
    custody: &crate::trap::CarrierVmCustody,
    generation: Option<crate::trap::CarrierVmGeneration>,
) -> Result<bool, TrapError> {
    let Some(mailbox) = carrick_el1_abi::metadata_mailbox_host() else {
        return Ok(false);
    };
    let Some(request) = mailbox.claim_request() else {
        #[cfg(feature = "metadata-grant-test-support")]
        delayed_owner::loser(mailbox);
        return Ok(false);
    };
    #[cfg(feature = "metadata-grant-test-support")]
    if delayed_owner::defer(request, mailbox, custody, generation) {
        return Ok(false);
    }
    complete_metadata_request(
        custody,
        generation,
        mailbox,
        mailbox.request_generation(),
        request,
    )?;
    Ok(true)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn complete_metadata_request(
    custody: &crate::trap::CarrierVmCustody,
    generation: Option<crate::trap::CarrierVmGeneration>,
    mailbox: &carrick_el1_abi::MetadataGrantMailbox,
    request_generation: u64,
    request: carrick_el1_abi::MetadataGrantRequest,
) -> Result<(), TrapError> {
    let result = service_metadata_operation(
        custody,
        generation,
        carrick_guest_arch::CpuId::new(0),
        None,
        request.op,
        request.arg1,
        request.arg2,
        request.arg3,
    );
    // Failure still completes the incarnation and releases every enrolled record.
    let response = result
        .as_ref()
        .copied()
        .unwrap_or([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
    let wake = custody.metadata_completion.lock().clone();
    if let Some(wake) = wake {
        wake.publish_and_wake(mailbox, request_generation, response);
    } else {
        mailbox.publish_response(response[0], response[1], response[2], response[3]);
    }
    result?;
    Ok(())
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
/// Where a forking parent's bytes come from: the fork stock's inherited
/// backing, and a root parent's host task state (`None` for a native child
/// parent), classified by the one dispatch before the fork stock was locked
/// (#2976).
struct ForkParentSources {
    inherited: carrick_hal::fork_stock::ForkHostBackingCustody,
    root_state: Option<Arc<crate::trap::MmAccessState>>,
}

fn retain_fork_custody_rows(
    custody: &Arc<crate::trap::CarrierVmCustody>,
    region: RetainedAbiRegion<'_>,
    parent: carrick_guest_arch::AddressContext<carrick_guest_arch::RootGpa>,
    request: carrick_el1_abi::PortalForkRequest,
    address: carrick_guest_arch::KernelVa,
    count: u64,
    sources: ForkParentSources,
) -> Result<Vec<crate::trap::ForkPhysicalRetention>, ForkStockRefusal> {
    let ForkParentSources {
        inherited,
        root_state: parent_root_state,
    } = sources;
    // The exact live root owns the dispatcher byte-source handles. Frame
    // inventory IDs describe resident mappings and cannot authenticate them.
    // A root parent's dispatcher handles are its host task state's; a native
    // child parent's bytes are the fork stock's own inherited backing. This
    // runs under the fork stock's lock, so the parent was classified before.
    let source_authority = parent_root_state
        .filter(|state| {
            state.protections().owner().is_some_and(|owner| {
                owner.carrier() == request.operation.carrier
                    && owner.mm() == request.operation.mm
                    && owner.incarnation() == request.operation.incarnation
            }) && state.page_tables_authority().root_base() == Some(parent.root.address().raw())
        })
        .and_then(|state| {
            state.cow_runtime.read().as_ref().and_then(|binding| {
                (binding.identity.mm == request.operation.mm.raw()
                    && binding.persistent_vm_lifecycle)
                    .then(|| Arc::clone(&binding.authority))
            })
        });
    let source = Arc::new(
        move |handle: core::num::NonZeroU64, generation: core::num::NonZeroU64| {
            inherited.retain(
                carrick_el1_abi::HostBackingIdentity::new(handle, generation, 0),
                || {
                    source_authority
                        .as_ref()
                        .and_then(|authority| authority.retain_host_backing(handle, generation))
                },
            )
        },
    );
    let physical = crate::trap::ForkPhysicalCustody::new(Arc::clone(custody), source);
    // HVF's record pins release through their ledger's own mutex: a
    // retention handed back on a refusal releases on drop.
    carrick_aarch64::fork_crossing::retain_custody_rows(
        custody.ledger(),
        region,
        request,
        address,
        count,
        &physical,
        drop,
    )
}

/// Apply the neutral stock owner's verdicts in a live loan, an authenticated
/// terminal maintenance-root, or a settlement-exclusion venue, through the
/// shared AArch64 quarantine reclaim in `carrick_aarch64::fork_crossing`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn reclaim_fork_stock(
    custody: &crate::trap::CarrierVmCustody,
    stock: &mut crate::fork_stock::ForkStockHostCustody,
    ledger: &mut impl carrick_hal::fork_stock::ForkTableLedger,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    execution: carrick_hal::fork_stock::ReclaimExecution,
) -> Result<usize, carrick_hal::fork_stock::ForkStockServiceError> {
    use carrick_hal::fork_stock::ForkStockServiceError;
    let (predecessors_released, _) =
        drain_native_exec_predecessors_locked(custody, stock, ledger, region, zone);
    if !stock.owner.has_quarantine() {
        return Ok(predecessors_released);
    }
    let generation = custody
        .live_generation()
        .ok_or(ForkStockServiceError::InvalidRecord)?;
    let resolver = HostMetadataExtentResolver {
        custody,
        generation,
    };
    let inventory = stock.inventory();
    let mut sink = carrick_hal::fork_stock::DropReleases::new(stock.owner.carrier());
    // SAFETY: `custody`'s ledger retains the stock's lifecycle extent and
    // table arenas read-write for the carrier's life, and this caller holds
    // the stock's exclusion.
    let reclaimed = unsafe {
        carrick_aarch64::fork_crossing::reclaim_fork_stock(
            &mut stock.owner,
            ledger,
            custody.ledger(),
            &resolver,
            inventory.as_deref(),
            region,
            zone,
            execution,
            &mut sink,
        )
    };
    // A broken invariant ends the run here, once for every caller, never a
    // refusal the guest sees or a deferral the next drain retries (#3132).
    if let Err(ForkStockServiceError::BrokenRelease(broken)) = reclaimed {
        broken_release_ends_the_carrier("fork quarantine", broken);
    }
    let (more_predecessors, _) =
        drain_native_exec_predecessors_locked(custody, stock, ledger, region, zone);
    reclaimed.map(|count| count + predecessors_released + more_predecessors)
}

/// The one place a retired MM's broken release ends an HVF carrier: never a
/// deferral the next drain retries, and never a refusal the guest sees
/// (#3132, #3061).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn broken_release_ends_the_carrier(
    release: &str,
    broken: carrick_core_abi::mm::BrokenRelease,
) -> ! {
    carrick_fatal::carrick_fatal!(
        "hvf::fork_stock",
        "{release} release found a broken invariant at {}",
        broken.site()
    )
}

/// Native stock crossings retain an ABI stack, not a physical inventory row.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn service_native_fork_stock(
    custody: &Arc<crate::trap::CarrierVmCustody>,
    generation: Option<crate::trap::CarrierVmGeneration>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    requested_cpu: u64,
    ttbr0: u64,
    region: RetainedAbiRegion<'_>,
) -> Result<[u64; 4], TrapError> {
    if !request_has_live_vm(custody, generation) {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    }
    let mut crossing = HvfForkStockCrossing {
        custody,
        region,
        // SAFETY: this trap stopped `cpu` synchronously and serves its
        // crossing to completion before the CPU resumes; `region` retains
        // its EL1 region, and nothing else here reads the wire record at
        // `address` while the crossing serves it.
        stopped: unsafe { StoppedForkCrossing::new(region, cpu, address, requested_cpu, ttbr0) },
    };
    let reply = carrick_hal::fork_stock::crossing::serve_fork_stock_crossing(&mut crossing)?;
    Ok([reply.word(), 0, 0, 0])
}

/// HVF's memory mechanics for the shared fork-stock crossing (#3675 slice
/// 2a): custody is the carrier VM's stage 2, frame pool and fork stock. The
/// stopped CPU's records, its authentication and the refusal of an
/// unauthenticated record are the AArch64 half every ARM carrier shares
/// ([`StoppedForkCrossing`], #4102 L6a-1).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct HvfForkStockCrossing<'a> {
    custody: &'a Arc<crate::trap::CarrierVmCustody>,
    /// The stopped CPU's retained EL1 region, for the custody rows the
    /// crossing reads beside its wire record (never the record itself).
    region: RetainedAbiRegion<'a>,
    stopped: StoppedForkCrossing<'a>,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_hal::fork_stock::crossing::ForkStockCrossing for HvfForkStockCrossing<'_> {
    type Error = TrapError;
    type Served = ForkStockReply;

    fn execution(&mut self) -> Result<Option<carrick_hal::fork_stock::GrantExecution>, TrapError> {
        Ok(self.stopped.execution())
    }

    fn tag(&mut self) -> Result<Option<u64>, TrapError> {
        Ok(self.stopped.tag())
    }

    fn unrouted(&mut self, _: Option<u64>) -> Result<ForkStockReply, TrapError> {
        Ok(self.stopped.unrouted())
    }

    fn unauthenticated(
        &mut self,
        route: carrick_hal::fork_stock::crossing::ForkStockRoute,
    ) -> Result<ForkStockReply, TrapError> {
        Ok(self.stopped.refuse_unauthenticated(route))
    }

    fn loan(
        &mut self,
        execution: carrick_hal::fork_stock::GrantExecution,
    ) -> Result<ForkStockReply, TrapError> {
        let custody = self.custody;
        let region = self.region;
        let cpu = self.stopped.cpu();
        let Some(exchange) = self.stopped.exchange() else {
            return Ok(ForkStockReply::INVALID);
        };
        let mut stock = custody.fork_stock.lock();
        let mut ledger = crate::fork_stock::fork_table_accounting(custody);
        let Some(active) = carrick_el1_abi::ReservationMm::new(execution.binding.mm.raw()) else {
            return Ok(ForkStockReply::DENIED);
        };
        let Some((_, zone)) = stopped_records(region, cpu) else {
            return Ok(ForkStockReply::DENIED);
        };
        if reclaim_fork_stock(
            custody,
            &mut stock,
            &mut ledger,
            region,
            zone,
            active.into(),
        )
        .is_err()
        {
            exchange.refuse(ForkStockRefusal::Inventory);
            return Ok(ForkStockReply::DENIED);
        }
        if stock.ensure_control_capacity(custody).is_err() {
            // Counted and named like every capacity refusal (#3012).
            let _ = stock.owner.refuse_capacity(
                exchange,
                carrick_el1_abi::ForkCapacityResource::Control,
                execution.cpu,
            );
            return Ok(ForkStockReply::DENIED);
        }
        // SAFETY: `custody`'s ledger retains the stock's lifecycle extent
        // (`install_fork_lifecycle`) and its table arenas read-write for the
        // carrier's life, and this crossing holds the stock's lock.
        let accepted = unsafe {
            carrick_hal::fork_stock::crossing::serve_loan(
                &mut stock.owner,
                &mut ledger,
                custody.ledger(),
                execution,
                exchange,
            )
        };
        Ok(ForkStockReply::answered(accepted))
    }

    fn descriptor(
        &mut self,
        execution: carrick_hal::fork_stock::GrantExecution,
    ) -> Result<ForkStockReply, TrapError> {
        let (custody, region) = (self.custody, self.region);
        let Some(settlement) = self.stopped.descriptor_settlement() else {
            return Ok(ForkStockReply::INVALID);
        };
        native_service::settle_native_descriptor_reply(custody, region, execution, settlement)
            .map(ForkStockReply::answered)
    }

    fn reserve(
        &mut self,
        execution: carrick_hal::fork_stock::GrantExecution,
    ) -> Result<ForkStockReply, TrapError> {
        let custody = self.custody;
        let region = self.region;
        let Some(settlement) = self.stopped.settlement() else {
            return Ok(ForkStockReply::INVALID);
        };
        // The parent's authority, read before the fork stock is locked: the
        // one dispatch takes that lock itself (#2976). Only a root parent
        // has host task state; a native child parent's bytes are the fork
        // stock's own inherited backing.
        let parent_root_state = carrick_el1_abi::ReservationMm::new(execution.binding.mm.raw())
            .and_then(|mm| match custody.mm_authority(mm) {
                crate::trap::MmAuthority::Root(state) => Some(state),
                _ => None,
            });
        let mut stock = custody.fork_stock.lock();
        // Capture the parent's source receipts before reserve mutably
        // borrows stock: everything its custody holds, including the
        // sources it acquired after birth (an exec image, a native private
        // file mapping), not only the rows its own fork inherited.
        let mut inherited = stock
            .owner
            .pending(execution)
            .and_then(|pending| {
                stock
                    .owner
                    .child_custody(pending.loan.request.operation, execution.context.root)
            })
            .map(crate::fork_stock::NativeChildPhysical::fork_sources)
            .unwrap_or_default();
        if let Some(executable) = stock.root_executable(execution)
            && inherited.executable().is_none()
        {
            inherited.bind_executable(Arc::clone(executable));
        }
        let executable = inherited.executable();
        let mut sink = carrick_hal::fork_stock::DropReleases::new(stock.owner.carrier());
        // SAFETY: `custody`'s ledger retains the stock's loaned table arenas
        // read-write, and this crossing holds the stock's lock.
        let accepted = unsafe {
            carrick_hal::fork_stock::crossing::serve_reserve(
                &mut stock.owner,
                custody.ledger(),
                execution,
                settlement,
                |request, address, count| {
                    retain_fork_custody_rows(
                        custody,
                        region,
                        execution.context,
                        request,
                        address,
                        count,
                        ForkParentSources {
                            inherited,
                            root_state: parent_root_state.clone(),
                        },
                    )
                    .map(|rows| {
                        let mut physical = crate::trap::native_child_physical(rows);
                        if let Some(executable) = executable {
                            physical.sources_mut().bind_executable(executable);
                        }
                        physical
                    })
                },
                &mut sink,
            )
        };
        if accepted {
            stock.take_root_executable(execution);
        }
        Ok(ForkStockReply::answered(accepted))
    }

    /// The record is served in place, so it must still name the routed
    /// settlement when the custody step reads it.
    fn settle(
        &mut self,
        execution: carrick_hal::fork_stock::GrantExecution,
        kind: carrick_hal::fork_stock::crossing::SettlementKind,
    ) -> Result<ForkStockReply, TrapError> {
        use carrick_hal::fork_stock::crossing::ForkStockRoute;
        let custody = self.custody;
        if self.tag()?.and_then(ForkStockRoute::decode) != Some(ForkStockRoute::Settle(kind)) {
            return Ok(ForkStockReply::INVALID);
        }
        let Some(settlement) = self.stopped.settlement() else {
            return Ok(ForkStockReply::INVALID);
        };
        let mut stock = custody.fork_stock.lock();
        let mut ledger = crate::fork_stock::fork_table_accounting(custody);
        let mut sink = carrick_hal::fork_stock::DropReleases::new(stock.owner.carrier());
        // SAFETY: `custody`'s ledger retains the stock's lifecycle extent
        // and table arenas read-write, and this crossing holds the stock's
        // lock.
        let accepted = unsafe {
            carrick_hal::fork_stock::crossing::serve_settle(
                &mut stock.owner,
                &mut ledger,
                custody.ledger(),
                execution,
                settlement,
                &mut sink,
            )
        };
        if accepted {
            stock.take_root_executable(execution);
        }
        Ok(ForkStockReply::answered(accepted))
    }

    fn vfork_lifecycle(
        &mut self,
        execution: carrick_hal::fork_stock::GrantExecution,
        kind: carrick_el1_abi::VforkLifecycleKind,
    ) -> Result<ForkStockReply, TrapError> {
        use carrick_hal::fork_stock::crossing::{VforkLifecycleAnswer, answer_vfork_lifecycle};
        let custody = self.custody;
        let Some(record) = self.stopped.vfork_exchange() else {
            return Ok(ForkStockReply::INVALID);
        };
        let mut stock = HvfVforkStock {
            custody,
            stock: custody.fork_stock.lock(),
        };
        Ok(ForkStockReply::answered(
            answer_vfork_lifecycle(&mut stock, execution, kind, record)
                == VforkLifecycleAnswer::Served,
        ))
    }

    /// The settled loan's `PendingEdit` release on the parent, through the
    /// shared ARM step, with the runtime's installed wake venue. Published
    /// with the fork stock released.
    fn publish_settled(
        &mut self,
        execution: carrick_hal::fork_stock::GrantExecution,
        _: &ForkStockReply,
    ) -> Result<(), TrapError> {
        if let Some(wake) = self.custody.native_wait_channel_wake.lock().clone() {
            self.stopped.publish_settled(execution, &|zone, effects| {
                wake.complete_mm_wake(zone, effects)
            });
        }
        Ok(())
    }
}

/// HVF's stock steps for a borrowing vfork child's lifecycle-only loan
/// (#3799): a lend draws one cold record, qualified with its affinity
/// aliases, and one control window, and nothing else.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct HvfVforkStock<'a> {
    custody: &'a Arc<crate::trap::CarrierVmCustody>,
    stock: parking_lot::MutexGuard<'a, crate::fork_stock::ForkStockHostCustody>,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_hal::fork_stock::crossing::VforkLifecycleStock for HvfVforkStock<'_> {
    fn lend(
        &mut self,
        execution: carrick_hal::fork_stock::GrantExecution,
        borrower: carrick_el1_abi::VforkBorrower,
    ) -> Result<carrick_hal::fork_stock::LentLifecycleGrant, ForkStockRefusal> {
        let custody = self.custody;
        if self.stock.ensure_control_capacity(custody).is_err() {
            return Err(ForkStockRefusal::Capacity(
                carrick_el1_abi::ForkCapacityResource::Control,
            ));
        }
        // SAFETY: `custody`'s ledger retains the stock's lifecycle extent
        // (`install_fork_lifecycle`) read-write for the carrier's life, and
        // this crossing holds the stock's lock.
        unsafe {
            carrick_hal::fork_stock::crossing::serve_vfork_lend(
                &mut self.stock.owner,
                custody.ledger(),
                execution,
                borrower,
            )
        }
    }

    fn give_back(
        &mut self,
        raw: core::num::NonZeroU64,
        execution: carrick_hal::fork_stock::GrantExecution,
        borrower: carrick_el1_abi::VforkBorrower,
    ) -> Result<(), carrick_hal::fork_stock::ForkStockServiceError> {
        // SAFETY: as in `lend`.
        unsafe {
            carrick_hal::fork_stock::crossing::serve_vfork_return(
                &mut self.stock.owner,
                self.custody.ledger(),
                raw,
                execution,
                borrower,
            )
        }
    }
}

/// Physical process crossings use HVC #6. Metadata allocation uses its mailbox.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn service_native_cow_supply(
    custody: &Arc<crate::trap::CarrierVmCustody>,
    region: Option<RetainedAbiRegion<'_>>,
    cpu: carrick_guest_arch::CpuId,
    ttbr0: u64,
    address: u64,
    claimed_cpu: u64,
) -> Result<[u64; 4], TrapError> {
    let denied = [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    let Some(region) = region else {
        return Ok(denied);
    };
    struct HvfRootCowAuthenticator<'a>(&'a crate::trap::CarrierVmCustody);
    // SAFETY: positively authenticates HVF root COW requests against this
    // carrier's live `guest_cow_states` registry; child and quarantined MMs
    // have already been excluded by `classify_native_cow_supply`.
    unsafe impl carrick_aarch64::fork_crossing::NativeRootCowAuthenticator
        for HvfRootCowAuthenticator<'_>
    {
        type Proof = Arc<crate::trap::MmAccessState>;

        fn authenticate_root<T: carrick_hal::fork_stock::ChildAddressTags, C>(
            &mut self,
            _stock: &carrick_hal::fork_stock::ForkStock<T, C>,
            _execution: carrick_hal::fork_stock::GrantExecution,
            handle: carrick_el1_abi::El1MmHandle,
        ) -> Option<Self::Proof> {
            self.0.guest_cow_state(handle.mm().raw()).ok().flatten()
        }
    }

    let decision = {
        let stock = custody.fork_stock.lock();
        let mut authenticator = HvfRootCowAuthenticator(custody);
        carrick_aarch64::fork_crossing::classify_native_cow_supply(
            &stock.owner,
            region,
            cpu,
            ttbr0,
            address,
            claimed_cpu,
            &mut authenticator,
        )
    };
    let (execution, _handle, window, state) = match decision {
        carrick_aarch64::fork_crossing::CowSupplyDecision::NativeChild => {
            return Ok([carrick_el1_abi::METADATA_GRANT_ERR_NATIVE_SERVICE, 0, 0, 0]);
        }
        carrick_aarch64::fork_crossing::CowSupplyDecision::Root(authenticated) => {
            authenticated.into_parts()
        }
        carrick_aarch64::fork_crossing::CowSupplyDecision::Denied => return Ok(denied),
    };
    let Some(pointer) = region.record_ptr::<carrick_el1_abi::MmPortalSlots>(
        carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize,
    ) else {
        return Ok(denied);
    };
    // SAFETY: the retained ABI mapping owns this atomic portal record while
    // the stopped CPU owns its slot's selection.
    let slots = unsafe { &*pointer };
    let Some(slot) = slots.grant(cpu.raw() as usize) else {
        return Ok(denied);
    };
    let mm = execution.binding.mm.raw();
    // Row 7 of the carrier record decides whether this carrier issues guest
    // COW grants. Admission pins HVF's stamp to `GuestGrant`, so a record
    // withholding it is a broken invariant, never a denied (EFAULT) copy.
    let admission = carrick_el1_abi::cow_supply_admission_host().ok_or_else(|| {
        TrapError::Hypervisor("guest COW supply without row 7 admission".to_owned())
    })?;
    let Some(pool) = carrick_el1_abi::cow_grant_pool_host() else {
        return Ok(denied);
    };
    // A first write into an armed block is served only by a grant carrying
    // its split tables (#2276); an unarmed fault takes any ready grant.
    let split_tables = crate::trap::guest_cow_fault_split(&state, address);
    let usable = || {
        pool.ready(mm)
            .any(|grant| split_tables.is_none_or(|split| grant.serves(split)))
    };
    let supplied = usable()
        || crate::trap::refill_guest_cow_pool(
            &state,
            custody,
            pool,
            admission,
            address,
            |candidate| candidate == mm && slots.carrier() == Some(window.operation.carrier),
        )?
        || usable();
    if !supplied || !slot.take_cow_fault_selection(window) {
        return Ok(denied);
    }
    Ok([METADATA_GRANT_SUCCESS, 0, 0, 0])
}

/// Serve the root fork seed crossing (#1392): write the host-served root's
/// live cwd and root into the ring-owned record, once, for a child the
/// stopped root is forking. The ring owner decides that the parent is the
/// root (its process graph is the authority); the record names the tree's
/// file capability, whose service reads the root's live filesystem context.
/// A #1393(a) `RootOnly` crossing, deleted with the host-served root.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn service_root_fork_seed(
    custody: &Arc<crate::trap::CarrierVmCustody>,
    generation: Option<crate::trap::CarrierVmGeneration>,
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    claimed_cpu: u64,
    ttbr0: u64,
) -> [u64; 4] {
    if !request_has_live_vm(custody, generation) {
        return [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    }
    carrick_aarch64::fork_crossing::serve_root_fork_seed(
        region,
        cpu,
        address,
        claimed_cpu,
        ttbr0,
        |record_address| {
            let (ptr, pin) =
                native_service::retain_reply::<carrick_core_abi::service::RootForkSeed>(
                    custody,
                    region,
                    record_address,
                )
                .ok()?;
            // SAFETY: `retain_reply` pinned the complete aligned ring-owned
            // `RootForkSeed` exclusively owned by this synchronously stopped CPU.
            unsafe { carrick_aarch64::fork_crossing::RetainedRingWrite::new(ptr, pin) }
        },
        |capability, record| {
            let service = custody.native_exec_services.resolve(capability).ok()?;
            service
                .root_fork_seed(record)
                .then(|| service.root_executable_seed())
        },
        |execution, executable| {
            let mut stock = custody.fork_stock.lock();
            stock.take_root_executable(execution);
            if let Some(executable) = executable {
                if let Some(admitted) = stock.owner.pending_admitted_physical_mut(execution) {
                    admitted.sources_mut().bind_executable(executable);
                } else {
                    stock.seed_root_executable(execution, Some(executable));
                }
            }
        },
    )
}

/// Consume one exact prepared exec receipt for the stopped predecessor. The
/// ring has already published the successor as a closed address space; this
/// crossing authenticates that manifest, installs its physical backing, and
/// transfers fork-stock ownership without reconstructing a host task.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn service_native_exec_adopt(
    custody: &Arc<crate::trap::CarrierVmCustody>,
    generation: Option<crate::trap::CarrierVmGeneration>,
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    claimed_cpu: u64,
    ttbr0: u64,
) -> Result<[u64; 4], TrapError> {
    if !request_has_live_vm(custody, generation) {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    }
    // SAFETY: `cpu` is synchronously stopped at its op-11 crossing and
    // exclusively owns its stack-resident `NativeExecAdoption` record.
    let mut crossing = unsafe { StoppedAbiCrossing::new(region, cpu) };
    carrick_aarch64::fork_crossing::serve_exec_adopt(
        &mut crossing,
        address,
        claimed_cpu,
        ttbr0,
        custody.transfer_carrier,
        |manifest_address| {
            let (ptr, pin) = native_service::retain_reply::<
                carrick_core_abi::service::ExecSuccessorManifest,
            >(custody, region, manifest_address)
            .ok()?;
            // SAFETY: `retain_reply` pinned the complete aligned ring-owned
            // manifest for the duration of this synchronous crossing.
            unsafe { carrick_aarch64::fork_crossing::RetainedRingRead::new(ptr, pin) }
        },
        |receipt, manifest, execution| {
            custody.validate_native_exec_preparation(receipt, manifest, execution)
        },
        |execution, successor_handle, predecessor_custody| {
            custody.fork_stock.lock().owner.validate_exec_replacement(
                execution,
                successor_handle,
                predecessor_custody,
            )
        },
        |receipt, manifest, execution| {
            custody.take_native_exec_preparation(receipt, manifest, execution)
        },
        |receipt| {
            custody
                .native_exec_preparations
                .lock()
                .abort_adopted_refusal(receipt);
        },
        |execution, successor_handle, root, asid, physical, predecessor_custody| {
            let mut stock = custody.fork_stock.lock();
            stock
                .owner
                .replace_execution_for_exec_with_tag(
                    execution,
                    successor_handle,
                    root,
                    asid,
                    physical,
                    predecessor_custody,
                )
                .map_err(|(_error, physical)| Box::new(physical))
        },
        |adoption, receipt| {
            if custody
                .native_exec_predecessors
                .lock()
                .adopt(adoption, receipt)
                .is_err()
            {
                return Err(TrapError::Hypervisor(
                    "duplicate exec predecessor adoption custody".into(),
                ));
            }
            Ok(())
        },
        |adoption, commit| {
            custody
                .native_exec_predecessors
                .lock()
                .adopt_borrowed(adoption, commit)
                .map_err(|_| {
                    TrapError::Hypervisor("borrowed exec predecessor custody mismatch".into())
                })
        },
        drop,
        |physical, _asid| drop(physical),
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn service_native_exec_cancel(
    custody: &crate::trap::CarrierVmCustody,
    generation: Option<crate::trap::CarrierVmGeneration>,
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    claimed_cpu: u64,
    ttbr0: u64,
) -> [u64; 4] {
    if !request_has_live_vm(custody, generation) {
        return [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    }
    // SAFETY: `cpu` is synchronously stopped at its op-13 crossing and
    // exclusively owns its stack-resident `NativeExecCancellation` record.
    let mut crossing = unsafe { StoppedAbiCrossing::new(region, cpu) };
    carrick_aarch64::fork_crossing::serve_exec_cancel(
        &mut crossing,
        address,
        claimed_cpu,
        ttbr0,
        |receipt, execution| custody.cancel_native_exec_preparation(receipt, execution),
        drop,
    )
}

/// Release the exact predecessor retained by native exec after the ring has
/// removed its reservation owner and switched every slot to the successor.
/// Commits `NativeExecOwner::settle` once, promotes the predecessor receipt to
/// `release_permitted` in `ExecPredecessorCustody`, and attempts physical
/// release; on transient `NotNow` (still-published space, occupied slot, or
/// transfer pin), keeps the receipt queued in `release_permitted` and returns
/// `Deferred` (`[SUCCESS, 1, 0, 0]`, never `DENIED`) for subsequent drains
/// (#4170 P0-2).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
fn service_native_exec_settle(
    custody: &crate::trap::CarrierVmCustody,
    generation: Option<crate::trap::CarrierVmGeneration>,
    region: RetainedAbiRegion<'_>,
    cpu: carrick_guest_arch::CpuId,
    predecessor_raw: u64,
    successor_raw: u64,
    claimed_cpu: u64,
    effects_raw: u64,
    ttbr0: u64,
) -> Result<[u64; 4], TrapError> {
    if !request_has_live_vm(custody, generation) {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    }
    let outcome = carrick_aarch64::fork_crossing::serve_exec_settle(
        region,
        cpu,
        predecessor_raw,
        successor_raw,
        claimed_cpu,
        effects_raw,
        ttbr0,
        |predecessor, successor| {
            let predecessors = custody.native_exec_predecessors.lock();
            predecessors.has_adopted(predecessor, successor)
                || predecessors.has_borrowed(predecessor, successor)
        },
        |predecessor, successor, effects| {
            custody.route_native_exec_settlement(predecessor, successor, effects)
        },
        |zone, execution, settled, effects| {
            let commit = match custody
                .native_exec_predecessors
                .lock()
                .settle_borrowed(settled)
            {
                Ok(commit) => commit,
                Err(settled) => return Ok(Err(settled)),
            };
            let mut stock = custody.fork_stock.lock();
            let Ok(settlement) = stock.owner.settle_borrowed_exec(commit, effects) else {
                return Ok(Ok(false));
            };
            settlement.finish_drain(|| {
                let active = carrick_el1_abi::ReservationMm::new(execution.binding.mm.raw())
                    .ok_or_else(|| {
                        TrapError::Hypervisor("borrowed exec settlement without active mm".into())
                    })?;
                let mut ledger = crate::fork_stock::fork_table_accounting(custody);
                reclaim_fork_stock(
                    custody,
                    &mut stock,
                    &mut ledger,
                    region,
                    zone,
                    active.into(),
                )
                .map(|_| ())
                .map_err(|error| {
                    TrapError::Hypervisor(format!("borrowed exec quarantine drain: {error:?}"))
                })
            })?;
            Ok(Ok(true))
        },
        |settled| {
            custody
                .native_exec_predecessors
                .lock()
                .permit_release(settled)
        },
        |zone, permitted| {
            let outcome = settle_native_exec_predecessor(custody, region, zone, permitted);
            drain_native_exec_predecessors(custody, region, zone);
            outcome
        },
        |permitted| {
            custody
                .native_exec_predecessors
                .lock()
                .defer_permitted(permitted);
        },
    )?;
    Ok(outcome.wire_reply())
}

/// Physical process crossings use HVC #6. Metadata allocation uses its mailbox.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
trait MetadataGrantVcpuIo {
    fn read_arg(&mut self, index: u8, context: &str) -> Result<u64, TrapError>;
    fn read_ttbr0(&mut self, context: &str) -> Result<u64, TrapError>;
    fn write_reply(&mut self, result: [u64; 4]) -> Result<(), TrapError>;
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl MetadataGrantVcpuIo for applevisor::vcpu::Vcpu {
    fn read_arg(&mut self, index: u8, context: &str) -> Result<u64, TrapError> {
        use applevisor::vcpu::Reg;
        let reg = match index {
            0 => Reg::X0,
            1 => Reg::X1,
            2 => Reg::X2,
            3 => Reg::X3,
            4 => Reg::X4,
            _ => return Err(TrapError::Hypervisor(format!("invalid arg reg {index}"))),
        };
        self.get_reg(reg)
            .map_err(|e| TrapError::Hypervisor(format!("{context}: {e}")))
    }
    fn read_ttbr0(&mut self, context: &str) -> Result<u64, TrapError> {
        self.get_sys_reg(applevisor::vcpu::SysReg::TTBR0_EL1)
            .map_err(|e| TrapError::Hypervisor(format!("{context}: {e}")))
    }
    fn write_reply(&mut self, result: [u64; 4]) -> Result<(), TrapError> {
        use applevisor::vcpu::Reg;
        self.set_reg(Reg::X0, result[0])
            .map_err(|e| TrapError::Hypervisor(format!("set X0: {e}")))?;
        self.set_reg(Reg::X1, result[1])
            .map_err(|e| TrapError::Hypervisor(format!("set X1: {e}")))?;
        self.set_reg(Reg::X2, result[2])
            .map_err(|e| TrapError::Hypervisor(format!("set X2: {e}")))?;
        self.set_reg(Reg::X3, result[3])
            .map_err(|e| TrapError::Hypervisor(format!("set X3: {e}")))
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn handle_metadata_grant_trap(
    vcpu: &mut applevisor::vcpu::Vcpu,
    cpu: carrick_guest_arch::CpuId,
    custody: &Arc<crate::trap::CarrierVmCustody>,
    generation: Option<crate::trap::CarrierVmGeneration>,
) -> Result<MetadataTrapOutcome, TrapError> {
    handle_metadata_grant_trap_with_io(vcpu, cpu, custody, generation)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn handle_metadata_grant_trap_with_io(
    vcpu: &mut impl MetadataGrantVcpuIo,
    cpu: carrick_guest_arch::CpuId,
    custody: &Arc<crate::trap::CarrierVmCustody>,
    generation: Option<crate::trap::CarrierVmGeneration>,
) -> Result<MetadataTrapOutcome, TrapError> {
    let op = vcpu.read_arg(0, "failed to read X0 for metadata grant")?;
    note_inline_metadata_trap(op);
    let arg1 = vcpu.read_arg(1, "failed to read X1 for metadata grant")?;
    let arg2 = vcpu.read_arg(2, "failed to read X2 for metadata grant")?;
    let arg3 = vcpu.read_arg(3, "failed to read X3 for metadata grant")?;
    let region = retained_abi_region(custody);
    // SAFETY: `cpu` is synchronously stopped at its root-exit crossing.
    let root_exit_crossing = if op == GRANT_OP_ROOT_EXIT {
        region.map(|region| unsafe { StoppedAbiCrossing::new(region, cpu) })
    } else {
        None
    };
    let execution = if let Some(crossing) = root_exit_crossing.as_ref() {
        let ttbr0 = vcpu.read_ttbr0("read terminal root")?;
        stopped_execution(crossing.region(), cpu, ttbr0).zip(root_stack_record(
            crossing,
            carrick_guest_arch::KernelVa::new(arg1),
        ))
    } else {
        None
    };
    // The authenticated exiting MM names the terminal's process when no host
    // task is loaded on this vCPU (an idle-entry crossing).
    let root_binding = execution.as_ref().map(|(execution, _)| execution.binding);
    let result = if op == carrick_el1_abi::GRANT_OP_RESIDENCY_KICK {
        let slot = usize::try_from(arg1)
            .ok()
            .and_then(carrick_sched_core::SlotId::from_index);
        if let Some((zone, slot)) = carrick_el1_abi::zone_tables().zip(slot) {
            let lane = zone.slot(slot);
            // A delayed receipt cannot kick an allowed successor. The host
            // reads its retained alias, including host-only control bindings.
            let excluded = lane
                .affinity_source()
                .load()
                .zip(lane.bound_cpu())
                .is_some_and(|(mask, cpu)| {
                    !carrick_core::affinity::CpuAffinity::from_words(&[mask]).is_allowed(cpu)
                });
            if excluded {
                carrick_el1_abi::mark_pending_host_work(usize::from(slot.raw()));
                crate::vcpu_kick::kick_zone_slot(usize::from(slot.raw()));
            }
            [METADATA_GRANT_SUCCESS, 0, 0, 0]
        } else {
            [METADATA_GRANT_ERR_INVALID, 0, 0, 0]
        }
    } else if op == GRANT_OP_FORK_STOCK {
        if let Some(region) = region {
            let ttbr0 = vcpu.read_ttbr0("read fork root")?;
            service_native_fork_stock(
                custody,
                generation,
                cpu,
                carrick_guest_arch::KernelVa::new(arg1),
                arg2,
                ttbr0,
                region,
            )?
        } else {
            [METADATA_GRANT_ERR_INVALID, 0, 0, 0]
        }
    } else if op == carrick_el1_abi::GRANT_OP_EXEC_ADOPT {
        let ttbr0 = vcpu.read_ttbr0("read exec predecessor root")?;
        if let Some(region) = region {
            service_native_exec_adopt(
                custody,
                generation,
                region,
                cpu,
                carrick_guest_arch::KernelVa::new(arg1),
                arg2,
                ttbr0,
            )?
        } else {
            [METADATA_GRANT_ERR_INVALID, 0, 0, 0]
        }
    } else if op == carrick_el1_abi::GRANT_OP_EXEC_SETTLE {
        let ttbr0 = vcpu.read_ttbr0("read exec successor root")?;
        let effects = vcpu.read_arg(4, "failed to read X4 for exec settlement")?;
        if let Some(region) = region {
            service_native_exec_settle(
                custody, generation, region, cpu, arg1, arg2, arg3, effects, ttbr0,
            )?
        } else {
            [METADATA_GRANT_ERR_INVALID, 0, 0, 0]
        }
    } else if op == carrick_el1_abi::GRANT_OP_EXEC_CANCEL {
        let ttbr0 = vcpu.read_ttbr0("read exec cancellation root")?;
        if let Some(region) = region {
            service_native_exec_cancel(
                custody,
                generation,
                region,
                cpu,
                carrick_guest_arch::KernelVa::new(arg1),
                arg2,
                ttbr0,
            )
        } else {
            [METADATA_GRANT_ERR_INVALID, 0, 0, 0]
        }
    } else if op == carrick_el1_abi::GRANT_OP_ROOT_FORK_SEED {
        let ttbr0 = vcpu.read_ttbr0("read root fork seed root")?;
        if let Some(region) = region {
            service_root_fork_seed(
                custody,
                generation,
                region,
                cpu,
                carrick_guest_arch::KernelVa::new(arg1),
                arg2,
                ttbr0,
            )
        } else {
            [METADATA_GRANT_ERR_INVALID, 0, 0, 0]
        }
    } else if op == carrick_el1_abi::GRANT_OP_RETURN_SETTLE {
        let ttbr0 = vcpu.read_ttbr0("read return settlement root")?;
        return_settlement::service_return_settlement(
            custody,
            generation,
            cpu,
            [arg1, arg2, arg3],
            ttbr0,
        )?
    } else if op == carrick_el1_abi::GRANT_OP_COW_SUPPLY {
        let ttbr0 = vcpu.read_ttbr0("read COW supply root")?;
        service_native_cow_supply(custody, region, cpu, ttbr0, arg1, arg2)?
    } else if op == carrick_el1_abi::GRANT_OP_DIAGNOSTIC {
        service_native_diagnostic(
            custody,
            generation,
            cpu,
            carrick_guest_arch::KernelVa::new(arg1),
            vcpu.read_ttbr0("read diagnostic root")?,
        )
    } else if matches!(
        op,
        carrick_el1_abi::GRANT_OP_CHILD_RETIRE
            | carrick_el1_abi::GRANT_OP_WAIT_CHANNEL_WAKE
            | carrick_el1_abi::GRANT_OP_CHILD_RECLAIM
    ) {
        let ttbr0 = vcpu.read_ttbr0("read terminal child root")?;
        service_terminal_operation(custody, generation, cpu, op, [arg1, arg2, arg3], ttbr0)?
    } else {
        service_metadata_operation(custody, generation, cpu, execution, op, arg1, arg2, arg3)?
    };
    vcpu.write_reply(result)?;
    classify_metadata_trap(op, result, root_binding)
}

/// Observe an authenticated stopped execution without granting or editing it.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn service_native_diagnostic(
    custody: &crate::trap::CarrierVmCustody,
    generation: Option<crate::trap::CarrierVmGeneration>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    ttbr0: u64,
) -> [u64; 4] {
    let Some(region) = retained_abi_region(custody) else {
        return [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    };
    service_native_diagnostic_using_region(custody, generation, cpu, address, ttbr0, region)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn service_native_diagnostic_using_region(
    custody: &crate::trap::CarrierVmCustody,
    generation: Option<crate::trap::CarrierVmGeneration>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    ttbr0: u64,
    region: RetainedAbiRegion<'_>,
) -> [u64; 4] {
    let refused = [METADATA_GRANT_ERR_DENIED, 0, 0, 0];
    if !request_has_live_vm(custody, generation) {
        return refused;
    }
    let Some((task, zone)) = stopped_records(region, cpu) else {
        return refused;
    };
    let Some((binding, root)) = diagnostic_identity(cpu, task, zone, ttbr0) else {
        return refused;
    };
    // SAFETY: `cpu` is synchronously stopped at its diagnostic crossing.
    let crossing = unsafe { StoppedAbiCrossing::new(region, cpu) };
    let Some(record) = diagnostic_stack_record(&crossing, address) else {
        return refused;
    };
    let Some(message) = record.message() else {
        return refused;
    };
    carrick_observability::probes::el1_native_diagnostic(
        cpu.raw(),
        binding.mm.raw(),
        root.address().raw(),
        message,
    );
    [METADATA_GRANT_SUCCESS, 0, 0, 0]
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub(crate) enum MetadataTrapOutcome {
    Resume,
    RootExit {
        status: carrick_sched_core::process::TerminationStatus,
        /// The authenticated exiting execution: on an idle-entry vCPU this
        /// is the only name for the thread and process whose terminal the
        /// host must enter.
        binding: carrick_core_abi::ExecutionBinding,
    },
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn classify_metadata_trap(
    op: u64,
    reply: [u64; 4],
    root_binding: Option<carrick_core_abi::ExecutionBinding>,
) -> Result<MetadataTrapOutcome, TrapError> {
    if op != GRANT_OP_ROOT_EXIT {
        return Ok(MetadataTrapOutcome::Resume);
    }
    if reply[0] != METADATA_GRANT_SUCCESS {
        return Err(TrapError::Hypervisor(format!(
            "native root-exit crossing refused: {}",
            reply[0]
        )));
    }
    let status = i32::try_from(reply[1])
        .map_err(|_| TrapError::Hypervisor("invalid root-exit status".into()))?;
    // A successful reply exists only for an authenticated execution.
    let binding = root_binding.ok_or_else(|| {
        TrapError::Hypervisor("root exit without its authenticated execution".into())
    })?;
    Ok(MetadataTrapOutcome::RootExit {
        status: carrick_personality_linux::lifecycle::LinuxWaitStatus::from_wait_encoding(status)
            .to_termination_status(),
        binding,
    })
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn retained_abi_region(
    _custody: &crate::trap::CarrierVmCustody,
) -> Option<RetainedAbiRegion<'_>> {
    // SAFETY: the synchronous stopped lane retains this carrier's ABI mapping.
    unsafe {
        RetainedAbiRegion::new(
            carrick_el1_abi::get_el1_region_host_ptr() as *mut u8,
            carrick_el1_abi::EL1_REGION_SIZE as usize,
        )
    }
}

/// Terminal-only observation. Do not require the execution binding whose
/// failure brought us here, and never read a live scheduler context.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn entry_binding_fatal_diagnostic(
    custody: &crate::trap::CarrierVmCustody,
    cpu: carrick_guest_arch::CpuId,
    registers: carrick_el1_abi::ArmEntryFatalRegisters,
) -> Option<carrick_aarch64::stopped_abi::StoppedEntryBindingFatal> {
    let region = retained_abi_region(custody)?;
    carrick_aarch64::stopped_abi::entry_binding_fatal_context(region, cpu, registers)
}

/// Observation-only identity of a stopped lane. Unlike terminal custody,
/// diagnostics need not have a published root incarnation.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn diagnostic_identity(
    cpu: carrick_guest_arch::CpuId,
    task: &carrick_el1_abi::CurrentTask,
    zone: &carrick_el1_abi::ZoneTables,
    ttbr0: u64,
) -> Option<(
    carrick_el1_abi::ExecutionBinding,
    carrick_guest_arch::RootGpa,
)> {
    let slot = carrick_guest_arch::SlotId::from_index(cpu.raw() as usize)?;
    let binding = carrick_core::entry::binding(&task.execution, &task.mm);
    let index = zone.spaces.find(binding.mm.raw())?;
    let grant = zone.spaces.grant(index, binding.mm.raw())?;
    let root = ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK;
    if !binding.issued()
        || zone.installed_space(slot) != binding.mm.raw()
        || root != grant.ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK
    {
        return None;
    }
    Some((
        binding,
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(root))?,
    ))
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod ownership_tests {
    use super::*;

    #[test]
    fn serial_host_process_crossings_are_not_inline_allocator_waits() {
        reset_metadata_grant_state();
        for op in [
            GRANT_OP_ROOT_EXIT,
            GRANT_OP_FORK_STOCK,
            carrick_el1_abi::GRANT_OP_RESIDENCY_KICK,
        ] {
            note_inline_metadata_trap(op);
        }
        assert_eq!(metadata_grant_stats().inline_hvc_traps, 0);
        for op in [METADATA_GRANT_OP_ALLOC, METADATA_GRANT_OP_FREE] {
            note_inline_metadata_trap(op);
        }
        assert_eq!(metadata_grant_stats().inline_hvc_traps, 2);
    }

    // No VM is needed: backend publication is the only substituted operation.
    // Exercise the same fork-storage admission used before guest startup, then
    // grow/free through the real allocator and aperture return authorities.
    #[test]
    fn serial_host_fork_lifecycle_does_not_leave_a_guest_grant_outstanding() {
        reset_metadata_grant_state();
        let mut state = HostApertureState::new();
        let custody = crate::trap::CarrierVmCustody::new();
        let generation = {
            let generation = custody.begin_create().unwrap();
            custody.commit_create(generation).unwrap();
            generation
        };
        let publish = |host, ipa, len, token| {
            publish_backing_using(&custody, generation, host, ipa, len, token, |_| {
                carrick_aarch64::stage2::Stage2Status::SUCCESS
            })
        };
        let retire = |record: &GrantedSlotRecord| {
            retire_metadata_record_using(&custody, record.identity, |_, _| Ok(()))
        };
        assert!(
            state
                .install_fork_lifecycle_using(1, |_, _, _, _| {
                    Err(MetadataResolutionError::Busy)
                })
                .is_err()
        );
        assert!(state.occupied_bitmap.iter().all(|bits| *bits == 0));
        assert_eq!(metadata_grant_stats().grants_succeeded, 0);
        let lifecycle = state.install_fork_lifecycle_using(1, publish).unwrap();
        let lifecycle_pin = state.pin_extent(lifecycle, 1).unwrap();
        let lifecycle_host = lifecycle_pin.host_base().as_ptr();
        unsafe { lifecycle_host.write(0x5a) };
        drop(lifecycle_pin);

        let bootstrap = allocate_metadata_backing(64 * 1024).unwrap();
        let mut allocator = carrick_core::mm::capacity::MetadataAllocatorCore::new();
        allocator
            .admit_extent(
                bootstrap.as_ptr() as u64,
                bootstrap.len(),
                carrick_core::mm::capacity::ExtentKind::Bootstrap,
            )
            .unwrap();
        let size = 2 * EL1_DYNAMIC_METADATA_EXTENT_SIZE;
        assert!(
            allocator.allocate(size / 2, 64).is_none(),
            "force dynamic growth"
        );
        let backing = allocate_metadata_backing(size).unwrap();
        let host = backing.as_ptr();
        let dynamic = state
            .install_backing_using(MetadataBacking::Allocated(backing), 1, publish)
            .unwrap();
        allocator
            .admit_extent(
                host as u64,
                size,
                carrick_core::mm::capacity::ExtentKind::Dynamic {
                    token: dynamic.token(),
                },
            )
            .unwrap();
        let payload = allocator.allocate(size / 2, 64).unwrap();
        unsafe { payload.write_bytes(0xa5, size / 2) };
        let receipt = allocator.deallocate(payload, 64).unwrap();
        let slot = ((dynamic.base() - EL1_DYNAMIC_METADATA_BASE)
            / EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64) as usize;
        assert_eq!(
            state.return_extent_using(slot, size, receipt.token, 1, retire),
            METADATA_GRANT_SUCCESS
        );
        assert!(allocator.complete_extent_return(receipt));
        assert_eq!(allocator.diagnostics().allocated_bytes, 0);
        assert_eq!(
            allocator.diagnostics().total_capacity_bytes,
            bootstrap.len()
        );
        assert_eq!(
            state.return_extent_using(slot, size, receipt.token, 1, |_| panic!("double unmap")),
            METADATA_GRANT_ERR_NOT_FOUND,
        );
        let stats = metadata_grant_stats();
        assert_eq!(stats.grants_succeeded, stats.returns_completed, "{stats:?}");
        assert_eq!(stats.bytes_granted, stats.bytes_returned, "{stats:?}");
        assert_eq!(
            unsafe { lifecycle_host.read() },
            0x5a,
            "fork storage must stay live after guest allocator drain"
        );
        assert_eq!(
            state.return_extent_using(
                0,
                lifecycle.len() as usize,
                lifecycle.token(),
                1,
                |_| panic!("guest cannot free fork storage")
            ),
            METADATA_GRANT_ERR_DENIED
        );
        assert_eq!(
            state.retire_retained_using(lifecycle, 1, retire),
            METADATA_GRANT_SUCCESS
        );
        assert!(state.occupied_bitmap.iter().all(|bits| *bits == 0));
        assert!(custody.stage2_record_identities().is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn exec_cancel_crossing_restores_all_preparation_baselines() {
        // This binds the real cancellation crossing and aggregate Drop
        // accounting. #875 tracks replacing the synthetic physical fields
        // with a tiny `prepare_native_exec_successor` mapping plan.
        use carrick_core_abi::service::{ServiceBirth, ServiceIdentity};
        use carrick_sched_core::{
            RecordId, RecordRef,
            process::{TaskId, TaskKey, TaskSerial},
        };
        use core::num::{NonZeroI32, NonZeroU64};

        let _serialize = crate::trap::foreign_mm_tests::global_state_test_lock();
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let ptr = region.as_mut_ptr();
        // SAFETY: exclusive aligned, zero-valid fixture ABI storage.
        let zone = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let cpu = carrick_guest_arch::CpuId::new(3);
        let slot = carrick_guest_arch::SlotId::new(3);
        let ttbr = (4 << 48) | 0x90000;
        let space = zone.spaces.publish_closed(5, ttbr, ttbr).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 5, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 5, Some(3), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 5).unwrap();
        // SAFETY: this fixed initialized CurrentTask belongs to the fixture.
        let task = unsafe {
            &*ptr
                .add(
                    carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                        + 3 * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
                )
                .cast::<carrick_el1_abi::CurrentTask>()
        };
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            1,
        );
        task.mm.key.store(5, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
            NonZeroU64::new(77).unwrap(),
        ));

        let custody = std::sync::Arc::new(crate::trap::CarrierVmCustody::new_live_fixture());
        let generation = custody.live_generation();
        let ipa_baseline = crate::trap::exec_ipa_lease_count_for_tests();
        let frame_baseline = custody.native_frame_backings.lock().len();
        let preparation_baseline = custody.native_exec_preparations.lock().len();
        #[derive(Debug)]
        struct Executable;
        impl carrick_hal::fork_stock::ExecutableIdentity for Executable {
            fn display_path(&self) -> String {
                "/cancelled-successor".into()
            }
        }
        let executable: Arc<dyn carrick_hal::fork_stock::ExecutableIdentity> = Arc::new(Executable);
        let live_executable = Arc::downgrade(&executable);
        let prepared = crate::trap::PreparedNativeExecSuccessor::installed_cancel_fixture(
            &custody, executable,
        )
        .unwrap();
        assert_eq!(live_executable.strong_count(), 1);
        let prepared_asid = prepared.prepared_asid();
        let execution = stopped_execution(
            unsafe {
                RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap()
            },
            cpu,
            ttbr,
        )
        .unwrap();
        let identity = ServiceIdentity {
            birth: ServiceBirth {
                origin: carrick_core_abi::service::ServiceOrigin::Initial,
                process: TaskKey {
                    id: TaskId::from_registry_allocation(NonZeroI32::new(41).unwrap()),
                    serial: TaskSerial::from_registry_allocation(NonZeroU64::MIN),
                },
                thread: carrick_core_abi::EntryThreadGeneration::from_raw(101),
                record: RecordRef {
                    id: RecordId::from_raw(1).unwrap(),
                    incarnation: 1,
                },
                // SAFETY: the fixture publishes this exact carrier/MM incarnation above.
                mm: unsafe {
                    carrick_el1_abi::El1MmHandle::from_admitted_owner(
                        custody.transfer_carrier,
                        carrick_el1_abi::ReservationMm::new(5).unwrap(),
                        NonZeroU64::new(77).unwrap(),
                    )
                },
            },
            execution: carrick_core_abi::SnapshotGeneration::from_raw(11),
            sequence: NonZeroU64::MIN,
        };
        let receipt = custody
            .claim_native_exec(
                identity,
                carrick_el1_abi::ReservationMm::new(6).unwrap(),
                NonZeroU64::new(78).unwrap(),
            )
            .unwrap();
        custody
            .seal_native_exec_preparation(receipt, prepared)
            .unwrap();
        assert_eq!(
            custody.native_exec_preparations.lock().len(),
            preparation_baseline + 1
        );
        assert_eq!(
            custody.native_frame_backings.lock().len(),
            frame_baseline + 1
        );
        assert_eq!(
            crate::trap::exec_ipa_lease_count_for_tests(),
            ipa_baseline + 1
        );

        let address = carrick_guest_arch::KernelVa::new(carrick_el1_abi::stack_slot_usable_base(3));
        let offset = (address.raw() - carrick_el1_abi::EL1_REGION_BASE) as usize;
        // SAFETY: aligned complete stack record on the stopped fixture CPU.
        unsafe {
            ptr.add(offset)
                .cast::<carrick_el1_abi::NativeExecCancellation>()
                .write(carrick_el1_abi::NativeExecCancellation::new(receipt));
        }
        let bytes = unsafe {
            RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap()
        };
        assert_eq!(
            service_native_exec_cancel(
                &custody,
                generation,
                bytes,
                cpu,
                address,
                u64::from(cpu.raw()),
                ttbr,
            ),
            [METADATA_GRANT_SUCCESS, 0, 0, 0]
        );
        assert_eq!(
            custody.native_exec_preparations.lock().len(),
            preparation_baseline
        );
        // #2305: the HVF carrier's exec owner is the neutral one: the
        // receipt was reserved at claim, sealed, and retired as cancelled.
        let census = custody.exec_owner_census();
        assert_eq!(
            (
                census.reserved,
                census.sealed,
                census.cancelled,
                census.retired()
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(custody.native_frame_backings.lock().len(), frame_baseline);
        assert_eq!(live_executable.strong_count(), 0);
        assert_eq!(crate::trap::exec_ipa_lease_count_for_tests(), ipa_baseline);
        // The cancelled ASID left the live set without a TLB proof; the
        // allocator decides when its numeric identity is reused (fresh first).
        assert_eq!(
            custody.asid_allocator().release_unpublished(prepared_asid),
            Err(carrick_hal::asid::AsidError::NotLive(prepared_asid.asid()))
        );
        let replacement = custody.asid_allocator().allocate_unpublished().unwrap();
        assert!(replacement.generation().generation() > prepared_asid.generation());
        drop(replacement);
        assert_eq!(execution.binding.mm.raw(), 5);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn refusal_observation_reads_retained_abi_stack_without_physical_stock() {
        use core::fmt::Write;
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let ptr = region.as_mut_ptr();
        // SAFETY: exclusive aligned, zero-valid fixture ABI storage.
        let zone = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let cpu = carrick_guest_arch::CpuId::new(3);
        let slot = carrick_guest_arch::SlotId::new(3);
        let ttbr = (4 << 48) | 0x90000;
        let space = zone.spaces.publish_closed(5, ttbr, ttbr).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 5, &carrick_sched_core::OwedPasses::new());
        // A native switch keeps the host-loaded MM distinct from the MM
        // actually installed on the stopped vCPU.
        zone.publish_slot(slot, 6, Some(3), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 5).unwrap();
        // SAFETY: this CPU's fixed initialized CurrentTask record belongs to the fixture.
        let task = unsafe {
            &*ptr
                .add(
                    carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                        + 3 * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
                )
                .cast::<carrick_el1_abi::CurrentTask>()
        };
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            1,
        );
        task.mm.key.store(5, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        assert!(task.root_generation().is_none());
        let address = carrick_el1_abi::stack_slot_usable_base(3);
        let mut diagnostic = carrick_el1_abi::NativeDiagnostic::new();
        write!(&mut diagnostic, "Census: Core").unwrap();
        // SAFETY: aligned complete stack record in this exclusively owned ABI region.
        unsafe {
            ptr.add((address - carrick_el1_abi::EL1_REGION_BASE) as usize)
                .cast::<carrick_el1_abi::NativeDiagnostic>()
                .write(diagnostic);
        }
        let bytes = unsafe {
            RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap()
        };
        let custody = crate::trap::CarrierVmCustody::new();
        let generation = custody.begin_create().unwrap();
        custody.commit_create(generation).unwrap();
        assert!(
            custody
                .stage2_record_covering(
                    address,
                    core::mem::size_of::<carrick_el1_abi::NativeDiagnostic>()
                )
                .is_none(),
            "ABI stacks are not physical fork-stock rows"
        );
        assert_eq!(
            service_native_diagnostic_using_region(
                &custody,
                Some(generation),
                cpu,
                carrick_guest_arch::KernelVa::new(address),
                ttbr,
                bytes
            ),
            [METADATA_GRANT_SUCCESS, 0, 0, 0]
        );
        for (wrong_cpu, wrong_address, wrong_ttbr) in [
            (carrick_guest_arch::CpuId::new(2), address, ttbr),
            (cpu, address + 1, ttbr),
            (cpu, address, ttbr + 4096),
        ] {
            assert_eq!(
                service_native_diagnostic_using_region(
                    &custody,
                    Some(generation),
                    wrong_cpu,
                    carrick_guest_arch::KernelVa::new(wrong_address),
                    wrong_ttbr,
                    bytes
                ),
                [METADATA_GRANT_ERR_DENIED, 0, 0, 0]
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn root_terminal_authentication_needs_no_parked_record_or_stock_row() {
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let ptr = region.as_mut_ptr();
        // SAFETY: aligned retained zeroed ABI storage; all zone fields accept zero.
        let zone = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        let cpu = carrick_guest_arch::CpuId::new(3);
        let slot = carrick_guest_arch::SlotId::new(3);
        let ttbr = (4 << 48) | 0x90000;
        let space = zone.spaces.publish_closed(5, ttbr, ttbr).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 5, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 5, Some(3), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 5).unwrap();
        let task = carrick_el1_abi::CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            1,
        );
        task.mm.key.store(5, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        assert!(root_execution(cpu, &task, zone, ttbr).is_none());
        assert!(
            diagnostic_identity(cpu, &task, zone, ttbr).is_some(),
            "refusal diagnostic must observe an initial root without granting custody"
        );
        task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
            core::num::NonZeroU64::new(77).unwrap(),
        ));
        let execution = root_execution(cpu, &task, zone, ttbr).unwrap();
        assert_eq!(execution.binding.generation.raw(), 11);
        assert_eq!(execution.context.generation.raw().get(), 77);
        assert_eq!(execution.context.root.address().raw(), 0x90000);
        assert!(zone.slot(slot).host_record().is_none());
        let custody = crate::trap::CarrierVmCustody::new();
        let generation = custody.begin_create().unwrap();
        custody.commit_create(generation).unwrap();
        let address = carrick_guest_arch::KernelVa::new(carrick_el1_abi::stack_slot_usable_base(3));
        let offset = (address.raw() - carrick_el1_abi::EL1_REGION_BASE) as usize;
        // SAFETY: retained ABI storage is aligned; this fixture exclusively owns this stack.
        unsafe {
            ptr.add(offset).cast::<NativeRootExit>().write(
                NativeRootExit::new(
                    execution.binding,
                    carrick_sched_core::process::TerminationStatus::exited(7),
                )
                .unwrap(),
            );
        }
        let bytes = unsafe {
            RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap()
        };
        // SAFETY: test exclusively owns `cpu`'s stopped stack.
        let crossing = unsafe { StoppedAbiCrossing::new(bytes, cpu) };
        let other_crossing =
            unsafe { StoppedAbiCrossing::new(bytes, carrick_guest_arch::CpuId::new(2)) };
        let record = root_stack_record(&crossing, address).unwrap();
        assert!(root_stack_record(&other_crossing, address).is_none());
        assert_eq!(
            service_metadata_operation(
                &custody,
                Some(generation),
                cpu,
                Some((execution, record)),
                GRANT_OP_ROOT_EXIT,
                address.raw(),
                cpu.raw() as u64,
                0
            )
            .unwrap(),
            [0, 7 << 8, 0, 0]
        );

        assert!(root_execution(cpu, &task, zone, ttbr + 4096).is_none());
        assert!(root_execution(carrick_guest_arch::CpuId::new(2), &task, zone, ttbr).is_none());
        assert!(diagnostic_identity(cpu, &task, zone, ttbr + 4096).is_none());
        assert!(
            diagnostic_identity(carrick_guest_arch::CpuId::new(2), &task, zone, ttbr).is_none()
        );
        task.execution.generation.store(
            carrick_el1_abi::SnapshotGeneration::UNISSUED,
            Ordering::Release,
        );
        assert!(root_execution(cpu, &task, zone, ttbr).is_none());
        assert!(diagnostic_identity(cpu, &task, zone, ttbr).is_none());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn authenticated_root_exit_is_terminal() {
        for (wire, status) in [
            (
                7 << 8,
                carrick_sched_core::process::TerminationStatus::exited(7),
            ),
            (
                9,
                carrick_sched_core::process::TerminationStatus::signaled(9, false),
            ),
        ] {
            let binding = carrick_core_abi::ExecutionBinding {
                task: carrick_core_abi::EntryTaskKey::from_raw(7),
                generation: carrick_core_abi::SnapshotGeneration::INITIAL,
                mm: carrick_core_abi::EntryMmKey::from_raw(41),
                thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(3),
            };
            assert_eq!(
                classify_metadata_trap(GRANT_OP_ROOT_EXIT, [0, wire, 0, 0], Some(binding)).unwrap(),
                MetadataTrapOutcome::RootExit { status, binding }
            );
            // A success without its authenticated MM names no process.
            assert!(classify_metadata_trap(GRANT_OP_ROOT_EXIT, [0, wire, 0, 0], None).is_err());
        }
        assert!(classify_metadata_trap(GRANT_OP_ROOT_EXIT, [1, 0, 0, 0], None).is_err());
        assert_eq!(
            classify_metadata_trap(METADATA_GRANT_OP_ALLOC, [0; 4], None).unwrap(),
            MetadataTrapOutcome::Resume
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn test_record(
        custody: &crate::trap::CarrierVmCustody,
        generation: crate::trap::CarrierVmGeneration,
        backing: &OwnedHostMapping,
        token: u64,
    ) -> crate::trap::CarrierStage2RecordIdentity {
        publish_metadata_mapping_using(
            custody,
            crate::trap::CarrierStage2RecordSpec {
                vm_generation: generation,
                ipa: EL1_DYNAMIC_METADATA_BASE,
                len: backing.len(),
                host_addr: backing.as_ptr() as usize,
                mapped: true,
                backend_map_installed: true,
                release_ipa: false,
                perms: 3,
                logical_owner: Some(crate::trap::CarrierLogicalOwner {
                    id: token,
                    generation: token,
                }),
            },
            |_| carrick_aarch64::stage2::Stage2Status::SUCCESS,
        )
        .expect("publish fake backend record")
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn metadata_extent_pin_authenticates_owner_and_blocks_return() {
        let custody = crate::trap::CarrierVmCustody::new();
        let generation = custody.begin_create().unwrap();
        custody.commit_create(generation).unwrap();
        let size = EL1_DYNAMIC_METADATA_EXTENT_SIZE;
        let backing = allocate_metadata_backing(size).unwrap();
        let mut state = HostApertureState::new();
        state.reserve_slots(0, 1);
        state.slots[0] = Some(GrantedSlotRecord {
            identity: test_record(&custody, generation, &backing, 19),
            backing: Arc::new(MetadataBacking::Allocated(backing)),
            num_slots: 1,
            token: 19,
            generation: generation.0,
        });
        let extent = MetadataExtent::new(EL1_DYNAMIC_METADATA_BASE, size as u64, 19).unwrap();
        for wrong in [
            MetadataExtent::new(extent.base(), extent.len(), 20).unwrap(),
            MetadataExtent::new(extent.base(), extent.len() / 2, 19).unwrap(),
            MetadataExtent::new(extent.base() + 4096, extent.len(), 19).unwrap(),
        ] {
            assert!(state.pin_extent(wrong, generation.0).is_err());
        }
        assert!(state.pin_extent(extent, generation.0 + 1).is_err());
        let pin = state.pin_extent(extent, generation.0).unwrap();
        unsafe { pin.host_base().as_ptr().write(0x5a) };
        let mut unmapped = false;
        assert_eq!(
            state.return_extent_using(0, size, 19, generation.0, |_| {
                unmapped = true;
                true
            }),
            METADATA_GRANT_ERR_DENIED,
            "live metadata pin must exclude return"
        );
        assert!(!unmapped);
        assert_eq!(unsafe { pin.host_base().as_ptr().read() }, 0x5a);
        drop(pin);
        assert_eq!(
            state.return_extent_using(0, size, 19, generation.0, |_| true),
            METADATA_GRANT_SUCCESS
        );
        assert!(state.pin_extent(extent, generation.0).is_err());
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn metadata_publication_has_an_exact_stage2_record() {
        let custody = crate::trap::CarrierVmCustody::new();
        let generation = custody.begin_create().expect("create");
        custody.commit_create(generation).expect("live");
        let spec = crate::trap::CarrierStage2RecordSpec {
            vm_generation: generation,
            ipa: EL1_DYNAMIC_METADATA_BASE,
            len: EL1_DYNAMIC_METADATA_EXTENT_SIZE,
            host_addr: 0x10000,
            mapped: true,
            backend_map_installed: true,
            release_ipa: false,
            perms: 3,
            logical_owner: Some(crate::trap::CarrierLogicalOwner {
                id: 19,
                generation: 19,
            }),
        };
        let mut calls = 0;
        assert!(
            publish_metadata_mapping_using(&custody, spec, |_| {
                calls += 1;
                carrick_aarch64::stage2::Stage2Status::from_raw(u32::MAX)
            })
            .is_err()
        );
        assert_eq!(calls, 1);
        assert!(
            custody.stage2_record_identities().is_empty(),
            "failed map published a record"
        );
        let mut stale = spec;
        stale.vm_generation = crate::trap::CarrierVmGeneration(generation.0 + 1);
        assert!(
            publish_metadata_mapping_using(&custody, stale, |_| panic!("stale VM must not map"))
                .is_err()
        );
        assert!(custody.stage2_record_identities().is_empty());
        let identity = publish_metadata_mapping_using(&custody, spec, |_| {
            carrick_aarch64::stage2::Stage2Status::SUCCESS
        })
        .expect("map");
        let record = custody
            .stage2_record_snapshot(identity.record_id)
            .expect("record");
        assert_eq!(record.vm_generation, generation);
        assert_eq!(record.logical_owner, spec.logical_owner);
        assert!(record.mapped && record.backend_map_installed);
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn metadata_backing_follows_exact_vm_terminal_transition() {
        let custody = crate::trap::CarrierVmCustody::new();
        let first = custody.begin_create().expect("create first");
        custody.commit_create(first).expect("publish first");
        assert!(request_has_live_vm(&custody, Some(first)));
        assert!(!request_has_live_vm(&custody, None));
        let backing = allocate_metadata_backing(EL1_DYNAMIC_METADATA_EXTENT_SIZE).expect("backing");
        let ptr = backing.as_ptr();
        unsafe { ptr.write(0x5a) };
        {
            let mut aperture = metadata_aperture(&custody).lock();
            assert_eq!(aperture.find_and_reserve_slots(1), Some(0));
            aperture.slots[0] = Some(GrantedSlotRecord {
                identity: test_record(&custody, first, &backing, 91),
                backing: Arc::new(MetadataBacking::Allocated(backing)),
                num_slots: 1,
                token: 91,
                generation: first.0,
            });
        }
        reset_metadata_grant_state();
        assert!(metadata_aperture(&custody).lock().slots[0].is_some());
        custody.begin_destroy(first).expect("begin destroy");
        assert!(!request_has_live_vm(&custody, Some(first)));
        custody
            .abort_destroy(first)
            .expect("failed destroy retains VM");
        assert!(request_has_live_vm(&custody, Some(first)));
        assert_eq!(unsafe { ptr.read() }, 0x5a);
        assert!(metadata_aperture(&custody).lock().is_slot_occupied(0));
        custody.begin_destroy(first).expect("retry destroy");
        custody
            .commit_destroy(first)
            .expect("successful raw VM destroy");
        assert!(metadata_aperture(&custody).lock().slots[0].is_none());
        assert!(
            custody.stage2_record_identities().is_empty(),
            "destroy left stale metadata records"
        );
        assert!(!metadata_aperture(&custody).lock().is_slot_occupied(0));
        let second = custody.begin_create().expect("create successor");
        custody.commit_create(second).expect("publish successor");
        assert_ne!(first, second);
        assert!(!request_has_live_vm(&custody, Some(first)));
        assert!(request_has_live_vm(&custody, Some(second)));
        assert!(custody.commit_destroy(first).is_err());
        assert!(request_has_live_vm(&custody, Some(second)));
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn metadata_apertures_are_owned_by_their_carrier() {
        let a = crate::trap::CarrierVmCustody::new();
        let b = crate::trap::CarrierVmCustody::new();
        metadata_aperture(&a).lock().reserve_slots(0, 1);
        let b_occupied = metadata_aperture(&b).lock().is_slot_occupied(0);
        metadata_aperture(&a).lock().unreserve_slots(0, 1);
        assert!(
            !b_occupied,
            "one carrier's reservation leaked into another carrier"
        );
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn failed_return_keeps_backing_and_aperture_reserved() {
        let custody = crate::trap::CarrierVmCustody::new();
        let generation = custody.begin_create().expect("create");
        custody.commit_create(generation).expect("live");
        let mut state = HostApertureState::new();
        let slot = state.find_and_reserve_slots(2).expect("reserve");
        let size = 2 * EL1_DYNAMIC_METADATA_EXTENT_SIZE;
        let backing = allocate_metadata_backing(size).expect("backing");
        assert!(backing.shares_across_host_fork());
        let ptr = backing.as_ptr();
        unsafe { ptr.write(0xa5) };
        state.slots[slot] = Some(GrantedSlotRecord {
            identity: test_record(&custody, generation, &backing, 7),
            backing: Arc::new(MetadataBacking::Allocated(backing)),
            num_slots: 2,
            token: 7,
            generation: 1,
        });
        for (token, generation) in [(0, 1), (8, 1), (7, 2)] {
            assert_eq!(
                state.return_extent_using(slot, size, token, generation, |_| panic!(
                    "mismatched identity must not unmap"
                )),
                METADATA_GRANT_ERR_INVALID
            );
        }
        assert_eq!(
            state.return_extent_using(slot, size, 7, 1, |record| retire_metadata_record_using(
                &custody,
                record.identity,
                |_, _| Err(crate::trap::CarrierStage2BackendError::HvReturn(1))
            )),
            METADATA_GRANT_ERR_DENIED
        );
        let retained = state.slots[slot]
            .as_ref()
            .expect("failed unmap lost backing");
        let snapshot = custody
            .stage2_record_snapshot(retained.identity.record_id)
            .expect("retained record");
        assert!(snapshot.mapped && snapshot.retry_pending.is_some());
        assert_eq!(retained.backing.as_ptr(), ptr);
        assert_eq!(unsafe { ptr.read() }, 0xa5);
        assert!(state.is_slot_occupied(slot) && state.is_slot_occupied(slot + 1));
        assert_eq!(state.find_and_reserve_slots(1), Some(2));
        assert_eq!(
            state.return_extent_using(slot, size, 7, 1, |record| {
                retire_metadata_record_using(&custody, record.identity, |ipa, bytes| {
                    assert_eq!(ipa, EL1_DYNAMIC_METADATA_BASE);
                    assert_eq!(bytes, size);
                    Ok(())
                })
            }),
            METADATA_GRANT_SUCCESS
        );
        assert!(state.slots[slot].is_none());
        assert!(
            custody.stage2_record_identities().is_empty(),
            "return left stale record"
        );
        assert_eq!(state.find_and_reserve_slots(2), Some(0));
        assert!(
            state.is_slot_occupied(2),
            "unpublished reservation must remain occupied"
        );
        assert_eq!(
            state.return_extent_using(slot, size, 7, 1, |_| panic!(
                "already returned backing must not unmap twice"
            )),
            METADATA_GRANT_ERR_NOT_FOUND
        );
    }

    #[test]
    fn test_host_aperture_multi_slot_reservation_and_overlap_rejection() {
        let mut state = HostApertureState::new();

        // 1. Request 3 slots (1,114,112 bytes rounded to 3x 512 KiB = 1.5 MiB)
        let s0 = state.find_and_reserve_slots(3).expect("reserve 3 slots");
        assert_eq!(s0, 0);
        assert!(state.is_slot_occupied(0));
        assert!(state.is_slot_occupied(1));
        assert!(state.is_slot_occupied(2));
        assert!(!state.is_slot_occupied(3));

        // 2. Next request for 1 slot must return slot 3 (no overlap with slots 0..2)
        let s1 = state.find_and_reserve_slots(1).expect("reserve 1 slot");
        assert_eq!(s1, 3);
        assert!(state.is_slot_occupied(3));

        // 3. Unreserve slot 0..2 (freeing 3 slots)
        state.unreserve_slots(0, 3);
        assert!(!state.is_slot_occupied(0));
        assert!(!state.is_slot_occupied(1));
        assert!(!state.is_slot_occupied(2));
        assert!(state.is_slot_occupied(3)); // slot 3 remains occupied

        // 4. Allocate 2 slots: reuses freed slots 0..1
        let s2 = state.find_and_reserve_slots(2).expect("reuse 2 slots");
        assert_eq!(s2, 0);
        assert!(state.is_slot_occupied(0));
        assert!(state.is_slot_occupied(1));
        assert!(!state.is_slot_occupied(2));
        assert!(state.is_slot_occupied(3));
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn oversized_metadata_request_is_invalid_without_reserving_aperture() {
        let custody = crate::trap::CarrierVmCustody::new();
        let generation = custody.begin_create().expect("create");
        custody.commit_create(generation).expect("live");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            service_metadata_operation(
                &custody,
                Some(generation),
                carrick_guest_arch::CpuId::new(0),
                None,
                METADATA_GRANT_OP_ALLOC,
                u64::MAX,
                0,
                0,
            )
        }));
        assert!(result.is_ok(), "oversized grant arithmetic panicked");
        assert_eq!(
            result
                .expect("checked grant result")
                .expect("typed outcome"),
            [METADATA_GRANT_ERR_INVALID, 0, 0, 0]
        );
        let aperture = metadata_aperture(&custody).lock();
        assert!(aperture.slots.iter().all(Option::is_none));
        assert!(aperture.occupied_bitmap.iter().all(|word| *word == 0));
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn retained_slab_exhaustion_refuses_without_backend_work() {
        let custody = crate::trap::CarrierVmCustody::new();
        let generation = custody.begin_create().unwrap();
        custody.commit_create(generation).unwrap();
        let mut aperture = metadata_aperture(&custody).lock();
        for _ in 0..MAX_DYNAMIC_EXTENT_SLOTS {
            let backing = Arc::new(MetadataBacking::Allocated(
                allocate_metadata_backing(EL1_DYNAMIC_METADATA_EXTENT_SIZE).unwrap(),
            ));
            aperture
                .install_retained_using(&custody, generation, backing, |_| {
                    carrick_aarch64::stage2::Stage2Status::SUCCESS
                })
                .unwrap();
        }
        let before = custody.stage2_record_identities();
        let occupied = aperture.occupied_bitmap;
        let backing = Arc::new(MetadataBacking::Allocated(
            allocate_metadata_backing(EL1_DYNAMIC_METADATA_EXTENT_SIZE).unwrap(),
        ));
        assert_eq!(
            aperture.install_retained_using(&custody, generation, backing, |_| {
                panic!("exhaustion must decline before backend publication")
            }),
            Err(MetadataResolutionError::Busy)
        );
        assert_eq!(custody.stage2_record_identities(), before);
        assert_eq!(aperture.occupied_bitmap, occupied);
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn retained_lifecycle_mapping_keeps_one_backing_and_exact_carrier() {
        let first = crate::trap::CarrierVmCustody::new();
        let second = crate::trap::CarrierVmCustody::new();
        let a = first.begin_create().unwrap();
        first.commit_create(a).unwrap();
        let b = second.begin_create().unwrap();
        second.commit_create(b).unwrap();
        let backing = Arc::new(MetadataBacking::Allocated(
            allocate_metadata_backing(16384).unwrap(),
        ));
        let weak = Arc::downgrade(&backing);
        let host = backing.as_ptr();
        let mut state = metadata_aperture(&first).lock();
        assert!(
            state
                .install_retained_using(&first, a, backing.clone(), |_| {
                    carrick_aarch64::stage2::Stage2Status::from_raw(u32::MAX)
                })
                .is_err()
        );
        assert!(first.stage2_record_identities().is_empty());
        assert!(state.occupied_bitmap.iter().all(|bits| *bits == 0));
        let extent = state
            .install_retained_using(&first, a, backing.clone(), |spec| {
                assert_eq!(spec.host_addr, host as usize);
                assert_eq!(spec.len, 16384);
                carrick_aarch64::stage2::Stage2Status::SUCCESS
            })
            .unwrap();
        drop(backing);
        let pin = state.pin_extent(extent, a.0).unwrap();
        assert_eq!(pin.host_base().as_ptr(), host);
        let other = Arc::new(MetadataBacking::Allocated(
            allocate_metadata_backing(16384).unwrap(),
        ));
        let other_weak = Arc::downgrade(&other);
        let other_extent = metadata_aperture(&second)
            .lock()
            .install_retained_using(&second, b, other, |_| {
                carrick_aarch64::stage2::Stage2Status::SUCCESS
            })
            .unwrap();
        assert_eq!(extent.base(), other_extent.base());
        assert_ne!(extent.token(), other_extent.token());
        assert!(
            metadata_aperture(&second)
                .lock()
                .pin_extent(extent, b.0)
                .is_err()
        );
        assert_eq!(
            state.return_extent_using(0, 16384, extent.token(), a.0, |_| panic!(
                "guest cannot release lifecycle backing"
            )),
            METADATA_GRANT_ERR_DENIED
        );
        assert_eq!(
            state.retire_retained_using(extent, a.0, |_| panic!("pin excludes retirement")),
            METADATA_GRANT_ERR_DENIED
        );
        drop(pin);
        assert_eq!(
            state.retire_retained_using(extent, a.0, |_| false),
            METADATA_GRANT_ERR_DENIED
        );
        assert!(
            weak.upgrade().is_some(),
            "failed unmap released live backing"
        );
        assert_eq!(
            state.retire_retained_using(extent, a.0, |record| retire_metadata_record_using(
                &first,
                record.identity,
                |_, _| Ok(())
            )),
            METADATA_GRANT_SUCCESS
        );
        assert!(weak.upgrade().is_none());
        assert!(first.stage2_record_identities().is_empty());
        assert!(other_weak.upgrade().is_some());
        let surviving_pin = metadata_aperture(&second)
            .lock()
            .pin_extent(other_extent, b.0)
            .unwrap();
        second.begin_destroy(b).unwrap();
        second.commit_destroy(b).unwrap();
        assert!(other_weak.upgrade().is_some());
        drop(surviving_pin);
        assert!(other_weak.upgrade().is_none());
    }

    /// The delay injector and ordinary boundary call this identical completion
    /// function. Retirement between claim and service cannot publish backing.
    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn deferred_metadata_service_reauthenticates_retired_generation() {
        let custody = crate::trap::CarrierVmCustody::new();
        let generation = custody.begin_create().unwrap();
        custody.commit_create(generation).unwrap();
        let mailbox = carrick_el1_abi::MetadataGrantMailbox::new();
        let request = carrick_el1_abi::MetadataGrantRequest {
            op: METADATA_GRANT_OP_ALLOC,
            arg1: EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64,
            arg2: 0,
            arg3: 0,
            cookie: 0,
        };
        assert!(mailbox.try_publish_request(request));
        let claimed = mailbox.claim_request().unwrap();
        let incarnation = mailbox.request_generation();
        custody.begin_destroy(generation).unwrap();
        custody.commit_destroy(generation).unwrap();
        assert!(
            complete_metadata_request(&custody, Some(generation), &mailbox, incarnation, claimed,)
                .is_err()
        );
        assert_eq!(
            mailbox.claim_response().unwrap().status,
            METADATA_GRANT_ERR_INVALID
        );
        assert!(custody.stage2_record_identities().is_empty());
        assert!(
            metadata_aperture(&custody)
                .lock()
                .slots
                .iter()
                .all(Option::is_none)
        );
    }

    #[test]
    fn metadata_tokens_never_wrap_or_issue_zero() {
        let counter = AtomicU64::new(u64::MAX - 1);
        assert_eq!(reserve_metadata_token(&counter), Some(u64::MAX - 1));
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(reserve_metadata_token(&counter), None);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);

        let invalid = AtomicU64::new(0);
        assert_eq!(reserve_metadata_token(&invalid), None);
        assert_eq!(invalid.load(Ordering::Relaxed), 0);
    }
}

/// Only the existing EL1 mapping can become shared birth backing. Mapping
/// metadata and stage-2 retirement stay with their existing owner; this Arc
/// retains mmap lifetime for outstanding host issuance handles.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(::core::fmt::Debug)]
pub(crate) struct BirthZoneBacking {
    pub(crate) mapping: OwnedHostMapping,
    pub(crate) live: AtomicBool,
}
// SAFETY: this is the fixed initialized EL1 MAP_SHARED region, which cannot
// become exclusive exec backing after promotion. Cross-thread byte access uses
// the existing zone ABI's atomics/claim protocol; the final Arc owns munmap.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe impl Send for BirthZoneBacking {}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe impl Sync for BirthZoneBacking {}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct CarrierBirthSource {
    backing: Arc<BirthZoneBacking>,
    custody: Arc<crate::trap::CarrierVmCustody>,
    generation: crate::trap::CarrierVmGeneration,
    identity: carrick_hal::birth_serial::BirthSourceIdentity,
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl core::fmt::Debug for CarrierBirthSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("CarrierBirthSource")
            .field(&self.identity)
            .finish()
    }
}
// SAFETY: retained MAP_SHARED backing is immutable except for the zone ABI's
// atomics/claim-protected records. Namespace access holds its leaf lock.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe impl Send for CarrierBirthSource {}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
unsafe impl Sync for CarrierBirthSource {}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl carrick_hal::birth_serial::RetainedBirthZone for CarrierBirthSource {
    type Context = carrick_el1_abi::Aarch64ParkedContext;
    fn source_identity(&self) -> &carrick_hal::birth_serial::BirthSourceIdentity {
        &self.identity
    }
    fn with_retained_zone<T>(
        &self,
        op: impl FnOnce(&carrick_el1_abi::ZoneTables) -> T,
    ) -> Result<T, carrick_hal::birth_serial::BirthSourceError> {
        let state = self.custody.ledger_state();
        if !matches!(state.lifecycle(), crate::trap::CarrierVmLifecycle::Live(g) if g == self.generation)
            || !self.backing.live.load(Ordering::Acquire)
        {
            return Err(carrick_hal::birth_serial::BirthSourceError::StaleOwner);
        }
        // SAFETY: this exact carrier's initialized EL1 mapping is retained by
        // backing; its size/alignment were checked before source publication.
        let zone = unsafe {
            &*self
                .backing
                .mapping
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        Ok(op(zone))
    }
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl crate::trap::HvfVmState {
    pub(crate) fn birth_serial_source(
        &mut self,
    ) -> Result<Arc<dyn carrick_hal::birth_serial::BirthSerialSource>, TrapError> {
        use crate::trap::RegionHostOwner;
        let custody = self.carrier_vm_custody().clone();
        let generation = custody
            .live_generation()
            .ok_or_else(|| TrapError::Hypervisor("birth source requires live carrier VM".into()))?;
        let backing = if let Some(carrier) = &self.carrier_mappings {
            let owner = carrier
                .mappings
                .iter()
                .find(|row| row.start == carrick_el1_abi::EL1_REGION_BASE)
                .and_then(|row| row.host_mapping.as_ref());
            match owner {
                Some(RegionHostOwner::BirthZone(backing)) => backing.clone(),
                _ => {
                    return Err(TrapError::Hypervisor(
                        "persistent carrier has no pre-bootstrap birth source".into(),
                    ));
                }
            }
        } else {
            let row = self
                .mappings
                .iter_mut()
                .find(|row| row.start == carrick_el1_abi::EL1_REGION_BASE)
                .ok_or_else(|| TrapError::Hypervisor("carrier EL1 zone absent".into()))?;
            if row.size < carrick_el1_abi::EL1_REGION_SIZE as usize
                || !(row.host_addr as usize)
                    .is_multiple_of(core::mem::align_of::<carrick_el1_abi::ZoneTables>())
            {
                return Err(TrapError::Hypervisor(
                    "invalid carrier EL1 zone backing".into(),
                ));
            }
            let owner = row
                .host_mapping
                .take()
                .ok_or_else(|| TrapError::Hypervisor("carrier zone host custody absent".into()))?;
            let backing = match owner {
                RegionHostOwner::BirthZone(backing) => backing,
                RegionHostOwner::Exclusive(mapping) => Arc::new(BirthZoneBacking {
                    mapping,
                    live: AtomicBool::new(true),
                }),
            };
            row.host_mapping = Some(RegionHostOwner::BirthZone(backing.clone()));
            backing
        };
        let identity = carrick_hal::birth_serial::BirthSourceIdentity::from_backend_identity(
            custody.clone(),
            custody.transfer_carrier,
            core::num::NonZeroU64::new(generation.0)
                .ok_or_else(|| TrapError::Hypervisor("zero VM generation".into()))?,
        );
        Ok(Arc::new(CarrierBirthSource {
            backing,
            custody,
            generation,
            identity,
        }))
    }
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod birth_source_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use carrick_hal::birth_serial::{BirthSerialSource, BirthSourceError, BirthSourceIdentity};
    fn source() -> CarrierBirthSource {
        let custody = Arc::new(crate::trap::CarrierVmCustody::new());
        let generation = custody.begin_create().unwrap();
        custody.commit_create(generation).unwrap();
        let mapping = OwnedHostMapping::map_shared_anon(
            carrick_el1_abi::EL1_REGION_SIZE as usize,
            HostMappingKind::PerMmKernelState,
        )
        .unwrap();
        let identity = BirthSourceIdentity::from_backend_identity(
            custody.clone(),
            custody.transfer_carrier,
            core::num::NonZeroU64::new(generation.0).unwrap(),
        );
        CarrierBirthSource {
            custody,
            generation,
            identity,
            backing: Arc::new(BirthZoneBacking {
                mapping,
                live: AtomicBool::new(true),
            }),
        }
    }
    #[test]
    fn birth_source_authenticates_exact_custody_and_refuses_retired_generation() {
        let first = source();
        let second = source();
        assert_eq!(first.generation, second.generation);
        assert_ne!(first.identity(), second.identity());
        assert_eq!(
            first.allocate_mm(second.identity()),
            Err(BirthSourceError::StaleOwner)
        );
        assert_eq!(
            first.allocate_mm(first.identity()).unwrap().raw(),
            core::num::NonZeroU64::MIN
        );
        assert!(
            first
                .adopt_initial_mm(
                    first.identity(),
                    carrick_guest_arch::MmGeneration::new(core::num::NonZeroU64::MIN)
                )
                .is_err()
        );
        assert_eq!(
            first.allocate(second.identity()),
            Err(BirthSourceError::StaleOwner)
        );
        first
            .adopt_initial(first.identity(), core::num::NonZeroU64::new(103).unwrap())
            .unwrap();
        assert_eq!(first.allocate(first.identity()).unwrap().get(), 104);
        first.custody.begin_destroy(first.generation).unwrap();
        first.custody.commit_destroy(first.generation).unwrap();
        assert_eq!(
            first.allocate_mm(first.identity()),
            Err(BirthSourceError::StaleOwner)
        );
        assert_eq!(
            first.allocate(first.identity()),
            Err(BirthSourceError::StaleOwner)
        );
        let replacement = first.custody.begin_create().unwrap();
        first.custody.commit_create(replacement).unwrap();
        assert_ne!(first.generation, replacement);
        assert_eq!(
            first.allocate_mm(first.identity()),
            Err(BirthSourceError::StaleOwner)
        );
        assert_eq!(
            first.allocate(first.identity()),
            Err(BirthSourceError::StaleOwner)
        );
        assert_eq!(second.allocate(second.identity()).unwrap().get(), 1);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn return_settlement_broken_invariant_is_fatal_without_guest_reply() {
        use carrick_el1::memory::reservations::{Decision, Layout, Placement, SharedReservations};
        use carrick_el1_abi::{
            ReservationBackingReceipt, ReservationCompletion, ReservationMm, ReservationProtection,
            ReservationRange,
        };
        use core::num::NonZeroU64;

        struct RestoreRegion(usize);
        impl Drop for RestoreRegion {
            fn drop(&mut self) {
                carrick_el1_abi::record_el1_region_host_ptr(self.0);
            }
        }
        struct MockGrantIo {
            args: [u64; 5],
            ttbr0: u64,
            replies: Vec<[u64; 4]>,
        }
        impl MetadataGrantVcpuIo for MockGrantIo {
            fn read_arg(&mut self, index: u8, _: &str) -> Result<u64, TrapError> {
                Ok(self.args[usize::from(index)])
            }
            fn read_ttbr0(&mut self, _: &str) -> Result<u64, TrapError> {
                Ok(self.ttbr0)
            }
            fn write_reply(&mut self, result: [u64; 4]) -> Result<(), TrapError> {
                self.replies.push(result);
                Ok(())
            }
        }

        let _serialize = crate::trap::foreign_mm_tests::global_state_test_lock();
        let previous_region = carrick_el1_abi::get_el1_region_host_ptr();
        #[derive(Debug)]
        struct NoopNativeWaitWake;
        impl NativeWaitChannelWake for NoopNativeWaitWake {
            fn complete_mm_wake(
                &self,
                _: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
                _: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                    '_,
                    carrick_el1_abi::Aarch64ParkedContext,
                >,
            ) {
            }
            fn complete_physical_release(&self, _: carrick_el1_abi::El1MmHandle) -> bool {
                true
            }
            fn wake(
                &self,
                _: carrick_el1_abi::EntryMmKey,
                _: core::num::NonZeroU64,
            ) -> Option<u32> {
                None
            }
        }
        let custody = Arc::new(crate::trap::CarrierVmCustody::new());
        *custody.native_wait_channel_wake.lock() = Some(Arc::new(NoopNativeWaitWake));
        let generation = custody.begin_create().unwrap();
        custody.commit_create(generation).unwrap();
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let ptr = region.as_mut_ptr();
        carrick_el1_abi::record_el1_region_host_ptr(ptr as usize);
        let _restore = RestoreRegion(previous_region);
        // SAFETY: aligned zero-valid ABI records in owned TestEl1Region storage.
        let zone = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        // SAFETY: aligned zero-valid SharedReservations in owned TestEl1Region storage.
        let returns = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
                .cast::<SharedReservations>()
        };
        let cpu = carrick_guest_arch::CpuId::new(3);
        let slot = carrick_guest_arch::SlotId::new(3);
        let mm_raw = 5u64;
        let mm = ReservationMm::new(mm_raw).unwrap();
        let space = zone
            .spaces
            .publish_closed(mm_raw, 0x90000, 0x90000)
            .unwrap();
        zone.spaces.open(space);
        zone.drive(slot, mm_raw, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(
            slot,
            mm_raw,
            Some(3),
            1,
            &carrick_sched_core::OwedPasses::new(),
        );
        zone.enter_guest(slot);
        zone.install_space(slot, mm_raw).unwrap();
        // SAFETY: fixed initialized CurrentTask belongs to the fixture.
        let task = unsafe {
            &*ptr
                .add(
                    carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                        + 3 * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
                )
                .cast::<carrick_el1_abi::CurrentTask>()
        };
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            1,
        );
        task.mm.key.store(mm_raw, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
            NonZeroU64::new(77).unwrap(),
        ));
        let root_gpa = crate::fork_stock::tests::register_test_child(&custody, cpu, mm);
        let index = zone.spaces.find(mm_raw).unwrap().index();
        returns
            .publish(
                index,
                mm,
                Layout {
                    heap: ReservationRange::new(0x1000, 0x10_0000).unwrap(),
                    arena: ReservationRange::new(0x4000_0000, 0x8000_0000).unwrap(),
                    brk: 0x1000,
                    address_limit: u64::MAX,
                    data_limit: u64::MAX,
                    external_address_bytes: 0,
                    external_data_bytes: 0,
                },
            )
            .unwrap();
        let claim = {
            let mut model = returns.lock(index, mm).unwrap();
            model.finish_import().unwrap();
            let Ok(Decision::Work(map_req)) = model.mmap(
                Placement::Fixed(0x4000_0000),
                0x10000,
                ReservationProtection::from_bits(3).unwrap(),
            ) else {
                panic!("initial mapping must produce a transaction");
            };
            // SAFETY: VM-free test models completed descriptor commit.
            let map_done = unsafe {
                ReservationCompletion::after_descriptor_and_backing_commit(
                    map_req,
                    ReservationBackingReceipt {
                        receipt: map_req.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            model.complete(map_done).unwrap();
            let Ok(Decision::Work(discard_req)) =
                model.discard_range(ReservationRange::new(0x4000_0000, 0x4000_4000).unwrap())
            else {
                panic!("discard must produce a transaction");
            };
            let rslot = model.reserve_return(discard_req.range).unwrap();
            // SAFETY: VM-free test models completed descriptor retirement.
            let discard_done = unsafe {
                ReservationCompletion::after_descriptor_and_backing_commit(
                    discard_req,
                    ReservationBackingReceipt {
                        receipt: discard_req.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            model
                .complete_deferring_return(discard_done, rslot)
                .unwrap();
            model
                .claim_return_settlement(u32::from(slot.raw()))
                .unwrap()
        };
        let mut io = MockGrantIo {
            args: [
                carrick_el1_abi::GRANT_OP_RETURN_SETTLE,
                mm.raw(),
                claim.word(),
                u64::from(claim.slot()),
                0,
            ],
            ttbr0: (4 << 48) | root_gpa.address().raw(),
            replies: Vec::new(),
        };
        let err = handle_metadata_grant_trap_with_io(&mut io, cpu, &custody, Some(generation))
            .unwrap_err();
        assert!(matches!(
            err,
            TrapError::ServiceBroken {
                reason: carrick_core_abi::service::refusal::BrokenReason::OwedReturnUnreadable,
                ..
            }
        ));
        assert!(
            io.replies.is_empty(),
            "fatal service error must write no guest reply"
        );
        assert!(
            !returns.release_return_settlement(claim),
            "fatal service error must release the owed-return claim"
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn run_op5_post_commit_exec_predecessor_deferral_witness(trigger_refused: bool) {
        use carrick_core_abi::service::{ServiceBirth, ServiceIdentity, ServiceOrigin};
        use carrick_el1_abi::{
            AARCH64_STAGE1_TABLE_POOL_BASE, EntryMmKey, EntryThreadGeneration, ForkLifecycleLoan,
            ForkStockExchange, ForkStockSettlement, GRANT_OP_CHILD_RECLAIM, GRANT_OP_CHILD_RETIRE,
            METADATA_GRANT_SUCCESS, NativeChildRetire, PortalForkCompletion, ReservationGeneration,
            ReservationMm, SnapshotGeneration,
        };
        use carrick_guest_arch::{
            ContextGeneration, CpuId, FrameGpa, KernelVa, MmGeneration, RootGpa, SlotId,
        };
        use carrick_hal::fork_stock::{
            ExecCommit, GrantExecution, NativeForkBacking, NativeForkStockResources,
            NativeForkTableReservation,
        };
        use carrick_sched_core::process::{TaskId, TaskKey, TaskSerial};
        use carrick_sched_core::{RecordId, RecordRef};
        use core::num::{NonZeroI32, NonZeroU64};

        struct RestoreRegion(usize);
        impl Drop for RestoreRegion {
            fn drop(&mut self) {
                carrick_el1_abi::record_el1_region_host_ptr(self.0);
            }
        }
        struct MockGrantIo {
            args: [u64; 5],
            ttbr0: u64,
            replies: Vec<[u64; 4]>,
        }
        impl MetadataGrantVcpuIo for MockGrantIo {
            fn read_arg(&mut self, index: u8, _: &str) -> Result<u64, TrapError> {
                Ok(self.args[usize::from(index)])
            }
            fn read_ttbr0(&mut self, _: &str) -> Result<u64, TrapError> {
                Ok(self.ttbr0)
            }
            fn write_reply(&mut self, result: [u64; 4]) -> Result<(), TrapError> {
                self.replies.push(result);
                Ok(())
            }
        }
        #[derive(Debug)]
        struct NoopNativeWaitWake;
        impl NativeWaitChannelWake for NoopNativeWaitWake {
            fn complete_mm_wake(
                &self,
                _: &carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>,
                effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                    '_,
                    carrick_el1_abi::Aarch64ParkedContext,
                >,
            ) {
                let _ = effects.defer_handbacks();
            }
            fn complete_physical_release(&self, _: carrick_el1_abi::El1MmHandle) -> bool {
                true
            }
            fn wake(
                &self,
                _: carrick_el1_abi::EntryMmKey,
                _: core::num::NonZeroU64,
            ) -> Option<u32> {
                None
            }
        }
        #[derive(Debug)]
        struct Tables;
        impl NativeForkTableReservation for Tables {
            fn arenas(&self) -> &[RootGpa] {
                &[]
            }
        }
        struct RecordingInventory(parking_lot::Mutex<Vec<u64>>);
        impl carrick_hal::PhysicalFrameInventory for RecordingInventory {
            fn bind(
                &self,
                _: carrick_hal::GuestFrameOwner,
            ) -> Arc<dyn carrick_hal::FrameCowAuthority> {
                unreachable!()
            }
            fn allocate_backing_ids(
                &self,
            ) -> Result<
                (carrick_hal::FrameId, carrick_hal::MappingId),
                Box<dyn std::error::Error + Send + Sync>,
            > {
                unreachable!()
            }
            fn retire_mm(&self, mm: MmGeneration) -> Result<usize, carrick_hal::MmRetireBroken> {
                self.0.lock().push(mm.raw().get());
                Ok(0)
            }
            fn frame_is_mapped(&self, _: carrick_hal::FrameId) -> bool {
                false
            }
        }
        #[derive(Debug)]
        struct Executable;
        impl carrick_hal::fork_stock::ExecutableIdentity for Executable {
            fn display_path(&self) -> String {
                "/op5-exec-predecessor-witness".into()
            }
        }

        let _serialize = crate::trap::foreign_mm_tests::global_state_test_lock();
        let previous_region = carrick_el1_abi::get_el1_region_host_ptr();
        // Declare backing storage before `custody` so `custody` drops first.
        let mut physical = carrick_test_support::TestEl1Region::zeroed();
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let ptr = region.as_mut_ptr();
        carrick_el1_abi::record_el1_region_host_ptr(ptr as usize);
        let _restore = RestoreRegion(previous_region);

        let custody = Arc::new(crate::trap::CarrierVmCustody::new());
        *custody.native_wait_channel_wake.lock() = Some(Arc::new(NoopNativeWaitWake));
        let generation = custody.begin_create().unwrap();
        custody.commit_create(generation).unwrap();

        let stock_base = AARCH64_STAGE1_TABLE_POOL_BASE;
        custody
            .publish_stage2_record_using(
                crate::trap::CarrierStage2RecordSpec {
                    vm_generation: generation,
                    ipa: stock_base,
                    len: 0x10000,
                    host_addr: physical.as_mut_ptr() as usize,
                    mapped: true,
                    backend_map_installed: true,
                    release_ipa: false,
                    perms: 3,
                    logical_owner: Some(crate::trap::CarrierLogicalOwner {
                        id: 1,
                        generation: 1,
                    }),
                },
                |_| carrick_aarch64::stage2::Stage2Status::SUCCESS,
            )
            .unwrap();

        let cpu = CpuId::new(3);
        let slot = SlotId::new(3);
        let pred_mm = ReservationMm::new(5).unwrap();
        let succ_mm = ReservationMm::new(6).unwrap();
        let succ_inc = NonZeroU64::new(78).unwrap();
        let succ_root = RootGpa::page_aligned(FrameGpa::new(0x90000)).unwrap();
        let idle_ttbr = 0x80000u64;

        let inventory = Arc::new(RecordingInventory(parking_lot::Mutex::new(Vec::new())));
        let (pred_root, succ_asid) = {
            let mut ledger = crate::fork_stock::fork_table_accounting(&custody);
            let mut stock = custody.fork_stock.lock();
            let _ = stock.replace_backing_for_test(Some(NativeForkBacking::new(
                NativeForkStockResources {
                    tables: Arc::new(Tables),
                    inventory: Arc::clone(&inventory)
                        as Arc<dyn carrick_hal::PhysicalFrameInventory>,
                },
                Vec::new(),
            )));
            stock
                .owner
                .set_carrier(custody.transfer_carrier)
                .expect("carrier matches");
            stock
                .owner
                .install(
                    (0..4)
                        .map(|i| {
                            RootGpa::page_aligned(FrameGpa::new(stock_base + i * 4096)).unwrap()
                        })
                        .collect(),
                    carrick_hal::fork_stock::TableReserve::EMPTY,
                    vec![ForkLifecycleLoan::ARM_DEFAULT],
                )
                .unwrap();
            stock
                .owner
                .provide_arm_control_capacity(0x5000_0000)
                .unwrap();
            let parent = crate::fork_stock::tests::test_execution(40, cpu.raw(), 4);
            let mut req = crate::fork_stock::tests::test_request(parent, pred_mm.raw(), 1, 1);
            req.operation.carrier = custody.transfer_carrier;
            let mut exchange = ForkStockExchange::new(req).unwrap();
            let loan = stock
                .owner
                .loan(&mut ledger, parent, &mut exchange, |_| true)
                .unwrap();
            let done = PortalForkCompletion {
                request: loan.request,
                // SAFETY: exact admitted predecessor child identity in this fixture.
                child: unsafe {
                    carrick_el1_abi::El1MmHandle::from_admitted_owner(
                        custody.transfer_carrier,
                        loan.request.child_mm,
                        NonZeroU64::MIN,
                    )
                },
                parent_generation: ReservationGeneration::INITIAL,
                child_tables_used: 4096,
                parent_tables_used: 0,
            };
            let mut reserve =
                ForkStockSettlement::reserve(loan, done, KernelVa::new(0x1000), 0).unwrap();
            let mut sink = carrick_hal::fork_stock::DropReleases::new(stock.owner.carrier());
            stock
                .owner
                .reserve_custody(
                    parent,
                    &mut reserve,
                    |_| true,
                    |_| true,
                    |_, _, _| Ok(crate::trap::empty_native_child_physical()),
                    &mut sink,
                )
                .unwrap();
            let mut commit = ForkStockSettlement::commit_reserved(loan, done).unwrap();
            let mut sink = carrick_hal::fork_stock::DropReleases::new(stock.owner.carrier());
            stock
                .owner
                .settle(
                    &mut ledger,
                    parent,
                    &mut commit,
                    |_| true,
                    |_| true,
                    carrick_hal::fork_stock::LifecycleWindows([]),
                    &mut sink,
                )
                .unwrap();
            let pred_root = stock.owner.child_root(pred_mm).unwrap();
            let succ_asid = stock.owner.tags().allocate().unwrap();
            (pred_root, succ_asid)
        };

        // Adopt a real native exec replacing `pred_mm` (5) with `succ_mm` (6).
        let executable: Arc<dyn carrick_hal::fork_stock::ExecutableIdentity> = Arc::new(Executable);
        let prepared = crate::trap::PreparedNativeExecSuccessor::installed_cancel_fixture(
            &custody, executable,
        )
        .unwrap();
        let identity = ServiceIdentity {
            birth: ServiceBirth {
                origin: ServiceOrigin::Descendant,
                process: TaskKey {
                    id: TaskId::from_registry_allocation(NonZeroI32::new(41).unwrap()),
                    serial: TaskSerial::from_registry_allocation(NonZeroU64::MIN),
                },
                thread: EntryThreadGeneration::from_raw(101),
                record: RecordRef {
                    id: RecordId::from_raw(1).unwrap(),
                    incarnation: 1,
                },
                // SAFETY: predecessor handle matches the admitted fork child above.
                mm: unsafe {
                    carrick_el1_abi::El1MmHandle::from_admitted_owner(
                        custody.transfer_carrier,
                        pred_mm,
                        NonZeroU64::MIN,
                    )
                },
            },
            execution: SnapshotGeneration::from_raw(11),
            sequence: NonZeroU64::MIN,
        };
        let receipt = custody
            .claim_native_exec(identity, succ_mm, succ_inc)
            .unwrap();
        custody
            .seal_native_exec_preparation(receipt, prepared)
            .unwrap();
        let adopted_exec = custody
            .native_exec_preparations
            .lock()
            .adopt(receipt, pred_mm)
            .unwrap();
        drop(adopted_exec.data);
        let pred_exec = GrantExecution::new(
            cpu,
            carrick_el1_abi::ExecutionBinding {
                task: carrick_el1_abi::EntryTaskKey::from_raw(41),
                generation: SnapshotGeneration::from_raw(11),
                mm: EntryMmKey::from_raw(pred_mm.raw()),
                thread_generation: EntryThreadGeneration::from_raw(101),
            },
            carrick_guest_arch::AddressContext {
                root: pred_root,
                mm: MmGeneration::new(NonZeroU64::new(pred_mm.raw()).unwrap()),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            },
        );
        // SAFETY: successor handle matches the claimed exec incarnation above.
        let succ_handle = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                custody.transfer_carrier,
                succ_mm,
                succ_inc,
            )
        };
        let pred_receipt = match custody
            .fork_stock
            .lock()
            .owner
            .replace_execution_for_exec_with_tag(
                pred_exec,
                succ_handle,
                succ_root,
                succ_asid,
                crate::trap::empty_native_child_physical(),
                carrick_el1_abi::ExecPredecessorCustody::Replace,
            )
            .unwrap()
        {
            ExecCommit::Replaced(receipt) => Some(receipt),
            ExecCommit::Borrowed(_) => None,
        }
        .expect("expected Replaced exec commit");
        custody
            .native_exec_predecessors
            .lock()
            .adopt(adopted_exec.custody, pred_receipt)
            .unwrap();

        // Prepare zone + CPU 3 in `PendingRetirement` for `succ_mm` (6).
        // SAFETY: aligned zero-valid ZoneTables in owned TestEl1Region storage.
        let zone = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        };
        zone.spaces.set_idle_ttbr(idle_ttbr);
        let succ_ttbr = (u64::from(succ_asid.asid().raw()) << 48) | succ_root.address().raw();
        let succ_space = zone
            .spaces
            .publish_closed(succ_mm.raw(), succ_ttbr, succ_ttbr)
            .unwrap();
        zone.spaces.open(succ_space);
        zone.space_entry(NonZeroU64::new(succ_mm.raw()).unwrap())
            .unwrap()
            .admit_notifications(succ_inc, &carrick_sched_core::BoundedSpin(0), &|effects| {
                let _ = effects.defer_handbacks();
            })
            .unwrap();
        let pred_space = if trigger_refused {
            None
        } else {
            // Keep `pred_mm` published so `settle_arm_exec_predecessor` answers `NotNow`.
            let space = zone
                .spaces
                .publish_closed(
                    pred_mm.raw(),
                    pred_root.address().raw(),
                    pred_root.address().raw(),
                )
                .unwrap();
            zone.spaces.open(space);
            Some(space)
        };
        zone.drive(slot, succ_mm.raw(), &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(
            slot,
            succ_mm.raw(),
            Some(3),
            1,
            &carrick_sched_core::OwedPasses::new(),
        );
        zone.enter_guest(slot);
        zone.install_space(slot, succ_mm.raw()).unwrap();
        // SAFETY: fixed initialized CurrentTask belongs to the fixture.
        let task = unsafe {
            &*ptr
                .add(
                    carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                        + 3 * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
                )
                .cast::<carrick_el1_abi::CurrentTask>()
        };
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            SnapshotGeneration::from_raw(11),
            1,
        );
        task.mm.key.store(succ_mm.raw(), Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_root_generation(ContextGeneration::new(succ_inc));
        let succ_binding = carrick_core::entry::binding(&task.execution, &task.mm);
        let succ_context = carrick_guest_arch::AddressContext {
            root: succ_root,
            mm: MmGeneration::new(NonZeroU64::new(succ_mm.raw()).unwrap()),
            generation: ContextGeneration::new(succ_inc),
        };
        let succ_identity = carrick_sched_core::ThreadIdentity {
            tid: succ_binding.task.raw(),
            generation: succ_binding.generation.raw(),
            mm: succ_binding.mm.raw(),
            serial: succ_binding.thread_generation.raw(),
            ..Default::default()
        };
        zone.publish_terminal(slot, succ_identity);
        let retire_va = KernelVa::new(carrick_el1_abi::stack_slot_usable_base(3));
        let retire_offset = (retire_va.raw() - carrick_el1_abi::EL1_REGION_BASE) as usize;
        // SAFETY: aligned complete stack record on stopped CPU 3.
        unsafe {
            ptr.add(retire_offset)
                .cast::<NativeChildRetire>()
                .write(NativeChildRetire::new(succ_binding, succ_context).unwrap());
        }

        // For the `Refused` case, withdraw `stock.backing` so
        // `settle_native_exec_predecessor_locked` returns `ExecPredecessorRelease::Refused`
        // while `pred_mm` is already unpublished and absent from all slots.
        let saved_backing = if trigger_refused {
            custody.fork_stock.lock().replace_backing_for_test(None)
        } else {
            None
        };

        // Step 1: drive production HVC #6 op 5 (`GRANT_OP_CHILD_RETIRE`).
        let mut op5_io = MockGrantIo {
            args: [
                GRANT_OP_CHILD_RETIRE,
                retire_va.raw(),
                u64::from(cpu.raw()),
                0,
                0,
            ],
            ttbr0: succ_ttbr,
            replies: Vec::new(),
        };
        handle_metadata_grant_trap_with_io(&mut op5_io, cpu, &custody, Some(generation)).unwrap();
        assert_eq!(
            op5_io.replies,
            vec![[METADATA_GRANT_SUCCESS, 0, 0, 0]],
            "op 5 must succeed after post-commit predecessor deferral"
        );
        assert!(
            custody.fork_stock.lock().owner.is_quarantined(succ_mm),
            "op 5 must have committed child retirement"
        );
        assert!(
            inventory.0.lock().is_empty(),
            "deferred predecessor must not have been physically retired yet"
        );
        assert_eq!(
            custody.native_exec_predecessors.lock().adopted_len(),
            0,
            "committed retirement must promote the adopted predecessor"
        );
        assert_eq!(
            custody
                .native_exec_predecessors
                .lock()
                .release_permitted_len(),
            1,
            "deferred predecessor token must be re-parked in ExecPredecessorCustody"
        );

        // Step 2: clear the deferral condition, vacate `slot` from `succ_mm`
        // (matching real EL1 `release_space` before switching TTBR0 to `idle_ttbr`),
        // and keep `succ_mm` published in `zone.spaces` so op 10 reclaims 0
        // quarantined children and can only release `pred_mm`.
        if let Some(backing) = saved_backing {
            let _ = custody
                .fork_stock
                .lock()
                .replace_backing_for_test(Some(backing));
        }
        if let Some(space) = pred_space {
            zone.spaces.free(space);
        }
        assert_eq!(
            zone.release_space(slot),
            carrick_sched_core::VacatedSpace::Open,
            "slot must vacate `succ_mm` before entering op 10 under `idle_ttbr`"
        );

        // Step 3: drive production HVC #6 op 10 (`GRANT_OP_CHILD_RECLAIM`) from
        // the now-`Retired`, vacated slot under `idle_ttbr`.
        let mut op10_io = MockGrantIo {
            args: [
                GRANT_OP_CHILD_RECLAIM,
                succ_mm.raw(),
                0,
                u64::from(cpu.raw()),
                0,
            ],
            ttbr0: idle_ttbr,
            replies: Vec::new(),
        };
        handle_metadata_grant_trap_with_io(&mut op10_io, cpu, &custody, Some(generation)).unwrap();
        assert_eq!(
            op10_io.replies,
            vec![[METADATA_GRANT_SUCCESS, 1, 0, 0]],
            "op 10 reclaim must drain and release the requeued exec predecessor"
        );
        assert_eq!(
            inventory.0.lock().as_slice(),
            &[pred_mm.raw()],
            "requeued predecessor MM must be retired through PhysicalFrameInventory"
        );
        assert_eq!(
            custody
                .native_exec_predecessors
                .lock()
                .release_permitted_len(),
            0,
            "drained predecessor token must be consumed once"
        );

        // Step 4: a second op 10 reclaim releases nothing (never released twice).
        let mut op10_again = MockGrantIo {
            args: [
                GRANT_OP_CHILD_RECLAIM,
                succ_mm.raw(),
                0,
                u64::from(cpu.raw()),
                0,
            ],
            ttbr0: idle_ttbr,
            replies: Vec::new(),
        };
        handle_metadata_grant_trap_with_io(&mut op10_again, cpu, &custody, Some(generation))
            .unwrap();
        assert_eq!(op10_again.replies, vec![[METADATA_GRANT_SUCCESS, 0, 0, 0]]);
        assert_eq!(inventory.0.lock().as_slice(), &[pred_mm.raw()]);
    }

    /// Round-4 P0-3 HVF production-entry witness (`Refused` arm): drives real
    /// HVC #6 op 5 (`GRANT_OP_CHILD_RETIRE`) through `handle_metadata_grant_trap_with_io`
    /// when `settle_native_exec_predecessor` returns `ExecPredecessorRelease::Refused`,
    /// verifies `[METADATA_GRANT_SUCCESS, 0, 0, 0]` and re-parked custody, then
    /// vacates `slot` and drives op 10 (`GRANT_OP_CHILD_RECLAIM`) to prove eventual
    /// single release.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn op5_child_retire_requeues_refused_exec_predecessor_and_drains_on_reclaim() {
        run_op5_post_commit_exec_predecessor_deferral_witness(true);
    }

    /// Round-4 P0-3 HVF production-entry witness (`NotNow` arm): drives real
    /// HVC #6 op 5 (`GRANT_OP_CHILD_RETIRE`) through `handle_metadata_grant_trap_with_io`
    /// when `pred_mm` is still published in `zone.spaces` (`ExecPredecessorRelease::NotNow`),
    /// verifies `[METADATA_GRANT_SUCCESS, 0, 0, 0]` and re-parked custody, then
    /// unpublishes `pred_mm`, vacates `slot`, and drives op 10 (`GRANT_OP_CHILD_RECLAIM`).
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn op5_child_retire_requeues_not_now_exec_predecessor_and_drains_on_reclaim() {
        run_op5_post_commit_exec_predecessor_deferral_witness(false);
    }
}
