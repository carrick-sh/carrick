#![cfg_attr(
    all(not(target_os = "macos"), not(test)),
    expect(
        dead_code,
        reason = "bound by the KVM carrier at M5: docs/superpowers/plans/2026-10-04-kvm-hvpatch-carrier.md"
    )
)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use carrick_fatal::carrick_fatal;
use std::time::Instant;

use parking_lot::{Mutex, RwLock};

use super::asid::{
    AsidAllocator, AsidError, AsidGeneration, AsidLoad, AsidResidency, AsidResidencyError,
    AsidRetirement, BroadcastInvalidation, PreparedAsidAllocatorRetirement,
    PreparedAsidResidencyRetirement, RetiredAsid,
};
use carrick_kernel::kernel::{
    MmBackend, MmBackendSnapshot, MmBinding, SharedVmaSnapshotSource, SnapshotError, SnapshotTable,
    Stage1Root, Stage1RootError, Ttbr0, VmaRevision,
};

/// Per-mm stage-1 table backing. Guest frames never live in this slot.
const STAGE1_ROOT_SLOT_SIZE: u64 = carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE;
const STAGE1_ROOT_SLOT_COUNT: u32 =
    (carrick_mem::memory::LINUX_HVPATCH_ROOT_SLOT_ARENA_SIZE / STAGE1_ROOT_SLOT_SIZE) as u32;

use carrick_core::mm::retirement::{LeaseGate, RootQuarantine, RootRetirementError, RootSlot};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Stage1RootSlot(u32);

impl Stage1RootSlot {
    pub(crate) fn base(self) -> u64 {
        carrick_mem::memory::LINUX_HVPATCH_ROOT_SLOT_BASE
            + u64::from(self.0) * STAGE1_ROOT_SLOT_SIZE
    }

    pub(crate) fn size(self) -> u64 {
        STAGE1_ROOT_SLOT_SIZE
    }
}

impl RootSlot for Stage1RootSlot {
    fn base(self) -> u64 {
        self.base()
    }
    fn size(self) -> u64 {
        self.size()
    }
}
pub type Stage1RootRetirementTicket =
    carrick_core::mm::retirement::RootRetirementTicket<Stage1RootSlot>;
pub type Stage1RootRetirementReceipt =
    carrick_core::mm::retirement::RootRetirementReceipt<Stage1RootSlot>;

#[cfg(test)]
pub(crate) fn complete_root_for_test(
    ticket: Stage1RootRetirementTicket,
) -> Stage1RootRetirementReceipt {
    struct TestProof(u64, u64);
    // SAFETY: VM-free fixture terminalizes synthetic backing at these coordinates.
    unsafe impl carrick_core::mm::retirement::TerminalRootProof for TestProof {
        fn base(&self) -> u64 {
            self.0
        }
        fn size(&self) -> u64 {
            self.1
        }
    }
    let proof = TestProof(ticket.base(), ticket.size());
    ticket.redeem(proof).expect("exact synthetic root receipt")
}

#[derive(Debug)]
pub(crate) struct Stage1MmState {
    binding: RwLock<MmBinding>,
    asid_generation: AsidGeneration,
}

impl Stage1MmState {
    fn new(binding: MmBinding, asid_generation: AsidGeneration) -> Self {
        Self {
            binding: RwLock::new(binding),
            asid_generation,
        }
    }

    pub(crate) fn binding(&self) -> MmBinding {
        *self.binding.read()
    }

    fn publish_binding(&self, binding: MmBinding) {
        *self.binding.write() = binding;
    }
}

#[derive(Debug)]
pub(crate) struct Stage1MmLease {
    state: Arc<Stage1MmState>,
    backend: Arc<Stage1MmBackend>,
    asid: AsidGeneration,
    residency: AsidResidency,
    root_slot: Option<Stage1RootSlot>,
    extension_slots: Mutex<Vec<Stage1RootSlot>>,
    lifecycle: Mutex<LeaseGate>,
    /// The last foreign-COW invalidation generation published for this MM.
    cow_invalidation_published: Arc<AtomicU64>,
    /// The last generation a broadcast invalidation covered (on any vCPU).
    cow_invalidation_serviced: Arc<AtomicU64>,
    cow_invalidation: Mutex<u64>,
    #[cfg(test)]
    cow_invalidation_slow_paths: AtomicU64,
    /// The address space's publication for guest EL1 to install on a vCPU
    /// itself (EL1 increment 2), made at the first load that can.
    space: Mutex<AddressSpaceState>,
    /// The publication is settled (made, or refused for good): the fast
    /// path of every later load.
    space_settled: std::sync::atomic::AtomicBool,
}

/// Whether guest EL1 may install a lease's address space.
#[derive(Debug, Default)]
enum AddressSpaceState {
    #[default]
    Unpublished,
    Published(carrick_kernel::kernel::AddressSpacePublication),
    /// Never published (the zone is off, the hatch is set, the table was
    /// full, or the process runs in a memory model an EL1 switch does not
    /// carry), or its ASID is retiring.
    Never,
}

/// The MM's foreign-COW invalidation state as seen by a vCPU about to run
/// it. Two atomic loads answer the no-work case. One broadcast `TLBI
/// ASIDE1IS` reaches every PE, so the first vCPU that enters the MM after a
/// publication services it for all of them, wherever they ran it before.
#[derive(Clone, Debug)]
pub(crate) struct CowInvalidationObserver {
    asid: AsidGeneration,
    published: Arc<AtomicU64>,
    serviced: Arc<AtomicU64>,
}

impl CowInvalidationObserver {
    fn needs_service(&self) -> bool {
        self.serviced.load(Ordering::Acquire) < self.published.load(Ordering::Acquire)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CowInvalidationTicket {
    asid: AsidGeneration,
    generation: carrick_hal::ForeignCowInvalidationGeneration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CowInvalidationPublication {
    ticket: CowInvalidationTicket,
}

impl CowInvalidationPublication {
    #[cfg(test)]
    pub(crate) const fn asid_generation(&self) -> AsidGeneration {
        self.ticket.asid
    }

    pub(crate) const fn ticket(&self) -> CowInvalidationTicket {
        self.ticket
    }
}

impl CowInvalidationTicket {
    pub(crate) const fn generation(self) -> carrick_hal::ForeignCowInvalidationGeneration {
        self.generation
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(not(test), allow(dead_code))]
enum Stage1RetirementPreparationFailpoint {
    Disabled,
    AfterLeaseGate,
    AfterResidency,
    AfterAllocator,
}

impl Stage1MmLease {
    fn new(
        asid: AsidGeneration,
        stage1_root: Stage1Root,
        root_slot: Option<Stage1RootSlot>,
    ) -> Self {
        let state = Arc::new(Stage1MmState::new(
            MmBinding {
                asid: asid.asid(),
                stage1_root,
                ttbr0: Ttbr0::for_aarch64(asid.asid(), stage1_root),
            },
            asid,
        ));
        let backend = Arc::new(Stage1MmBackend::new(Arc::clone(&state)));
        Self {
            state,
            backend,
            asid,
            residency: AsidResidency::new(asid),
            root_slot,
            extension_slots: Mutex::new(Vec::new()),
            lifecycle: Mutex::new(LeaseGate::default()),
            cow_invalidation_published: Arc::new(AtomicU64::new(0)),
            cow_invalidation_serviced: Arc::new(AtomicU64::new(0)),
            cow_invalidation: Mutex::new(0),
            #[cfg(test)]
            cow_invalidation_slow_paths: AtomicU64::new(0),
            space: Mutex::new(AddressSpaceState::Unpublished),
            space_settled: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn binding(&self) -> MmBinding {
        self.state.binding()
    }

    /// Publish this address space for guest EL1, once, while the lease is
    /// live: `publish` makes the publication from the lease's `TTBR0` value
    /// (`None` refuses it for good). One atomic load once settled.
    pub(crate) fn publish_address_space(
        &self,
        publish: impl FnOnce(u64) -> Option<carrick_kernel::kernel::AddressSpacePublication>,
    ) {
        if self
            .space_settled
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        let lifecycle = self.lifecycle.lock();
        let mut space = self.space.lock();
        if !matches!(*space, AddressSpaceState::Unpublished) {
            return;
        }
        crate::probes::hvpatch_el1_root_candidate(
            u64::from(self.asid.raw()),
            0,
            self.binding().ttbr0.raw(),
            0,
        );
        *space = if lifecycle.is_live() {
            publish(self.binding().ttbr0.raw())
                .map_or(AddressSpaceState::Never, AddressSpaceState::Published)
        } else {
            AddressSpaceState::Never
        };
        self.space_settled
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Guest EL1 may never install this address space again (a thread of it
    /// asked for a memory model an EL1 switch does not carry). A vCPU EL1
    /// already switched to it is drained before this returns.
    pub(crate) fn withdraw_address_space(&self) {
        let withdrawn = {
            let mut space = self.space.lock();
            self.space_settled
                .store(true, std::sync::atomic::Ordering::Release);
            std::mem::replace(&mut *space, AddressSpaceState::Never)
        };
        drop(withdrawn);
    }

    pub(crate) fn root_slot(&self) -> Option<Stage1RootSlot> {
        self.root_slot
    }

    pub(crate) fn root_slot_base(&self) -> carrick_guest_mem::Gpa {
        self.root_slot
            .map(|s| carrick_guest_mem::Gpa::new(s.base()))
            .unwrap_or_else(|| self.state.binding().stage1_root.gpa())
    }

    pub(crate) fn table_arena_source(
        self: &Arc<Self>,
        pool: Stage1MmPool,
    ) -> Box<dyn carrick_mmu_core::aarch64::TableArenaSource> {
        Box::new(Stage1MmTableArenaSource {
            pool,
            lease: Arc::clone(self),
        })
    }

    #[cfg(test)]
    pub(crate) fn extension_slots(&self) -> Vec<Stage1RootSlot> {
        self.extension_slots.lock().clone()
    }

    pub(crate) fn backend(&self) -> Arc<Stage1MmBackend> {
        Arc::clone(&self.backend)
    }

    pub(crate) const fn asid_generation(&self) -> AsidGeneration {
        self.asid
    }

    /// Whether this lease has stopped admitting executor loads, for either
    /// reason: the lease itself is retiring, or its ASID generation is.
    pub(crate) fn is_retiring(&self) -> bool {
        !self.lifecycle.lock().is_live() || self.residency.is_retiring()
    }

    pub(crate) fn begin_asid_load(&self) -> Result<AsidLoad, AsidResidencyError> {
        let lifecycle = self.lifecycle.lock();
        if !lifecycle.is_live() {
            return Err(AsidResidencyError::Retiring);
        }
        self.residency.begin_load()
    }

    pub(crate) fn cow_invalidation_observer(&self) -> CowInvalidationObserver {
        CowInvalidationObserver {
            asid: self.asid,
            published: Arc::clone(&self.cow_invalidation_published),
            serviced: Arc::clone(&self.cow_invalidation_serviced),
        }
    }

    /// Publish that this MM's translations changed under a foreign COW: no
    /// vCPU may run it again before a broadcast invalidation covers this
    /// generation ([`Self::service_pending_cow_invalidation`]).
    pub(crate) fn publish_cow_invalidation(&self) -> CowInvalidationPublication {
        let mut generation = self.cow_invalidation.lock();
        *generation = generation.checked_add(1).unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::stage1_mm",
                "cow invalidation generation overflow in publish_cow_invalidation"
            );
        });
        let ticket = CowInvalidationTicket {
            asid: self.asid,
            generation: carrick_hal::ForeignCowInvalidationGeneration::from_runtime_publication(
                std::num::NonZeroU64::new(*generation).unwrap_or_else(|| {
                    carrick_fatal!(
                        "hvpatch::stage1_mm",
                        "zero cow invalidation generation in publish_cow_invalidation"
                    );
                }),
            ),
        };
        self.cow_invalidation_published
            .store(*generation, Ordering::Release);
        CowInvalidationPublication { ticket }
    }

    /// Whether a published invalidation is not yet covered by a broadcast.
    #[cfg(test)]
    pub(crate) fn cow_invalidation_pending(&self) -> bool {
        self.cow_invalidation_observer().needs_service()
    }

    #[cfg(test)]
    fn cow_invalidation_slow_paths_for_tests(&self) -> u64 {
        self.cow_invalidation_slow_paths.load(Ordering::Relaxed)
    }

    /// Mandatory pre-entry service on a vCPU about to run this MM (at task
    /// load and at every guest entry). When a publication is not yet covered,
    /// run the broadcast invalidation here and record the generation it
    /// covers: the generation is read BEFORE the invalidation, so one
    /// published during it stays owed. A failed hardware operation records
    /// nothing, so this vCPU cannot silently cross into guest with stale
    /// translations.
    pub(crate) fn service_pending_cow_invalidation<E>(
        &self,
        observer: &CowInvalidationObserver,
        invalidate: impl FnOnce(AsidGeneration) -> Result<(), E>,
    ) -> Result<(), E> {
        if observer.asid != self.asid
            || !Arc::ptr_eq(&observer.published, &self.cow_invalidation_published)
            || !Arc::ptr_eq(&observer.serviced, &self.cow_invalidation_serviced)
        {
            carrick_fatal!(
                "hvpatch::stage1_mm",
                "cow invalidation observer binding mismatch"
            );
        }
        if !observer.needs_service() {
            return Ok(());
        }
        #[cfg(test)]
        self.cow_invalidation_slow_paths
            .fetch_add(1, Ordering::Relaxed);
        let covered = observer.published.load(Ordering::Acquire);
        invalidate(self.asid)?;
        observer.serviced.fetch_max(covered, Ordering::AcqRel);
        Ok(())
    }

    pub(crate) fn publish_stage1_root(&self, stage1_root: u64) -> Result<MmBinding, Stage1MmError> {
        let lifecycle = self.lifecycle.lock();
        if !lifecycle.is_live() {
            return Err(Stage1MmError::Retired);
        }
        let stage1_root = Stage1Root::for_aarch64_4k(carrick_guest_mem::Gpa::new(stage1_root))?;
        let binding = MmBinding {
            asid: self.asid.asid(),
            stage1_root,
            ttbr0: Ttbr0::for_aarch64(self.asid.asid(), stage1_root),
        };
        self.state.publish_binding(binding);
        Ok(binding)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Stage1MmPool {
    inner: Arc<Mutex<Stage1MmPoolInner>>,
}

#[derive(Debug)]
struct Stage1MmPoolInner {
    asids: AsidAllocator,
    free_root_slots: BTreeSet<Stage1RootSlot>,
    native_fork_tables: Option<std::sync::Weak<NativeForkTableReservation>>,
    #[cfg(test)]
    root_nonce_exhausted: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Stage1MmTableArenaSource {
    pool: Stage1MmPool,
    lease: Arc<Stage1MmLease>,
}

/// The kernel-facing projection of this lease: the three foreign-COW
/// operations the carrier's exact-MM quiesce performs on the target mm, in
/// `carrick_hal` domain types. The lease's carrier-private surface (ASID
/// loads, retirement, the COW publication's pending set) stays inherent.
impl carrick_hal::stage1_mm::Stage1MmProjection for Stage1MmLease {
    fn foreign_mm_binding(&self) -> carrick_hal::ForeignMmBinding {
        let binding = self.binding();
        let asid = carrick_hal::ForeignAsid::from_kernel_allocation(
            std::num::NonZeroU16::new(binding.asid.raw()).unwrap_or_else(|| {
                carrick_fatal!("hvpatch::stage1_mm", "zero asid in foreign_mm_binding");
            }),
        );
        carrick_hal::ForeignMmBinding::for_aarch64(asid, binding.stage1_root.gpa())
    }

    fn foreign_stage1_identity(
        &self,
        mm: carrick_hal::ForeignMmId,
    ) -> carrick_hal::ForeignStage1Identity {
        let binding = self.foreign_mm_binding();
        let asid_generation = carrick_hal::ForeignAsidGeneration::from_runtime_binding(
            binding.asid(),
            std::num::NonZeroU64::new(self.asid.generation()).unwrap_or_else(|| {
                carrick_fatal!(
                    "hvpatch::stage1_mm",
                    "zero asid generation in foreign_stage1_identity"
                );
            }),
        );
        carrick_hal::ForeignStage1Identity::new(mm, binding, asid_generation).unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::stage1_mm",
                "failed to construct ForeignStage1Identity"
            );
        })
    }

    fn publish_foreign_cow_invalidation(&self) -> carrick_hal::ForeignCowInvalidationGeneration {
        self.publish_cow_invalidation().ticket().generation()
    }

    fn admit_borrowed_ttbr0(&self) -> Option<Box<dyn carrick_guest_mem::BorrowedTtbr0Admission>> {
        let load = self.begin_asid_load().ok()?;
        Some(Box::new(BorrowedAsidAdmission {
            load: Some(load),
            armed: false,
        }))
    }
}

/// One borrowed-TTBR0 window of an ASID generation: an ordinary admitted
/// load, so retirement cannot close its invalidation while it lives. Once
/// armed it ends RESIDENT, not cancelled: the borrowing vCPU may still cache
/// the generation's translations after restoring its own TTBR0, and only
/// the generation's broadcast invalidation at retirement removes them.
#[derive(Debug)]
struct BorrowedAsidAdmission {
    load: Option<AsidLoad>,
    armed: bool,
}

impl carrick_guest_mem::BorrowedTtbr0Admission for BorrowedAsidAdmission {
    fn arm(&mut self) -> Result<(), String> {
        if self.armed {
            return Ok(());
        }
        self.load
            .as_mut()
            .ok_or_else(|| "borrowed ASID admission already settled".to_owned())?
            .arm_hardware_dirty()
            .map_err(|error| error.to_string())?;
        self.armed = true;
        Ok(())
    }
}

impl Drop for BorrowedAsidAdmission {
    fn drop(&mut self) {
        let Some(load) = self.load.take() else {
            return;
        };
        if self.armed
            && let Err(error) = load.mark_resident()
        {
            carrick_fatal!(
                "hvpatch::stage1_mm",
                "borrowed ASID admission could not record residency: {error}"
            );
        }
        // An unarmed load is cancelled by dropping it: no vCPU installed it.
    }
}

/// Only the HVPatch bootstrap/lifecycle module can mint the permit
/// (`ForeignMmInstallPermit::new` is private to it), so only the carrier can
/// install a foreign-mm endpoint or mutation authority on a kernel mm.
impl carrick_hal::stage1_mm::ForeignMmInstaller for Stage1MmLease {
    type InstallPermit = super::ForeignMmInstallPermit;
}

impl carrick_mmu_core::aarch64::TableArenaSource for Stage1MmTableArenaSource {
    fn id(&self) -> carrick_mmu_core::aarch64::TableArenaSourceId {
        carrick_mmu_core::aarch64::TableArenaSourceId(carrick_mmu_core::aarch64::SubstrateGpa(
            self.lease.root_slot_base().raw(),
        ))
    }

    fn take_arena(&mut self) -> Option<carrick_mmu_core::aarch64::SubstrateGpa> {
        let mut inner = self.pool.inner.lock();
        let slot = inner.free_root_slots.pop_first()?;
        self.lease.extension_slots.lock().push(slot);
        Some(carrick_mmu_core::aarch64::SubstrateGpa(slot.base()))
    }

    fn return_arena(&mut self, base: carrick_mmu_core::aarch64::SubstrateGpa) {
        let slot = {
            let mut ext = self.lease.extension_slots.lock();
            ext.iter()
                .position(|s| s.base() == base.0)
                .map(|pos| ext.remove(pos))
        };
        if let Some(slot) = slot {
            let mut inner = self.pool.inner.lock();
            inner.free_root_slots.insert(slot);
        }
    }
}

/// Exclusive table arenas held out of the runtime allocator while EL1's
/// shared fork-stock owner can issue their pages.
#[derive(Debug)]
pub(crate) struct NativeForkTableReservation {
    pool: Stage1MmPool,
    slots: Vec<Stage1RootSlot>,
    arenas: Vec<carrick_guest_arch::RootGpa>,
}
impl carrick_hal::fork_stock::NativeForkTableReservation for NativeForkTableReservation {
    fn arenas(&self) -> &[carrick_guest_arch::RootGpa] {
        &self.arenas
    }
}
impl Drop for NativeForkTableReservation {
    fn drop(&mut self) {
        let mut inner = self.pool.inner.lock();
        inner.native_fork_tables = None;
        inner.free_root_slots.extend(self.slots.drain(..));
    }
}

impl Stage1MmPool {
    pub(crate) fn reserve_native_fork_tables(
        &self,
        count: usize,
    ) -> Result<Arc<NativeForkTableReservation>, Stage1MmError> {
        let mut inner = self.inner.lock();
        if let Some(existing) = inner
            .native_fork_tables
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        {
            if existing.arenas.len() == count {
                return Ok(existing);
            }
            return Err(Stage1MmError::RootSlotExhausted);
        }
        if inner.free_root_slots.len() < count {
            return Err(Stage1MmError::RootSlotExhausted);
        }
        let slots: Vec<_> = inner.free_root_slots.iter().take(count).copied().collect();
        let arenas = slots
            .iter()
            .map(|slot| {
                carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                    slot.base(),
                ))
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(Stage1MmError::RootSlotExhausted)?;
        for slot in &slots {
            inner.free_root_slots.remove(slot);
        }
        let reservation = Arc::new(NativeForkTableReservation {
            pool: self.clone(),
            slots,
            arenas,
        });
        inner.native_fork_tables = Some(Arc::downgrade(&reservation));
        Ok(reservation)
    }

    #[cfg(test)]
    pub(crate) fn new_root_for_tests(
        stage1_root: u64,
        asid_limit: u16,
    ) -> Result<(Self, Arc<Stage1MmLease>), Stage1MmError> {
        Self::with_allocator(stage1_root, AsidAllocator::with_limit_for_tests(asid_limit))
    }

    pub(crate) fn with_allocator(
        stage1_root: u64,
        asids: AsidAllocator,
    ) -> Result<(Self, Arc<Stage1MmLease>), Stage1MmError> {
        let asid = asids.allocate()?;
        let stage1_root = Stage1Root::for_aarch64_4k(carrick_guest_mem::Gpa::new(stage1_root))?;
        let root = Arc::new(Stage1MmLease::new(asid, stage1_root, None));
        Ok((
            Self {
                inner: Arc::new(Mutex::new(Stage1MmPoolInner {
                    asids,
                    free_root_slots: (0..STAGE1_ROOT_SLOT_COUNT).map(Stage1RootSlot).collect(),
                    native_fork_tables: None,
                    #[cfg(test)]
                    root_nonce_exhausted: false,
                })),
            },
            root,
        ))
    }

    pub(crate) fn allocate_root(
        &self,
        stage1_root: u64,
    ) -> Result<Arc<Stage1MmLease>, Stage1MmError> {
        let asid = self.inner.lock().asids.allocate()?;
        let stage1_root = Stage1Root::for_aarch64_4k(carrick_guest_mem::Gpa::new(stage1_root))?;
        Ok(Arc::new(Stage1MmLease::new(asid, stage1_root, None)))
    }

    pub(crate) fn prepare_child(&self) -> Result<PreparedStage1Mm, Stage1MmError> {
        let mut inner = self.inner.lock();
        let root_slot = inner
            .free_root_slots
            .pop_first()
            .ok_or(Stage1MmError::RootSlotExhausted)?;
        let stage1_root =
            match Stage1Root::for_aarch64_4k(carrick_guest_mem::Gpa::new(root_slot.base())) {
                Ok(root) => root,
                Err(error) => {
                    inner.free_root_slots.insert(root_slot);
                    return Err(error.into());
                }
            };
        let asid = match inner.asids.allocate() {
            Ok(asid) => asid,
            Err(error) => {
                inner.free_root_slots.insert(root_slot);
                return Err(error.into());
            }
        };
        let lease = Arc::new(Stage1MmLease::new(asid, stage1_root, Some(root_slot)));
        carrick_observability::probes::hvpatch_mm_slot(
            0,
            u32::from(asid.asid().raw()),
            asid.generation(),
            root_slot.base(),
        );
        drop(inner);
        Ok(PreparedStage1Mm {
            pool: self.clone(),
            lease,
            committed: false,
            #[cfg(test)]
            abort_classification_hook: None,
        })
    }

    fn release_unpublished(&self, lease: &Stage1MmLease) -> Result<(), Stage1MmError> {
        let mut inner = self.inner.lock();
        inner.asids.release_unpublished(lease.asid)?;
        if let Some(root_slot) = lease.root_slot {
            inner.free_root_slots.insert(root_slot);
        }
        for slot in lease.extension_slots.lock().drain(..) {
            inner.free_root_slots.insert(slot);
        }
        Ok(())
    }

    pub(crate) fn retire(
        &self,
        lease: &Arc<Stage1MmLease>,
    ) -> Result<Stage1MmRetirement, Stage1MmError> {
        Ok(self.prepare_retirement(lease)?.commit())
    }

    /// Reserve every layer of one exact live MM for retirement without yet
    /// publishing retirement. Lock order is lease lifecycle -> residency ->
    /// pool inventory -> ASID allocator. Commit and rollback keep the lease
    /// gate closed while visiting the same lower layers in that order, so load
    /// admission and root publication cannot observe a partially transitioned
    /// predecessor.
    pub(crate) fn prepare_retirement(
        &self,
        lease: &Arc<Stage1MmLease>,
    ) -> Result<PreparedStage1MmRetirement, Stage1MmError> {
        self.prepare_retirement_inner(lease, Stage1RetirementPreparationFailpoint::Disabled)
    }

    #[cfg(test)]
    fn prepare_retirement_with_failpoint_for_tests(
        &self,
        lease: &Arc<Stage1MmLease>,
        failpoint: Stage1RetirementPreparationFailpoint,
    ) -> Result<PreparedStage1MmRetirement, Stage1MmError> {
        self.prepare_retirement_inner(lease, failpoint)
    }

    fn reserve_root_quarantine(
        &self,
        slot: Option<Stage1RootSlot>,
    ) -> Result<RootQuarantine<Stage1RootSlot>, RootRetirementError> {
        #[cfg(test)]
        if slot.is_some() && self.inner.lock().root_nonce_exhausted {
            return Err(RootRetirementError::TicketUnavailable);
        }
        RootQuarantine::reserve(slot)
    }

    fn prepare_retirement_inner(
        &self,
        lease: &Arc<Stage1MmLease>,
        failpoint: Stage1RetirementPreparationFailpoint,
    ) -> Result<PreparedStage1MmRetirement, Stage1MmError> {
        let mut lifecycle = lease.lifecycle.lock();
        if !lifecycle.prepare() {
            return Err(Stage1MmError::Retired);
        }
        if failpoint == Stage1RetirementPreparationFailpoint::AfterLeaseGate {
            lifecycle.rollback();
            return Err(Stage1MmError::Retired);
        }

        let residency = match lease.residency.prepare_retirement() {
            Ok(residency) => residency,
            Err(error) => {
                lifecycle.rollback();
                return Err(error.into());
            }
        };
        if failpoint == Stage1RetirementPreparationFailpoint::AfterResidency {
            drop(residency);
            lifecycle.rollback();
            return Err(Stage1MmError::Retired);
        }
        let asid = {
            let inner = self.inner.lock();
            inner.asids.prepare_retirement(lease.asid)
        };
        let asid = match asid {
            Ok(asid) => asid,
            Err(error) => {
                drop(residency);
                lifecycle.rollback();
                return Err(error.into());
            }
        };
        if failpoint == Stage1RetirementPreparationFailpoint::AfterAllocator {
            drop(asid);
            drop(residency);
            lifecycle.rollback();
            return Err(Stage1MmError::Retired);
        }
        drop(lifecycle);

        Ok(PreparedStage1MmRetirement {
            pool: self.clone(),
            lease: Arc::clone(lease),
            residency: Some(residency),
            asid: Some(asid),
            root_slot: lease.root_slot,
            finished: false,
            #[cfg(test)]
            rollback_hook: None,
        })
    }
}

/// Owned, non-cloneable reservation of the lease gate, executor residency,
/// exact allocator generation, and root slot for one stage-1 MM retirement.
#[derive(Debug)]
pub(crate) struct PreparedStage1MmRetirement {
    pool: Stage1MmPool,
    lease: Arc<Stage1MmLease>,
    residency: Option<PreparedAsidResidencyRetirement>,
    asid: Option<PreparedAsidAllocatorRetirement>,
    root_slot: Option<Stage1RootSlot>,
    finished: bool,
    #[cfg(test)]
    rollback_hook: Option<RollbackOrderHook>,
}

#[cfg(test)]
#[derive(Debug)]
struct RollbackOrderHook {
    after_allocator: Arc<std::sync::Barrier>,
    resume_after_allocator: Arc<std::sync::Barrier>,
    after_residency: Arc<std::sync::Barrier>,
    resume_after_residency: Arc<std::sync::Barrier>,
}

impl PreparedStage1MmRetirement {
    #[cfg(test)]
    fn install_rollback_hook_for_tests(&mut self, hook: RollbackOrderHook) {
        self.rollback_hook = Some(hook);
    }

    /// Whether retiring now would owe a broadcast invalidation.
    #[cfg(test)]
    pub(crate) fn needs_invalidation(&self) -> bool {
        self.residency
            .as_ref()
            .is_some_and(PreparedAsidResidencyRetirement::needs_invalidation)
    }

    fn requires_quarantine(&self) -> bool {
        let Some(residency) = self.residency.as_ref() else {
            carrick_fatal!(
                "hvpatch::stage1_retirement",
                "missing residency in PreparedStage1MmRetirement::requires_quarantine"
            );
        };
        residency.requires_quarantine()
    }

    pub(crate) fn commit(mut self) -> Stage1MmRetirement {
        let mut lifecycle = self.lease.lifecycle.lock();

        let Some(residency) = self.residency.take() else {
            carrick_fatal!(
                "hvpatch::stage1_retirement",
                "missing residency in PreparedStage1MmRetirement::commit"
            );
        };
        let residency = residency.commit();
        let Some(asid) = self.asid.take() else {
            carrick_fatal!(
                "hvpatch::stage1_retirement",
                "missing asid in PreparedStage1MmRetirement::commit"
            );
        };
        let asid = asid.commit();
        lifecycle.commit();
        drop(lifecycle);
        self.finished = true;
        // The ASID is retiring: guest EL1 may not install the address space
        // from here on. The publication is dropped (every vCPU EL1 put on the
        // space drained, the entry freed) before the ASID is invalidated for
        // reuse ([`Stage1MmRetirement::retire_address_space`]).
        let space = {
            let mut space = self.lease.space.lock();
            self.lease
                .space_settled
                .store(true, std::sync::atomic::Ordering::Release);
            match std::mem::replace(&mut *space, AddressSpaceState::Never) {
                AddressSpaceState::Published(publication) => {
                    publication.close();
                    Some(publication)
                }
                AddressSpaceState::Unpublished | AddressSpaceState::Never => None,
            }
        };
        // Unpublished rollback never allocates proof identity. Preserve the
        // native exhaustion disposition at the committed retirement boundary.
        let root_quarantine = self
            .pool
            .reserve_root_quarantine(self.root_slot)
            .unwrap_or_else(|_| {
                carrick_fatal!(
                    "hvpatch::stage1_retirement",
                    "root retirement nonce overflow in PreparedStage1MmRetirement::commit"
                );
            });
        let extension_slots = self.lease.extension_slots.lock().drain(..).collect();
        Stage1MmRetirement {
            pool: self.pool.clone(),
            asid,
            residency,
            root_quarantine,
            extension_slots,
            space: Mutex::new(space.map_or(RetiringSpace::Settled, RetiringSpace::Published)),
        }
    }
}

impl Drop for PreparedStage1MmRetirement {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut lifecycle = self.lease.lifecycle.lock();

        drop(self.asid.take());
        #[cfg(test)]
        if let Some(hook) = self.rollback_hook.as_ref() {
            hook.after_allocator.wait();
            hook.resume_after_allocator.wait();
        }
        drop(self.residency.take());
        #[cfg(test)]
        if let Some(hook) = self.rollback_hook.as_ref() {
            hook.after_residency.wait();
            hook.resume_after_residency.wait();
        }
        lifecycle.rollback();
    }
}

#[derive(Debug)]
pub(crate) struct PreparedStage1Mm {
    pool: Stage1MmPool,
    lease: Arc<Stage1MmLease>,
    committed: bool,
    #[cfg(test)]
    abort_classification_hook: Option<AbortClassificationHook>,
}

#[cfg(test)]
#[derive(Debug)]
struct AbortClassificationHook {
    reached_classification: Arc<std::sync::Barrier>,
    resume_classification: Arc<std::sync::Barrier>,
}

#[cfg(test)]
impl AbortClassificationHook {
    fn run(self) {
        self.reached_classification.wait();
        self.resume_classification.wait();
    }
}

/// Exhaustive settlement of an explicitly aborted unpublished replacement.
/// The retirement arm is deliberately non-cloneable because it owns the only
/// route from hardware-exposed quarantine back to numeric ASID/root reuse.
#[derive(Debug)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum PreparedStage1MmAbort {
    Unpublished {
        binding: MmBinding,
        root_slot: Option<Stage1RootSlot>,
    },
    Retirement(Stage1MmRetirement),
}

impl PreparedStage1Mm {
    #[cfg(test)]
    fn install_abort_classification_hook_for_tests(&mut self, hook: AbortClassificationHook) {
        self.abort_classification_hook = Some(hook);
    }

    pub(crate) fn binding(&self) -> MmBinding {
        self.lease.binding()
    }

    pub(crate) fn root_slot(&self) -> Option<Stage1RootSlot> {
        self.lease.root_slot()
    }

    pub(crate) fn table_arena_source(
        &self,
    ) -> Box<dyn carrick_mmu_core::aarch64::TableArenaSource> {
        self.lease.table_arena_source(self.pool.clone())
    }

    #[cfg(test)]
    pub(crate) fn extension_slots(&self) -> Vec<Stage1RootSlot> {
        self.lease.extension_slots()
    }

    /// Publish the prepared MM's address space for guest EL1 (a fork
    /// child's, at its fork commit): see [`Stage1MmLease::publish_address_space`].
    pub(crate) fn publish_address_space(
        &self,
        publish: impl FnOnce(u64) -> Option<carrick_kernel::kernel::AddressSpacePublication>,
    ) {
        self.lease.publish_address_space(publish);
    }

    pub(crate) fn backend(&self) -> Arc<Stage1MmBackend> {
        self.lease.backend()
    }

    pub(crate) fn publish_stage1_root(&self, stage1_root: u64) -> Result<MmBinding, Stage1MmError> {
        self.lease.publish_stage1_root(stage1_root)
    }

    pub(crate) fn asid_generation(&self) -> AsidGeneration {
        self.lease.asid_generation()
    }

    pub(crate) fn begin_asid_load(&self) -> Result<AsidLoad, AsidResidencyError> {
        self.lease.begin_asid_load()
    }

    pub(crate) fn commit(mut self) -> Arc<Stage1MmLease> {
        self.committed = true;
        Arc::clone(&self.lease)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn abort(mut self) -> Result<PreparedStage1MmAbort, Stage1MmError> {
        let root_slot = self.lease.root_slot;
        let retirement = self.pool.prepare_retirement(&self.lease)?;
        let binding = self.lease.binding();
        #[cfg(test)]
        if let Some(hook) = self.abort_classification_hook.take() {
            hook.run();
        }
        if retirement.requires_quarantine() {
            let retirement = retirement.commit();
            self.committed = true;
            return Ok(PreparedStage1MmAbort::Retirement(retirement));
        }

        // Admission was closed and residency proved that no load ever crossed
        // the hardware-dirty boundary and none remains capable of crossing it.
        // Roll back the retirement reservation before returning the unpublished
        // ASID/root pair to their immediate reuse pools.
        drop(retirement);
        self.pool.release_unpublished(&self.lease)?;
        self.committed = true;
        Ok(PreparedStage1MmAbort::Unpublished { binding, root_slot })
    }
}

impl Drop for PreparedStage1Mm {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let Ok(retirement) = self.pool.prepare_retirement(&self.lease) else {
            tracing::error!(
                "failed to quarantine or release dropped unpublished hvpatch mm root slot"
            );
            return;
        };
        #[cfg(test)]
        if let Some(hook) = self.abort_classification_hook.take() {
            hook.run();
        }
        if retirement.requires_quarantine() {
            // No owner remains to drive acknowledgements. Permanently leak the
            // exact retirement receipt: this is fail-closed quarantine, never
            // an unpublished release of hardware-exposed identity.
            std::mem::forget(retirement.commit());
            return;
        }
        drop(retirement);
        if let Err(error) = self.pool.release_unpublished(&self.lease) {
            tracing::error!(%error, "failed to release unpublished hvpatch mm root slot");
        }
    }
}

#[derive(Debug)]
pub(crate) struct Stage1MmRetirement {
    pool: Stage1MmPool,
    asid: RetiredAsid,
    residency: AsidRetirement,
    root_quarantine: RootQuarantine<Stage1RootSlot>,
    extension_slots: Vec<Stage1RootSlot>,
    /// The closed publication of the retiring address space, if it had one,
    /// then the owed returns its retired reservation root left.
    space: Mutex<RetiringSpace>,
}

/// The retiring address space's publication, then, once it dropped, the
/// owed returns its retired reservation root left until the MM's frames are
/// released ([`Stage1MmRetirement::settle_retired_returns`]).
#[derive(Debug)]
enum RetiringSpace {
    Published(carrick_kernel::kernel::AddressSpacePublication),
    Owed(Box<carrick_kernel::kernel::RetiredHostReturns>),
    Settled,
}

impl Stage1MmRetirement {
    /// Before the retired ASID is invalidated for reuse: no vCPU in the guest
    /// has the address space installed by EL1 any more, and its published
    /// entry is freed.
    pub(crate) fn retire_address_space(&self) {
        let space = {
            let mut space = self.space.lock();
            match std::mem::replace(&mut *space, RetiringSpace::Settled) {
                RetiringSpace::Published(publication) => {
                    if let Some(returns) = publication.retired_returns() {
                        *space = RetiringSpace::Owed(Box::new(returns));
                    }
                    Some(publication)
                }
                owed => {
                    *space = owed;
                    None
                }
            }
        };
        carrick_core::mm::retirement::drain_publication(space, &self.residency);
    }

    /// The executor's release of this MM's frames (its whole-MM inventory
    /// retirement) finished, `released` saying whether it succeeded: only
    /// a success frees the owed returns the MM's retired reservation root
    /// left ([`Self::retire_address_space`]). Each slot names frames that
    /// release returned, so none is acknowledged before it. A failure leaves
    /// them owed, as the frames are.
    pub(crate) fn settle_retired_returns(&self, released: bool) {
        let mut space = self.space.lock();
        let RetiringSpace::Owed(retired) = &*space else {
            return;
        };
        match retired.settle(released) {
            Ok(_) => *space = RetiringSpace::Settled,
            Err(refusal) => tracing::error!(
                ?refusal,
                released,
                "retired host-served root's owed returns stay owed"
            ),
        }
    }

    pub(crate) fn asid_generation(&self) -> AsidGeneration {
        self.residency.generation()
    }

    /// Whether a broadcast invalidation of the retired ASID is still owed.
    pub(crate) fn needs_invalidation(&self) -> bool {
        self.residency.needs_invalidation()
    }

    pub(crate) fn acknowledge(
        &self,
        invalidation: BroadcastInvalidation,
    ) -> Result<(), AsidResidencyError> {
        self.residency.acknowledge(invalidation)
    }

    pub(crate) fn take_root_retirement_ticket(
        &mut self,
    ) -> Result<Option<Stage1RootRetirementTicket>, Stage1MmError> {
        self.root_quarantine.take_ticket().map_err(Into::into)
    }

    pub(crate) fn complete(
        self,
        root_receipt: Option<Stage1RootRetirementReceipt>,
    ) -> Result<(), Stage1MmError> {
        let root_slot = self
            .residency
            .complete_root(self.root_quarantine, root_receipt)?;
        let mut inner = self.pool.inner.lock();
        inner.asids.acknowledge_tlb_flush(self.asid)?;
        let generation = self.residency.generation();
        carrick_observability::probes::hvpatch_mm_slot(
            1,
            u32::from(generation.asid().raw()),
            generation.generation(),
            root_slot.map_or(0, |slot| slot.base()),
        );
        if let Some(root_slot) = root_slot {
            inner.free_root_slots.insert(root_slot);
        }
        for slot in self.extension_slots {
            inner.free_root_slots.insert(slot);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn complete_for_test(mut self) -> Result<(), Stage1MmError> {
        let receipt = self
            .take_root_retirement_ticket()?
            .map(complete_root_for_test);
        self.complete(receipt)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum Stage1MmError {
    #[error("guest ASID space is exhausted")]
    AsidExhausted,
    #[error(transparent)]
    Asid(AsidError),
    #[error(transparent)]
    Stage1Root(#[from] Stage1RootError),
    #[error("all hvpatch stage-1 root slots are live or awaiting TLB-safe reuse")]
    RootSlotExhausted,
    #[error("hvpatch stage-1 mm is already retired")]
    Retired,
    #[error("hvpatch stage-1 mm retirement still awaits its broadcast ASID invalidation")]
    RetirementIncomplete,
    #[error("hvpatch stage-1 root retirement ticket was already issued")]
    RootRetirementTicketAlreadyIssued,
    #[error("hvpatch stage-1 root retirement ticket is unavailable")]
    RootRetirementTicketUnavailable,
    #[error("hvpatch stage-1 root retirement completed without a backend receipt")]
    RootRetirementReceiptMissing,
    #[error("hvpatch backend returned a root retirement receipt for a rootless address space")]
    UnexpectedRootRetirementReceipt,
    #[error(
        "hvpatch backend root retirement mismatch: expected ({expected_base:#x}, {expected_size:#x}), got ({actual_base:#x}, {actual_size:#x})"
    )]
    RootRetirementMismatch {
        expected_base: u64,
        expected_size: u64,
        actual_base: u64,
        actual_size: u64,
    },
    #[error(transparent)]
    Residency(#[from] AsidResidencyError),
}

impl From<RootRetirementError> for Stage1MmError {
    fn from(error: RootRetirementError) -> Self {
        match error {
            RootRetirementError::Incomplete => Self::RetirementIncomplete,
            RootRetirementError::TicketAlreadyIssued => Self::RootRetirementTicketAlreadyIssued,
            RootRetirementError::TicketUnavailable => Self::RootRetirementTicketUnavailable,
            RootRetirementError::ReceiptMissing => Self::RootRetirementReceiptMissing,
            RootRetirementError::UnexpectedReceipt => Self::UnexpectedRootRetirementReceipt,
            RootRetirementError::Mismatch {
                expected_base,
                expected_size,
                actual_base,
                actual_size,
            } => Self::RootRetirementMismatch {
                expected_base,
                expected_size,
                actual_base,
                actual_size,
            },
        }
    }
}

impl From<AsidError> for Stage1MmError {
    fn from(error: AsidError) -> Self {
        match error {
            AsidError::Exhausted => Self::AsidExhausted,
            other => Self::Asid(other),
        }
    }
}

/// Live K1 observation seam over each ASID-owned stage-1 root.
/// MmResources publishes every binding into this stable per-mm state before
/// lifecycle retirement, so draining objects cannot follow PID reuse or regress
/// to an older root under concurrent observation.
#[derive(Debug)]
pub(crate) struct Stage1MmBackend {
    binding: RwLock<MmBinding>,
    asid_generation: AsidGeneration,
    inventory: RwLock<Option<InventoryBinding>>,
    vma_source: RwLock<Option<SharedVmaSnapshotSource>>,
    revision: AtomicU64,
}

#[derive(Debug)]
struct InventoryBinding {
    kernel: std::sync::Weak<carrick_kernel::kernel::Kernel>,
    mm: carrick_kernel::kernel::MmId,
}

impl Stage1MmBackend {
    pub(crate) fn new(state: Arc<Stage1MmState>) -> Self {
        Self::for_binding(state.binding(), state.asid_generation)
    }

    fn for_binding(binding: MmBinding, asid_generation: AsidGeneration) -> Self {
        Self {
            binding: RwLock::new(binding),
            asid_generation,
            inventory: RwLock::new(None),
            vma_source: RwLock::new(None),
            revision: AtomicU64::new(1),
        }
    }

    pub(crate) fn asid_generation(&self) -> AsidGeneration {
        self.asid_generation
    }

    pub(crate) fn publish_binding(&self, binding: MmBinding) {
        let mut current = self.binding.write();
        *current = binding;
        self.bump_revision();
    }

    pub(crate) fn bind_inventory(
        &self,
        kernel: &Arc<carrick_kernel::kernel::Kernel>,
        mm: carrick_kernel::kernel::MmId,
    ) {
        let mut inventory = self.inventory.write();
        *inventory = Some(InventoryBinding {
            kernel: Arc::downgrade(kernel),
            mm,
        });
        self.bump_revision();
    }

    pub(crate) fn bind_vma_source(&self, source: SharedVmaSnapshotSource) {
        let mut slot = self.vma_source.write();
        *slot = Some(source);
        self.bump_revision();
    }

    /// Capture the old image without detaching the still-live backend. The
    /// caller publishes this only after engine replacement is irreversible, so
    /// every earlier exec error leaves the old mm following live VMA updates.
    pub(crate) fn prepare_vma_freeze(
        &self,
        deadline: Instant,
    ) -> Result<PreparedVmaFreeze, SnapshotError> {
        let source = self
            .vma_source
            .try_read_until(deadline)
            .ok_or_else(|| deadline_error(deadline))?
            .clone()
            .ok_or(SnapshotError::AuthorityUnavailable(SnapshotTable::Vmas))?;
        let snapshot = source.snapshot(deadline)?;
        if source.revision() != snapshot.revision {
            return Err(SnapshotError::ChangedDuringObservation);
        }
        let expected_revision = snapshot.revision;
        Ok(PreparedVmaFreeze {
            source,
            snapshot,
            expected_revision,
        })
    }

    #[cfg(test)]
    pub(crate) fn inventory_mm_for_tests(&self) -> Option<carrick_kernel::kernel::MmId> {
        self.inventory.read().as_ref().map(|binding| binding.mm)
    }

    pub(crate) fn binding(&self) -> MmBinding {
        *self.binding.read()
    }

    fn bump_revision(&self) {
        if self.revision.fetch_add(1, Ordering::Release) == u64::MAX {
            carrick_fatal!(
                "hvpatch::stage1_revision",
                "stage1 revision overflow in bump_revision"
            );
        }
    }
}

#[derive(Debug)]
pub(crate) struct PreparedVmaFreeze {
    source: SharedVmaSnapshotSource,
    snapshot: carrick_kernel::kernel::OwnedVmaSnapshot,
    expected_revision: carrick_kernel::kernel::VmaRevision,
}

impl PreparedVmaFreeze {
    /// Accept the caller's deliberate exec-image staging mutations while
    /// retaining the pre-staging snapshot for the historical MM.
    pub(crate) fn acknowledge_staged_revision(
        &mut self,
        deadline: Instant,
    ) -> Result<(), SnapshotError> {
        self.expected_revision = self.source.snapshot(deadline)?.revision;
        Ok(())
    }

    pub(crate) fn validate(
        &self,
        backend: &Stage1MmBackend,
        deadline: Instant,
    ) -> Result<(), SnapshotError> {
        self.source
            .publish_if_revision(self.expected_revision, deadline, &mut || {
                let slot = backend
                    .vma_source
                    .try_read_until(deadline)
                    .ok_or_else(|| deadline_error(deadline))?;
                let Some(current) = slot.as_ref() else {
                    return Err(SnapshotError::AuthorityUnavailable(SnapshotTable::Vmas));
                };
                if !Arc::ptr_eq(current, &self.source) {
                    return Err(SnapshotError::ChangedDuringObservation);
                }
                Ok(())
            })
    }

    pub(crate) fn commit(
        self,
        backend: &Stage1MmBackend,
        deadline: Instant,
    ) -> Result<(), SnapshotError> {
        let Self {
            source,
            snapshot,
            expected_revision,
        } = self;
        let mut snapshot = Some(snapshot);
        source.publish_if_revision(expected_revision, deadline, &mut || {
            let mut slot = backend
                .vma_source
                .try_write_until(deadline)
                .ok_or_else(|| deadline_error(deadline))?;
            let Some(current) = slot.as_ref() else {
                return Err(SnapshotError::AuthorityUnavailable(SnapshotTable::Vmas));
            };
            if !Arc::ptr_eq(current, &source) {
                return Err(SnapshotError::ChangedDuringObservation);
            }
            let frozen = snapshot
                .take()
                .ok_or(SnapshotError::ChangedDuringObservation)?;
            *slot = Some(Arc::new(frozen));
            backend.bump_revision();
            drop(slot);
            Ok(())
        })
    }
}

fn deadline_error(deadline: Instant) -> SnapshotError {
    if Instant::now() >= deadline {
        SnapshotError::TimedOut
    } else {
        SnapshotError::Busy
    }
}

impl MmBackend for Stage1MmBackend {
    fn mutation_observation(&self) -> Option<carrick_kernel::kernel::MmMutationObservation> {
        // Degraded-snapshot path: never wait. A contended source slot reads
        // as "unobserved", which the snapshot reports as such.
        let source = self
            .vma_source
            .try_read_for(std::time::Duration::from_millis(10))?
            .clone()?;
        source.mutation_observation()
    }

    fn snapshot_stamp(
        &self,
        deadline: Instant,
    ) -> Result<Option<carrick_kernel::kernel::MmBackendStamp>, SnapshotError> {
        let before = self.revision.load(Ordering::Acquire);
        let binding = *self
            .binding
            .try_read_until(deadline)
            .ok_or_else(|| deadline_error(deadline))?;
        let source = self
            .vma_source
            .try_read_until(deadline)
            .ok_or_else(|| deadline_error(deadline))?
            .clone()
            .ok_or(SnapshotError::AuthorityUnavailable(SnapshotTable::Vmas))?;
        let kernel = {
            let slot = self
                .inventory
                .try_read_until(deadline)
                .ok_or_else(|| deadline_error(deadline))?;
            slot.as_ref()
                .and_then(|inventory| inventory.kernel.upgrade())
                .ok_or(SnapshotError::AuthorityUnavailable(SnapshotTable::Mappings))?
        };
        // Never hold a backend lock across an independent authority's read.
        let vma_revision = source.revision();
        let frame_inventory_revision = kernel
            .frame_inventory()
            .revision_until(deadline)
            .ok_or_else(|| deadline_error(deadline))?;
        if before != self.revision.load(Ordering::Acquire) || vma_revision != source.revision() {
            return Err(SnapshotError::ChangedDuringObservation);
        }
        Ok(Some(carrick_kernel::kernel::MmBackendStamp {
            revision: before,
            binding,
            vma_revision,
            frame_inventory_revision,
        }))
    }

    fn snapshot(&self, deadline: Instant) -> Result<MmBackendSnapshot, SnapshotError> {
        let before = self.revision.load(Ordering::Acquire);
        let binding = {
            let Some(guard) = self.binding.try_read_until(deadline) else {
                return Err(deadline_error(deadline));
            };
            *guard
        };
        let vma_source = self
            .vma_source
            .try_read_until(deadline)
            .ok_or_else(|| deadline_error(deadline))?
            .clone()
            .ok_or(SnapshotError::AuthorityUnavailable(SnapshotTable::Vmas))?;
        let (kernel, mm) = {
            let Some(guard) = self.inventory.try_read_until(deadline) else {
                return Err(deadline_error(deadline));
            };
            let inventory = guard.as_ref().ok_or(SnapshotError::AuthorityUnavailable(
                carrick_kernel::kernel::SnapshotTable::Mappings,
            ))?;
            let kernel = inventory
                .kernel
                .upgrade()
                .ok_or(SnapshotError::AuthorityUnavailable(
                    carrick_kernel::kernel::SnapshotTable::Mappings,
                ))?;
            (kernel, inventory.mm)
        };
        // No backend lock is held while either independent authority is
        // observed. This preserves the K1 backend/frame/kernel lock boundary.
        let vma_snapshot = vma_source.snapshot(deadline)?;
        let frame_snapshot = kernel
            .frame_inventory()
            .snapshot_for_mm_until(mm, deadline)
            .ok_or_else(|| {
                if Instant::now() >= deadline {
                    SnapshotError::TimedOut
                } else {
                    SnapshotError::Busy
                }
            })?;
        let after = self.revision.load(Ordering::Acquire);
        if before != after || vma_source.revision() != vma_snapshot.revision {
            return Err(SnapshotError::ChangedDuringObservation);
        }
        Ok(MmBackendSnapshot {
            revision: after,
            binding,
            vmas: vma_snapshot.vmas,
            vma_revision: Some(vma_snapshot.revision),
            mapping_ids: frame_snapshot
                .mappings
                .into_iter()
                .map(|mapping| mapping.mapping)
                .collect(),
            frame_inventory_revision: Some(frame_snapshot.revision),
        })
    }

    fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    fn vma_revision(&self, deadline: Instant) -> Result<Option<VmaRevision>, SnapshotError> {
        Ok(self
            .vma_source
            .try_read_until(deadline)
            .ok_or_else(|| deadline_error(deadline))?
            .as_ref()
            .map(|source| source.revision()))
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use super::super::mm_resources::MmResources;
    use super::*;

    fn root_key() -> carrick_kernel::kernel::TaskKey {
        carrick_kernel::kernel::TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(40).unwrap(),
            serial: carrick_kernel::kernel::TaskSerial::from_registry_allocation(
                NonZeroU64::new(1).unwrap(),
            ),
        }
    }

    #[test]
    fn native_stock_reservation_excludes_host_roots_until_backing_retires() {
        use carrick_hal::fork_stock::NativeForkTableReservation as _;
        let (pool, _) = Stage1MmPool::new_root_for_tests(0x8000, 8).unwrap();
        let reservation = pool
            .reserve_native_fork_tables(STAGE1_ROOT_SLOT_COUNT as usize - 1)
            .unwrap();
        let child = pool.prepare_child().unwrap();
        assert!(
            !reservation
                .arenas()
                .iter()
                .any(|arena| arena.address().raw() == child.root_slot().unwrap().base())
        );
        assert!(matches!(
            pool.prepare_child(),
            Err(Stage1MmError::RootSlotExhausted)
        ));
        let retained = Arc::clone(&reservation);
        drop(reservation);
        assert!(matches!(
            pool.prepare_child(),
            Err(Stage1MmError::RootSlotExhausted)
        ));
        drop(retained);
        assert!(pool.prepare_child().is_ok());
        assert_eq!(
            pool.inner.lock().free_root_slots.len(),
            STAGE1_ROOT_SLOT_COUNT as usize - 1
        );
    }

    #[test]
    fn old_observer_keeps_its_binding_after_exec_and_retirement() {
        let task = root_key();
        let (table, backend) =
            MmResources::new_root(0x8000, AsidAllocator::new()).expect("root table");
        table.publish_root(task).expect("publish root");
        let initial = backend.binding();

        let prepared = table.prepare_exec(task).expect("prepare replacement");
        let replacement_root = prepared.root_slot().expect("root slot").base();
        let (replacement, retired) = table
            .commit_exec(task, prepared, replacement_root)
            .expect("commit replacement");
        assert_ne!(replacement.binding().asid, initial.asid);
        assert_ne!(replacement.binding().stage1_root, initial.stage1_root);
        assert_eq!(
            replacement.binding().ttbr0,
            carrick_kernel::kernel::Ttbr0::for_aarch64(
                replacement.binding().asid,
                replacement.binding().stage1_root,
            )
        );
        assert_eq!(backend.binding(), initial);
        retired
            .expect("unshared exec retirement")
            .complete_for_test()
            .expect("ack retire");
        assert_eq!(backend.binding(), initial);
    }

    #[test]
    fn root_nonce_exhaustion_does_not_retain_unpublished_drop() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let prepared = pool.prepare_child().expect("first preparation");
        let binding = prepared.binding();
        let slot = prepared.root_slot();
        pool.inner.lock().root_nonce_exhausted = true;
        drop(prepared);
        let replacement = pool.prepare_child().expect("unpublished ASID returned");
        assert_eq!(replacement.binding().asid, binding.asid);
        assert_eq!(replacement.root_slot(), slot, "unpublished root returned");
    }

    #[test]
    fn root_nonce_exhaustion_does_not_retain_unpublished_abort() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let prepared = pool.prepare_child().expect("first preparation");
        let binding = prepared.binding();
        let slot = prepared.root_slot();
        pool.inner.lock().root_nonce_exhausted = true;
        assert!(matches!(
            prepared.abort().expect("unpublished abort"),
            PreparedStage1MmAbort::Unpublished { .. }
        ));
        let replacement = pool.prepare_child().expect("unpublished ASID returned");
        assert_eq!(replacement.binding().asid, binding.asid);
        assert_eq!(replacement.root_slot(), slot, "unpublished root returned");
    }

    #[test]
    #[ignore = "invoked by the bounded native-fatal parent witness"]
    fn serial_host_root_nonce_exhaustion_is_native_fatal_child() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child").commit();
        pool.inner.lock().root_nonce_exhausted = true;
        let _retirement = pool
            .retire(&lease)
            .expect("committed retirement is not recoverable");
        panic!("committed retirement returned after root nonce exhaustion");
    }

    #[test]
    fn serial_host_root_nonce_exhaustion_is_native_fatal() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, Stdio};
        use std::time::Duration;
        use wait_timeout::ChildExt;

        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "hvpatch::stage1_mm::tests::serial_host_root_nonce_exhaustion_is_native_fatal_child",
                "--ignored", "--nocapture",
            ])
            .stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().expect("native fatal witness child");
        if child
            .wait_timeout(Duration::from_secs(5))
            .expect("bounded child wait")
            .is_none()
        {
            child.kill().expect("kill only witness child");
            child.wait().expect("reap witness child");
            panic!("native fatal witness exceeded its five-second bound");
        }
        let output = child.wait_with_output().expect("reaped witness output");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.signal(), Some(libc::SIGABRT), "{stderr}");
        assert!(stderr.contains("hvpatch::stage1_retirement"), "{stderr}");
        assert!(
            stderr.contains("root retirement nonce overflow in PreparedStage1MmRetirement::commit"),
            "{stderr}"
        );
    }

    #[test]
    fn dropped_preparation_returns_root_slot_and_asid_without_retirement_proof() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let prepared = pool.prepare_child().expect("first preparation");
        let first_binding = prepared.binding();
        let first_root_slot = prepared.root_slot();

        drop(prepared);

        let replacement = pool.prepare_child().expect("replacement preparation");
        assert_eq!(replacement.binding().asid, first_binding.asid);
        assert_eq!(replacement.root_slot(), first_root_slot);
        let lease = replacement.commit();
        let retirement = pool.retire(&lease).expect("retire committed lease");
        retirement
            .complete_for_test()
            .expect("acknowledge retirement");
    }

    #[test]
    fn reusable_root_slot_stays_quarantined_without_backend_retirement_receipt() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 3).expect("root pool");
        let lease = pool.prepare_child().expect("first child").commit();
        let retired_slot = lease.root_slot().expect("reusable root slot");
        let retirement = pool.retire(&lease).expect("retire child");

        assert!(matches!(
            retirement.complete(None),
            Err(Stage1MmError::RootRetirementReceiptMissing)
        ));

        let replacement = pool.prepare_child().expect("replacement child");
        assert_ne!(
            replacement.root_slot(),
            Some(retired_slot),
            "a missing physical-retirement proof must quarantine the numeric slot"
        );
        pool.retire(&replacement.commit())
            .expect("retire replacement")
            .complete_for_test()
            .expect("complete replacement retirement");
    }

    #[test]
    fn borrowed_ttbr0_admission_is_refused_once_retirement_closes_admission() {
        use carrick_hal::stage1_mm::Stage1MmProjection;
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child").commit();
        let prepared = pool.prepare_retirement(&lease).expect("close admission");
        assert!(
            lease.admit_borrowed_ttbr0().is_none(),
            "a retiring generation must refuse the borrow before any TTBR0 swap"
        );
        drop(prepared);
        assert!(
            lease.admit_borrowed_ttbr0().is_some(),
            "rollback reopens it"
        );
    }

    #[test]
    fn retirement_waits_for_a_borrowed_ttbr0_window_and_then_owes_its_invalidation() {
        use carrick_hal::stage1_mm::Stage1MmProjection;
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child").commit();
        // A foreign drain borrows this generation's TTBR0 on another MM's
        // vCPU; no executor of the space ever loaded it.
        let mut borrowed = lease
            .admit_borrowed_ttbr0()
            .expect("live generation admits");
        borrowed.arm().expect("arm before the TTBR0 install");
        let retirement = Arc::new(pool.retire(&lease).expect("retire racing the borrow"));
        assert_eq!(
            retirement
                .acknowledge(BroadcastInvalidation::completed(
                    retirement.asid_generation()
                ))
                .unwrap_err(),
            AsidResidencyError::ExecutorStillLoading,
            "no invalidation may complete (and the ASID recycle) while borrowed"
        );
        let (decided, decision) = std::sync::mpsc::channel();
        let retirer = {
            let retirement = Arc::clone(&retirement);
            std::thread::spawn(move || {
                retirement.retire_address_space();
                decided.send(retirement.needs_invalidation()).unwrap();
            })
        };
        assert!(
            decision
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "retirement decided its invalidation while a TTBR0 was still borrowed"
        );
        drop(borrowed);
        assert!(
            decision.recv().unwrap(),
            "the borrowing vCPU may cache translations: the broadcast is owed"
        );
        retirer.join().unwrap();
        retirement
            .acknowledge(BroadcastInvalidation::completed(
                retirement.asid_generation(),
            ))
            .expect("acknowledged once the window closed");
        Arc::try_unwrap(retirement)
            .unwrap()
            .complete_for_test()
            .expect("complete retirement");
    }

    #[test]
    fn committed_mm_reuses_neither_asid_nor_root_until_all_residency_acks() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let prepared = pool.prepare_child().expect("child preparation");
        let binding = prepared.binding();
        let root_slot = prepared.root_slot();
        let lease = prepared.commit();
        lease
            .begin_asid_load()
            .expect("executor load")
            .mark_resident()
            .expect("executor resident");
        let retirement = pool.retire(&lease).expect("retire live mm");

        assert!(retirement.needs_invalidation());
        assert_eq!(
            pool.prepare_child().unwrap_err(),
            Stage1MmError::AsidExhausted,
            "numeric ASID and root slot stay quarantined"
        );
        retirement
            .acknowledge(super::super::asid::BroadcastInvalidation::completed(
                retirement.asid_generation(),
            ))
            .expect("owner-thread invalidation ack");
        retirement.complete_for_test().expect("complete retirement");

        let replacement = pool.prepare_child().expect("replacement child");
        assert_eq!(replacement.binding().asid, binding.asid);
        assert_eq!(replacement.root_slot(), root_slot);
        assert_ne!(
            replacement.asid_generation(),
            lease.asid_generation(),
            "numeric reuse must mint a new strong generation"
        );
    }

    #[test]
    fn quarantined_root_slot_is_skipped_then_reused_exactly_after_completion() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 3).expect("root pool");
        let first = pool.prepare_child().expect("first child");
        let first_binding = first.binding();
        let first_generation = first.asid_generation();
        let first_root = first.root_slot().expect("first root slot");
        let first = first.commit();
        first
            .begin_asid_load()
            .expect("resident load")
            .mark_resident()
            .expect("resident commit");
        let retirement = pool.retire(&first).expect("first retirement");

        let other = pool.prepare_child().expect("other live ASID/root");
        assert_ne!(other.root_slot(), Some(first_root));
        let _other = other.commit();
        assert_eq!(
            pool.prepare_child().unwrap_err(),
            Stage1MmError::AsidExhausted
        );

        retirement
            .acknowledge(BroadcastInvalidation::completed(first_generation))
            .expect("exact first invalidation acknowledgement");
        retirement
            .complete_for_test()
            .expect("complete first retirement");
        let reused = pool.prepare_child().expect("reuse completed root slot");
        assert_eq!(reused.binding().asid, first_binding.asid);
        assert_eq!(reused.root_slot(), Some(first_root));
        assert_ne!(reused.asid_generation(), first_generation);
    }

    #[test]
    fn dropped_retirement_preparation_reopens_the_exact_live_predecessor() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child preparation").commit();
        let binding = lease.binding();
        let generation = lease.asid_generation();
        lease
            .begin_asid_load()
            .expect("first load")
            .mark_resident()
            .expect("first resident");

        let prepared = pool.prepare_retirement(&lease).expect("prepare retirement");
        assert_eq!(
            lease.begin_asid_load().unwrap_err(),
            AsidResidencyError::Retiring
        );
        assert!(prepared.needs_invalidation());

        drop(prepared);

        assert_eq!(lease.binding(), binding);
        assert_eq!(lease.asid_generation(), generation);
        assert!(lease.residency.was_installed());
        lease
            .begin_asid_load()
            .expect("rollback reopens exact predecessor")
            .mark_resident()
            .expect("second resident");
        assert!(lease.residency.was_installed());
    }

    #[test]
    fn failure_after_lease_gate_transition_restores_an_exact_retry() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child preparation").commit();
        let binding = lease.binding();
        let generation = lease.asid_generation();
        lease
            .begin_asid_load()
            .expect("resident load")
            .mark_resident()
            .expect("resident commit");

        pool.prepare_retirement_with_failpoint_for_tests(
            &lease,
            Stage1RetirementPreparationFailpoint::AfterLeaseGate,
        )
        .expect_err("failure after lease gate transition");

        assert_eq!(lease.binding(), binding);
        assert_eq!(lease.asid_generation(), generation);
        assert!(lease.residency.was_installed());
        let retry = pool.prepare_retirement(&lease).expect("exact retry");
        assert!(retry.needs_invalidation());
    }

    #[test]
    fn failure_after_residency_preparation_restores_every_earlier_layer() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child preparation").commit();
        let binding = lease.binding();
        let generation = lease.asid_generation();
        lease
            .begin_asid_load()
            .expect("resident load")
            .mark_resident()
            .expect("resident commit");

        pool.prepare_retirement_with_failpoint_for_tests(
            &lease,
            Stage1RetirementPreparationFailpoint::AfterResidency,
        )
        .expect_err("failure after residency preparation");

        assert_eq!(lease.binding(), binding);
        assert_eq!(lease.asid_generation(), generation);
        assert!(lease.residency.was_installed());
        let retry_load = lease
            .begin_asid_load()
            .expect("lease and residency admission both reopen");
        let retry = pool.prepare_retirement(&lease).expect("exact retry");
        assert!(retry.needs_invalidation());
        drop(retry);
        drop(retry_load);
    }

    #[test]
    fn failure_after_allocator_preparation_restores_exact_generation_and_retry() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child preparation").commit();
        let binding = lease.binding();
        let generation = lease.asid_generation();
        let root_slot = lease.root_slot();
        lease
            .begin_asid_load()
            .expect("resident load")
            .mark_resident()
            .expect("resident commit");

        pool.prepare_retirement_with_failpoint_for_tests(
            &lease,
            Stage1RetirementPreparationFailpoint::AfterAllocator,
        )
        .expect_err("failure after allocator preparation");

        assert_eq!(lease.binding(), binding);
        assert_eq!(lease.asid_generation(), generation);
        assert!(lease.residency.was_installed());
        let retirement = pool
            .prepare_retirement(&lease)
            .expect("exact retry after every layer rollback")
            .commit();
        assert!(retirement.needs_invalidation());
        assert_eq!(
            pool.prepare_child().unwrap_err(),
            Stage1MmError::AsidExhausted,
            "prepared generation commits into TLB quarantine"
        );
        retirement
            .acknowledge(BroadcastInvalidation::completed(generation))
            .expect("exact invalidation acknowledgement");
        retirement
            .complete_for_test()
            .expect("complete exact retirement");

        let replacement = pool.prepare_child().expect("reuse after exact ack");
        assert_eq!(replacement.binding().asid, binding.asid);
        assert_eq!(replacement.root_slot(), root_slot);
        assert_ne!(replacement.asid_generation(), generation);
    }

    #[test]
    fn rollback_keeps_load_and_root_publication_blocked_until_every_layer_restores() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child preparation").commit();
        let mut prepared = pool.prepare_retirement(&lease).expect("prepare retirement");
        let after_allocator = Arc::new(std::sync::Barrier::new(2));
        let resume_after_allocator = Arc::new(std::sync::Barrier::new(2));
        let after_residency = Arc::new(std::sync::Barrier::new(2));
        let resume_after_residency = Arc::new(std::sync::Barrier::new(2));
        prepared.install_rollback_hook_for_tests(RollbackOrderHook {
            after_allocator: Arc::clone(&after_allocator),
            resume_after_allocator: Arc::clone(&resume_after_allocator),
            after_residency: Arc::clone(&after_residency),
            resume_after_residency: Arc::clone(&resume_after_residency),
        });

        let rollback = std::thread::spawn(move || drop(prepared));
        after_allocator.wait();

        let (load_started_tx, load_started_rx) = std::sync::mpsc::channel();
        let (load_done_tx, load_done_rx) = std::sync::mpsc::channel();
        let load_lease = Arc::clone(&lease);
        let load = std::thread::spawn(move || {
            load_started_tx.send(()).unwrap();
            let result = load_lease.begin_asid_load().map(drop);
            load_done_tx.send(result).unwrap();
        });
        let (publish_started_tx, publish_started_rx) = std::sync::mpsc::channel();
        let (publish_done_tx, publish_done_rx) = std::sync::mpsc::channel();
        let publish_lease = Arc::clone(&lease);
        let root = lease.root_slot().expect("child root slot").base();
        let publish = std::thread::spawn(move || {
            publish_started_tx.send(()).unwrap();
            let result = publish_lease.publish_stage1_root(root).map(drop);
            publish_done_tx.send(result).unwrap();
        });
        load_started_rx.recv().unwrap();
        publish_started_rx.recv().unwrap();
        assert!(lease.lifecycle.try_lock().is_none());
        assert!(load_done_rx.try_recv().is_err());
        assert!(publish_done_rx.try_recv().is_err());

        resume_after_allocator.wait();
        after_residency.wait();
        assert!(lease.lifecycle.try_lock().is_none());
        assert!(load_done_rx.try_recv().is_err());
        assert!(publish_done_rx.try_recv().is_err());

        resume_after_residency.wait();
        rollback.join().unwrap();
        load_done_rx
            .recv()
            .unwrap()
            .expect("load admitted only after complete rollback");
        publish_done_rx
            .recv()
            .unwrap()
            .expect("root publication admitted only after complete rollback");
        load.join().unwrap();
        publish.join().unwrap();
    }

    #[test]
    fn clean_inflight_load_cancellation_stays_cancelled_across_retirement_rollback() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child preparation").commit();
        let load = lease.begin_asid_load().expect("in-flight load");
        let prepared = pool
            .prepare_retirement(&lease)
            .expect("prepare around in-flight load");
        assert!(prepared.needs_invalidation());

        drop(load);
        assert!(!prepared.needs_invalidation());
        drop(prepared);

        assert!(!lease.residency.was_installed());
        lease
            .begin_asid_load()
            .expect("rollback reopens admission after clean cancellation");
    }

    #[test]
    fn dirty_inflight_load_cancellation_survives_retirement_rollback_as_resident() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let lease = pool.prepare_child().expect("child preparation").commit();
        let mut load = lease.begin_asid_load().expect("in-flight load");
        load.arm_hardware_dirty().expect("real dirty boundary");
        let prepared = pool
            .prepare_retirement(&lease)
            .expect("prepare around dirty in-flight load");
        assert!(prepared.needs_invalidation());

        drop(load);
        assert!(prepared.needs_invalidation());
        drop(prepared);

        assert!(lease.residency.was_installed());
        let retry = pool.prepare_retirement(&lease).expect("exact retry");
        assert!(retry.needs_invalidation());
    }

    #[test]
    fn clean_replacement_abort_releases_exact_unpublished_asid_and_root() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let prepared = pool.prepare_child().expect("replacement preparation");
        let binding = prepared.binding();
        let root_slot = prepared.root_slot();
        let clean_load = prepared.begin_asid_load().expect("clean replacement load");
        drop(clean_load);

        let settlement = prepared.abort().expect("settle clean abort");
        match settlement {
            PreparedStage1MmAbort::Unpublished {
                binding: released_binding,
                root_slot: released_root_slot,
            } => {
                assert_eq!(released_binding, binding);
                assert_eq!(released_root_slot, root_slot);
            }
            PreparedStage1MmAbort::Retirement(_) => {
                panic!("a never-hardware-dirty replacement must not enter quarantine")
            }
        }

        let replacement = pool.prepare_child().expect("immediate exact reuse");
        assert_eq!(replacement.binding(), binding);
        assert_eq!(replacement.root_slot(), root_slot);
    }

    #[test]
    fn dirty_replacement_abort_quarantines_until_exact_invalidation_completes() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let prepared = pool.prepare_child().expect("replacement preparation");
        let binding = prepared.binding();
        let generation = prepared.asid_generation();
        let root_slot = prepared.root_slot();
        let mut load = prepared.begin_asid_load().expect("replacement load");
        load.arm_hardware_dirty().expect("real dirty boundary");
        drop(load);

        let settlement = prepared.abort().expect("settle dirty abort");
        let PreparedStage1MmAbort::Retirement(retirement) = settlement else {
            panic!("hardware-dirty replacement must enter retirement quarantine");
        };
        assert_eq!(retirement.asid_generation(), generation);
        assert!(retirement.needs_invalidation());
        assert_eq!(
            pool.prepare_child().unwrap_err(),
            Stage1MmError::AsidExhausted,
            "dirty ASID/root stay unavailable before exact acknowledgement"
        );
        retirement
            .acknowledge(BroadcastInvalidation::completed(generation))
            .expect("exact dirty invalidation acknowledgement");
        retirement
            .complete_for_test()
            .expect("complete dirty quarantine");

        let replacement = pool.prepare_child().expect("reuse after dirty ack");
        assert_eq!(replacement.binding().asid, binding.asid);
        assert_eq!(replacement.root_slot(), root_slot);
        assert_ne!(replacement.asid_generation(), generation);
    }

    #[test]
    fn explicit_abort_classifies_hardware_exposure_atomically() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let mut prepared = pool.prepare_child().expect("replacement preparation");
        let generation = prepared.asid_generation();
        let mut load = prepared.begin_asid_load().expect("replacement load");
        let reached_classification = Arc::new(std::sync::Barrier::new(2));
        let resume_classification = Arc::new(std::sync::Barrier::new(2));
        prepared.install_abort_classification_hook_for_tests(AbortClassificationHook {
            reached_classification: Arc::clone(&reached_classification),
            resume_classification: Arc::clone(&resume_classification),
        });

        let abort = std::thread::spawn(move || prepared.abort().expect("explicit abort"));
        reached_classification.wait();
        load.arm_hardware_dirty()
            .expect("race crosses dirty boundary");
        load.mark_resident().expect("race settles as resident");
        resume_classification.wait();

        let settlement = abort.join().expect("abort thread");
        let PreparedStage1MmAbort::Retirement(retirement) = settlement else {
            panic!("atomic classification must quarantine the raced dirty load");
        };
        assert!(retirement.needs_invalidation());
        retirement
            .acknowledge(BroadcastInvalidation::completed(generation))
            .expect("exact raced invalidation acknowledgement");
        retirement
            .complete_for_test()
            .expect("complete raced quarantine");
    }

    #[test]
    fn clean_inflight_abort_retirement_completes_after_the_load_cancels() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let prepared = pool.prepare_child().expect("replacement preparation");
        let binding = prepared.binding();
        let root_slot = prepared.root_slot();
        let load = prepared
            .begin_asid_load()
            .expect("clean in-flight replacement load");

        let settlement = prepared.abort().expect("settle in-flight abort");
        let PreparedStage1MmAbort::Retirement(retirement) = settlement else {
            panic!("an in-flight load must be quarantined until it settles");
        };
        assert!(retirement.needs_invalidation());

        drop(load);

        assert!(!retirement.needs_invalidation());
        retirement
            .complete_for_test()
            .expect("clean cancellation discharges retirement");
        let replacement = pool.prepare_child().expect("reuse after cancellation");
        assert_eq!(replacement.binding(), binding);
        assert_eq!(replacement.root_slot(), root_slot);
    }

    #[test]
    fn dirty_resident_replacement_abort_has_the_same_quarantine_requirement() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let prepared = pool.prepare_child().expect("replacement preparation");
        let generation = prepared.asid_generation();
        let mut load = prepared.begin_asid_load().expect("replacement load");
        load.arm_hardware_dirty().expect("real dirty boundary");
        load.mark_resident().expect("dirty load becomes resident");

        let settlement = prepared.abort().expect("settle dirty resident abort");
        let PreparedStage1MmAbort::Retirement(retirement) = settlement else {
            panic!("resident hardware-dirty replacement must enter quarantine");
        };
        assert!(retirement.needs_invalidation());
        assert_eq!(
            pool.prepare_child().unwrap_err(),
            Stage1MmError::AsidExhausted
        );
        retirement
            .acknowledge(BroadcastInvalidation::completed(generation))
            .expect("exact resident invalidation acknowledgement");
        retirement
            .complete_for_test()
            .expect("complete resident quarantine");
        assert!(pool.prepare_child().is_ok());
    }

    #[test]
    fn dropping_dirty_replacement_without_settlement_quarantines_permanently() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let prepared = pool.prepare_child().expect("replacement preparation");
        let mut load = prepared.begin_asid_load().expect("replacement load");
        load.arm_hardware_dirty().expect("real dirty boundary");
        drop(load);

        drop(prepared);

        assert_eq!(
            pool.prepare_child().unwrap_err(),
            Stage1MmError::AsidExhausted,
            "implicit dirty drop must never release unpublished identity"
        );
    }

    #[test]
    fn implicit_drop_classifies_hardware_exposure_atomically() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 2).expect("root pool");
        let mut prepared = pool.prepare_child().expect("replacement preparation");
        let mut load = prepared.begin_asid_load().expect("replacement load");
        let reached_classification = Arc::new(std::sync::Barrier::new(2));
        let resume_classification = Arc::new(std::sync::Barrier::new(2));
        prepared.install_abort_classification_hook_for_tests(AbortClassificationHook {
            reached_classification: Arc::clone(&reached_classification),
            resume_classification: Arc::clone(&resume_classification),
        });

        let dropped = std::thread::spawn(move || drop(prepared));
        reached_classification.wait();
        load.arm_hardware_dirty()
            .expect("race crosses dirty boundary");
        load.mark_resident().expect("race settles as resident");
        resume_classification.wait();
        dropped.join().expect("drop thread");

        assert_eq!(
            pool.prepare_child().unwrap_err(),
            Stage1MmError::AsidExhausted,
            "atomic implicit-drop classification must quarantine the raced dirty load"
        );
    }

    #[test]
    fn hvpatch_task_binding_carries_the_exact_shared_mm_residency_authority() {
        struct ExitJob;
        impl crate::vcpu_loop::continuation::PersistentQuantumJob for ExitJob {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
            ) -> crate::vcpu_loop::executor::ExecutorExit {
                crate::vcpu_loop::executor::ExecutorExit::Exited
            }
        }

        let (pool, lease) = Stage1MmPool::new_root_for_tests(0x8000, 1).expect("root pool");
        let generation = lease.asid_generation();
        let binding = crate::vcpu_loop::continuation::HvpatchTaskBinding::new_with_stage1_mm(
            crate::vcpu_loop::executor::TaskLoadIdentity {
                abi: carrick_abi::LinuxGuestAbi::Aarch64,
                version: 1,
                mm: carrick_kernel::kernel::MmId::from_registry_allocation(
                    NonZeroU64::new(91).unwrap(),
                ),
                asid_generation: generation.generation(),
            },
            Arc::new(crate::vcpu_loop::continuation::HvpatchTaskQuantum::new(
                Box::new(ExitJob),
                crate::vcpu_loop::continuation::LogicalJobCompletion::pending(),
            )),
            Box::new(7_u64),
            Arc::clone(&lease),
        )
        .expect("binding owns exact stage-1 lease");
        binding
            .begin_asid_load()
            .expect("binding load authority")
            .mark_resident()
            .expect("binding resident");

        let retirement = pool.retire(&lease).expect("retirement");
        assert!(retirement.needs_invalidation());
        assert_eq!(retirement.asid_generation(), generation);
    }

    /// One broadcast invalidation reaches every PE, so the first vCPU that
    /// runs the MM after a publication services it for all of them: a
    /// second vCPU (which may have run the MM before) enters without another.
    #[test]
    fn one_service_on_any_vcpu_covers_a_publication_for_every_vcpu() {
        let (_pool, lease) = Stage1MmPool::new_root_for_tests(0x8000, 4).expect("root pool");
        let first_vcpu = lease.cow_invalidation_observer();
        let second_vcpu = lease.cow_invalidation_observer();
        let publication = lease.publish_cow_invalidation();
        assert_eq!(publication.asid_generation(), lease.asid_generation());
        assert!(lease.cow_invalidation_pending());
        let calls = std::cell::Cell::new(0_u32);
        for observer in [&first_vcpu, &second_vcpu] {
            lease
                .service_pending_cow_invalidation(observer, |asid| {
                    assert_eq!(asid, lease.asid_generation());
                    calls.set(calls.get() + 1);
                    Ok::<(), ()>(())
                })
                .expect("pre-entry service");
        }
        assert_eq!(calls.get(), 1, "one broadcast covers every vCPU");
        assert!(!lease.cow_invalidation_pending());
    }

    /// The covered generation is read before the invalidation runs, so a
    /// publication made while it runs is still owed afterwards.
    #[test]
    fn a_publication_during_a_service_stays_owed() {
        let (_pool, lease) = Stage1MmPool::new_root_for_tests(0x8000, 4).expect("root pool");
        let observer = lease.cow_invalidation_observer();
        lease.publish_cow_invalidation();
        lease
            .service_pending_cow_invalidation(&observer, |_| {
                lease.publish_cow_invalidation();
                Ok::<(), ()>(())
            })
            .expect("first service");
        assert!(lease.cow_invalidation_pending());
        let calls = std::cell::Cell::new(0_u32);
        lease
            .service_pending_cow_invalidation(&observer, |_| {
                calls.set(calls.get() + 1);
                Ok::<(), ()>(())
            })
            .expect("second service");
        assert_eq!(calls.get(), 1);
        assert!(!lease.cow_invalidation_pending());
    }

    #[test]
    fn pre_entry_service_records_coverage_only_after_hardware_success() {
        let (_pool, lease) = Stage1MmPool::new_root_for_tests(0x8000, 4).expect("root pool");
        let observer = lease.cow_invalidation_observer();
        lease.publish_cow_invalidation();
        assert_eq!(
            lease.service_pending_cow_invalidation(&observer, |_| Err("hardware failed")),
            Err("hardware failed")
        );
        assert!(lease.cow_invalidation_pending());
        lease
            .service_pending_cow_invalidation(&observer, |_| Ok::<(), &'static str>(()))
            .expect("retry succeeds");
        assert!(!lease.cow_invalidation_pending());
    }

    #[test]
    fn no_work_current_mm_reentry_never_enters_cow_invalidation_slow_path() {
        let (_pool, lease) = Stage1MmPool::new_root_for_tests(0x8000, 4).expect("root pool");
        let observer = lease.cow_invalidation_observer();
        let hardware_calls = std::cell::Cell::new(0_u64);

        lease
            .service_pending_cow_invalidation(&observer, |_| {
                hardware_calls.set(hardware_calls.get() + 1);
                Ok::<(), ()>(())
            })
            .expect("no-work re-entry");

        assert_eq!(hardware_calls.get(), 0, "no vtable/hardware callback");
        assert_eq!(
            lease.cow_invalidation_slow_paths_for_tests(),
            0,
            "no-work re-entry must not take a lock"
        );
    }

    #[test]
    fn page_table_root_slots_scale_to_the_complete_arena() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 64).expect("root slot pool");
        let prepared: Vec<_> = (0..32)
            .map(|_| pool.prepare_child().expect("dense page-table root slot"))
            .collect();
        assert_eq!(prepared.len(), 32);
    }

    #[test]
    fn fails_closed_when_vma_authority_is_unbound() {
        let (_table, backend) =
            MmResources::new_root(0x8000, AsidAllocator::new()).expect("root table");

        assert_eq!(
            backend.snapshot(Instant::now() + std::time::Duration::from_secs(1)),
            Err(SnapshotError::AuthorityUnavailable(
                carrick_kernel::kernel::SnapshotTable::Vmas
            ))
        );
    }

    #[test]
    fn concurrent_carrier_roots_allocate_distinct_asids_and_root_slots() {
        let asids = AsidAllocator::new();
        let (pool, root1) =
            Stage1MmPool::with_allocator(0x10000, asids).expect("first carrier root");
        let pool1 = pool.clone();
        let pool2 = pool.clone();
        let start_barrier = Arc::new(std::sync::Barrier::new(3));
        let hold_barrier = Arc::new(std::sync::Barrier::new(3));
        let s1 = Arc::clone(&start_barrier);
        let s2 = Arc::clone(&start_barrier);
        let h1 = Arc::clone(&hold_barrier);
        let h2 = Arc::clone(&hold_barrier);

        let t1 = std::thread::spawn(move || {
            s1.wait();
            let child = pool1.prepare_child().expect("child for root 1");
            let slot = child.root_slot();
            let lease = child.commit();
            h1.wait();
            (root1.binding(), lease.binding(), slot)
        });

        let t2 = std::thread::spawn(move || {
            s2.wait();
            let root2 = pool2.allocate_root(0x20000).expect("second carrier root");
            let child = pool2.prepare_child().expect("child for root 2");
            let slot = child.root_slot();
            let lease = child.commit();
            h2.wait();
            (root2.binding(), lease.binding(), slot)
        });

        start_barrier.wait();
        hold_barrier.wait();
        let (root1, child1, slot1) = t1.join().expect("thread 1");
        let (root2, child2, slot2) = t2.join().expect("thread 2");

        // ASIDs must be all mutually distinct across both containers
        let asids = vec![root1.asid, child1.asid, root2.asid, child2.asid];
        let asid_set: std::collections::BTreeSet<_> = asids.iter().copied().collect();
        assert_eq!(asid_set.len(), 4, "all 4 ASIDs must be distinct: {asids:?}");

        // Child root slots must also be distinct
        assert_ne!(slot1, slot2, "child root slots must not collide");
    }

    #[test]
    fn relocated_boot_root_custody_survives_exec_and_reuse_rejects_old_lease() {
        let (pool, boot) =
            Stage1MmPool::new_root_for_tests(0x9b_4000_0000, 3).expect("bootstrap lease");
        let mut source = boot.table_arena_source(pool.clone());
        let physical = source.take_arena().expect("bootstrap table custody");
        let initial = boot
            .publish_stage1_root(physical.0)
            .expect("bind relocated root");
        let generation = boot.asid_generation();
        boot.begin_asid_load().unwrap().mark_resident().unwrap();

        let exec = pool
            .prepare_child()
            .expect("successful replacement preparation")
            .commit();
        exec.begin_asid_load().unwrap().mark_resident().unwrap();
        assert_ne!(exec.binding().stage1_root, initial.stage1_root);
        assert_eq!(
            boot.binding(),
            initial,
            "exec cannot retarget a retained old-MM observer"
        );
        assert_eq!(boot.extension_slots().len(), 1);
        let retirement = pool.retire(&boot).unwrap();
        assert!(retirement.needs_invalidation());
        assert_eq!(
            boot.publish_stage1_root(physical.0),
            Err(Stage1MmError::Retired)
        );
        retirement
            .acknowledge(BroadcastInvalidation::completed(generation))
            .unwrap();
        retirement.complete_for_test().unwrap();

        let reused = pool
            .prepare_child()
            .expect("exact retired table address is reusable");
        assert_eq!(reused.binding().stage1_root, initial.stage1_root);
        assert_ne!(reused.asid_generation(), generation);
        assert_eq!(
            boot.publish_stage1_root(physical.0),
            Err(Stage1MmError::Retired)
        );
        assert_eq!(exec.extension_slots().len(), 0);
        assert_ne!(exec.binding().stage1_root, reused.binding().stage1_root);
    }

    #[test]
    fn extension_slots_return_to_free_root_slots_on_retirement() {
        let (pool, _root) = Stage1MmPool::new_root_for_tests(0x8000, 64).expect("root slot pool");
        let initial_free = pool.inner.lock().free_root_slots.len();

        let child = pool.prepare_child().expect("child preparation");
        assert_eq!(pool.inner.lock().free_root_slots.len(), initial_free - 1);

        let mut source = child.table_arena_source();
        let ext1 = source.take_arena().expect("extension slot 1");
        let _ext2 = source.take_arena().expect("extension slot 2");
        assert_eq!(pool.inner.lock().free_root_slots.len(), initial_free - 3);
        assert_eq!(child.extension_slots().len(), 2);

        // Returning ext1 directly via source
        source.return_arena(ext1);
        assert_eq!(pool.inner.lock().free_root_slots.len(), initial_free - 2);
        assert_eq!(child.extension_slots().len(), 1);

        let lease = child.commit();
        let retirement = pool.retire(&lease).expect("retire");
        retirement.complete_for_test().expect("complete");

        // Primary root slot and ext2 must both be back in free_root_slots
        assert_eq!(pool.inner.lock().free_root_slots.len(), initial_free);
    }

    #[test]
    fn child_retirement_returns_extension_slots_leaving_parent_untouched() {
        let (pool, root_lease) =
            Stage1MmPool::new_root_for_tests(0x8000, 64).expect("root slot pool");
        let initial_free = pool.inner.lock().free_root_slots.len();

        let mut parent_source = root_lease.table_arena_source(pool.clone());
        let _parent_ext = parent_source.take_arena().expect("parent extension slot");
        assert_eq!(root_lease.extension_slots().len(), 1);
        assert_eq!(pool.inner.lock().free_root_slots.len(), initial_free - 1);

        let child = pool.prepare_child().expect("child preparation");
        assert_eq!(pool.inner.lock().free_root_slots.len(), initial_free - 2);

        let mut child_source = child.table_arena_source();
        let _child_ext = child_source.take_arena().expect("child extension slot");
        assert_eq!(child.extension_slots().len(), 1);
        assert_eq!(pool.inner.lock().free_root_slots.len(), initial_free - 3);

        // Child retires
        let child_lease = child.commit();
        let child_retirement = pool.retire(&child_lease).expect("retire child");
        child_retirement
            .complete_for_test()
            .expect("complete child retirement");

        // Child's primary slot + extension slot returned, but parent's count remains untouched
        assert_eq!(
            root_lease.extension_slots().len(),
            1,
            "parent extension slots untouched"
        );
        assert_eq!(pool.inner.lock().free_root_slots.len(), initial_free - 1);

        // Parent retires
        let parent_retirement = pool.retire(&root_lease).expect("retire parent");
        parent_retirement
            .complete_for_test()
            .expect("complete parent retirement");
        assert_eq!(
            pool.inner.lock().free_root_slots.len(),
            initial_free,
            "all slots returned"
        );
    }

    #[test]
    fn host_created_mm_and_shared_asid_allocator() {
        let asids = AsidAllocator::with_limit_for_tests(2);
        // 1. Host-created MM through production path (Stage1MmPool::with_allocator)
        let (_pool, root_lease) =
            Stage1MmPool::with_allocator(0x8000, asids.clone()).expect("root pool");
        let host_asid = root_lease.binding().asid;

        // 2. Fork-stock path allocates from the same allocator instance:
        let child_asid_gen = asids.allocate().expect("child asid");
        let child_asid = child_asid_gen.asid();
        assert_ne!(host_asid, child_asid);

        // 3. Abort releases child ASID:
        asids
            .release_unpublished(child_asid_gen)
            .expect("release unpublished");
        let reallocated = asids.allocate().expect("reallocate after abort");
        assert_eq!(reallocated.asid(), child_asid);

        // 4. Retire releases once:
        let retired = asids.retire(reallocated).expect("retire");
        assert_eq!(asids.allocate(), Err(AsidError::Exhausted));
        asids.acknowledge_tlb_flush(retired).expect("ack flush");
        let recycled = asids.allocate().expect("reallocated after retire");
        assert_eq!(recycled.asid(), child_asid);
    }

    #[test]
    fn carrier_second_root_reuses_stage1_mm_pool_and_native_fork_table_reservation() {
        use carrick_kernel::kernel::container::{Container, LaunchContext, RunId};
        if crate::carrier::tests::isolated_fixture_process(&[]) {
            return;
        }
        let carrier = crate::carrier::CarrierRuntime::new_for_tests().expect("test carrier");
        let asids = AsidAllocator::new();
        let launch = |tag: &str| LaunchContext::unmanaged(RunId::new(format!("stage1-mm-{tag}")));

        let (first_root, first_backend) =
            MmResources::new_carrier_root(&carrier, 0x8000, asids.clone()).expect("first root");
        let first_bootstrap = carrick_kernel::kernel::RootBootstrap::with_mm_backend(
            6_100,
            carrick_hal::ThreadId::synthetic_for_tests(6_100),
            first_backend,
            "first-root".to_owned(),
            Arc::new(carrick_hal::NullHostSignalBridge::default()),
        )
        .expect("first bootstrap")
        .with_container(Arc::new(Container::new(launch("first"))));
        let (first_kernel_root, first_resources) = carrier
            .boot_kernel_root_prepared(first_bootstrap, |kernel, _, _| {
                first_root
                    .native_fork_stock_resources(kernel, 1)
                    .map_err(|error| {
                        carrick_kernel::run_result::RuntimeError::Configuration(error.to_string())
                    })
            })
            .expect("boot first root");
        carrier
            .claim_kernel_activation(first_kernel_root.context().task().key())
            .expect("claim first root activation")
            .expect("first root activation")
            .commit();

        let (second_root, second_backend) =
            MmResources::new_carrier_root(&carrier, 0x8000, asids).expect("second root");
        let second_bootstrap = carrick_kernel::kernel::RootBootstrap::with_mm_backend(
            6_101,
            carrick_hal::ThreadId::synthetic_for_tests(6_101),
            second_backend,
            "second-root".to_owned(),
            Arc::new(carrick_hal::NullHostSignalBridge::default()),
        )
        .expect("second bootstrap")
        .with_container(Arc::new(Container::new(launch("second"))));
        let (second_kernel_root, second_resources) = carrier
            .boot_kernel_root_prepared(second_bootstrap, |kernel, _, _| {
                second_root
                    .native_fork_stock_resources(kernel, 1)
                    .map_err(|error| {
                        carrick_kernel::run_result::RuntimeError::Configuration(error.to_string())
                    })
            })
            .expect("boot second root");

        assert_eq!(
            first_resources.tables.arenas(),
            second_resources.tables.arenas()
        );
        assert!(
            Arc::ptr_eq(&first_resources.inventory, &second_resources.inventory),
            "second root in the same carrier must reuse the carrier kernel's physical frame inventory"
        );
        assert!(
            first_resources.matches(&second_resources),
            "second root in the same carrier must produce matching NativeForkStockResources"
        );

        let child = second_root.prepare_child().expect("second root child");
        assert_ne!(
            child.binding().stage1_root.gpa().raw(),
            first_resources.tables.arenas()[0].address().raw(),
            "second root child must not collide with the carrier's reserved fork-table arena"
        );

        drop(second_kernel_root);
        drop(first_kernel_root);
        drop(carrier);

        let other_carrier =
            crate::carrier::CarrierRuntime::new_for_tests().expect("other test carrier");
        let (other_root, other_backend) =
            MmResources::new_carrier_root(&other_carrier, 0x8000, AsidAllocator::new())
                .expect("other root");
        let other_bootstrap = carrick_kernel::kernel::RootBootstrap::with_mm_backend(
            6_102,
            carrick_hal::ThreadId::synthetic_for_tests(6_102),
            other_backend,
            "other-root".to_owned(),
            Arc::new(carrick_hal::NullHostSignalBridge::default()),
        )
        .expect("other bootstrap")
        .with_container(Arc::new(Container::new(LaunchContext::unmanaged(
            RunId::new("stage1-mm-other"),
        ))));
        let (_, other_resources) = other_carrier
            .boot_kernel_root_prepared(other_bootstrap, |kernel, _, _| {
                other_root
                    .native_fork_stock_resources(kernel, 1)
                    .map_err(|error| {
                        carrick_kernel::run_result::RuntimeError::Configuration(error.to_string())
                    })
            })
            .expect("boot other root");
        assert!(
            !first_resources.matches(&other_resources),
            "a distinct carrier's kernel inventory must not match the first carrier's fork stock"
        );
    }
}
