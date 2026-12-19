//! The soft carrier's native fork stock (#4102 L6a-2 PR 2, part 2a).
//!
//! Soft A64 owns one [`ForkStock`] per carrier, installed once at boot through
//! the same [`Aarch64Vmm::install_native_fork_stock`] hook HVF implements. The
//! install itself is the neutral
//! [`carrick_hal::fork_stock::install_native_fork_stock`]; soft supplies only
//! its mechanics: an arena is backed by mapping its stage-1 table pool slot as
//! one stage-2 window, and the lifecycle records live in one retained extent of
//! the EL1 dynamic metadata aperture. The stock's [`AsidAllocator`] is the
//! carrier's one allocator, so the root's ASID and every child's come from it.
//!
//! Lock order: the stage-2 borrow, then this stock's leaf lock, then the
//! aperture's leaf lock. Nothing is awaited under the stock lock.
//!
//! [`Aarch64Vmm::install_native_fork_stock`]: carrick_aarch64::Aarch64Vmm::install_native_fork_stock

use std::cell::RefCell;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, MutexGuard};

use carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE;
use carrick_core::mm::own::GpaExtent;
use carrick_el1_abi::{
    AARCH64_STAGE1_TABLE_POOL_BASE, AARCH64_STAGE1_TABLE_POOL_SIZE, EL1_DYNAMIC_METADATA_BASE,
    MetadataExtent,
};
use carrick_guest_arch::{FrameGpa, RootGpa};
use carrick_guest_mem::HostVa;
use carrick_hal::asid::{AsidAllocator, AsidGeneration};
use carrick_hal::exec_owner::{
    ExecOwnerError, ExecPreparations, ExecRetained, ExecRetireReason, SettledExec,
};
use carrick_hal::fork_stock::{
    BorrowedExecCommit, CommittedChildRetire, ExecPredecessorCustody, ExecPredecessorReceipt,
    ForkStock, ForkStockServiceError, GrantExecution, NativeForkBacking, NativeForkInstallError,
    NativeForkStockResources, NativeForkTableReservation, PermittedExecPredecessor,
};
use carrick_hal::retained_metadata::RetainedMetadataBacking;
use carrick_hal::{MemPerms, TrapError};

use super::owner_fork::{SoftChildPhysical, SoftCrossingStage2, SoftNativeOwner};
use super::{OwnedMmapAlloc, SoftAperture, SoftStage2, anonymous_host_mmap, soft_carrier_broken};

/// Table arenas a soft carrier stocks for native forks: the bound HVF uses.
pub(crate) const SOFT_FORK_TABLE_ARENAS: usize = 8;

/// Bytes of the lifecycle extent the stock lays its lifecycle records in:
/// one dynamic metadata extent, as HVF's `install_fork_lifecycle` maps.
const SOFT_FORK_LIFECYCLE_BYTES: usize = carrick_el1_abi::EL1_DYNAMIC_METADATA_EXTENT_SIZE;

/// The soft carrier's fork-table arenas: the first stage-1 table pool slots.
/// Soft's own root tables boot at `LINUX_PAGE_TABLES_BASE` and relocate into
/// pool slot `SOFT_FORK_TABLE_ARENAS` after install, disjoint from the first
/// `SOFT_FORK_TABLE_ARENAS` fork-stock arenas; a slot another window already
/// holds is refused when the install maps it, so exclusivity is the core's.
#[derive(Debug)]
pub(crate) struct SoftForkTables {
    arenas: Vec<RootGpa>,
}

impl SoftForkTables {
    /// The first `count` arenas of the stage-1 table pool.
    pub(crate) fn first_pool_slots(count: usize) -> Result<Arc<Self>, TrapError> {
        let refuse = || TrapError::Hypervisor(format!("soft fork stock: {count} arenas"));
        let slots = AARCH64_STAGE1_TABLE_POOL_SIZE / STAGE1_TABLE_ARENA_SIZE;
        if count == 0 || u64::try_from(count).map_err(|_| refuse())? > slots {
            return Err(refuse());
        }
        let arenas = (0..count as u64)
            .map(|slot| {
                RootGpa::page_aligned(FrameGpa::new(
                    AARCH64_STAGE1_TABLE_POOL_BASE + slot * STAGE1_TABLE_ARENA_SIZE,
                ))
                .ok_or_else(refuse)
            })
            .collect::<Result<_, _>>()?;
        Ok(Arc::new(Self { arenas }))
    }

    #[cfg(test)]
    pub(crate) fn from_arenas(arenas: Vec<RootGpa>) -> Arc<Self> {
        Arc::new(Self { arenas })
    }
}

impl NativeForkTableReservation for SoftForkTables {
    fn arenas(&self) -> &[RootGpa] {
        &self.arenas
    }
}

/// One table arena the installed stock retains. Its bytes are the arena's
/// stage-2 window, which lives until the carrier's stage 2 drops: nothing
/// else unmaps a pool slot on soft.
#[derive(Debug)]
pub(crate) struct SoftTableArena {
    _arena: RootGpa,
}

/// The lifecycle extent's backing: an owned shared anonymous mapping, held by
/// the aperture record for as long as the extent is mapped.
struct SoftLifecycleBacking(OwnedMmapAlloc);

impl core::fmt::Debug for SoftLifecycleBacking {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SoftLifecycleBacking")
            .field("base", &self.0.base)
            .field("len", &self.0.mapped_len)
            .finish()
    }
}

// SAFETY: the owned MAP_SHARED mapping stays at its address until this owner
// drops, holds only the zeroed lifecycle ABI records, and is a whole number
// of host pages (the extent size is a multiple of the 16 KiB granule).
unsafe impl RetainedMetadataBacking for SoftLifecycleBacking {
    fn host_base(&self) -> HostVa {
        HostVa::new(self.0.base.as_ptr() as usize)
    }

    fn mapped_len(&self) -> usize {
        self.0.mapped_len
    }

    fn host_shared_layout(&self) -> carrick_hal::retained_metadata::RetainedMetadataLayout {
        carrick_hal::retained_metadata::RetainedMetadataLayout::ForkLifecycleSlots
    }
}

struct SoftForkStockState {
    owner: ForkStock<AsidAllocator, SoftChildPhysical>,
    backing: Option<NativeForkBacking<SoftTableArena>>,
    /// The retained aperture extent the installed lifecycle records live in,
    /// by its exact grant identity, and the host base of the backing this
    /// stock gave it.
    lifecycle: Option<(MetadataExtent, HostVa)>,
    /// Root executable seeds supplied by op 14 (`GRANT_OP_ROOT_FORK_SEED`)
    /// awaiting the subsequent op-3 `Reserve` or `Settle`.
    root_executables: carrick_hal::fork_stock::RootExecutableSeeds,
    /// Guest COW grant custody for the carrier's root MM (when `CowSupply::GuestGrant`
    /// is stamped on the zone), linearly drained in [`SoftForkStock::drain_at_teardown`].
    root_cow: Option<carrick_hal::physical_grants::NativePhysicalGrants<SoftNativeOwner>>,
    root_cow_rollback: Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
}

pub(crate) type RootHostBackingRetainer = Arc<
    dyn Fn(NonZeroU64, NonZeroU64) -> Option<Arc<dyn carrick_hal::fork_stock::HostBackingRetention>>
        + Send
        + Sync,
>;

type RootForkSeedCallback = dyn Fn(
        &mut carrick_el1_abi::service::RootForkSeed,
    ) -> (
        bool,
        Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
    ) + Send
    + Sync;

struct SoftRootForkSeed {
    capability: carrick_el1_abi::service::ExecCapabilityId,
    seed: Arc<RootForkSeedCallback>,
}

impl SoftForkStockState {
    pub(super) fn inventory(&self) -> Option<Arc<dyn carrick_hal::PhysicalFrameInventory>> {
        self.backing
            .as_ref()
            .map(|backing| Arc::clone(&backing.resources().inventory))
    }

    pub(super) fn is_live_registered_root_execution(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        execution: GrantExecution,
    ) -> bool {
        self.owner
            .is_live_registered_root_execution(owner, execution)
    }
}

/// One soft carrier's native fork stock and its ASID allocator.
pub(crate) struct SoftForkStock {
    carrier: NonZeroU64,
    state: Mutex<SoftForkStockState>,
    asids: AsidAllocator,
    root_fork_seed: Mutex<Option<SoftRootForkSeed>>,
    root_host_backing: Mutex<Option<RootHostBackingRetainer>>,
    return_settlement: carrick_hal::return_settlement::SettlementLock,
    exec_preparations:
        Mutex<ExecPreparations<exec_supply::PreparedSoftExecSuccessor, (), SoftRootExecLoad>>,
    exec_predecessors: Mutex<ExecPredecessorCustody<AsidGeneration>>,
    /// The run root's ring-served exec between its adoption and the loaded
    /// lane's Kernel commit (#4225).
    root_exec: Mutex<SoftRootExec>,
    /// The first native exec this carrier refused, by where (#4225 exec-0):
    /// read passively by `debug soft-run`.
    exec_refusal: Mutex<Option<String>>,
}

/// The run root's Kernel half of its exec, as its loader resolved it: an
/// opaque load the runtime that prepared it downcasts at the settlement.
pub type SoftRootExecLoad = Box<dyn core::any::Any + Send>;

/// Where the run root's ring-served exec stands on this carrier.
#[derive(Default)]
enum SoftRootExec {
    #[default]
    Idle,
    /// The ring adopted the root's successor under `receipt`: its
    /// authenticated MM and the Kernel half wait for the settlement, or
    /// for the adoption's refusal, which returns the root to `Idle`.
    Adopted {
        receipt: carrick_el1_abi::service::ExecAdoptionReceipt,
        mm: carrick_hal::exec_owner::AuthenticatedExecMm,
        load: SoftRootExecLoad,
    },
    /// The ring settled the root's exec: the loaded lane commits its Kernel
    /// half and retargets the seat before the successor's first EL0 entry.
    Settled(SoftRootExecSettlement),
}

/// The run root's settled exec, for the loaded lane: the root custody the
/// exec owner split from the predecessor release, the successor MM it
/// authenticated at the adoption, and the root's Kernel half.
#[must_use = "the root's settled exec commits on its loaded lane"]
pub struct SoftRootExecSettlement {
    pub custody: carrick_hal::exec_owner::RootExecCustody,
    pub mm: carrick_hal::exec_owner::AuthenticatedExecMm,
    pub load: SoftRootExecLoad,
}

impl SoftForkStock {
    pub(crate) fn new(carrier: NonZeroU64) -> Self {
        let asids = AsidAllocator::new();
        let owner = ForkStock::new(carrier, None, asids.clone());
        let exec_preparations = ExecPreparations::default();
        let exec_predecessors =
            ExecPredecessorCustody::new(exec_preparations.owner_id(), owner.stock_id());
        Self {
            carrier,
            state: Mutex::new(SoftForkStockState {
                owner,
                backing: None,
                lifecycle: None,
                root_executables: Default::default(),
                root_cow: None,
                root_cow_rollback: Arc::default(),
            }),
            asids,
            root_fork_seed: Mutex::new(None),
            root_host_backing: Mutex::new(None),
            return_settlement: carrick_hal::return_settlement::SettlementLock::new(),
            exec_preparations: Mutex::new(exec_preparations),
            exec_predecessors: Mutex::new(exec_predecessors),
            root_exec: Mutex::new(SoftRootExec::Idle),
            exec_refusal: Mutex::new(None),
        }
    }

    pub(crate) fn carrier(&self) -> NonZeroU64 {
        self.carrier
    }

    pub(super) fn claim_exec_preparation(
        &self,
        identity: carrick_el1_abi::service::ServiceIdentity,
        successor: carrick_el1_abi::ReservationMm,
        root_generation: NonZeroU64,
    ) -> Result<carrick_el1_abi::service::ExecAdoptionReceipt, ExecOwnerError> {
        self.exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .claim(identity, successor, root_generation)
            .map(|claim| claim.receipt())
    }

    pub(super) fn seal_exec_preparation(
        &self,
        receipt: carrick_el1_abi::service::ExecAdoptionReceipt,
        prepared: exec_supply::PreparedSoftExecSuccessor,
    ) -> Result<(), Box<exec_supply::PreparedSoftExecSuccessor>> {
        let mut owner = self
            .exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Err((_err, prepared)) = owner.stage(receipt, prepared) {
            let _ = owner.retire(receipt, ExecRetireReason::Refused);
            return Err(Box::new(prepared));
        }
        if owner.seal(receipt).is_err() {
            if let Ok(retired) = owner.retire(receipt, ExecRetireReason::Refused)
                && let ExecRetained::Staged(prepared) = retired.held
            {
                return Err(Box::new(prepared));
            }
            unreachable!("just-staged exec preparation must retire cleanly");
        }
        Ok(())
    }

    pub(super) fn retire_exec_preparation(
        &self,
        receipt: carrick_el1_abi::service::ExecAdoptionReceipt,
        reason: ExecRetireReason,
        stage2: &mut SoftStage2,
    ) -> bool {
        let retired = self
            .exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retire(receipt, reason);
        let Ok(retired) = retired else {
            return false;
        };
        if let ExecRetained::Staged(prepared) = retired.held {
            prepared.release_in(stage2);
        }
        true
    }

    pub(super) fn validate_exec_preparation(
        &self,
        receipt: carrick_el1_abi::service::ExecAdoptionReceipt,
        manifest: &carrick_el1_abi::service::ExecSuccessorManifest,
        execution: GrantExecution,
    ) -> Option<carrick_aarch64::fork_crossing::ValidatedArmExecSuccessor> {
        let owner = self
            .exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        carrick_aarch64::fork_crossing::arm_validate_exec_preparation(
            &owner,
            self.carrier,
            receipt,
            manifest,
            execution,
        )
    }

    /// Attach the run root's Kernel half to its claimed, unsealed row.
    /// Record the first native exec refusal (#4225 exec-0): passive.
    #[cold]
    pub(super) fn note_exec_refusal(&self, site: &str, detail: &dyn core::fmt::Debug) {
        self.exec_refusal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_or_insert_with(|| format!("{site}: {detail:?}"));
    }

    /// The first native exec refusal on this carrier (#4225 exec-0).
    pub(crate) fn exec_refusal(&self) -> Option<String> {
        self.exec_refusal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(super) fn attach_root_exec_load(
        &self,
        receipt: carrick_el1_abi::service::ExecAdoptionReceipt,
        load: SoftRootExecLoad,
    ) -> bool {
        self.exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .attach(receipt, load)
            .is_ok()
    }

    /// Adopt a sealed preparation. The run root's adoption also keeps its
    /// authenticated successor MM and Kernel half for its settlement; a
    /// child's needs neither.
    pub(super) fn take_exec_preparation(
        &self,
        receipt: carrick_el1_abi::service::ExecAdoptionReceipt,
        manifest: &carrick_el1_abi::service::ExecSuccessorManifest,
        execution: GrantExecution,
    ) -> Option<(
        exec_supply::PreparedSoftExecSuccessor,
        carrick_el1_abi::service::ExecSuccessorManifestView,
        carrick_hal::exec_owner::AdoptedExecCustody,
    )> {
        let mut owner = self
            .exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let (adoption, view) = carrick_aarch64::fork_crossing::arm_adopt_exec_preparation(
            &mut owner,
            self.carrier,
            receipt,
            manifest,
            execution,
        )?;
        if adoption.mm.origin() == carrick_el1_abi::service::ServiceOrigin::Initial {
            let mut root = self.root_exec.lock().unwrap_or_else(|p| p.into_inner());
            // A root adoption without its Kernel half, or beside another
            // root exec in flight, keeps nothing: its settlement finds no
            // adoption here and is refused, so the ring kills the process
            // past its no-return point rather than run an uncommitted
            // successor.
            if let (SoftRootExec::Idle, Some(load)) = (&*root, adoption.attachment) {
                *root = SoftRootExec::Adopted {
                    receipt,
                    mm: adoption.mm,
                    load,
                };
            }
        }
        Some((adoption.data, view, adoption.custody))
    }

    /// The successor MM of the run root's settled exec, still waiting for
    /// its loaded lane.
    pub(crate) fn settled_root_exec_successor(&self) -> Option<carrick_el1_abi::ReservationMm> {
        match &*self.root_exec.lock().unwrap_or_else(|p| p.into_inner()) {
            SoftRootExec::Settled(settled) => Some(settled.mm.successor()),
            _ => None,
        }
    }

    /// Take the run root's settled exec, for its loaded lane.
    pub(crate) fn take_root_exec_settlement(&self) -> Option<SoftRootExecSettlement> {
        let mut root = self.root_exec.lock().unwrap_or_else(|p| p.into_inner());
        match core::mem::take(&mut *root) {
            SoftRootExec::Settled(settled) => Some(settled),
            other => {
                *root = other;
                None
            }
        }
    }

    pub(super) fn cancel_exec_preparation(
        &self,
        receipt: carrick_el1_abi::service::ExecAdoptionReceipt,
        execution: GrantExecution,
    ) -> Option<exec_supply::PreparedSoftExecSuccessor> {
        let mut owner = self
            .exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        carrick_aarch64::fork_crossing::arm_cancel_exec_preparation(
            &mut owner,
            self.carrier,
            receipt,
            execution,
        )
    }

    pub(super) fn route_exec_settlement(
        &self,
        predecessor: carrick_el1_abi::ReservationMm,
        successor: carrick_el1_abi::ReservationMm,
        effects: carrick_el1_abi::ExecCommitEffects,
    ) -> Option<carrick_hal::exec_owner::SettledExec> {
        use carrick_aarch64::fork_crossing::ArmExecSettled;
        let settled = {
            let mut owner = self
                .exec_preparations
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            carrick_aarch64::fork_crossing::arm_settle_exec(
                &mut owner,
                predecessor,
                successor,
                effects,
            )?
        };
        match settled {
            ArmExecSettled::Child(settled) => Some(settled),
            ArmExecSettled::Root(settled, custody) => {
                // The predecessor's release spends the linear half now, as
                // on x86 CPL0. The root custody, its authenticated MM and its
                // Kernel half wait for the loaded lane, which EL1 bounces to
                // before the successor's first EL0 instruction: the seat is
                // retargeted only after the lane publishes the successor.
                let mut root = self.root_exec.lock().unwrap_or_else(|p| p.into_inner());
                match core::mem::take(&mut *root) {
                    SoftRootExec::Adopted { mm, load, .. }
                        if mm.successor() == custody.successor() =>
                    {
                        *root = SoftRootExec::Settled(SoftRootExecSettlement { custody, mm, load });
                        carrick_el1_abi::mark_pending_host_kick(
                            crate::runner::SOFT_ZONE_SLOT.index(),
                        );
                        Some(settled)
                    }
                    other => {
                        // A root settlement this carrier never adopted
                        // cannot reach its lane: the ring kills the process.
                        *root = other;
                        custody.consume();
                        None
                    }
                }
            }
        }
    }

    pub(super) fn abandon_exec_settling(&self, successor: carrick_el1_abi::El1MmHandle) {
        self.exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .abandon_settling_incarnation(successor.mm(), successor.incarnation());
    }

    /// The ring refused the adoption `receipt` before its commit: the exec
    /// owner forgets it, and a run root's adoption under it no longer
    /// waits for a settlement, so the root's next exec adopts afresh.
    pub(super) fn abort_exec_adopted_refusal(
        &self,
        receipt: carrick_el1_abi::service::ExecAdoptionReceipt,
    ) {
        self.exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .abort_adopted_refusal(receipt);
        let mut root = self.root_exec.lock().unwrap_or_else(|p| p.into_inner());
        if matches!(&*root, SoftRootExec::Adopted { receipt: adopted, .. } if *adopted == receipt) {
            *root = SoftRootExec::Idle;
        }
    }

    /// Register the carrier's initial root `(owner, root, context_generation)`
    /// in `ForkStock` for positive root authentication (op-6 and forwarded EL0
    /// COW, #4145 P0-2, #4172 Round-1 P0-1).
    pub(crate) fn register_root(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        root: RootGpa,
        context_generation: carrick_guest_arch::ContextGeneration,
    ) -> Result<(), ForkStockServiceError> {
        let mut state = self.lock();
        state
            .owner
            .register_root_with_context_generation(owner, root, context_generation)
    }

    /// Positive root authentication binding `owner` (carrier, MM, notification
    /// incarnation) AND `execution` (stopped CPU's installed MM, live root GPA,
    /// and exact `CurrentTask.root_generation()`) against this carrier's
    /// registered roots (#4172 Round-1 P0-1).
    pub(super) fn is_live_registered_root_execution(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        execution: GrantExecution,
    ) -> bool {
        let state = self.lock();
        state.is_live_registered_root_execution(owner, execution)
    }

    /// Authenticate `capability` against the carrier's registered run
    /// `ExecCapabilityId` (installed by `install_root_fork_seed`, #4145 P0-7).
    pub(crate) fn authenticate_exec_capability(
        &self,
        capability: carrick_el1_abi::service::ExecCapabilityId,
    ) -> bool {
        self.root_fork_seed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .is_some_and(|entry| entry.capability == capability)
    }

    pub(super) fn adopt_exec_predecessor(
        &self,
        adoption: carrick_hal::exec_owner::AdoptedExecCustody,
        receipt: ExecPredecessorReceipt<AsidGeneration>,
    ) -> Result<(), TrapError> {
        self.exec_predecessors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .adopt(adoption, receipt)
            .map_err(|_| TrapError::Hypervisor("duplicate soft exec predecessor adoption".into()))
    }

    pub(super) fn adopt_borrowed_exec(
        &self,
        adoption: carrick_hal::exec_owner::AdoptedExecCustody,
        commit: BorrowedExecCommit<AsidGeneration>,
    ) -> Result<(), TrapError> {
        self.exec_predecessors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .adopt_borrowed(adoption, commit)
            .map_err(|_| TrapError::Hypervisor("mismatched soft borrowed exec adoption".into()))
    }

    pub(super) fn has_pending_exec(
        &self,
        predecessor: carrick_el1_abi::ReservationMm,
        successor: carrick_el1_abi::ReservationMm,
    ) -> bool {
        let guard = self
            .exec_predecessors
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.has_adopted(predecessor, successor) || guard.has_borrowed(predecessor, successor)
    }

    pub(super) fn settle_borrowed_exec(
        &self,
        settled: SettledExec,
    ) -> Result<BorrowedExecCommit<AsidGeneration>, SettledExec> {
        self.exec_predecessors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .settle_borrowed(settled)
    }

    pub(super) fn permit_exec_predecessor(
        &self,
        settled: SettledExec,
    ) -> Option<PermittedExecPredecessor<AsidGeneration>> {
        self.exec_predecessors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .permit_release(settled)
    }

    pub(super) fn permit_exec_predecessor_for_retiring_child(
        &self,
        committed: &CommittedChildRetire,
    ) -> Option<PermittedExecPredecessor<AsidGeneration>> {
        self.exec_predecessors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .permit_for_retiring_child(committed)
    }

    pub(super) fn defer_exec_predecessor(
        &self,
        permitted: PermittedExecPredecessor<AsidGeneration>,
    ) {
        self.exec_predecessors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .defer_permitted(permitted);
    }

    pub(super) fn take_permitted_exec_predecessors(
        &self,
    ) -> Vec<PermittedExecPredecessor<AsidGeneration>> {
        self.exec_predecessors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take_permitted()
    }

    #[cfg(test)]
    pub(super) fn exec_predecessor_counts(&self) -> (usize, usize) {
        let guard = self
            .exec_predecessors
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        (guard.adopted_len(), guard.release_permitted_len())
    }

    #[cfg(test)]
    pub(crate) fn exec_owner_census(&self) -> carrick_hal::exec_owner::ExecOwnerCensus {
        self.exec_preparations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .census()
    }

    pub(super) fn return_settlement(&self) -> &carrick_hal::return_settlement::SettlementLock {
        &self.return_settlement
    }

    /// Register the root MM's host byte-source retainer so op-3 `Reserve` can
    /// inherit lazy ELF and private file-mmap sources when the root forks.
    pub(crate) fn install_root_host_backing_retainer(&self, retainer: RootHostBackingRetainer) {
        *self
            .root_host_backing
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(retainer);
    }

    pub(super) fn root_host_backing_retainer(&self) -> Option<RootHostBackingRetainer> {
        self.root_host_backing
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Access the authenticated live child's retained byte sources and
    /// executable identity under its sealed `ChildIncarnation`.
    pub(crate) fn with_live_child_sources<R>(
        &self,
        owner: carrick_el1_abi::El1MmHandle,
        f: impl FnOnce(&mut carrick_hal::fork_stock::ForkHostBackingCustody) -> R,
    ) -> Option<R> {
        let mut state = self.lock();
        let root = state.owner.live_child_root(owner)?;
        state.owner.with_live_child_sources(owner, root, f)
    }

    /// Register the root process's fork-seed handler for op 14
    /// (`GRANT_OP_ROOT_FORK_SEED`), bound to its exact `ExecCapabilityId`.
    pub(crate) fn install_root_fork_seed(
        &self,
        capability: carrick_el1_abi::service::ExecCapabilityId,
        seed: impl Fn(
            &mut carrick_el1_abi::service::RootForkSeed,
        ) -> (
            bool,
            Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>,
        ) + Send
        + Sync
        + 'static,
    ) {
        *self
            .root_fork_seed
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(SoftRootForkSeed {
            capability,
            seed: Arc::new(seed),
        });
    }

    pub(super) fn serve_root_fork_seed(
        &self,
        capability: carrick_el1_abi::service::ExecCapabilityId,
        record: &mut carrick_el1_abi::service::RootForkSeed,
    ) -> Option<Option<Arc<dyn carrick_hal::fork_stock::ExecutableIdentity>>> {
        let seed = {
            let guard = self
                .root_fork_seed
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard
                .as_ref()
                .filter(|entry| entry.capability == capability)
                .map(|entry| Arc::clone(&entry.seed))
        }?;
        let (served, executable) = seed(record);
        served.then_some(executable)
    }

    fn lock(&self) -> MutexGuard<'_, SoftForkStockState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The carrier's one ASID allocator, shared with the stock.
    pub(crate) fn asids(&self) -> AsidAllocator {
        self.asids.clone()
    }

    /// Read the stock, with its lifecycle extent when the aperture still
    /// authenticates it by its exact grant identity and it still maps the
    /// backing this stock gave it.
    #[cfg(test)]
    pub(crate) fn with_owner<R>(
        &self,
        aperture: &SoftAperture,
        read: impl FnOnce(&ForkStock<AsidAllocator, SoftChildPhysical>, Option<MetadataExtent>) -> R,
    ) -> R {
        let state = self.lock();
        let lifecycle = state
            .lifecycle
            .filter(|(extent, host)| {
                aperture
                    .pin(*extent)
                    .is_ok_and(|pin| pin.host.as_ptr() as usize == host.raw())
            })
            .map(|(extent, _)| extent);
        read(&state.owner, lifecycle)
    }

    /// Edit the stock's owner directly, to stage a state no soft input
    /// reaches.
    #[cfg(test)]
    fn with_owner_mut<R>(
        &self,
        edit: impl FnOnce(&mut ForkStock<AsidAllocator, SoftChildPhysical>) -> R,
    ) -> R {
        edit(&mut self.lock().owner)
    }

    /// End the stock at the carrier's teardown: every child custody it still
    /// holds (admitted, published or an exec predecessor's) goes to the soft
    /// sink over `stage2`, so each frame pin is back in the core before the
    /// stage 2 ends its generation (V6). Only [`ExclusiveStage2`]'s drop
    /// calls it, with the stock about to drop; the empty stock left in its
    /// place is never served.
    ///
    /// [`ExclusiveStage2`]: super::ExclusiveStage2
    pub(crate) fn drain_at_teardown(&mut self, stage2: &mut SoftStage2) -> usize {
        self.root_fork_seed
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        self.root_host_backing
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        // Retire every unadopted native-exec preparation linearly before
        // draining fork custody so all staged/sealed stage-2 windows and
        // unpublished ASIDs are released cleanly before stage-2 teardown.
        let retired_execs = self
            .exec_preparations
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .retire_at_carrier_exit();
        for retired in retired_execs {
            if let ExecRetained::Staged(prepared) = retired.held {
                prepared.release_in(stage2);
            }
        }
        let owner_id = self
            .exec_preparations
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .owner_id();
        let state = self.state.get_mut().unwrap_or_else(|p| p.into_inner());
        state.root_executables = Default::default();
        if let Some(root_cow) = state.root_cow.take() {
            root_cow.release_backings(|backing| {
                if let Err(error) = backing.release_unused_in(stage2) {
                    soft_carrier_broken(format_args!(
                        "soft root COW teardown failed to release window: {error:?}"
                    ));
                }
            });
        }
        let carrier = state.owner.carrier();
        let fresh_owner = ForkStock::new(carrier, None, self.asids.clone());
        let fresh_stock_id = fresh_owner.stock_id();
        let stock = core::mem::replace(&mut state.owner, fresh_owner);
        *self
            .exec_predecessors
            .get_mut()
            .unwrap_or_else(|p| p.into_inner()) =
            ExecPredecessorCustody::new(owner_id, fresh_stock_id);
        let crossing = SoftCrossingStage2::new(stage2);
        match stock.drain_custody(&mut &crossing) {
            Ok(released) => released,
            // The sink is the stage 2's own carrier's, which the stock was
            // made for: a refusal is a broken invariant.
            Err(refused) => soft_carrier_broken(format_args!(
                "soft fork stock refused its own teardown sink: {:?}",
                refused.error
            )),
        }
    }

    /// Install the stock from `resources` through the neutral install. Soft
    /// backs each arena by mapping its pool slot, and maps one lifecycle
    /// extent in the aperture. All or nothing: when any step fails, every
    /// window and extent this call mapped is unmapped again before the error
    /// returns.
    pub(crate) fn install(
        &self,
        stage2: &mut SoftStage2,
        aperture: &SoftAperture,
        resources: NativeForkStockResources,
    ) -> Result<(), TrapError> {
        let arena_bytes = usize::try_from(STAGE1_TABLE_ARENA_SIZE)
            .map_err(|_| TrapError::Hypervisor("soft fork arena exceeds usize".into()))?;
        let mut state = self.lock();
        let SoftForkStockState {
            owner,
            backing,
            lifecycle: installed_lifecycle,
            ..
        } = &mut *state;
        let stage2 = RefCell::new(stage2);
        let mut mapped: Vec<GpaExtent> = Vec::new();
        let mut lifecycle: Option<(MetadataExtent, HostVa)> = None;
        let installed = carrick_hal::fork_stock::install_native_fork_stock(
            owner,
            backing,
            resources,
            arena_bytes,
            |arena: RootGpa| {
                let base = arena.address().raw();
                let window = GpaExtent::new(base, STAGE1_TABLE_ARENA_SIZE)
                    .ok_or_else(|| TrapError::Hypervisor("soft fork arena extent".into()))?;
                // EL1 writes these tables and the soft walker reads them;
                // nothing executes from them.
                let rw = MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                };
                stage2
                    .borrow_mut()
                    .map_owned_anonymous(base, STAGE1_TABLE_ARENA_SIZE, rw, true)?;
                mapped.push(window);
                Ok(SoftTableArena { _arena: arena })
            },
            || {
                let backing = Arc::new(SoftLifecycleBacking(anonymous_host_mmap(
                    SOFT_FORK_LIFECYCLE_BYTES,
                    true,
                )?));
                let host = backing.host_base();
                let extent = stage2
                    .borrow_mut()
                    .map_retained_metadata(aperture, backing)
                    .map_err(|error| {
                        TrapError::Hypervisor(format!("soft fork lifecycle extent: {error:?}"))
                    })?;
                lifecycle = Some((extent, host));
                Ok((extent.base(), extent.len()))
            },
            EL1_DYNAMIC_METADATA_BASE,
        );
        let Err(error) = installed else {
            if let Some(extent) = lifecycle {
                *installed_lifecycle = Some(extent);
            }
            return Ok(());
        };
        let stage2 = stage2.into_inner();
        if let Some((extent, _)) = lifecycle {
            stage2.retire_retained_metadata(aperture, extent)?;
        }
        for window in mapped {
            stage2.unmap_stage2(window.ipa(), window.len().get())?;
        }
        Err(match error {
            NativeForkInstallError::AlreadyInstalled => {
                TrapError::Hypervisor("soft native fork stock already installed".into())
            }
            NativeForkInstallError::Malformed => {
                TrapError::Hypervisor("soft native fork stock layout".into())
            }
            NativeForkInstallError::Backend(error) => error,
            NativeForkInstallError::Stock(error) => {
                TrapError::Hypervisor(format!("soft native fork stock install: {error:?}"))
            }
        })
    }
}

mod crossing;
mod exec_supply;
mod fault_supply;
pub(crate) use crossing::{service_soft_fork_lifecycle_grant, service_soft_fork_stock};
pub use exec_supply::SoftNativeExecImage;
pub(crate) use exec_supply::serve_soft_native_child_exec;
pub(crate) use fault_supply::{
    release_soft_guest_cow_pool, serve_soft_native_child_fault, serve_soft_native_root_cow_fault,
    settle_soft_guest_cow_completions, try_serve_soft_root_el0_cow_fault,
};

#[cfg(test)]
impl<X: carrick_softcpu_aarch64::dispatch::SpawnExecutor> super::SoftAarch64Vmm<X> {
    /// Read the carrier's fork stock beside its stage 2 and its
    /// authenticated lifecycle extent, in lock order.
    pub(crate) fn with_fork_stock<R>(
        &self,
        read: impl FnOnce(
            &ForkStock<AsidAllocator, SoftChildPhysical>,
            &SoftStage2,
            Option<MetadataExtent>,
        ) -> R,
    ) -> R {
        let stage2 = self.stage2.arbiter.borrow_when_released();
        self.stage2
            .fork_stock
            .with_owner(&self.stage2.aperture, |owner, lifecycle| {
                read(owner, &stage2, lifecycle)
            })
    }
}

#[cfg(test)]
mod tests;
