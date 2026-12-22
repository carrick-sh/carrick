// Machine custody for the sole shared native process owner. Physical OUTs
// happen after guest MM editors and process admission guards are released.
mod user_copy;

use super::anonymous;
use crate::exec_successor::{X86ExecMachine, X86ExecSuccessor};
use crate::rust_alloc::{boxed::Box, sync::Arc, vec::Vec};
use carrick_core::mm::fork::{ForkCensus, ForkScratch, census_table};
use carrick_core::mm::transaction::{ClosedChildSpace, MmPortal, OwnerVenue};
use carrick_el1::isa::x86::context::scheduler::WakeCpu;
use carrick_el1::memory::reservations::{
    X86Cpl0ReservationGeometry, X86Cpl0Zone, shared_x86_cpl0_guest,
};
use carrick_el1_abi::{
    BornInZoneSource, CurrentTask, FORK_STOCK_PORT, ForkStockExchange, ForkStockLoan,
    ForkStockRequest, ForkStockSettlement, Lifecycle, MmPortalSlots, NATIVE_CHILD_RETIRE_PORT,
    NativeChildRetire, PortalForkCustody, PortalOperation, ReservationMm, ThreadControlSlot,
    ThreadLifecyclePage,
};
use carrick_el1_linux::fork_loan;
use carrick_el1_linux::mm_portal::production::GuestMetadataPin;
use carrick_el1_linux::mm_portal::{LinuxForkPolicy, NativeForkPortal, UnpublishedEl1Child};
use carrick_el1_linux::native_fork_refusal::{
    NativeForkCause, NativeForkStage, PublishRefusal, busy, refused, refused_publish,
};
use carrick_el1_linux::native_process_runtime::{
    ExecSuccessorSlot, LentVforkLifecycle, NativeExecPredecessor, NativeExecSuccessor,
    NativeFailure, NativeForkPreparation, NativeLifecycleResources, NativeProcessError,
    NativeProcessRegistry, NativeProcessRuntime, NativeProcessService,
};
use carrick_el1_linux::retired_spaces::{RetiredSpace, RetiredSpaces, SpaceRetiredCrossing};
use carrick_guest_arch::{
    AddressContext, ContextGeneration, FrameGpa, KernelVa, MmGeneration, RootGpa, UserVa,
};
use carrick_mmu_core::x86::owner_mmu::X86Mmu;
use carrick_personality_linux::lifecycle::LinuxWaitStatus;
use carrick_personality_linux::mm::{LinuxReservationPolicy, MmErrorLinux};
use carrick_sched_core::{ParkedContextWords, SlotId, WakeEffects, WakerQueue, ZoneTables};
use carrick_x86_carrier::entry::InitialWords;
use core::{marker::PhantomData, num::NonZeroU64, sync::atomic::Ordering};

pub(super) type Mm = AddressContext<RootGpa>;
type Runtime = NativeProcessRuntime<'static, Mm, ParkedContextWords>;
static REGISTRY: NativeProcessRegistry<'static, Mm, ParkedContextWords> =
    NativeProcessRegistry::new();

/// Closed child spaces awaiting retirement (the protocol shared with the
/// AArch64 owner).
static RETIRED_SPACES: RetiredSpaces = RetiredSpaces::new();

/// The recordless [`carrick_el1_abi::NATIVE_SPACE_RETIRED_PORT`] crossing.
/// The carrier reclaims what waited for an unpublished entry (a retired
/// fork child's quarantined tables) and wakes whatever waits on the stock's
/// release (#3030). The host serves it under the physical custody it holds
/// across every hold of a guest MM's reservation root, so it returns only
/// after any such hold has ended ([`SpaceRetiredCrossing`]'s contract).
pub(super) struct SpaceRetiredPort;
impl SpaceRetiredCrossing for SpaceRetiredPort {
    fn cross(&mut self) {
        // SAFETY: a synchronous, recordless doorbell; the carrier
        // authenticates the stopped CPU's root (a registered process root or
        // the maintenance root) and reads no guest memory for it.
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") carrick_el1_abi::NATIVE_SPACE_RETIRED_PORT,
                in("al") 0u8,
                options(nostack, preserves_flags)
            );
        }
    }
}

/// Retire every queued closed space no slot runs any more, crossing for
/// what it retired and for a root the host held (then rerunning). A guest
/// holder's refusal stays queued for the next drain.
fn drain_retired_spaces(owner: &Portal, worker: u32) -> Result<(), NativeProcessError> {
    let zone = owner.zone.ok_or(NativeProcessError::Stale)?;
    RETIRED_SPACES
        .drain_portal_crossing(
            owner,
            zone,
            carrick_el1::isa::x86::context::native::CPL0_MAX_CPUS,
            worker,
            &mut SpaceRetiredPort,
        )
        .map_err(|refusal| refusal.error)
}

/// Notify the carrier's pool wait queue (`ObjectWaitKey::reservation_pool`)
/// when this CPU just drained a shootdown (`service_shootdowns`,
/// `install_maintenance_root`, or `install_address_context`), waking waiters
/// parked on vacated-slot reuse (#3105). Uses the carrier pool queue rather
/// than `SpaceWaitCause::Transfer` because a faulting lane's own
/// `release_bound_selection` drop publishes `Transfer` before it can park.
pub(crate) fn notify_drained_shootdowns(slot: carrick_sched_core::SlotId) {
    if !is_admitted() {
        return;
    }
    if carrick_el1::isa::x86::interrupt::take_shootdown_drained(slot.index()).is_none() {
        return;
    }
    let layout = carrick_el1::isa::x86_kernel_layout();
    // SAFETY: boot retains the initialized per-CPU selection portal.
    let slots = unsafe { &*(layout.portal.raw() as *const MmPortalSlots) };
    let Some(carrier) = slots.carrier() else {
        return;
    };
    let source = carrick_x86_carrier::native_execution::source(slot);
    let key = carrick_sched_core::object_wait::ObjectWaitKey::reservation_pool(carrier);
    let completion = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        ParkedContextWords,
    >| release(source.zone, carrick_sched_core::Waker::El1 { slot }, owned);
    let Ok(queue) = source
        .zone
        .object_wait(key, &carrick_sched_core::ShortLockSpin, &completion)
    else {
        return;
    };
    let mut effects = carrick_sched_core::WakeEffects::default();
    let _ = queue.notify_object(slot, &mut effects);
    drop(queue);
    if effects != carrick_sched_core::WakeEffects::default() {
        carrick_el1::substrate::sched::object_wait::deliver_wake_effects(
            source.zone,
            slot,
            effects,
        );
    }
}

/// Leave this CPU's installed space for the maintenance root and publish the
/// slot's absence. A retiring space that left is retired here once no slot
/// runs it ([`drain_retired_spaces`]): its last slot vacate is the event the
/// queued retirement, and the carrier custody behind it, wait for. False
/// when the carrier published no maintenance root.
pub(super) fn leave_space(source: BornInZoneSource<'static, ParkedContextWords>) -> bool {
    let left = match carrick_x86_carrier::native_execution::leave_space(source) {
        None => false,
        Some(carrick_sched_core::VacatedSpace::Retiring) => {
            if let Ok(owner) = portal() {
                // A refusal stays queued for the next drain.
                let _ = drain_retired_spaces(&owner, u32::from(source.slot.raw()));
            }
            true
        }
        Some(_) => true,
    };
    notify_drained_shootdowns(source.slot);
    left
}

pub(super) fn registry() -> &'static NativeProcessRegistry<'static, Mm, ParkedContextWords> {
    &REGISTRY
}

/// Test-image-only external signal entry after an anonymous wait has parked.
/// The event uses the same registry and exact execution binding as production
/// signal ingress; only its deterministic trigger belongs to the fixture.
#[cfg(feature = "test-support")]
pub(super) fn inject_caught_signal_on_park(
    source: BornInZoneSource<'static, ParkedContextWords>,
    task: &'static CurrentTask,
) {
    let record = source
        .zone
        .slot(source.slot)
        .current()
        .or_else(|| source.zone.slot(source.slot).host_record())
        .map(|record| source.zone.record_ref(record))
        .unwrap_or_else(|| fatal());
    let binding = carrick_el1_linux::common_entry::execution_binding(task);
    if !inject_caught_signal(source, task, record, binding) {
        fatal()
    }
}

/// Test-image-only: admit a caught SIGUSR1 for the current member to the
/// shared signal ingress queue, the transport the host publishes into; the
/// next ingress drain admits it to the owner.
///
/// The fixture's precondition is checked, never assumed: the window call's
/// `WORK_PORT` doorbell has been serviced (the host consumed the task's
/// host-work word, so this admission is after that exit), and the queue is
/// empty, as it is in the isolated one-member fixture. If either fails,
/// nothing is admitted and the result is false: a fixture failure the
/// guest reads back, never a boot fatal, and no admission record is
/// dropped. A reusable producer would keep the event through the queue's
/// drain-generation backpressure instead.
#[cfg(feature = "test-support")]
pub(super) fn inject_caught_signal_ingress(
    source: BornInZoneSource<'static, ParkedContextWords>,
    task: &'static CurrentTask,
) -> bool {
    let queue = carrick_el1::isa::signal_ingress_guest();
    if task.linux.has_pending_host_work() || !queue.is_empty() {
        return false;
    }
    let record = source
        .zone
        .slot(source.slot)
        .current()
        .or_else(|| source.zone.slot(source.slot).host_record())
        .map(|record| source.zone.record_ref(record))
        .unwrap_or_else(|| fatal());
    let binding = carrick_el1_linux::common_entry::execution_binding(task);
    let Some(generation) = queue.issue_event_generation() else {
        return false;
    };
    let event = carrick_el1_abi::ExternalSignalRecord::new(
        carrick_core_abi::EntryEventIdentity::from_binding(binding),
        binding,
        record,
        generation,
        carrick_personality_linux::signal::policy::Signal::from_number(10)
            .unwrap_or_else(|| fatal()),
        carrick_el1_abi::ExternalSignalSource::Terminal,
    );
    // The queue was empty and this fixture has no other producer, so the
    // admission cannot find it full.
    queue.admit(event).is_ok()
}

/// Test-image-only: publish a caught SIGUSR1 to `record` (bound to `binding`)
/// once it has parked, through the production ingress owner. False while it
/// has not parked yet.
#[cfg(feature = "test-support")]
pub(super) fn inject_caught_signal_once_parked(
    source: BornInZoneSource<'static, ParkedContextWords>,
    task: &'static CurrentTask,
    record: carrick_sched_core::RecordRef,
    binding: carrick_core_abi::ExecutionBinding,
) -> bool {
    if !matches!(
        source.zone.record(record.id).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ) {
        return false;
    }
    if !inject_caught_signal(source, task, record, binding) {
        fatal()
    }
    true
}

#[cfg(feature = "test-support")]
fn inject_caught_signal(
    source: BornInZoneSource<'static, ParkedContextWords>,
    task: &'static CurrentTask,
    record: carrick_sched_core::RecordRef,
    binding: carrick_core_abi::ExecutionBinding,
) -> bool {
    let event = carrick_el1_abi::ExternalSignalRecord::new(
        carrick_core_abi::EntryEventIdentity::from_binding(binding),
        binding,
        record,
        carrick_el1_abi::SignalEventGeneration::new(NonZeroU64::MIN),
        carrick_personality_linux::signal::policy::Signal::from_number(10)
            .unwrap_or_else(|| fatal()),
        carrick_el1_abi::ExternalSignalSource::InZoneIpc,
    );
    let mut service = Service::new(task, source.slot);
    REGISTRY
        .admit_external_event(source.zone, event, source.slot, &mut service)
        .unwrap_or_else(|_| fatal())
}
pub(super) fn drain_external_ingress(
    source: BornInZoneSource<'static, ParkedContextWords>,
    service: &mut Service,
) -> Result<usize, NativeProcessError> {
    REGISTRY.drain_external_ingress(
        source.zone,
        carrick_el1::isa::signal_ingress_guest(),
        source.slot,
        service,
    )
}
pub(super) fn runtime(
    source: BornInZoneSource<'static, ParkedContextWords>,
    task: &'static CurrentTask,
) -> Result<(Arc<Runtime>, Mm), NativeProcessError> {
    let root =
        carrick_el1::isa::x86::hardware_live_root().map_err(|_| NativeProcessError::Stale)?;
    let mm = MmGeneration::new(
        NonZeroU64::new(task.mm.key.load(Ordering::Acquire)).ok_or(NativeProcessError::Stale)?,
    );
    let address = anonymous::live_context(mm, root).ok_or(NativeProcessError::Stale)?;
    Ok((REGISTRY.for_entry(source, task, address)?, address))
}
pub(super) fn runtime_for_record(
    zone: &ZoneTables<ParkedContextWords>,
    record: carrick_sched_core::RecordRef,
) -> Arc<Runtime> {
    REGISTRY.for_record(zone, record).unwrap_or_else(|| fatal())
}
pub(super) fn is_admitted() -> bool {
    !REGISTRY.is_empty()
}
pub(super) fn admit_root(
    words: ParkedContextWords,
    source: BornInZoneSource<'static, ParkedContextWords>,
    task: &'static CurrentTask,
) -> Result<(), NativeProcessError> {
    let root =
        carrick_el1::isa::x86::hardware_live_root().map_err(|_| NativeProcessError::Stale)?;
    let mm = MmGeneration::new(
        NonZeroU64::new(task.mm.key.load(Ordering::Acquire)).ok_or(NativeProcessError::Stale)?,
    );
    let address = anonymous::live_context(mm, root).ok_or(NativeProcessError::Stale)?;
    if REGISTRY.for_entry(source, task, address).is_ok() {
        return Ok(());
    }
    // SAFETY: the authenticated admitted root's boot metadata is retained
    // throughout the native lane; the shared constructor rechecks both pointers.
    let (page, control) = unsafe {
        (
            &*(task.metadata.lifecycle_page.load(Ordering::Acquire) as *const ThreadLifecyclePage),
            &*(task.metadata.control_slot.load(Ordering::Acquire) as *const ThreadControlSlot),
        )
    };
    if control.entry().is_some() {
        REGISTRY.register_thread(source, task, address, page, control)?;
        return Ok(());
    }
    // The stopped-host x86 bootstrap retains a temporary extra leader count.
    // This fresh launch adapter owns that census; the shared owner never
    // normalizes arbitrary live membership supplied by another execution lane.
    match page.live() {
        1 => {}
        2 => {
            page.release_live(1)
                .map_err(|_| NativeProcessError::Stale)?;
        }
        _ => return Err(NativeProcessError::Invalid),
    }
    let owner = NativeProcessRuntime::admit_fresh_root::<X86Mmu>(
        source, task, page, control, address, address, words,
    )?;
    // SAFETY: the production bootstrap initialized this aligned empty extent
    // before vCPU entry. Carrier custody retains it until every guest CPU and
    // process/control pin is gone; it is disjoint from the leader's control.
    let controls = unsafe {
        core::slice::from_raw_parts(
            (carrick_el1::isa::x86_kernel_layout().dynamic_metadata.raw()
                + carrick_core_abi::X86_CPL0_ROOT_THREAD_CONTROLS_OFFSET)
                as *const ThreadControlSlot,
            carrick_el1_abi::THREAD_POOL_ENTRIES + 1,
        )
    };
    let owner = Arc::new(owner);
    let stock_claim =
        owner.admit_thread_stock_claim(NativeLifecycleResources { page, controls })?;
    REGISTRY.register_root(Arc::clone(&owner), source, task, address)?;
    owner.commit_thread_stock(stock_claim)?;
    Ok(())
}

/// The machine effects of exec on this CPU: the three consuming crossings
/// are synchronous stops on [`carrick_el1_abi::NATIVE_EXEC_PORT`], each
/// naming its record on this CPU's supervisor stack.
struct ServiceExecMachine {
    slot: SlotId,
}
impl ServiceExecMachine {
    fn cross(operation: u64, record: u64) {
        // SAFETY: the aligned record stays on this CPU's supervisor stack
        // through the stopped host crossing, which authenticates it against
        // the stopped execution and writes its typed reply into it.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") carrick_el1_abi::NATIVE_EXEC_PORT,
                in("rax") record, in("rdi") operation, options(nostack));
        }
    }
}
impl X86ExecMachine for ServiceExecMachine {
    fn cross_adopt(&self, record: u64) -> Result<(), NativeProcessError> {
        Self::cross(carrick_el1_abi::GRANT_OP_EXEC_ADOPT, record);
        Ok(())
    }
    fn cross_cancel(&self, record: u64) -> Result<(), NativeProcessError> {
        Self::cross(carrick_el1_abi::GRANT_OP_EXEC_CANCEL, record);
        Ok(())
    }
    fn cross_settle(
        &self,
        predecessor: ReservationMm,
        successor: ReservationMm,
        effects: carrick_el1_abi::ExecCommitEffects,
    ) -> Result<(), NativeProcessError> {
        let mut settlement =
            carrick_el1_abi::NativeExecSettlement::new(predecessor, successor, effects);
        Self::cross(
            carrick_el1_abi::GRANT_OP_EXEC_SETTLE,
            &raw mut settlement as u64,
        );
        match settlement.take(predecessor, successor) {
            Some(Ok(())) => Ok(()),
            _ => Err(NativeProcessError::Quarantined),
        }
    }
    fn park_on_maintenance_root(&self) -> bool {
        carrick_x86_carrier::native_execution::park_on_maintenance_root(
            carrick_x86_carrier::native_execution::source(self.slot),
        )
    }
    fn install_context(&self, address: Mm) -> bool {
        use carrick_guest_arch::MmuBackend;
        carrick_el1::isa::x86::X86Backend
            .install_context(address)
            .is_ok()
    }
    fn admit_context(&self, address: Mm) -> bool {
        anonymous::admit_context(address)
    }
    fn retire_context(&self, address: Mm) -> bool {
        anonymous::retire_context(address)
    }
    fn cross_space_retired(&self) {
        SpaceRetiredPort.cross();
    }
}

/// The CPL0 build of a sealed successor, run by the adopter before the
/// consuming crossing over the extent the manifest names.
struct ServiceExecBuild {
    predecessor: ReservationMm,
}
impl crate::exec_successor::X86SuccessorBuild for ServiceExecBuild {
    fn build(
        &mut self,
        successor: &carrick_core_abi::service::ExecSuccessorManifestView,
    ) -> Result<RootGpa, NativeProcessError> {
        use carrick_el1::isa::x86::initial_mm::InitialMmError;
        let source = successor.build.ok_or(NativeProcessError::Stale)?;
        let mm = NonZeroU64::new(successor.successor_mm.raw()).ok_or(NativeProcessError::Stale)?;
        // SAFETY: the adopter owns the closed successor, sealed for this
        // exact service and receipt; the carrier retains its reserved
        // tables, data grants and extent until adoption or cancellation.
        let image = unsafe {
            carrick_x86_carrier::exec_build::build_exec_successor(
                self.predecessor,
                source,
                mm,
                successor.root_generation,
            )
        }
        .map_err(|error| match error {
            InitialMmError::DescriptorIndeterminate => fatal(),
            InitialMmError::FrameUnavailable | InitialMmError::HeapExhausted => {
                NativeProcessError::Exhausted
            }
            _ => NativeProcessError::Stale,
        })?;
        if image.stack_pointer != successor.stack_pointer.raw() {
            return Err(NativeProcessError::Stale);
        }
        Ok(image.address.root)
    }
}

pub(super) struct Venue;
impl OwnerVenue<ParkedContextWords> for Venue {
    fn space_access(
        zone: &ZoneTables<ParkedContextWords>,
        slot: SlotId,
    ) -> carrick_sched_core::spaces::notification::SpaceAccess<'_, ParkedContextWords> {
        carrick_core::wait::space_access(zone, slot, release)
    }
    fn deliver_completion(
        zone: &ZoneTables<ParkedContextWords>,
        slot: SlotId,
        effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, ParkedContextWords>,
    ) {
        carrick_el1::substrate::sched::object_wait::deliver_completion(zone, slot, effects);
    }
    fn encode_error(error: carrick_core::mm::transaction::MmError) -> u32 {
        error.errno()
    }
    fn cancelled_copy_code() -> u32 {
        carrick_personality_linux::mm::cancelled_copy_errno()
    }
}
pub(super) fn release(
    _: &X86Cpl0Zone,
    _: carrick_sched_core::Waker,
    effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, ParkedContextWords>,
) {
    carrick_el1::substrate::sched::object_wait::deliver_host_completion(effects.zone(), effects);
}
pub(super) type Portal = MmPortal<
    'static,
    GuestMetadataPin,
    LinuxReservationPolicy,
    X86Cpl0ReservationGeometry,
    Venue,
    X86Mmu,
    ParkedContextWords,
>;
pub(super) fn portal() -> Result<Portal, NativeFailure> {
    let layout = carrick_el1::isa::x86_kernel_layout();
    // SAFETY: the boot owner retains the one compact native portal region.
    let slots = unsafe { &*(layout.portal.raw() as *const MmPortalSlots) };
    let zone =
        carrick_x86_carrier::native_execution::source(carrick_guest_arch::SlotId::new(0)).zone;
    Ok(Portal {
        backend: PhantomData,
        carrier: slots.carrier().ok_or(NativeFailure::Stale)?,
        roots: shared_x86_cpl0_guest(),
        spaces: &zone.spaces,
        nodes: None,
        zone: Some(zone),
    })
}

/// Resolve the admitted MM handle for a user or staged-syscall fault on `slot`,
/// matching ARM's `admitted_fault_mm_handle` so root and child MM contention
/// records a typed `PortalOwnerWait` rather than falling back to `Unavailable`.
pub(super) fn admitted_fault_mm_handle(
    zone: &X86Cpl0Zone,
    slot: SlotId,
    task: &CurrentTask,
    mm: ReservationMm,
) -> Option<carrick_el1_abi::El1MmHandle> {
    if let Some(record) = zone
        .slot(slot)
        .current()
        .or_else(|| zone.slot(slot).host_record())
        && let Some((_, control)) = task.lifecycle_refs()
        && let Ok(handle) = control.service.bound_mm(
            zone.record_ref(record),
            carrick_el1_abi::EntryThreadGeneration::from_raw(zone.record(record).identity().serial),
        )
        && handle.mm() == mm
    {
        return Some(handle);
    }
    portal()
        .ok()?
        .admitted_handle(mm, u32::from(slot.raw()))
        .ok()
}
// Every fork MM refusal keeps its stage and owner cause as the shared
// `NativeForkRefusal` until errno encoding, as on AArch64: owner contention
// stays "not now" and is never answered as a fault (#2306).
//
// A prepared child holds no descriptor words of the call that prepared it:
// an owed abort may run in a later call on another CPU (#3250), so its abort
// re-authenticates the parent's live words on the CPU that runs it.
pub(super) struct Prepared {
    loan: ForkStockLoan,
    child: UnpublishedEl1Child<X86Mmu>,
    address: Mm,
}
pub(super) struct Born {
    prepared: Box<Prepared>,
    child_task: u64,
    child_execution: u64,
    child_entry_task: carrick_core_abi::EntryTaskKey,
}
pub(super) struct Service {
    task: &'static CurrentTask,
    slot: SlotId,
}
impl Service {
    pub(super) fn new(task: &'static CurrentTask, slot: SlotId) -> Self {
        Self { task, slot }
    }
    fn worker(&self) -> u32 {
        u32::from(self.slot.raw())
    }

    /// The descriptor namespace of the CPU this service runs on, the same
    /// admitted tables fork inherits.
    fn file_tables(&self) -> Option<carrick_el1_abi::FileTables<'static>> {
        Some(crate::linux_personality::file_tables(
            carrick_el1::isa::x86::context::current_cpu_binding()?,
        ))
    }

    /// Exec custody over this CPU's zone and reservations.
    fn exec_successor(
        &self,
    ) -> Result<X86ExecSuccessor<'static, GuestMetadataPin, Venue, ServiceExecMachine>, NativeFailure>
    {
        let owner = portal()?;
        Ok(X86ExecSuccessor {
            zone: owner.zone.ok_or(NativeFailure::Stale)?,
            roots: owner.roots,
            retired: &RETIRED_SPACES,
            carrier: owner.carrier,
            slot: self.slot,
            cpus: carrick_el1::isa::x86::context::native::CPL0_MAX_CPUS,
            machine: ServiceExecMachine { slot: self.slot },
            marker: PhantomData,
        })
    }

    /// A fork refused because its parent has guest COW completions the
    /// carrier has not settled, with its editor, index and loan already
    /// released (`refusal`). Ring the MM's settlement crossing now. The
    /// carrier settles under its own exclusion, so a completion still in
    /// the pool afterwards means it met the MM's editor held on the other
    /// CPU: the fork then waits for that editor's release, observed before
    /// the crossing decided, so a release in between reruns it at once.
    /// A settled parent reruns at once as carrier work (Busy once, then
    /// success, #2947).
    fn settle_parent_cow(
        &self,
        owner: &Portal,
        cow: &carrick_el1_abi::CowGrantPool,
        request: carrick_el1_abi::PortalForkRequest,
        refusal: NativeProcessError,
    ) -> NativeProcessError {
        if refusal != NativeProcessError::Busy {
            return refusal;
        }
        let mm = request.operation.mm;
        #[cfg(feature = "test-support")]
        if let Some(zone) = owner.zone {
            crate::test_support::hold_editor_for_fork_cow_settle(zone, self.worker(), mm.raw());
        }
        let Some((editor, _)) =
            owner.fork_parent_editor(mm, request.operation.incarnation, self.worker())
        else {
            // The parent was retired or replaced: the rerun refuses it.
            return NativeProcessError::Busy;
        };
        carrick_x86_carrier::entry::cross_owner_grant(
            carrick_guest_arch::CpuId::new(self.worker()),
            carrick_guest_arch::UserVa::new(0),
        );
        if cow.has_completions_for(mm.raw()) {
            NativeProcessError::OwnerWait(editor)
        } else {
            #[cfg(feature = "test-support")]
            crate::test_support::record_fork_cow_settled();
            NativeProcessError::Busy
        }
    }

    /// The part of `prepare_mm_start` after the stock crossing granted
    /// `loan`. Every error frees the space index it took and returns the
    /// loan ([`abandon_loan`]), so a failed fork never strands this CPU's
    /// pending loan (each later fork on the CPU would be refused).
    #[allow(clippy::too_many_arguments)]
    fn prepare_loaned(
        &self,
        owner: &Portal,
        loan: ForkStockLoan,
        live: &InitialWords,
        layout: carrick_el1_abi::Layout,
        mapping_count: usize,
        count: ForkCensus,
        child_mm: MmGeneration,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<
        Box<Prepared>,
        carrick_el1_linux::native_process_runtime::PrepareMmError<Box<Prepared>>,
    > {
        use carrick_el1_linux::native_process_runtime::{FallibleBox, PrepareMmError};
        let abandon = |error| PrepareMmError::Refused(abandon_loan(&loan, None, error));
        let parent_page = self
            .task
            .lifecycle_refs()
            .ok_or_else(|| abandon(NativeProcessError::Stale))?
            .0;
        // SAFETY: the physical owner loaned zero exclusive cold metadata.
        // Guest shared records alone initialize census and issue identities.
        unsafe {
            ThreadLifecyclePage::initialize_fork_child_at(
                loan.lifecycle.page.raw() as *mut ThreadLifecyclePage,
                parent_page,
            );
            let controls = loan.lifecycle.controls.raw() as *mut ThreadControlSlot;
            for index in 0..=carrick_el1_abi::THREAD_POOL_ENTRIES {
                controls.add(index).write(ThreadControlSlot::new());
            }
        }
        let root = RootGpa::page_aligned(FrameGpa::new(loan.request.child_tables.base))
            .ok_or_else(|| abandon(NativeProcessError::Stale))?;
        let index = owner
            .spaces
            .publish_closed(child_mm.raw().get(), loan.request.child_tables.base, 0)
            .ok_or_else(|| {
                abandon(refused(
                    NativeForkStage::SpaceIndex,
                    NativeForkCause::SpacesFull,
                ))
            })?;
        let boxed_prepared = match FallibleBox::try_reserve() {
            Ok(slot) => slot,
            Err(_) => {
                owner.spaces.free(index);
                return Err(abandon(NativeProcessError::Exhausted));
            }
        };
        // Every refusal before the child is published releases the root and
        // the index together (#2919 review P0-1).
        let child_space =
            ClosedChildSpace::publish(owner, index, loan.request.child_mm, layout, self.worker())
                .map_err(|e| abandon(refused(NativeForkStage::PublishRoot, e)))?;
        let free = |child_space, error| {
            ClosedChildSpace::release(child_space);
            abandon(error)
        };
        let scratch = match ForkScratch::bounded(
            loan.request,
            mapping_count,
            count.child,
            count.parent,
            count.live,
            count.custody,
        ) {
            Ok(scratch) => scratch,
            Err(e) => return Err(free(child_space, refused(NativeForkStage::Scratch, e))),
        };
        let cow = match carrick_el1_linux::mm_portal::carrier_cow_pool() {
            Ok(cow) => cow,
            Err(e) => return Err(free(child_space, refused(NativeForkStage::Prepare, e))),
        };
        let mut custody = Vec::new();
        // Kernel memory, not an admission limit: ENOMEM (#3085). Reserved
        // before prepare_and_publish_loaned_fork so the parent's editor is
        // never released between prepare and publish (#3079).
        if custody.try_reserve_exact(count.custody).is_err() {
            return Err(free(
                child_space,
                refused(NativeForkStage::Custody, NativeForkCause::KernelMemory),
            ));
        }
        // Sampled before publish locks the roots: a node bank demand names
        // the capacity it found too small (#3085).
        let nodes = owner.roots.node_capacity();
        let child = match owner.prepare_and_publish_loaned_fork_with_intent(
            loan.request,
            scratch,
            live,
            cow,
            self.worker(),
            fork_intent,
        ) {
            Ok(child) => {
                let _ = child_space.keep();
                child
            }
            Err(carrick_el1_linux::mm_portal::LoanedForkError::Prepare(
                carrick_core::mm::transaction::MmError::CowUnsettled,
            )) => {
                ClosedChildSpace::release(child_space);
                let refusal = abandon_loan(&loan, None, NativeProcessError::Busy);
                return Err(PrepareMmError::Refused(self.settle_parent_cow(
                    owner,
                    cow,
                    loan.request,
                    refusal,
                )));
            }
            Err(carrick_el1_linux::mm_portal::LoanedForkError::Prepare(e)) => {
                return Err(free(child_space, refused(NativeForkStage::Prepare, e)));
            }
            Err(carrick_el1_linux::mm_portal::LoanedForkError::Publish(e)) => {
                child_space.release();
                // A refused publish may have stored into the loaned tables;
                // it rolled its parent edits back, so they are unlinked and
                // are scrubbed before the abort. `Core` means that rollback
                // itself failed: the parent may still link a loaned page, so
                // the loan stays pending rather than be scrubbed or reused.
                if matches!(e, carrick_core::mm::transaction::MmError::Core) {
                    return Err(PrepareMmError::Refused(NativeProcessError::Quarantined));
                }
                return Err(PrepareMmError::Refused(match refused_publish(e, nodes) {
                    PublishRefusal::Refused(error) => abandon_loan(&loan, Some(live), error),
                    // The bank is supplied with the loan returned and no
                    // MM guard held; the fork then reruns against it.
                    PublishRefusal::NodeBank(demand) => match return_loan(&loan, Some(live)) {
                        Ok(()) => {
                            // Observed before the supply: the wake for a held
                            // bank window it meets (#3085).
                            let metadata = owner.fork_metadata_wait(
                                loan.request.operation.mm,
                                loan.request.operation.incarnation,
                                self.worker(),
                            );
                            match owner.metadata_waiters(self.worker()) {
                                Ok(waiters) => demand.supply(
                                    owner.roots,
                                    &carrick_el1::alloc::GLOBAL_ALLOCATOR,
                                    metadata,
                                    &waiters,
                                ),
                                Err(_) => NativeProcessError::Stale,
                            }
                        }
                        Err(error) => error,
                    },
                }));
            }
        };
        custody.extend(
            child
                .custody()
                .iter()
                .copied()
                .map(PortalForkCustody::words),
        );
        let address = AddressContext {
            mm: child_mm,
            root,
            generation: ContextGeneration::new(child.completion().child.incarnation()),
        };
        let prepared = boxed_prepared.put(Prepared {
            loan,
            child,
            address,
        });
        let abort_published =
            |mut prepared: Box<Prepared>, err: NativeProcessError| match abort_child(
                owner,
                self.worker(),
                &mut prepared.child,
                live,
                &prepared.loan,
            ) {
                Ok(()) => PrepareMmError::Refused(err),
                Err(abort_err) if abort_err.failure().is_err() => PrepareMmError::OwedAbort {
                    contention: abort_err,
                    prepared,
                },
                Err(_) => PrepareMmError::Refused(NativeProcessError::Quarantined),
            };
        // The parent root is published fork-pending and write-protected
        // from here until the commit; no graph or registry lock is held. The
        // hold is before the carrier revalidates the inherited frames, the
        // interval in which a sibling resolving a copy-on-write it was
        // admitted for before the fork began can repoint a selected leaf
        // (#2923).
        #[cfg(feature = "test-support")]
        crate::test_support::hold_armed_fork_commit();
        let Some(mut reserve) = ForkStockSettlement::reserve(
            prepared.loan,
            prepared.child.completion(),
            KernelVa::new(custody.as_ptr() as u64),
            custody.len() as u64,
        ) else {
            return Err(abort_published(prepared, NativeProcessError::Stale));
        };
        // SAFETY: exact completion and original four-word custody records remain
        // owned across the stopped crossing; graph and MM editors were released.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") FORK_STOCK_PORT, in("rax") &raw mut reserve, options(nostack));
        }
        match reserve.take(prepared.loan) {
            Some(Ok(())) => {}
            Some(Err(carrick_el1_abi::ForkStockRefusal::Residency)) => {
                // The carrier published nothing for this fork. Abort the
                // child first: growth must hold no MM editor or loan.
                match abort_published(prepared, NativeProcessError::Busy) {
                    PrepareMmError::Refused(NativeProcessError::Busy) => {}
                    other => return Err(other),
                }
                // Observed before the growth: the wake for a held segment
                // window it meets (#3085).
                let metadata = owner.fork_metadata_wait(
                    loan.request.operation.mm,
                    loan.request.operation.incarnation,
                    self.worker(),
                );
                return Err(PrepareMmError::Refused(
                    match owner.metadata_waiters(self.worker()) {
                        Ok(waiters) => grow_fork_residency(metadata, &waiters),
                        Err(_) => NativeProcessError::Stale,
                    },
                ));
            }
            // Every other typed reply answers as its stage names it (#3231):
            // a capacity limit EAGAIN, carrier memory ENOMEM, inventory
            // "not now", stale or invalid custody as such.
            Some(Err(reply)) => {
                return Err(abort_published(
                    prepared,
                    refused(
                        NativeForkStage::Reserve,
                        NativeForkCause::StockReservation(reply),
                    ),
                ));
            }
            None => {
                return Err(abort_published(prepared, NativeProcessError::Quarantined));
            }
        }
        Ok(prepared)
    }
}

/// Grow the shared residency table after the carrier refused a fork for
/// residency rows. `Busy` reruns the fork at once against the larger table
/// (this growth or a concurrent grower's). A held segment window, or a
/// metadata grant in flight, parks the fork on `metadata`, the parent's
/// Metadata cause observed before this call, which that window's close or
/// the grant's publication wakes (#3085). Only a full directory or memory
/// no grant can add ends the fork (ENOMEM).
fn grow_fork_residency(
    metadata: Option<carrick_core_abi::PortalOwnerWait>,
    waiters: &impl carrick_core::mm::reservation::MetadataWaiters,
) -> NativeProcessError {
    use carrick_core_abi::mm::residency::ResidencyGrowthRefusal;
    let Some(venues) =
        carrick_el1_abi::KernelFaultVenues::derive(carrick_el1::isa::x86_kernel_layout())
            .and_then(carrick_el1_abi::KernelFaultVenues::require_upper_half)
    else {
        return NativeProcessError::Stale;
    };
    // SAFETY: boot retains the typed shared residency table.
    let residency =
        unsafe { &*(venues.residency.raw() as *const carrick_el1_abi::FrameGrantResidencyTable) };
    match carrick_core::mm::frames::grow_residency_for_fork(
        residency,
        &carrick_el1::alloc::GLOBAL_ALLOCATOR,
        waiters,
    ) {
        Ok(()) => NativeProcessError::Busy,
        Err(
            ResidencyGrowthRefusal::Publishing
            | ResidencyGrowthRefusal::Metadata(
                carrick_core::mm::reservation::MetadataMiss::GrantPending,
            ),
        ) => metadata.map_or(NativeProcessError::Busy, NativeProcessError::OwnerWait),
        // An extent its own allocator returned is valid: a broken table.
        Err(ResidencyGrowthRefusal::InvalidExtent) => NativeProcessError::Invalid,
        Err(
            ResidencyGrowthRefusal::Metadata(
                carrick_core::mm::reservation::MetadataMiss::Exhausted,
            )
            | ResidencyGrowthRefusal::Full,
        ) => refused(
            NativeForkStage::Reserve,
            carrick_el1_linux::native_fork_refusal::NativeForkCause::StockReservation(
                carrick_el1_abi::ForkStockRefusal::Residency,
            ),
        ),
    }
}

/// Abort a never-committed loan over the stock port. The host settlement
/// clears its lifecycle record after validating the exact loan.
fn abort_loan(loan: &ForkStockLoan) -> bool {
    let mut settlement = carrick_el1_abi::ForkStockSettlement::abort(*loan);
    // SAFETY: the aborted loan is still exclusively owned across this
    // stopped crossing; the host authenticates its exact execution key.
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") FORK_STOCK_PORT, in("rax") &raw mut settlement, options(nostack));
    }
    matches!(settlement.take(*loan), Some(Ok(())))
}

/// Return a granted loan after a failed fork; see the AArch64 owner's
/// `abandon_loan` for the shared contract. `scrub` names the words of a
/// refused publish that may have stored into the loaned tables. Returns
/// `error`, or `Quarantined` when the loan stays pending.
fn abandon_loan(
    loan: &ForkStockLoan,
    scrub: Option<&InitialWords>,
    error: NativeProcessError,
) -> NativeProcessError {
    return_loan(loan, scrub).err().unwrap_or(error)
}

fn return_loan(
    loan: &ForkStockLoan,
    scrub: Option<&InitialWords>,
) -> Result<(), NativeProcessError> {
    if let Some(words) = scrub
        && !carrick_el1_linux::fork_loan::scrub_tables(words, loan)
    {
        return Err(NativeProcessError::Quarantined);
    }
    if abort_loan(loan) {
        Ok(())
    } else {
        Err(NativeProcessError::Quarantined)
    }
}

fn abort_child(
    owner: &Portal,
    worker: u32,
    child: &mut UnpublishedEl1Child<X86Mmu>,
    words: &InitialWords,
    loan: &ForkStockLoan,
) -> Result<(), NativeProcessError> {
    child
        .abort(owner, words, worker)
        .map_err(|e| refused(NativeForkStage::Abort, e))?;
    let index = owner
        .spaces
        .find(child.completion().child.mm().raw())
        .ok_or(NativeProcessError::Stale)?;
    owner.spaces.free(index);
    return_loan(loan, Some(words))
}

/// The x86 fork-stock crossing for a vfork lifecycle record (#3799): the
/// one ISA mechanic of the shared lend and return.
fn cross_vfork_lifecycle(
    exchange: &mut carrick_el1_abi::VforkLifecycleExchange,
) -> Result<(), NativeProcessError> {
    // SAFETY: the aligned record stays exclusive on this CPU's supervisor
    // stack through stopped host authentication; DX is the hardware port.
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") FORK_STOCK_PORT, in("rax") core::ptr::from_mut(exchange), options(nostack));
    }
    Ok(())
}

impl NativeProcessService<'static, ParkedContextWords> for Service {
    /// The loaded CPL0 lane has no host thread per guest member: the ring
    /// owns the root leader's retirement too.
    fn entryless_retirement(
        &self,
    ) -> carrick_el1_linux::native_process_runtime::EntrylessRetirement {
        carrick_el1_linux::native_process_runtime::EntrylessRetirement::Ring
    }
    fn root_fork_seed(
        &mut self,
        capability: carrick_core_abi::service::ExecCapabilityId,
    ) -> Result<carrick_el1_linux::native_process_runtime::RootFsSeed, NativeProcessError> {
        use carrick_core_abi::service::{ROOT_FORK_SEED_PORT, RootForkSeed};
        use carrick_el1_linux::native_process_runtime::{FallibleBox, RootFsSeed};
        let mut record = FallibleBox::<RootForkSeed>::try_reserve()?.zeroed();
        record.request(capability);
        // SAFETY: the synchronous crossing retains this supervisor box and
        // the stopped root's exact execution context until the reply returns.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") ROOT_FORK_SEED_PORT,
                in("eax") 0u32, in("rdi") core::ptr::from_mut(&mut *record),
                options(nostack));
        }
        Ok(RootFsSeed::from_record(&record))
    }

    fn exec_ipc_binding(
        &self,
    ) -> Option<(
        carrick_el1_abi::ipc::IpcRegion<'_>,
        &carrick_el1_abi::ipc_tables::IpcTableMap,
    )> {
        let venue = carrick_el1_linux::ipc::guest_venue(self.slot.raw() as u32)?;
        Some((venue.region, carrick_el1_abi::ipc_table_map_guest()))
    }
    type Mm = Mm;
    type PreparedMm = Box<Prepared>;
    type Born = Box<Born>;
    fn prepare_exec_successor_slot(
        &self,
        mm: ReservationMm,
    ) -> Result<Box<dyn ExecSuccessorSlot + 'static>, NativeProcessError> {
        self.exec_successor()?.prepare_slot(mm)
    }
    fn adopt_exec_successor(
        &self,
        identity: carrick_core_abi::service::ServiceIdentity,
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
        manifest: &carrick_core_abi::service::ExecSuccessorManifest,
        predecessor: carrick_el1_abi::ExecPredecessorCustody,
    ) -> Result<NativeExecSuccessor<Mm, ParkedContextWords>, NativeProcessError> {
        let mut build = ServiceExecBuild {
            predecessor: ReservationMm::new(self.task.mm.key.load(Ordering::Acquire))
                .ok_or(NativeProcessError::Stale)?,
        };
        self.exec_successor()?
            .adopt(identity, receipt, manifest, predecessor, Some(&mut build))
    }
    fn cancel_exec_successor(
        &self,
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    ) -> Result<(), NativeFailure> {
        self.exec_successor()?.cancel(receipt)
    }
    fn finish_exec_successor(
        &self,
        predecessor: NativeExecPredecessor,
        successor: Mm,
        effects: carrick_el1_abi::ExecCommitEffects,
    ) -> Result<(), NativeProcessError> {
        self.exec_successor()?
            .finish(predecessor, successor, effects)
    }
    fn exec_fd_map(&self) -> &[carrick_el1_abi::FdMapSlot] {
        self.file_tables().map_or(&[], |files| files.fd_map())
    }
    fn exec_open_table(&self) -> &[carrick_el1_abi::DelegatedOpenFile] {
        self.file_tables().map_or(&[], |files| files.opens())
    }
    fn native_service_doorbell(&mut self) -> bool {
        // SAFETY: shared owner published the exact retained notice and released
        // its graph/MM guards. The stopped host consumes that notice, not RAX.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") carrick_x86_carrier::entry::NATIVE_SERVICE_PORT,
                in("eax") 0u32, options(nostack));
        }
        // Serve any shootdown debt owed by this CPU before the caller parks on
        // a returned `PortalOwnerWait(ReservationPool)`, preventing self- or
        // mutual-debt deadlock on vacated-slot reuse.
        let _ = carrick_el1::isa::x86::interrupt::service_shootdowns();
        notify_drained_shootdowns(self.slot);
        true
    }
    fn copyout_fault(
        &self,
        address: UserVa,
    ) -> Option<(carrick_guest_arch::FaultInfo, NonZeroU64)> {
        let layout = carrick_el1::isa::x86_kernel_layout();
        // SAFETY: boot retains the initialized per-CPU selection portal.
        let slots = unsafe { &*(layout.portal.raw() as *const MmPortalSlots) };
        let mm = self.task.mm.key.load(Ordering::Acquire);
        let (sequence, _) = slots
            .grant(usize::from(self.slot.raw()))?
            .pending_fault_selection(mm, address.raw())?;
        Some((
            carrick_guest_arch::FaultInfo {
                address,
                access: carrick_guest_arch::Access::Write,
                cause: carrick_guest_arch::FaultCause::Translation,
            },
            NonZeroU64::new(sequence)?,
        ))
    }
    fn fault_lane(&self) -> Option<&carrick_el1_abi::PortalGrantSlot> {
        let layout = carrick_el1::isa::x86_kernel_layout();
        // SAFETY: boot retains the initialized per-CPU selection portal.
        let slots = unsafe { &*(layout.portal.raw() as *const MmPortalSlots) };
        slots.grant(usize::from(self.slot.raw()))
    }

    #[inline(never)]
    fn apply_fault_reply(
        &mut self,
        reply: &carrick_el1_abi::PortalGrantSlot,
        disposition: carrick_el1_linux::native_process_runtime::FaultReplyDisposition,
    ) -> Result<(), carrick_core::mm::transaction::MmError> {
        use carrick_core::mm::transaction::MmError;
        use carrick_el1_linux::native_process_runtime::FaultReplyDisposition;
        let Some(window) = reply.window() else {
            return Ok(());
        };
        let owner = portal().map_err(|_| MmError::Stale)?;
        // Observe the editor's release source before attempting admission.
        // The production portal also translates reservation/gate refusal to
        // their own typed waits; no owner Busy becomes an output errno.
        let handle = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                window.operation.carrier,
                window.operation.mm,
                window.operation.incarnation,
            )
        };
        let editor_wait = owner
            .observe_wait(handle, carrick_el1_abi::PortalWaitCause::Editor)?
            .ok_or(MmError::Stale)?;
        // Hand the receipt (or the withdrawal of an unapplied reply) to host
        // custody. Host settlement authenticates the exact task, MM,
        // generation and reply allocation.
        let settle = || -> Option<Result<(), ()>> {
            let owner = unsafe {
                // SAFETY: a candidate copied from the retained reply.
                carrick_el1_abi::El1MmHandle::from_admitted_owner(
                    window.operation.carrier,
                    window.operation.mm,
                    window.operation.incarnation,
                )
            };
            let address = KernelVa::new(core::ptr::from_ref(reply).addr() as u64);
            let mut settlement = carrick_el1_abi::NativeDescriptorSettlement::EMPTY;
            settlement.initialize(owner, window.operation.sequence, address)?;
            unsafe {
                core::arch::asm!("out dx, eax", in("dx") FORK_STOCK_PORT,
                    in("rax") &raw mut settlement, options(nostack));
            }
            settlement.take(owner, window.operation.sequence, address)
        };
        let mut settled_held = None;
        let applied = if disposition == FaultReplyDisposition::Cancel {
            None
        } else {
            let words = anonymous::live_words(window.operation.mm).ok_or(MmError::Stale)?;
            let venues =
                carrick_el1_abi::KernelFaultVenues::derive(carrick_el1::isa::x86_kernel_layout())
                    .and_then(carrick_el1_abi::KernelFaultVenues::require_upper_half)
                    .ok_or(MmError::Stale)?;
            // SAFETY: boot retains the typed shared residency table.
            let residency = unsafe {
                &*(venues.residency.raw() as *const carrick_el1_abi::FrameGrantResidencyTable)
            };
            let retained = reply.descriptor().inspect_receipt(
                carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxnId {
                    mm_key: NonZeroU64::new(window.operation.mm.raw()).ok_or(MmError::Stale)?,
                    generation: window.operation.sequence,
                },
            );
            let result = if let Some(receipt) = retained {
                Ok(carrick_core::mm::frames::GrantServeOutcome::Completed(
                    receipt,
                ))
            } else {
                // SAFETY: `residency` and `GLOBAL_ALLOCATOR` share CPL0's guest venue.
                unsafe {
                    carrick_core::mm::frames::serve_grant_with_venue(
                        &owner,
                        reply,
                        residency,
                        &carrick_el1::alloc::GLOBAL_ALLOCATOR,
                        self.worker(),
                        |target, view| {
                            Ok(carrick_core::mm::frames::try_apply_grant::<
                                carrick_mmu_core::x86::owner_mmu::X86Mmu,
                                _,
                            >(
                                reply,
                                &words,
                                view,
                                target,
                                || {},
                                // The host publishes an applied grant while
                                // this CPU still holds the MM's editor (#3153).
                                |_| settled_held = Some(settle()),
                            ))
                        },
                    )
                }
            };
            match result {
                Ok(carrick_core::mm::frames::GrantServeOutcome::Completed(receipt)) => {
                    Some(match receipt.outcome {
                        carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome::Applied(
                            _,
                        ) => true,
                        carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome::Refused(
                            reason,
                        ) => carrick_core::mm::frames::refusal_is_stale_selection(reason),
                        _ => false,
                    })
                }
                Ok(carrick_core::mm::frames::GrantServeOutcome::Empty) => Some(false),
                Ok(carrick_core::mm::frames::GrantServeOutcome::NotNow(continuation)) => {
                    return Err(MmError::Wait(
                        continuation.owner_wait.unwrap_or(editor_wait),
                    ));
                }
                // The shared pending owner retains this reply while it parks on
                // the exact producer, including resumption on another CPU.
                Err(MmError::Wait(wait)) => return Err(MmError::Wait(wait)),
                Err(MmError::Busy) => return Err(MmError::Wait(editor_wait)),
                Err(MmError::Stale) => None,
                Err(_) => Some(false),
            }
        };
        // An applied receipt settled under the editor above; anything else
        // crosses now, with every MM guard and descriptor traversal frame
        // unwound.
        let settled = match settled_held {
            Some(settled) => settled,
            None => settle(),
        };
        match settled {
            Some(Ok(())) => {}
            Some(Err(())) => return Err(MmError::Wait(editor_wait)),
            None => return Err(MmError::Stale),
        }
        if applied == Some(false) {
            Err(MmError::Stale)
        } else {
            Ok(())
        }
    }

    fn prepare_owned_write(
        &mut self,
        mm: &Mm,
        request: carrick_core::mm::transaction::CopyoutRequest,
    ) -> Result<(), NativeProcessError> {
        self.access_user_target(
            mm,
            request.address,
            request.len,
            None,
            carrick_guest_arch::Access::Write,
        )
    }
    fn prepare_owned_read(
        &mut self,
        mm: &Mm,
        request: carrick_core::user_copy::GuestCopyRequest,
    ) -> Result<(), NativeProcessError> {
        self.access_user_target(
            mm,
            request.address,
            request.len,
            None,
            carrick_guest_arch::Access::Read,
        )
    }
    fn service_mm_handle(&self, mm: &Mm) -> Result<carrick_core_abi::El1MmHandle, NativeFailure> {
        portal()?
            .admitted_handle(
                ReservationMm::new(mm.mm.raw().get()).ok_or(NativeFailure::Stale)?,
                self.worker(),
            )
            .map_err(|_| NativeFailure::Fault)
    }
    fn prepare_mm(
        &mut self,
        parent: &Mm,
        words: &ParkedContextWords,
        child_mm: MmGeneration,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<
        Box<Prepared>,
        carrick_el1_linux::native_process_runtime::PrepareMmError<Box<Prepared>>,
    > {
        use carrick_el1_linux::native_process_runtime::PrepareMmError;
        if !words.authenticates(*parent) {
            return Err(PrepareMmError::Refused(NativeProcessError::Stale));
        }
        // The caller's birth reservation is held from here until publication.
        #[cfg(feature = "test-support")]
        crate::test_support::hold_armed_birth();
        let owner = portal()?;
        let _ = drain_retired_spaces(&owner, self.worker());
        let mm = ReservationMm::new(parent.mm.raw().get()).ok_or(NativeProcessError::Stale)?;
        let live = anonymous::live_words(mm).ok_or(NativeProcessError::Stale)?;
        #[cfg(feature = "test-support")]
        let held = owner.spaces.find(mm.raw()).map(|index| {
            let index = index.index();
            let site = crate::test_support::ForkRootSite::Census;
            (
                index,
                crate::test_support::hold_fork_root(site, owner.roots, index, mm),
            )
        });
        let capacity = owner.fork_mapping_count(mm, self.worker());
        #[cfg(feature = "test-support")]
        if let Some((index, held)) = held {
            crate::test_support::release_fork_root(
                held,
                owner.roots,
                index,
                matches!(capacity, Err(carrick_core::mm::transaction::MmError::Busy)),
            );
        }
        let capacity = capacity.map_err(|e| refused(NativeForkStage::MappingCount, e))?;
        let mut mappings = Vec::new();
        mappings
            .try_reserve_exact(capacity)
            .map_err(|_| NativeProcessError::Exhausted)?;
        let (operation, generation, count, layout) = {
            let handle = owner
                .admitted_handle(mm, self.worker())
                .map_err(|e| refused(NativeForkStage::SpaceAccess, e))?;
            // A held editor or root is the holder's release to enrol on
            // (`MmError::Wait`), never a bare retry (#2306). Intending class
            // marks the fork's intent when refused by a held editor (#3633).
            let _editor = owner
                .editor_for_fork(handle, self.worker(), fork_intent)
                .map_err(|refusal| {
                    carrick_el1_linux::native_fork_refusal::record_fork_editor_refusal(refusal);
                    refused(NativeForkStage::ParentSpaceEdit, refusal.error)
                })?;
            let mut root = owner
                .root_for(handle, self.worker())
                .map_err(|e| refused(NativeForkStage::ParentRoot, e))?;
            if !root.fork_ready() {
                return Err(PrepareMmError::Refused(busy(
                    NativeForkStage::ParentForkReady,
                )));
            }
            let mut full = false;
            root.observe_mappings(&mut |mapping| {
                if mappings.len() == mappings.capacity() {
                    full = true;
                } else {
                    mappings.push(mapping);
                }
            })
            .map_err(|e| refused(NativeForkStage::ObserveMappings, e))?;
            if full {
                return Err(PrepareMmError::Refused(NativeProcessError::Exhausted));
            }
            let operation = PortalOperation {
                carrier: owner.carrier,
                mm,
                incarnation: NonZeroU64::new(root.incarnation().raw())
                    .ok_or(NativeProcessError::Stale)?,
                sequence: root
                    .next_transfer_sequence()
                    .map_err(|e| refused(NativeForkStage::TransferSequence, e))?,
            };
            let mut count = ForkCensus {
                child: 0,
                parent: 0,
                live: 0,
                custody: mappings
                    .iter()
                    .filter(|m| {
                        m.host_backing.is_some()
                            && !m.flags.intersects(
                                carrick_el1_abi::ReservationNodeFlags::DONTFORK
                                    .union(carrick_el1_abi::ReservationNodeFlags::WIPEONFORK),
                            )
                    })
                    .count(),
            };
            census_table::<X86Mmu, _, _>(
                &LinuxForkPolicy,
                &live,
                &mappings,
                parent.root.address().raw(),
                0,
                0,
                &mut count,
            )
            .map_err(|e| refused(NativeForkStage::Census, e))?;
            (operation, root.generation(), count, root.layout())
        };
        let request = ForkStockRequest {
            binding: carrick_el1_linux::common_entry::execution_binding(self.task),
            context: *parent,
            operation,
            parent_generation: generation,
            child_mm: ReservationMm::new(child_mm.raw().get()).ok_or(NativeProcessError::Stale)?,
            child_bytes: (count.child as u64)
                .checked_mul(8)
                .ok_or(NativeProcessError::Exhausted)?,
            parent_bytes: (count.parent as u64)
                .checked_mul(8)
                .ok_or(NativeProcessError::Exhausted)?
                .max(4096),
        };
        let mut exchange = ForkStockExchange::new(request).ok_or(NativeProcessError::Invalid)?;
        // SAFETY: aligned exclusive supervisor stack record remains live
        // through stopped host authentication; DX is always the hardware port.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") FORK_STOCK_PORT, in("rax") &raw mut exchange, options(nostack));
        }
        // A refused loan answers as its typed reply names it, like the
        // AArch64 owner's stock crossing (#3231): a capacity limit EAGAIN,
        // carrier memory ENOMEM, inventory "not now", stale or invalid
        // custody as such. Each is counted by the census's stage row.
        let loan = exchange
            .take(request)
            .ok_or(NativeProcessError::Stale)?
            .map_err(|reply| {
                refused(
                    NativeForkStage::StockCrossing,
                    NativeForkCause::StockReservation(reply),
                )
            })?;
        // The carrier never loans a record a live MM uses (the parent's is
        // charged to it), so this loan is a carrier custody fault: a broken
        // invariant. It can't be aborted (the carrier would clear this
        // task's live record) and must not be kept: an answered `Stale`
        // left it pending on this execution, so the next fork met its own
        // loan (#3250). Fatal, never an errno.
        if loan.lifecycle.page.raw() == self.task.metadata.lifecycle_page.load(Ordering::Acquire) {
            fatal();
        }
        self.prepare_loaned(
            &owner,
            loan,
            &live,
            layout,
            mappings.len(),
            count,
            child_mm,
            fork_intent,
        )
    }
    fn lend_vfork_lifecycle(
        &mut self,
        lender: &Mm,
        borrower: carrick_el1_abi::VforkBorrower,
    ) -> Result<(LentVforkLifecycle, NativeLifecycleResources<'static>), NativeProcessError> {
        // The carrier lends against the execution it authenticates itself:
        // this CPU, running on the lender's exact context.
        if lender.mm.raw().get() != self.task.mm.key.load(Ordering::Acquire) {
            return Err(NativeProcessError::Stale);
        }
        let parent_page = self
            .task
            .lifecycle_refs()
            .ok_or(NativeProcessError::Stale)?
            .0;
        // SAFETY: the crossing is the fork-stock port, whose metadata
        // aperture every root maps, the lender's included.
        unsafe {
            fork_loan::lend_vfork_lifecycle(
                borrower,
                self.task.metadata.lifecycle_page.load(Ordering::Acquire),
                parent_page,
                fork_loan::LentControls::Fresh,
                cross_vfork_lifecycle,
                |reply| {
                    refused(
                        NativeForkStage::StockCrossing,
                        NativeForkCause::StockReservation(reply),
                    )
                },
            )
        }
    }
    fn return_vfork_lifecycle(
        &mut self,
        loan: LentVforkLifecycle,
    ) -> Result<(), (NativeProcessError, LentVforkLifecycle)> {
        fork_loan::return_vfork_lifecycle(loan, cross_vfork_lifecycle)
    }
    fn prepared_mm(&self, p: &Box<Prepared>) -> Mm {
        p.address
    }
    fn prepared_context(&self, p: &Box<Prepared>) -> Mm {
        p.address
    }
    fn fork_child_context(
        &self,
        parent: ParkedContextWords,
        prepared: &Box<Prepared>,
    ) -> ParkedContextWords {
        parent.fork_child(prepared.address)
    }
    fn child_lifecycle(&self, p: &Box<Prepared>) -> NativeLifecycleResources<'static> {
        // SAFETY: physical loan retains exclusive, fresh supervisor metadata
        // mapped into both roots; runtime alone issues shared birth entries.
        unsafe {
            NativeLifecycleResources {
                page: &*(p.loan.lifecycle.page.raw() as *const ThreadLifecyclePage),
                controls: core::slice::from_raw_parts(
                    p.loan.lifecycle.controls.raw() as *const ThreadControlSlot,
                    carrick_el1_abi::THREAD_POOL_ENTRIES + 1,
                ),
            }
        }
    }
    fn commit_mm(
        &mut self,
        p: Box<Prepared>,
    ) -> Result<Box<Born>, (NativeProcessError, Box<Prepared>)> {
        Err((NativeProcessError::Invalid, p))
    }
    fn commit_child(
        &mut self,
        mut p: Box<Prepared>,
        child_task: core::num::NonZeroU64,
        child_execution: core::num::NonZeroU64,
        child_entry_task: carrick_core_abi::EntryTaskKey,
    ) -> Result<Box<Born>, (NativeProcessError, Box<Prepared>)> {
        let result = portal()
            .map_err(NativeProcessError::from)
            .and_then(|owner| {
                #[cfg(feature = "test-support")]
                let held = {
                    let parent = p.child.completion().request.operation.mm;
                    owner.spaces.find(parent.raw()).map(|index| {
                        let index = index.index();
                        let site = crate::test_support::ForkRootSite::Commit;
                        (
                            index,
                            crate::test_support::hold_fork_root(site, owner.roots, index, parent),
                        )
                    })
                };
                let committed = p.child.commit(&owner, self.worker());
                #[cfg(feature = "test-support")]
                if let Some((index, held)) = held {
                    crate::test_support::release_fork_root(
                        held,
                        owner.roots,
                        index,
                        matches!(committed, Err(carrick_core::mm::transaction::MmError::Busy)),
                    );
                }
                committed.map_err(|e| refused(NativeForkStage::Commit, e))
            });
        match result {
            Ok(_) => Ok(Box::new(Born {
                prepared: p,
                child_task: child_task.get(),
                child_execution: child_execution.get(),
                child_entry_task,
            })),
            Err(e) => Err((e, p)),
        }
    }
    fn abort_mm(
        &mut self,
        mut p: Box<Prepared>,
    ) -> Result<(), (NativeProcessError, Box<Prepared>)> {
        let result = portal()
            .map_err(NativeProcessError::from)
            .and_then(|owner| {
                // The parent's live words on this CPU: the abort may run in
                // a later call than the fork that prepared the child.
                let parent = p.child.completion().request.operation.mm;
                let words = anonymous::live_words(parent).ok_or(NativeProcessError::Stale)?;
                #[cfg(feature = "test-support")]
                let held_editor =
                    crate::test_support::hold_fork_abort_editor(&owner, self.worker(), parent);
                let aborted = abort_child(&owner, self.worker(), &mut p.child, &words, &p.loan);
                #[cfg(feature = "test-support")]
                if let Some(editor) = held_editor {
                    drop(editor);
                    if aborted.as_ref().is_err_and(|e| e.failure().is_err()) {
                        crate::test_support::record_fork_root_refusal();
                    }
                }
                aborted
            });
        match result {
            Ok(()) => Ok(()),
            Err(e) => Err((e, p)),
        }
    }
    fn settle_mm(&mut self, born: Box<Born>) -> Result<(), (NativeProcessError, Box<Born>)> {
        settle(born, self.worker())
    }
    fn copy_status(
        &mut self,
        mm: &Mm,
        address: UserVa,
        status: LinuxWaitStatus,
    ) -> Result<(), NativeProcessError> {
        self.copy_signal_bytes(mm, address, &status.raw().to_ne_bytes())
    }
    fn copy_signal_bytes(
        &mut self,
        mm: &Mm,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        #[cfg(feature = "test-support")]
        if crate::test_support::take_owned_copy_busy(false) {
            return Err(NativeProcessError::Busy);
        }
        self.copy_user_bytes(mm, address, bytes)
    }
    fn copy_owned_bytes(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        #[cfg(feature = "test-support")]
        if crate::test_support::take_owned_copy_busy(true) {
            return Err(NativeProcessError::Busy);
        }
        #[cfg(feature = "test-support")]
        let rerun = crate::test_support::begin_owned_copy();
        let copied = self.copy_user_bytes(mm, address, bytes);
        #[cfg(feature = "test-support")]
        if copied.is_ok() {
            crate::test_support::hold_armed_owned_publication(bytes);
        } else {
            crate::test_support::abort_owned_copy(rerun);
        }
        copied
    }
    fn copy_signal_frame_bytes(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        self.copy_owned_bytes(mm, address, bytes)
    }
    #[cfg(feature = "test-support")]
    fn note_owner_wait_parked(&mut self) {
        crate::test_support::publish_edit_park(self.slot);
    }
    /// Test images can lag one read of the production counter.
    #[cfg(feature = "test-support")]
    fn signal_now(&mut self) -> Result<carrick_guest_arch::CounterTick, NativeFailure> {
        use carrick_guest_arch::InterruptBackend;
        if crate::test_support::signal_clock_read_lags() {
            return Ok(carrick_guest_arch::CounterTick::new(0));
        }
        carrick_el1::isa::signal_clock()
            .counter()
            .map_err(|_| NativeFailure::Unsupported)
    }
    fn quarantine_prepared(&mut self, p: Box<Prepared>) {
        core::mem::forget(p);
        fatal();
    }
    fn quarantine_owed_abort(
        &mut self,
        owed: carrick_el1_linux::native_process_runtime::OwedForkAbort,
    ) {
        core::mem::forget(owed);
        fatal();
    }
    fn quarantine_fork(
        &mut self,
        p: NativeForkPreparation<'static, Mm, Box<Prepared>, ParkedContextWords>,
    ) {
        core::mem::forget(p);
        fatal();
    }
    fn quarantine_born(&mut self, p: Box<Born>) {
        core::mem::forget(p);
        fatal();
    }
    fn vacate_terminal_space(
        &mut self,
        source: BornInZoneSource<'static, ParkedContextWords>,
    ) -> Result<(), NativeFailure> {
        if source.slot != self.slot {
            return Err(NativeFailure::Stale);
        }
        if !carrick_x86_carrier::native_execution::park_on_maintenance_root(source) {
            return Err(NativeFailure::Quarantined);
        }
        Ok(())
    }
    fn release_terminal_space(&mut self, source: BornInZoneSource<'static, ParkedContextWords>) {
        // `vacate_terminal_space` already left this CPU on the maintenance
        // root; this publishes the absence and retires a retiring space.
        let _ = leave_space(source);
    }

    fn retire_mm(&mut self, mm: Mm) {
        // The runtime calls this only for a fork-born process's final exit.
        let source = carrick_x86_carrier::native_execution::source(self.slot);
        // Fork stock is only ever loaned by a carrier that also published
        // its maintenance root; a child cannot exist without both.
        if mm.mm.raw().get() != self.task.mm.key.load(Ordering::Acquire)
            || carrick_el1::isa::x86::hardware_live_root().ok() != Some(mm.root)
            || source.zone.spaces.idle_ttbr() == 0
        {
            fatal();
        }
        // Close the child's gate first: nothing installs this MM again.
        let owner = portal().unwrap_or_else(|_| fatal());
        let index = owner
            .spaces
            .find(mm.mm.raw().get())
            .unwrap_or_else(|| fatal());
        owner.spaces.close(index);
        let binding = carrick_el1_linux::common_entry::execution_binding(self.task);
        let Some(mut retire) = NativeChildRetire::new(binding, mm) else {
            fatal();
        };
        // SAFETY: the aligned record stays on this CPU's supervisor stack
        // through the stopped host crossing, which authenticates the live
        // binding and root and writes its typed reply into the record.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") NATIVE_CHILD_RETIRE_PORT, in("rax") &raw mut retire, options(nostack));
        }
        // A refusal fails only this process's stock return: the stock stays
        // charged and is never reissued, and the exit still completes. A
        // missing reply is a crossing integrity fault.
        match retire.take(binding, mm) {
            Some(Ok(())) => {}
            Some(Err(carrick_el1_abi::ChildRetireRefusal::Stale)) => {
                carrick_el1_abi::record_native_fork_failure(
                    carrick_el1_abi::NativeForkFailureStage::ChildRetireRefusedStale,
                );
            }
            Some(Err(carrick_el1_abi::ChildRetireRefusal::Invalid)) => {
                carrick_el1_abi::record_native_fork_failure(
                    carrick_el1_abi::NativeForkFailureStage::ChildRetireRefusedInvalid,
                );
            }
            None => fatal(),
        }
        #[cfg(feature = "test-support")]
        crate::test_support::note_child_retired(mm.mm.raw().get());
        // The MM never runs again (its gate is closed): forget its live
        // context before publishing slot absence, so a concurrent fork that
        // reclaims this root page from quarantine after `leave_space` can
        // admit it for the next child without racing `LIVE_CONTEXTS`.
        if !anonymous::retire_context(mm) {
            fatal();
        }
        // Queue the closed space before leaving it: whichever slot leaves it
        // last (this one, or another still running it) then retires it in
        // `leave_space`, and the carrier reclaims the quarantine at once.
        let roots = core::ptr::from_ref(owner.roots).addr();
        RETIRED_SPACES.push(RetiredSpace {
            carrier: owner.carrier,
            zone: core::ptr::from_ref(source.zone).addr(),
            roots,
            mm: ReservationMm::new(mm.mm.raw().get()).unwrap_or_else(|| fatal()),
        });
        if !leave_space(source) {
            fatal();
        }
    }
    /// A completed service's output (a read's bytes, a stat record) into
    /// the caller's own MM. Staging already proved the whole range
    /// writable, so this is the same validated user copy ARM uses: no page
    /// supply, and a range unmapped since staging is EFAULT, as Linux's
    /// copy-out reports.
    fn copy_syscall_output(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        // The live address context this CPU runs must be the caller's MM.
        let live = ReservationMm::new(mm.mm.raw().get())
            .and_then(anonymous::live_words)
            .and_then(|words| words.context);
        if self.task.mm.key.load(Ordering::Acquire) != mm.mm.raw().get()
            || live.is_none_or(|context| context.root != mm.root)
        {
            return Err(NativeProcessError::Stale);
        }
        let mut copy =
            carrick_el1_linux::lifecycle::LinuxUserCopy(carrick_el1_linux::file::ValidatedCopy {
                task: self.task,
                validator: &carrick_el1_linux::file::HardwareValidator,
            });
        if carrick_personality_linux::lifecycle::UserCopy::copy_out(&mut copy, address, bytes)
            .is_done()
        {
            Ok(())
        } else {
            Err(NativeProcessError::Fault)
        }
    }
    /// A continued socket send's next bytes (#2414) from the caller's own
    /// MM. Staging already proved the whole range readable, so this is the
    /// validated user copy staging uses; a range unmapped since faults.
    fn copy_syscall_input(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        bytes: &mut [u8],
    ) -> Result<(), NativeProcessError> {
        let live = ReservationMm::new(mm.mm.raw().get())
            .and_then(anonymous::live_words)
            .and_then(|words| words.context);
        if self.task.mm.key.load(Ordering::Acquire) != mm.mm.raw().get()
            || live.is_none_or(|context| context.root != mm.root)
        {
            return Err(NativeProcessError::Stale);
        }
        let mut copy = carrick_el1_linux::file::ValidatedCopy {
            task: self.task,
            validator: &carrick_el1_linux::file::HardwareValidator,
        };
        if carrick_el1_linux::file::UserCopy::copy_in(&mut copy, bytes, address.raw()) {
            Ok(())
        } else {
            Err(NativeProcessError::Fault)
        }
    }
    fn copy_siginfo(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        info: &carrick_abi::LinuxSiginfo,
    ) -> Result<(), NativeProcessError> {
        // SAFETY: the canonical ABI record has a fully initialized wire image.
        let bytes = unsafe {
            core::slice::from_raw_parts(info as *const _ as *const u8, core::mem::size_of_val(info))
        };
        self.copy_signal_bytes(mm, address, bytes)
    }
    fn futex_shared_mapping(
        &mut self,
        mm: &Mm,
        address: UserVa,
    ) -> Result<Option<carrick_core_abi::SharedFutexClass>, NativeProcessError> {
        // The neutral MM owner authenticates the mapping; ISA code supplies
        // only its portal, the authenticated MM handle and current worker, as
        // for every other MM service.
        let handle = self.service_mm_handle(mm)?;
        carrick_el1_linux::native_process_runtime::shared_futex_mapping(
            &portal()?,
            handle,
            self.worker(),
            address,
        )
    }
    /// The shared applier with x86's wake mechanics (#1941, #1973): kicks,
    /// the self-kick for a thread queued here, and the host boundary a
    /// misplaced or host-handed waiter owes. The runtime hands over a
    /// finished wake without reading this run queue before the bucket lock,
    /// so a thread queued here restamps the queue's wait.
    fn wake_effects(&mut self, effects: WakeEffects) {
        let zone = carrick_x86_carrier::native_execution::source(self.slot).zone;
        effects.apply(
            zone,
            self.slot,
            WakerQueue::Unobserved,
            &mut WakeCpu {
                task: self.task,
                waker: self.slot,
            },
        );
    }
    fn request_ingress_producer_boundary(&mut self) {
        self.task.linux.mark_pending_host_work();
    }
    fn child_file_table(&self, _parent_table: u64, issued: u64) -> u64 {
        issued
    }
    fn fork_fd_table(
        &mut self,
        parent_table: u64,
        child_table: u64,
    ) -> Result<(), NativeProcessError> {
        let files = crate::linux_personality::file_tables(
            carrick_el1::isa::x86::context::current_cpu_binding()
                .ok_or(NativeProcessError::Stale)?,
        );
        carrick_el1_linux::file_table::fork_native_namespace(
            files.fd_map(),
            files.opens(),
            carrick_el1_linux::ipc::guest_venue(self.slot.raw() as u32)
                .map(|venue| (venue.region, files.ipc_table_map())),
            parent_table,
            child_table,
        )
    }
    fn retire_fd_table(&mut self, table: u64) {
        let binding =
            carrick_el1::isa::x86::context::current_cpu_binding().unwrap_or_else(|| fatal());
        let files = crate::linux_personality::file_tables(binding);
        carrick_el1_linux::file_table::retire_native_namespace(
            files.fd_map(),
            files.opens(),
            carrick_el1_linux::ipc::guest_venue(self.slot.raw() as u32)
                .map(|venue| (venue.region, files.ipc_table_map())),
            table,
            self.task,
        )
        .unwrap_or_else(|_| fatal());
    }
}

fn settle(born: Box<Born>, worker: u32) -> Result<(), (NativeProcessError, Box<Born>)> {
    let p = &born.prepared;
    let Some(mut exchange) = ForkStockSettlement::commit_reserved_with_child_identity(
        p.loan,
        p.child.completion(),
        born.child_task,
        born.child_execution,
    )
    .and_then(|settlement| settlement.with_child_entry_task(born.child_entry_task)) else {
        return Err((NativeProcessError::Stale, born));
    };
    // SAFETY: exact completion record remains owned across the stopped crossing;
    // graph and MM editors were released.
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") FORK_STOCK_PORT, in("rax") &raw mut exchange, options(nostack));
    }
    if !matches!(exchange.take(p.loan), Some(Ok(()))) {
        return Err((NativeProcessError::Quarantined, born));
    }
    // The child's first syscall capture authenticates this context. A root
    // reissued from fork stock is free here because the retired child that
    // held it left `LIVE_CONTEXTS` in `retire_mm`; a refusal is an owner
    // custody fault, reported rather than discovered at that capture.
    if !anonymous::admit_context(p.address) {
        return Err((NativeProcessError::Stale, born));
    }
    let owner = match portal() {
        Ok(owner) => owner,
        Err(error) => return Err((error.into(), born)),
    };
    let Some(index) = owner.spaces.find(p.address.mm.raw().get()) else {
        return Err((NativeProcessError::Stale, born));
    };
    let access = match owner.space_access(worker) {
        Ok(access) => access,
        Err(e) => return Err((refused(NativeForkStage::OpenChildSpace, e), born)),
    };
    access.open(index);
    Ok(())
}
fn fatal() -> ! {
    carrick_x86_carrier::entry::fatal_boot!()
}
