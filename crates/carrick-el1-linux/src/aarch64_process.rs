//! Machine custody for the shared AArch64 native process owner.
//!
//! Implements [`NativeProcessService`] for [`Aarch64ParkedContext`] over [`carrick_mmu_core::owner_mmu::Aarch64Mmu`].
extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use carrick_core::mm::fork::{ForkCensus, ForkScratch, census_table};
use carrick_core::mm::transaction::{ClosedChildSpace, HeldWrite, OwnerVenue, Supply, UserAccess};
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use carrick_core::mm::transaction::{SelectionVenues, UserWriteVenue};
use carrick_el1_abi::{
    BornInZoneSource, CurrentTask, ForkStockExchange, ForkStockLoan, ForkStockRequest,
    ForkStockSettlement, PortalForkCustody, PortalOperation, ReservationMm, ThreadControlSlot,
    ThreadLifecyclePage,
};
use carrick_guest_arch::{
    AddressContext, ContextGeneration, FrameGpa, KernelVa, MmGeneration, RootGpa, SlotId, UserVa,
};
use carrick_mmu_core::live_descriptor_words::LiveDescriptorWords;
use carrick_mmu_core::owner_mmu::Aarch64Mmu;
use carrick_personality_linux::lifecycle::LinuxWaitStatus;
use carrick_personality_linux::mm::{LinuxReservationPolicy, MmErrorLinux};
use carrick_sched_core::{
    AARCH64_ROOT_ADDRESS_MASK, Aarch64ParkedContext, RecordId, WakeEffects, ZoneTables,
};
use core::num::NonZeroU64;
use core::sync::atomic::Ordering;

use super::common_entry;
use super::mm_portal::{LinuxForkPolicy, NativeForkPortal, UnpublishedEl1Child};
use super::native_fork_refusal::{NativeForkStage, PublishRefusal, refused, refused_publish};
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
use super::native_process_runtime::NativeResume;
use super::native_process_runtime::{
    ExecSuccessorSlot, FallibleBox, NativeExecSuccessor, NativeFailure, NativeForkPreparation,
    NativeLifecycleResources, NativeProcessError, NativeProcessRegistry, NativeProcessRuntime,
    NativeProcessService, NativeServiceQuarantine,
};
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use carrick_el1::memory::reservations;
use carrick_el1::memory::reservations::{NativeReservationGeometry, SharedReservations};

pub type Mm = AddressContext<RootGpa>;

#[cfg(test)]
#[test]
fn native_user_write_preserves_nonfault_refusals() {
    use carrick_core::mm::transaction::{MmError, UserWriteError};
    for (error, expected) in [
        (MmError::Busy, NativeProcessError::Busy),
        (MmError::Stale, NativeProcessError::Stale),
        (MmError::Invalid, NativeProcessError::Invalid),
        (
            MmError::Core,
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::UserWriteMmCore),
        ),
        (
            MmError::UnsupportedExecutableCow,
            NativeProcessError::Unsupported,
        ),
        (MmError::Fault, NativeProcessError::Fault),
    ] {
        assert_eq!(
            NativeProcessError::from_user_write(UserWriteError::Owner(error)),
            expected
        );
    }
}

/// #3040: both ISAs' `supply_cow` read a supply the same way, and the lane's
/// slot is empty after each refusal, ready for the next lane's selection.
/// Contention is "not now": Busy once, then the rerun is supplied.
#[cfg(test)]
#[test]
fn refused_cow_supply_keeps_the_crossing_refusal_and_frees_the_slot() {
    let window = carrick_core_abi::PortalGrantWindow::decode([
        1, 77, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0,
    ])
    .unwrap();
    let slot = carrick_el1_abi::PortalGrantSlot::new();
    let supply = |cross: &dyn Fn() -> Result<(), NativeProcessError>| {
        slot.supply_cow_selection(window, cross)
            .map_err(NativeProcessError::from_cow_supply)
    };
    let carrier_takes = || {
        assert!(slot.take_cow_fault_selection(window));
        Ok(())
    };
    // ARM: HVF refused the crossing (no guest COW state). The refusal is
    // kept, and the selection is withdrawn.
    assert_eq!(
        supply(&|| Err(NativeProcessError::Fault)),
        Err(NativeProcessError::Fault)
    );
    assert_eq!(slot.selection_snapshot().0, 0);
    // x86: the carrier met the MM's editor held and supplied nothing.
    assert_eq!(supply(&|| Ok(())), Err(NativeProcessError::Busy));
    assert_eq!(slot.selection_snapshot().0, 0);
    // The carrier took it: supplied.
    assert_eq!(supply(&carrier_takes), Ok(()));
    assert_eq!(slot.selection_snapshot().0, 0);
    // Another lane's selection occupies the slot: Busy, nothing crossed, and
    // the occupant is left alone. Once it is gone, the rerun is supplied.
    assert!(slot.publish_fault_selection(9, window));
    assert_eq!(
        supply(&|| panic!("an occupied slot must not cross")),
        Err(NativeProcessError::Busy)
    );
    assert_eq!(slot.pending_fault_selection(77, 0x4000), Some((9, window)));
    assert!(slot.cancel_fault_selection(window, 9));
    assert_eq!(supply(&carrier_takes), Ok(()));
    assert_eq!(slot.selection_snapshot().0, 0);
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
struct CurrentMmMaintenance;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl carrick_mmu_core::aarch64::descriptor_txn::TableMaintenance for CurrentMmMaintenance {
    fn publish_barrier(&self) {
        let ttbr0 = carrick_el1::isa::aarch64::hardware_live_ttbr();
        crate::sched::ThreadCpu::invalidate_asid(&mut crate::sched::HardwareCpu, ttbr0);
    }
    fn invalidate_range(&self, _va: u64, _len: u64) {
        self.publish_barrier();
    }
}
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
static CURRENT_MM_MAINTENANCE: CurrentMmMaintenance = CurrentMmMaintenance;

/// The wire buffer exists only after descriptor application has unwound. Do
/// not retain its aligned storage beneath the descriptor traversal frames.
#[inline(never)]
fn settle_native_descriptor_reply<X: ForkStockCrossing>(
    crossing: &X,
    slot: SlotId,
    owner_handle: carrick_el1_abi::El1MmHandle,
    generation: NonZeroU64,
    reply: &carrick_el1_abi::PortalGrantSlot,
) -> Result<(), carrick_core::mm::transaction::MmError> {
    use carrick_core::mm::transaction::MmError;
    let reply_address = carrick_guest_arch::KernelVa::new(core::ptr::from_ref(reply).addr() as u64);
    // Keep one aligned wire record in this settlement phase, without
    // aggregate returns or moves through error adapters.
    let mut settlement = carrick_el1_abi::NativeDescriptorSettlement::EMPTY;
    settlement
        .initialize(owner_handle, generation, reply_address)
        .ok_or(MmError::Stale)?;
    let crossed =
        crossing.cross_fork_stock(&raw mut settlement as *mut _ as u64, u64::from(slot.raw()));
    match settlement.take(owner_handle, generation, reply_address) {
        Some(Ok(())) => crossed.map_err(|_| MmError::Stale)?,
        Some(Err(())) => return Err(MmError::Stale),
        None => {
            crossed.map_err(|_| MmError::Stale)?;
            return Err(MmError::Stale);
        }
    }
    Ok(())
}

pub enum PreparedWords<'a> {
    Borrowed(&'a dyn LiveDescriptorWords),
    Owned(Box<dyn LiveDescriptorWords + 'a>),
}
impl<'a> core::ops::Deref for PreparedWords<'a> {
    type Target = dyn LiveDescriptorWords + 'a;
    fn deref(&self) -> &(dyn LiveDescriptorWords + 'a) {
        match self {
            Self::Borrowed(words) => *words,
            Self::Owned(words) => &**words,
        }
    }
}

type Runtime = NativeProcessRuntime<'static, Mm, Aarch64ParkedContext>;
static REGISTRY: NativeProcessRegistry<'static, Mm, Aarch64ParkedContext> =
    NativeProcessRegistry::new();

pub fn registry() -> &'static NativeProcessRegistry<'static, Mm, Aarch64ParkedContext> {
    &REGISTRY
}

/// Drain host-published external signals while a vCPU is in the EL1 idle entry.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline(never)]
pub(super) fn drain_idle_signal_ingress(
    zone: &'static carrick_sched_core::ZoneTables<Aarch64ParkedContext>,
    slot: carrick_sched_core::SlotId,
    task: &'static carrick_el1_abi::CurrentTask,
) {
    let Ok(mut service) = Aarch64NativeProcessService::new(task, slot) else {
        return;
    };
    drain_native_signal_ingress(registry(), BornInZoneSource { zone, slot }, &mut service);
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline(never)]
fn drain_native_signal_ingress<'a, X: ForkStockCrossing>(
    owner_registry: &NativeProcessRegistry<'a, Mm, Aarch64ParkedContext>,
    source: BornInZoneSource<'a, Aarch64ParkedContext>,
    service: &mut Aarch64NativeProcessService<'a, X>,
) {
    owner_registry
        .drain_external_ingress(
            source.zone,
            carrick_el1::isa::signal_ingress_guest(),
            source.slot,
            service,
        )
        .unwrap_or_else(|_| fatal());
}

/// Re-enter the already admitted owner for a scheduler-selected record.
/// The source and task outlive this call; the record has exclusive OnCpu
/// custody until this checkpoint completes or parks again.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(never)]
pub(super) fn resume_selected<'a, X: ForkStockCrossing>(
    runtime: &NativeProcessRuntime<'a, Mm, Aarch64ParkedContext>,
    owner_registry: &NativeProcessRegistry<'a, Mm, Aarch64ParkedContext>,
    source: BornInZoneSource<'a, Aarch64ParkedContext>,
    task: &'a CurrentTask,
    record: RecordId,
    service: &mut Aarch64NativeProcessService<'a, X>,
) -> NativeResume {
    if owner_registry
        .for_record(source.zone, source.zone.record_ref(record))
        .is_none()
        && matches!(
            source.zone.record(record).resume_disposition(),
            carrick_sched_core::object_wait::ResumeDisposition::OwnerContinuation(_)
        )
    {
        // SAFETY: switch_in_full gave this slot exclusive record custody.
        unsafe {
            source.zone.record(record).consume_owner_continuation();
        }
        let _ = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = source.zone.release_current(
                source.slot,
                record,
                &carrick_sched_core::ShortLockSpin,
                &passes,
            );
            crate::sched::object_wait::deliver_owed_passes(source.zone, source.slot, passes);
            owed
        };
        return NativeResume::Left(None);
    }
    // The scheduler publishes the execution identity; the native owner also
    // owns the namespace PID and MM incarnation for this selected record.
    // SAFETY: switch_in_full gave this slot exclusive record custody.
    let visible_pid = unsafe { runtime.resume_visible_pid(source.zone.record_ref(record)) }
        .unwrap_or_else(|| fatal());
    // SAFETY: the scheduler selected this exact record and holds its context
    // exclusively until it returns or publishes a new wait handoff.
    let context = unsafe { source.zone.record(record).ctx_mut() };
    let address = context.address_context().unwrap_or_else(|| fatal());
    task.publish_visible_pid(visible_pid);
    task.publish_root_generation(address.generation);
    let mut entry = {
        // Copy directly into heap storage: materializing the full parked
        // context here retains another context-sized frame across wait copy.
        let mut words = Box::<Aarch64ParkedContext>::new_uninit();
        // SAFETY: the selected record is exclusively held, its context is
        // initialized and Copy, and this allocation is distinct from it.
        let words = unsafe {
            core::ptr::copy_nonoverlapping(context, words.as_mut_ptr(), 1);
            words.assume_init()
        };
        #[cfg(target_os = "none")]
        drain_native_signal_ingress(owner_registry, source, service);
        runtime
            .enter_registered(owner_registry, source, task, address, &words, service)
            .unwrap_or_else(|_| fatal())
    };
    let outcome = entry
        .resume_checkpoint(|entry| super::arm_signal::checkpoint_saved_user_return(task, entry))
        .unwrap_or_else(|reason| {
            super::native_run_failure::complete_native_run_failure(
                common_entry::execution_binding(task),
                reason,
            )
        });
    if matches!(outcome, NativeResume::NoPending) {
        // SAFETY: this exact record is selected by the execution owner.
        unsafe {
            source.zone.record(record).consume_metadata_operation();
        }
    }
    outcome
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline(never)]
pub fn resume_production(
    zone: &'static ZoneTables<Aarch64ParkedContext>,
    task: &'static CurrentTask,
    slot: SlotId,
    record: RecordId,
) -> crate::sched::ResumeAction {
    resume_production_with(zone, task, slot, record, |runtime, source| {
        let mut service = Aarch64NativeProcessService::new(task, slot).unwrap_or_else(|_| fatal());
        map_resume(
            resume_selected(runtime, registry(), source, task, record, &mut service),
            &mut service,
            task,
            slot,
        )
    })
}

#[cfg(test)]
pub(super) fn resume_production_with_service<X: ForkStockCrossing>(
    zone: &'static ZoneTables<Aarch64ParkedContext>,
    task: &'static CurrentTask,
    slot: SlotId,
    record: RecordId,
    service: &mut Aarch64NativeProcessService<'static, X>,
) -> crate::sched::ResumeAction {
    resume_production_with(zone, task, slot, record, |runtime, source| {
        map_resume(
            resume_selected(runtime, registry(), source, task, record, service),
            service,
            task,
            slot,
        )
    })
}

/// Drive the production checkpoint without admitting a native process owner.
/// The host fixture retains the exact record, task and lifecycle backing.
#[cfg(feature = "host-test")]
#[allow(clippy::panic)]
pub fn resume_unregistered_for_host_test(
    zone: &'static ZoneTables<Aarch64ParkedContext>,
    task: &'static CurrentTask,
    slot: SlotId,
    record: RecordId,
) -> crate::sched::ResumeAction {
    resume_production_with(zone, task, slot, record, |_, _| {
        panic!("unregistered host fixture reached a registered native owner")
    })
}

#[cfg(any(
    test,
    feature = "host-test",
    all(target_os = "none", target_arch = "aarch64")
))]
fn resume_production_with(
    zone: &'static ZoneTables<Aarch64ParkedContext>,
    task: &'static CurrentTask,
    slot: SlotId,
    record: RecordId,
    run_registered: impl FnOnce(
        &NativeProcessRuntime<'static, Mm, Aarch64ParkedContext>,
        BornInZoneSource<'static, Aarch64ParkedContext>,
    ) -> crate::sched::ResumeAction,
) -> crate::sched::ResumeAction {
    let Some(runtime) = registry().for_record(zone, zone.record_ref(record)) else {
        return resume_unregistered(zone, task, slot, record);
    };
    let source = BornInZoneSource { zone, slot };
    run_registered(&runtime, source)
}

// A registry miss has terminal membership custody; registered service resume
// must not retain that branch's aggregate locals through physical application.
#[cfg(any(
    test,
    feature = "host-test",
    all(target_os = "none", target_arch = "aarch64")
))]
#[inline(never)]
fn resume_unregistered(
    zone: &'static ZoneTables<Aarch64ParkedContext>,
    task: &'static CurrentTask,
    slot: SlotId,
    record: RecordId,
) -> crate::sched::ResumeAction {
    let rec = zone.record(record);
    if matches!(
        rec.resume_disposition(),
        carrick_sched_core::object_wait::ResumeDisposition::OwnerContinuation(_)
    ) {
        // SAFETY: this exact record is selected by the execution owner.
        unsafe {
            rec.consume_owner_continuation();
        }
        let _ = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed =
                zone.release_current(slot, record, &carrick_sched_core::ShortLockSpin, &passes);
            crate::sched::object_wait::deliver_owed_passes(zone, slot, passes);
            owed
        };
        return crate::sched::ResumeAction::Left;
    }
    // A home record resumes with the host's load publication (`Sched::load`).
    // Any other unregistered record was unhomed into a host zone wait and may
    // run on any vCPU: this slot's binding can be another process's (#1958).
    if rec.home() != Some(slot) {
        let identity = rec.identity();
        if let Some(binding) = registry().group_binding(zone, identity.mm, identity.lifecycle_page)
        {
            task.publish_process_binding(binding);
        }
    }
    let lifecycle = {
        #[cfg(target_os = "none")]
        {
            task.lifecycle_refs()
        }
        #[cfg(not(target_os = "none"))]
        {
            let id = rec.identity();
            (id.lifecycle_page != 0 && id.control_slot != 0).then(|| {
                // SAFETY: a live zone record in host tests retains its
                // published lifecycle page and control slot.
                unsafe {
                    (
                        &*(id.lifecycle_page as *const ThreadLifecyclePage),
                        &*(id.control_slot as *const ThreadControlSlot),
                    )
                }
            })
        }
    };
    let cancelled_on_slot = rec.is_cancelled()
        || (!rec.needs_native_checkpoint()
            && lifecycle.is_some_and(|(page, control)| control.terminal_requested(page)));
    // SAFETY: this exact record is selected by the execution owner.
    unsafe {
        rec.consume_metadata_operation();
    }
    if cancelled_on_slot {
        let binding = common_entry::execution_binding(task);
        let source = BornInZoneSource { zone, slot };
        let hand_back = || {
            if {
                let passes = carrick_sched_core::OwedPasses::new();
                let owed = carrick_core::entry::yield_current_to_host(
                    binding,
                    source,
                    record,
                    &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    },
                    &passes,
                );
                crate::sched::object_wait::deliver_owed_passes(zone, slot, passes);
                owed
            }
            .is_err()
            {
                // An adapter operation cannot be released by the lifecycle
                // owner. Keep its exact token and queue it for host service.
                let _ = {
                    let passes = carrick_sched_core::OwedPasses::new();
                    let owed = zone
                        .running_record(slot, record)
                        .is_some_and(|running| running.unswitch(&passes));
                    crate::sched::object_wait::deliver_owed_passes(zone, slot, passes);
                    owed
                };
            }
        };
        let Some((page, control)) = lifecycle else {
            // An unregistered cancelled record can predate lifecycle
            // publication. Preserve it for its host owner without minting
            // terminal authority from missing lifecycle references.
            hand_back();
            task.linux.mark_pending_host_work();
            return crate::sched::ResumeAction::Left;
        };
        let identity = carrick_core::terminal::ThreadTerminalIdentity::from_exit(
            binding,
            control.entry(),
            // This custody only orders membership and record release; it
            // never publishes a status verdict. The host retains status.
            carrick_sched_core::process::TerminationStatus::SUCCESS,
        )
        .unwrap_or_else(|| fatal());
        let custody = carrick_core::terminal::TerminalCustody::<
            carrick_core::terminal::Thread,
            carrick_core::terminal::Live,
        >::admitted(identity)
        .begin();
        match custody.reserve_member(page, control) {
            Ok((custody, mut membership)) => {
                // The neutral owner commits exact terminal intent at the
                // physical release seam, before a queued DirectLoad can
                // observe the saved record's absence.
                let passes = carrick_sched_core::OwedPasses::new();
                let owed = custody.retire_zone_current(
                    control,
                    &mut membership,
                    binding,
                    source,
                    record,
                    &passes,
                );
                crate::sched::object_wait::deliver_owed_passes(zone, slot, passes);
                match owed {
                    Ok(_) => {
                        if let Some(entry) = control.entry() {
                            carrick_core::lifecycle::retire_cancelled_pool_member(
                                page, entry, control, membership,
                            )
                            .unwrap_or_else(|_| fatal());
                        } else {
                            membership.publish();
                        }
                        task.linux.mark_native_terminal_work(slot);
                    }
                    Err(_) => hand_back(),
                }
                // Refusal includes CurrentRelease::Requeued (#685): no
                // terminal commit ran. Drop restores the reserved unit;
                // the adapter operation and its record stay host-owned.
            }
            Err((_, error)) => {
                use carrick_core::lifecycle::MemberMembershipError;
                use carrick_core::terminal::LosingMemberSettlement;
                match error {
                    MemberMembershipError::AlreadyTerminal => {
                        let passes = carrick_sched_core::OwedPasses::new();
                        let owed = carrick_core::terminal::settle_losing_zone_current(
                            control, binding, source, record, &passes,
                        );
                        crate::sched::object_wait::deliver_owed_passes(zone, slot, passes);
                        match owed {
                            Some(LosingMemberSettlement::Released(_)) => {
                                task.linux.mark_native_terminal_work(slot);
                            }
                            None => {}
                            Some(LosingMemberSettlement::HostCustody) => {
                                // Defensive against terminal evidence
                                // disappearing between admission and
                                // settlement. Production raw exit commits
                                // ZoneRetirement before ABI publication,
                                // so its ABI rollback cannot remove that
                                // evidence. Never free on this fallback.
                                hand_back();
                            }
                        }
                    }
                    // A preparing host owner or final process member owns
                    // the next transition. Preserve its record for host
                    // service rather than releasing without terminal proof.
                    MemberMembershipError::InFlight | MemberMembershipError::Floor => {
                        hand_back();
                    }
                    MemberMembershipError::InvalidMember => fatal(),
                }
            }
        }
        task.linux.mark_pending_host_work();
        return crate::sched::ResumeAction::Left;
    }
    crate::sched::ResumeAction::NoPending
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn map_resume<X: ForkStockCrossing>(
    outcome: NativeResume,
    service: &mut Aarch64NativeProcessService<'_, X>,
    task: &CurrentTask,
    slot: SlotId,
) -> crate::sched::ResumeAction {
    match outcome {
        NativeResume::NoPending => crate::sched::ResumeAction::NoPending,
        NativeResume::RetrySavedSyscall => crate::sched::ResumeAction::RetrySavedSyscall,
        NativeResume::RetrySyscall => crate::sched::ResumeAction::RetrySyscall,
        NativeResume::Returned(result) => crate::sched::ResumeAction::Returned(
            carrick_guest_arch::NativeReturnWord(result.raw() as u64),
        ),
        NativeResume::Left(status) => {
            if let Some(status) = status {
                cross_root_exit(&mut service.crossing, task, status, u32::from(slot.raw()))
                    .unwrap_or_else(|_| fatal());
            }
            crate::sched::ResumeAction::Left
        }
        NativeResume::Invalid => fatal(),
    }
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn process_record_for_call(
    source: BornInZoneSource<'_, Aarch64ParkedContext>,
    task: &CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    page: &ThreadLifecyclePage,
    control: &ThreadControlSlot,
) -> Result<RecordId, NativeProcessError> {
    let lane = source.zone.slot(source.slot);
    let current = lane.current();
    let existing = current.or_else(|| lane.host_record());
    if current.is_none()
        && let carrick_sched_core::RetainedHome::Record(retained) = lane.retained_home()
    {
        // A resting retained home (#4225, #4258 edge 6) renews its execution
        // identity from the loaded task only after validating incarnation,
        // resting state, tid/serial/mm, monotonic generation, and terminal.
        let terminal = carrick_sched_core::RetainedHomeTerminal::from_published(
            carrick_el1_abi::Lifecycle::process_exit_custody(page)
                .cancellation()
                .is_some_and(carrick_core::terminal::ProcessCancellation::is_terminal),
        );
        source
            .zone
            .refresh_retained_home(
                source.slot,
                retained,
                crate::sched::identity_of(task, lane.affinity()),
                terminal,
            )
            .map_err(|_| NativeProcessError::Stale)?;
    }
    if let Some(record) = existing
        && unsafe { source.zone.record(record).ctx_mut() }
            .address_context()
            .is_some()
    {
        return Ok(record);
    }
    init_process_record(source, task, entry, ttbr0, existing, control)
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(never)]
fn init_process_record(
    source: BornInZoneSource<'_, Aarch64ParkedContext>,
    task: &CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    host_record: Option<RecordId>,
    control: &ThreadControlSlot,
) -> Result<RecordId, NativeProcessError> {
    let lane = source.zone.slot(source.slot);
    let address = Mm {
        root: RootGpa::page_aligned(FrameGpa::new(ttbr0 & AARCH64_ROOT_ADDRESS_MASK))
            .ok_or(NativeProcessError::Stale)?,
        mm: MmGeneration::new(
            NonZeroU64::new(task.mm.key.load(Ordering::Acquire))
                .ok_or(NativeProcessError::Stale)?,
        ),
        generation: task.root_generation().ok_or(NativeProcessError::Stale)?,
    };
    let record = match host_record {
        Some(record) => record,
        None => source
            .zone
            .current_or_new(
                source.slot,
                crate::sched::identity_of(task, lane.affinity()),
            )
            .map_err(|_| NativeProcessError::Exhausted)?,
    };
    // SAFETY: the current host lane owns its unpublished home record.
    unsafe {
        *source.zone.record(record).ctx_mut() = Aarch64ParkedContext::admitted_at(entry, address);
    }
    // Only the task's own published control slot names this home record.
    if task.owns_control_slot(control) {
        control.bind_zone_record(source.zone.record_ref(record));
    }
    Ok(record)
}

/// Admit only an exact published leader or thread-group member. The root
/// address is checked by the shared owner against the zone's live MM grant.
#[allow(clippy::too_many_arguments)]
pub fn admit_entry(
    source: BornInZoneSource<'static, Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    record: RecordId,
    page: &'static ThreadLifecyclePage,
    control: &'static ThreadControlSlot,
) -> Result<(Arc<Runtime>, Mm, Aarch64ParkedContext), NativeProcessError> {
    let (runtime, address) =
        admit_entry_runtime(source, task, entry, ttbr0, record, page, control)?;
    let words = Aarch64ParkedContext::admitted(
        entry,
        ttbr0,
        address.mm.raw().get(),
        address.generation.raw().get(),
    );
    Ok((runtime, address, words))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn admit_entry_runtime(
    source: BornInZoneSource<'static, Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    record: RecordId,
    page: &'static ThreadLifecyclePage,
    control: &'static ThreadControlSlot,
) -> Result<(Arc<Runtime>, Mm), NativeProcessError> {
    // SAFETY: the EL1 caller owns the running slot and its record until the
    // process route returns to the vector.
    let observed = unsafe { observed_entry_address(source, task, ttbr0, record)? };
    let address = if control.entry().is_some() {
        REGISTRY
            .group_address(
                source.zone,
                observed,
                page,
                task.visible_pid().ok_or(NativeProcessError::Stale)?,
            )
            .filter(|address| *address == observed)
            .ok_or(NativeProcessError::Stale)?
    } else {
        observed
    };
    if let Ok(runtime) = REGISTRY.for_entry(source, task, address)
        && REGISTRY
            .for_record(source.zone, source.zone.record_ref(record))
            .is_some_and(|retained| Arc::ptr_eq(&retained, &runtime))
    {
        return Ok((runtime, address));
    }
    if control.entry().is_some()
        || REGISTRY
            .group_address(
                source.zone,
                address,
                page,
                task.visible_pid().ok_or(NativeProcessError::Stale)?,
            )
            .is_some()
    {
        let runtime = match REGISTRY.rehome_entry(source, task, address, page, control)? {
            Some(runtime) => runtime,
            None => REGISTRY.register_thread(source, task, address, page, control)?,
        };
        return Ok((runtime, address));
    }
    let words = Aarch64ParkedContext::admitted(
        entry,
        ttbr0,
        address.mm.raw().get(),
        address.generation.raw().get(),
    );
    let runtime = Arc::new(NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
        source, task, page, control, address, address, words,
    )?);
    // The root's own births are the ring's, as on x86 and for every native
    // fork child (#4114): the shared stock owner stocks the page and grows
    // it past its own entries. Every ARM carrier lays the page in a slot.
    // Admission is an atomic owner handoff synchronized against host
    // replenishment: if the host ledger already owns or stocked the page,
    // `admit_root_thread_stock_if_unclaimed` returns `Ok(None)` without
    // mutating the page; otherwise `stock_claim` stays transient until
    // `register_root` succeeds, rolling back on any failure (#2751, #4118).
    let stock_claim = if let Some(controls) = page.slot_controls() {
        runtime.admit_root_thread_stock_if_unclaimed(NativeLifecycleResources { page, controls })?
    } else {
        None
    };
    REGISTRY.register_root(runtime.clone(), source, task, address)?;
    if let Some(claim) = stock_claim {
        runtime.commit_thread_stock(claim)?;
    }
    Ok((runtime, address))
}

/// Unpublished admission custody is scoped to this call: a home left in a
/// host-loaded lane is otherwise interpreted as a zone park at the next HVC.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
struct AdmissionHome {
    source: BornInZoneSource<'static, Aarch64ParkedContext>,
    record: carrick_sched_core::RecordRef,
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
impl Drop for AdmissionHome {
    fn drop(&mut self) {
        let owned = self.source.zone.record(self.record.id);
        // A home the host load retained (#4225, #4258) stays the slot's across
        // entries; only that publication sets the marker, so every other lane
        // discards as before.
        let retained = self
            .source
            .zone
            .keeps_retained_home(self.source.slot, self.record);
        // A genuine park/switch owns its publication; a retired/reused record
        // is somebody else's custody. Neither may be undone by this entry.
        if !retained
            && owned.incarnation() == self.record.incarnation
            && owned.claim() == carrick_sched_core::Claim::Free
            && owned.home() == Some(self.source.slot)
            && !owned.holds_custody()
        {
            self.source
                .zone
                .discard_unpublished(self.source.slot, self.record.id);
        }
    }
}

/// Enter the production ARM process boundary, [`with_process_entry`], and
/// carry `dispatch`'s result back to the call site. Every production caller
/// and the VM-free admission witness come through this shim; `dispatch` runs
/// exactly once when the admission succeeds.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub(super) fn with_admitted_process_at<X: ForkStockCrossing, R>(
    source: BornInZoneSource<'static, Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    page: &'static ThreadLifecyclePage,
    control: &'static ThreadControlSlot,
    service: &mut Aarch64NativeProcessService<'static, X>,
    site: carrick_el1_abi::ProcessEntrySite,
    dispatch: impl FnOnce(&mut AdmittedProcessEntry<'_, X>) -> R,
) -> Result<R, NativeProcessError> {
    // One admission body serves every dispatch: only this shim is generic
    // over the callback, so the EL1 image carries the body once per crossing
    // type, not once per call site (#3232's image budget).
    let mut dispatch = Some(dispatch);
    let mut result = None;
    with_process_entry(
        source,
        task,
        entry,
        ttbr0,
        page,
        control,
        service,
        site,
        &mut |process| {
            if let Some(dispatch) = dispatch.take() {
                result = Some(dispatch(process));
            }
        },
    )?;
    // The body runs the callback exactly once before it returns `Ok`.
    result.ok_or(NativeProcessError::Invalid)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub(super) fn with_admitted_process<X: ForkStockCrossing, R>(
    source: BornInZoneSource<'static, Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    page: &'static ThreadLifecyclePage,
    control: &'static ThreadControlSlot,
    service: &mut Aarch64NativeProcessService<'static, X>,
    dispatch: impl FnOnce(&mut AdmittedProcessEntry<'_, X>) -> R,
) -> Result<R, NativeProcessError> {
    with_admitted_process_at(
        source,
        task,
        entry,
        ttbr0,
        page,
        control,
        service,
        carrick_el1_abi::ProcessEntrySite::Dispatch,
        dispatch,
    )
}

/// The native process entry a [`with_admitted_process`] callback receives.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) type AdmittedProcessEntry<'p, X> = super::native_process_runtime::NativeProcessEntry<
    'p,
    'static,
    Mm,
    Aarch64ParkedContext,
    Aarch64NativeProcessService<'static, X>,
>;

/// The production ARM entry boundary, shared by the VM-free admission witness.
/// The callback receives the exact native venue retained for this SVC. The
/// owner's words are `entry` bound to the admitted address, with the PC's
/// syscall position the trapped frame carried (#2900). It takes the callback
/// as `&mut dyn FnMut`, so the image carries this body once per crossing
/// type rather than once per call site (#3336).
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
// The frame budget charges this boundary, and the adapter closure it calls,
// as their own retained frames.
#[inline(never)]
fn with_process_entry<X: ForkStockCrossing>(
    source: BornInZoneSource<'static, Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    page: &'static ThreadLifecyclePage,
    control: &'static ThreadControlSlot,
    service: &mut Aarch64NativeProcessService<'static, X>,
    site: carrick_el1_abi::ProcessEntrySite,
    dispatch: &mut dyn FnMut(&mut AdmittedProcessEntry<'_, X>),
) -> Result<(), NativeProcessError> {
    let record = process_record_for_call(source, task, entry, ttbr0, page, control)?;
    let _home = AdmissionHome {
        source,
        record: source.zone.record_ref(record),
    };
    let (runtime, address) =
        admit_entry_runtime(source, task, entry, ttbr0, record, page, control)?;
    task.publish_root_generation(address.generation);
    let root_exit = {
        let mut process = {
            let words = Box::new(Aarch64ParkedContext::admitted(
                entry,
                ttbr0,
                address.mm.raw().get(),
                address.generation.raw().get(),
            ));
            #[cfg(target_os = "none")]
            drain_native_signal_ingress(registry(), source, service);
            if let Some(counters) = service.counters {
                counters.record_process_entry(site);
            }
            runtime.enter_registered(registry(), source, task, address, &words, service)?
        };
        dispatch(&mut process);
        process.take_root_exit()
    };
    if let Some(status) = root_exit {
        // A successful terminal crossing never re-enters this guest stack.
        drop(runtime);
        drop(_home);
        // The exit is already published: an Err here would let the caller's
        // unadmitted fallback replay it, so a refused crossing fail-stops.
        if cross_root_exit(
            &mut service.crossing,
            task,
            status,
            u32::from(source.slot.raw()),
        )
        .is_err()
        {
            super::dispatch::invalid_completion(super::dispatch::NativeInvariant::PhysicalCustody(
                super::dispatch::PhysicalCustodyInvariant::RootExitRefused,
            ));
        }
    }
    Ok(())
}

/// Deliver a synchronous fault through the admitted `SignalOwner`: the host
/// may have classified its payload, otherwise the shared policy's cause for
/// declining it decides the `si_code` (MAPERR for a hole, ACCERR for a
/// mapping that refuses the access). A fault with neither is a broken entry.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn deliver_declined_fault_signal_with<X: ForkStockCrossing, F>(
    source: BornInZoneSource<'static, Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    page: &'static ThreadLifecyclePage,
    control: &'static ThreadControlSlot,
    service: &mut Aarch64NativeProcessService<'static, X>,
    far: u64,
    declined: Option<carrick_guest_arch::SegvCause>,
    deliver: F,
) -> Result<carrick_el1_abi::Action, NativeProcessError>
where
    F: FnOnce(
        &mut super::native_process_runtime::NativeProcessEntry<
            '_,
            'static,
            Mm,
            Aarch64ParkedContext,
            Aarch64NativeProcessService<'static, X>,
        >,
    ) -> Option<carrick_personality_linux::dispatch::CompletionRoute>,
{
    let delivered = with_admitted_process_at(
        source,
        task,
        entry,
        ttbr0,
        page,
        control,
        service,
        carrick_el1_abi::ProcessEntrySite::SyscallReturn,
        |process| {
            let (signal, code, address) = match (control.synchronous_fault(), declined) {
                (Some((signal, code, address, _)), _) => (signal, code, address),
                (None, Some(cause)) => (
                    carrick_signal_core::policy::Signal::SEGV,
                    crate::cow_resolver::segv_code(cause),
                    far,
                ),
                (None, None) => return Err(NativeProcessError::Invalid),
            };
            process
                .force_fault_info(
                    signal,
                    carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                        carrick_signal_core::SignalSet::from_bits(control.blocked().0),
                    ),
                    carrick_syscall_abi::LinuxSiginfo {
                        si_signo: carrick_syscall_abi::LINUX_SIGSEGV,
                        si_code: code,
                        si_addr: address,
                        ..carrick_syscall_abi::LinuxSiginfo::empty()
                    },
                )
                .map_err(|_| NativeProcessError::Fault)?;
            Ok::<_, NativeProcessError>(deliver(process))
        },
    )??;
    if control
        .synchronous_fault()
        .is_some_and(|(_, _, _, default)| default)
    {
        return Ok(carrick_el1_abi::Action::Forward);
    }
    match delivered {
        None | Some(carrick_personality_linux::dispatch::CompletionRoute::Served) => {
            Ok(carrick_el1_abi::Action::Served)
        }
        Some(carrick_personality_linux::dispatch::CompletionRoute::Suspended) => {
            Ok(carrick_el1_abi::Action::Idle)
        }
        Some(_) => Err(NativeProcessError::ServiceQuarantined(
            NativeServiceQuarantine::SignalCompletionRoute,
        )),
    }
}

/// Read the MM's root incarnation from the parked execution context. The
/// scheduler record incarnation only names reuse of that record slot.
///
/// # Safety
/// The caller must own the stopped/running record exclusively.
pub(super) unsafe fn observed_entry_address(
    source: BornInZoneSource<'_, Aarch64ParkedContext>,
    task: &CurrentTask,
    ttbr0: u64,
    record: RecordId,
) -> Result<Mm, NativeProcessError> {
    let zone_record = source.zone.record(record);
    let binding = common_entry::execution_binding(task);
    let identity = zone_record.identity();
    // SAFETY: required by this function's caller contract.
    let address = unsafe { zone_record.ctx_mut() }
        .address_context()
        .ok_or(NativeProcessError::Stale)?;
    ((binding.issued() || carrick_core::entry::admit_born_in_zone(binding, source).is_some())
        && identity.tid == binding.task.raw()
        && identity.generation == binding.generation.raw()
        && identity.serial == binding.thread_generation.raw()
        && identity.mm == binding.mm.raw()
        && source.zone.installed_space(source.slot) == binding.mm.raw()
        && address.mm.raw().get() == binding.mm.raw()
        && address.root.address().raw() == ttbr0 & AARCH64_ROOT_ADDRESS_MASK)
        .then_some(address)
        .ok_or(NativeProcessError::Stale)
}

pub struct AdmittedCustodyToken {
    loan: ForkStockLoan,
    commit: ForkStockSettlement,
    index: carrick_sched_core::SpaceIndex,
}

impl core::fmt::Debug for AdmittedCustodyToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AdmittedCustodyToken")
            .field("index", &self.index)
            .finish()
    }
}

impl AdmittedCustodyToken {
    fn reserve<X: ForkStockCrossing>(
        crossing: &X,
        worker: u32,
        loan: ForkStockLoan,
        completion: carrick_el1_abi::PortalForkCompletion,
        rows: &[PortalForkCustody],
        index: carrick_sched_core::SpaceIndex,
    ) -> Result<Box<Self>, NativeProcessError> {
        let boxed = FallibleBox::try_reserve()?;
        let mut custody = Vec::new();
        // Kernel memory, not an admission limit: ENOMEM (#3085).
        custody.try_reserve_exact(rows.len()).map_err(|_| {
            refused(
                NativeForkStage::Custody,
                super::native_fork_refusal::NativeForkCause::KernelMemory,
            )
        })?;
        custody.extend(rows.iter().copied().map(PortalForkCustody::words));
        let mut reserve = ForkStockSettlement::reserve(
            loan,
            completion,
            KernelVa::new(custody.as_ptr() as u64),
            custody.len() as u64,
        )
        .ok_or(NativeProcessError::Stale)?;
        let crossed =
            crossing.cross_fork_stock(&raw mut reserve as *mut _ as u64, u64::from(worker));
        match reserve.take(loan) {
            Some(Ok(())) => {
                crossed?;
            }
            Some(Err(reply)) => {
                return Err(refused(
                    NativeForkStage::Reserve,
                    super::native_fork_refusal::NativeForkCause::StockReservation(reply),
                ));
            }
            None => {
                crossed?;
                return Err(NativeProcessError::Stale);
            }
        }
        let commit = ForkStockSettlement::commit_reserved(loan, completion)
            .ok_or(NativeProcessError::Stale)?;
        Ok(boxed.put(Self {
            loan,
            commit,
            index,
        }))
    }

    #[allow(clippy::boxed_local)]
    fn consume<X: ForkStockCrossing>(
        self: Box<Self>,
        crossing: &X,
        slot: SlotId,
        zone: &ZoneTables<Aarch64ParkedContext>,
    ) -> Result<(), Box<Self>> {
        // The physical crossing admits only a complete stopped-CPU stack
        // record. The retained token and its loan stay boxed until acceptance;
        // its heap-resident wire template is never the crossing argument.
        let mut commit = self.commit;
        let crossed =
            crossing.cross_fork_stock(&raw mut commit as *mut _ as u64, u64::from(slot.raw()));
        if crossed.is_err() || !matches!(commit.take(self.loan), Some(Ok(()))) {
            return Err(self);
        }
        carrick_core::wait::space_access(zone, slot, release).open(self.index);
        Ok(())
    }
}

fn abort_loan<X: ForkStockCrossing>(crossing: &X, worker: u32, loan: &ForkStockLoan) -> bool {
    // The host settlement owns the scrub after it validates this exact loan.
    let mut settlement = carrick_el1_abi::ForkStockSettlement::abort(*loan);
    let _ = crossing.cross_fork_stock(&raw mut settlement as *mut _ as u64, u64::from(worker));
    matches!(settlement.take(*loan), Some(Ok(())))
}

fn abandon_loan<X: ForkStockCrossing>(
    crossing: &X,
    worker: u32,
    loan: &ForkStockLoan,
    scrub: Option<&(dyn LiveDescriptorWords + '_)>,
    error: NativeProcessError,
) -> NativeProcessError {
    if let Some(words) = scrub
        && !super::fork_loan::scrub_tables(words, loan)
    {
        return NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ForkLoanScrub);
    }
    if abort_loan(crossing, worker, loan) {
        error
    } else {
        NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ForkLoanAbort)
    }
}

/// A prepared, unpublished child: what the fork owes until it commits or
/// aborts it. It holds no descriptor words of the call that prepared it:
/// those borrow the current MM's table window for one service call, and an
/// owed abort may run in a later call, on another CPU (#3250). Its abort
/// takes the live words of the service that runs it
/// (`Aarch64NativeProcessService::live_words`), authenticated against
/// `parent`.
pub struct Prepared {
    pub loan: ForkStockLoan,
    pub child: UnpublishedEl1Child<Aarch64Mmu>,
    /// The parent's address context: the MM whose tables the abort restores.
    pub parent: Mm,
    pub address: Mm,
    /// Closed child space index in the zone's space table; freed on abort
    /// whether or not the carrier's reserve crossing succeeded (#3250).
    pub index: carrick_sched_core::SpaceIndex,
    /// Present once `AdmittedCustodyToken::reserve` succeeded; `None` only
    /// when reserve refused and its post-publish abort met contention (#3250).
    pub admitted: Option<Box<AdmittedCustodyToken>>,
}

impl core::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Prepared")
            .field("loan", &self.loan)
            .field("parent", &self.parent)
            .field("address", &self.address)
            .field("index", &self.index)
            .field("admitted", &self.admitted)
            .finish()
    }
}

pub struct Born {
    pub admitted: Box<AdmittedCustodyToken>,
}

impl core::fmt::Debug for Born {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Born")
            .field("admitted", &self.admitted)
            .finish()
    }
}

#[cfg(test)]
type TestOwnerAccess = Box<
    dyn Fn(
        &Mm,
        UserVa,
        carrick_guest_arch::GuestLen,
        Option<&[u8]>,
        carrick_guest_arch::Access,
    ) -> Option<Result<(), NativeProcessError>>,
>;
#[cfg(test)]
std::thread_local! {
    pub(super) static TEST_OWNER_ACCESS: std::cell::RefCell<Option<TestOwnerAccess>> = const { std::cell::RefCell::new(None) };
}

pub trait ForkStockCrossing {
    /// The carrier's complete shared descriptor namespace, if admitted.
    fn ipc_binding(
        &self,
    ) -> Option<(
        carrick_el1_abi::ipc::IpcRegion<'_>,
        &carrick_el1_abi::ipc_tables::IpcTableMap,
    )> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let map = carrick_el1_abi::ipc_table_map_guest();
            if !map.window_published() {
                return None;
            }
            let region = carrick_el1_abi::ipc_window_guest()?
                .attach()
                .ok()?
                .with_ceiling(&carrick_el1_abi::GUEST_DESCRIPTOR_CEILING);
            Some((region, map))
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            None
        }
    }
    /// The carrier's shared descriptor metadata, owned by the guest kernel.
    fn open_table(&self) -> &[carrick_el1_abi::DelegatedOpenFile] {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            unsafe {
                &*(carrick_el1_abi::EL1_OPEN_FILE_TABLE_BASE
                    as *const [carrick_el1_abi::DelegatedOpenFile;
                        carrick_el1_abi::MAX_ZONE_OPEN_FILES])
            }
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            &[]
        }
    }
    fn fd_map(&self) -> &[carrick_el1_abi::FdMapSlot] {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            unsafe {
                &*(carrick_el1_abi::EL1_FD_MAP_BASE
                    as *const [carrick_el1_abi::FdMapSlot; carrick_el1_abi::FD_MAP_CAPACITY])
            }
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            &[]
        }
    }

    fn cross_fork_stock(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError>;
    fn cross_root_exit(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError>;
    fn cross_child_retire(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError>;
    fn cross_child_reclaim(&self, mm: ReservationMm, cpu: u64) -> Result<(), NativeProcessError>;
    fn cross_exec_adopt(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        let _ = (record_gpa, cpu);
        Err(NativeProcessError::Unsupported)
    }
    fn cross_exec_cancel(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        let _ = (record_gpa, cpu);
        Err(NativeProcessError::Unsupported)
    }
    fn cross_exec_settle(
        &self,
        predecessor: ReservationMm,
        successor: ReservationMm,
        effects: carrick_el1_abi::ExecCommitEffects,
        cpu: u64,
    ) -> Result<(), NativeProcessError> {
        let _ = (predecessor, successor, effects, cpu);
        Err(NativeProcessError::Unsupported)
    }
    fn cross_wait_channel_wake(
        &self,
        channel: super::native_process_runtime::ProcessWaitChannel,
        cpu: u64,
    ) -> Result<(), NativeProcessError>;
    fn cross_cow_supply(&self, address: UserVa, cpu: u64) -> Result<(), NativeProcessError> {
        let _ = (address, cpu);
        Err(NativeProcessError::Unsupported)
    }
    /// Read the host-served root's live cwd and root into the ring-owned
    /// record at `record_va` (#1392, a #1393(a) `RootOnly` crossing).
    fn cross_root_fork_seed(&self, record_va: u64, cpu: u64) -> Result<(), NativeProcessError> {
        let _ = (record_va, cpu);
        Err(NativeProcessError::Unsupported)
    }
}

impl<T: ForkStockCrossing> ForkStockCrossing for &T {
    fn cross_root_fork_seed(&self, record_va: u64, cpu: u64) -> Result<(), NativeProcessError> {
        (**self).cross_root_fork_seed(record_va, cpu)
    }
    fn ipc_binding(
        &self,
    ) -> Option<(
        carrick_el1_abi::ipc::IpcRegion<'_>,
        &carrick_el1_abi::ipc_tables::IpcTableMap,
    )> {
        T::ipc_binding(self)
    }
    fn cross_child_reclaim(&self, mm: ReservationMm, cpu: u64) -> Result<(), NativeProcessError> {
        (**self).cross_child_reclaim(mm, cpu)
    }
    fn cross_exec_adopt(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        (**self).cross_exec_adopt(record_gpa, cpu)
    }
    fn cross_exec_cancel(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        (**self).cross_exec_cancel(record_gpa, cpu)
    }
    fn cross_exec_settle(
        &self,
        predecessor: ReservationMm,
        successor: ReservationMm,
        effects: carrick_el1_abi::ExecCommitEffects,
        cpu: u64,
    ) -> Result<(), NativeProcessError> {
        (**self).cross_exec_settle(predecessor, successor, effects, cpu)
    }
    fn cross_cow_supply(&self, address: UserVa, cpu: u64) -> Result<(), NativeProcessError> {
        (**self).cross_cow_supply(address, cpu)
    }
    fn cross_child_retire(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        (**self).cross_child_retire(record_gpa, cpu)
    }
    fn cross_wait_channel_wake(
        &self,
        channel: super::native_process_runtime::ProcessWaitChannel,
        cpu: u64,
    ) -> Result<(), NativeProcessError> {
        (**self).cross_wait_channel_wake(channel, cpu)
    }

    fn open_table(&self) -> &[carrick_el1_abi::DelegatedOpenFile] {
        (**self).open_table()
    }
    fn fd_map(&self) -> &[carrick_el1_abi::FdMapSlot] {
        (**self).fd_map()
    }

    fn cross_fork_stock(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        (**self).cross_fork_stock(record_gpa, cpu)
    }

    fn cross_root_exit(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        (**self).cross_root_exit(record_gpa, cpu)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HvcForkStockCrossing;

impl ForkStockCrossing for HvcForkStockCrossing {
    fn cross_root_fork_seed(&self, record_va: u64, cpu: u64) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            carrick_el1::isa::aarch64::cross_hvc_root_fork_seed(record_va, cpu)
                .map_err(|_| NativeProcessError::Stale)
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (record_va, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }
    fn cross_exec_adopt(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            carrick_el1::isa::aarch64::cross_hvc_exec_adopt(record_gpa, cpu)
                .map_err(|_| NativeProcessError::Stale)
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (record_gpa, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }
    fn cross_exec_cancel(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            carrick_el1::isa::aarch64::cross_hvc_exec_cancel(record_gpa, cpu)
                .map_err(|_| NativeProcessError::Stale)
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (record_gpa, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }
    fn cross_exec_settle(
        &self,
        predecessor: ReservationMm,
        successor: ReservationMm,
        effects: carrick_el1_abi::ExecCommitEffects,
        cpu: u64,
    ) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            carrick_el1::isa::aarch64::cross_hvc_exec_settle(
                predecessor.raw(),
                successor.raw(),
                cpu,
                effects.bits(),
            )
            .map_err(|_| NativeProcessError::Stale)
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (predecessor, successor, effects, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }
    fn cross_child_reclaim(&self, mm: ReservationMm, cpu: u64) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            carrick_el1::isa::aarch64::cross_hvc_child_reclaim(mm.raw(), cpu)
                .map_err(|_| NativeProcessError::Fault)
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (mm, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }
    fn cross_cow_supply(&self, address: UserVa, cpu: u64) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            // A native child's page is the native fault service's to supply:
            // the copy needs that supply, it has not failed (#2976).
            carrick_el1::isa::aarch64::cross_hvc_cow_supply(address.raw(), cpu).map_err(|refusal| {
                match refusal {
                    carrick_el1::isa::aarch64::CowSupplyRefusal::NativeService => {
                        NativeProcessError::NeedsSupply
                    }
                    carrick_el1::isa::aarch64::CowSupplyRefusal::Denied => {
                        NativeProcessError::Fault
                    }
                }
            })
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (address, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }
    fn cross_child_retire(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            carrick_el1::isa::aarch64::cross_hvc_child_retire(record_gpa, cpu)
                .map_err(|_| NativeProcessError::Fault)
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (record_gpa, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }
    fn cross_wait_channel_wake(
        &self,
        channel: super::native_process_runtime::ProcessWaitChannel,
        cpu: u64,
    ) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            carrick_el1::isa::aarch64::cross_hvc_wait_channel_wake(
                channel.mm.raw(),
                channel.address.get(),
                cpu,
            )
            .map_err(|_| NativeProcessError::Fault)
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (channel, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }

    fn cross_fork_stock(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            carrick_el1::isa::aarch64::cross_hvc_fork_stock(record_gpa, cpu).map_err(|status| {
                // SAFETY: the synchronous crossing retains its owned,
                // aligned loan or settlement record on this EL1 stack.
                let tag = unsafe { *(record_gpa as *const u64) };
                let kind = carrick_el1_abi::ForkStockKind::decode(tag);
                let reply = if kind == Some(carrick_el1_abi::ForkStockKind::Loan) {
                    // Only consume an already refused reply. A malformed
                    // transport status must not consume a successful loan.
                    let exchange = unsafe { &mut *(record_gpa as *mut ForkStockExchange) };
                    if exchange.status == 2 {
                        exchange
                            .request()
                            .and_then(|request| exchange.take(request))
                            .and_then(Result::err)
                    } else {
                        None
                    }
                } else {
                    None
                };
                refused(
                    if kind == Some(carrick_el1_abi::ForkStockKind::Reserve) {
                        NativeForkStage::Reserve
                    } else {
                        NativeForkStage::StockCrossing
                    },
                    super::native_fork_refusal::NativeForkCause::StockCrossing { status, reply },
                )
            })
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (record_gpa, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }

    fn cross_root_exit(&self, record_gpa: u64, cpu: u64) -> Result<(), NativeProcessError> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            carrick_el1::isa::aarch64::cross_hvc_root_exit(record_gpa, cpu)
                .map_err(|_| NativeProcessError::Fault)
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = (record_gpa, cpu);
            Err(NativeProcessError::Unsupported)
        }
    }
}

static RETIRED_SPACES: super::retired_spaces::RetiredSpaces =
    super::retired_spaces::RetiredSpaces::new();

/// Drain ready retired spaces belonging to `(zone, roots)` and purge any
/// remaining entries for that scope, returning how many could not retire.
///
/// Host fixtures share `RETIRED_SPACES` across tests while reusing
/// `NonZeroU64::MIN`, small `ReservationMm` values, and heap-allocated
/// `(zone, roots)` addresses. Tearing down a fixture scope before freeing its
/// region prevents an earlier test's queued entry from matching a later
/// incarnation at the same addresses. While unwinding from a failed test it
/// only purges: a drain could panic again and abort the whole test binary.
#[cfg(any(test, feature = "host-test"))]
pub(crate) fn drain_and_clear_retired_scope(
    zone: &ZoneTables<Aarch64ParkedContext>,
    roots: &SharedReservations,
) -> usize {
    let zone_address = core::ptr::from_ref(zone).addr();
    let roots_address = core::ptr::from_ref(roots).addr();
    if std::thread::panicking() {
        return RETIRED_SPACES.purge_scope(zone_address, roots_address);
    }
    for carrier in RETIRED_SPACES.carriers_in_scope(zone_address, roots_address) {
        let owner: Portal<'_> =
            carrick_core::mm::transaction::MmPortal::for_zone(carrier, roots, zone);
        let _ = RETIRED_SPACES.drain_portal(&owner, zone, carrick_sched_core::ZONE_SLOTS, 0);
    }
    RETIRED_SPACES.purge_scope(zone_address, roots_address)
}

#[cfg(test)]
pub(crate) fn push_retired_space_for_test(space: super::retired_spaces::RetiredSpace) {
    RETIRED_SPACES.push(space);
}

pub struct Aarch64Venue;

impl OwnerVenue<Aarch64ParkedContext> for Aarch64Venue {
    fn space_access(
        zone: &ZoneTables<Aarch64ParkedContext>,
        slot: SlotId,
    ) -> carrick_sched_core::spaces::notification::SpaceAccess<'_, Aarch64ParkedContext> {
        carrick_core::wait::space_access(zone, slot, release)
    }

    fn deliver_completion(
        zone: &ZoneTables<Aarch64ParkedContext>,
        slot: SlotId,
        effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, Aarch64ParkedContext>,
    ) {
        crate::sched::object_wait::deliver_completion(zone, slot, effects);
    }

    fn encode_error(error: carrick_core::mm::transaction::MmError) -> u32 {
        error.errno()
    }

    fn cancelled_copy_code() -> u32 {
        carrick_personality_linux::mm::cancelled_copy_errno()
    }
}

fn release(
    zone: &ZoneTables<Aarch64ParkedContext>,
    waker: carrick_sched_core::Waker,
    effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, Aarch64ParkedContext>,
) {
    match waker {
        carrick_sched_core::Waker::El1 { slot } => {
            crate::sched::object_wait::deliver_completion(zone, slot, effects);
        }
        carrick_sched_core::Waker::Host => {
            crate::sched::object_wait::deliver_host_completion(zone, effects);
        }
    }
}

#[cfg(target_os = "none")]
pub type PinnedExtent = super::mm_portal::production::GuestMetadataPin;

#[cfg(not(target_os = "none"))]
#[derive(Clone, Copy, Debug)]
pub enum HostGuestMetadataPin {}

#[cfg(not(target_os = "none"))]
unsafe impl carrick_el1_abi::PinnedMetadataExtent for HostGuestMetadataPin {
    fn extent(&self) -> carrick_el1_abi::MetadataExtent {
        match *self {}
    }
    fn host_base(&self) -> core::ptr::NonNull<u8> {
        match *self {}
    }
}

#[cfg(not(target_os = "none"))]
pub type PinnedExtent = HostGuestMetadataPin;

pub type Portal<'a> = carrick_core::mm::transaction::MmPortal<
    'a,
    PinnedExtent,
    LinuxReservationPolicy,
    NativeReservationGeometry,
    Aarch64Venue,
    Aarch64Mmu,
    Aarch64ParkedContext,
>;

/// AArch64's pre-crossing identity: the sealed ASID over the root, the
/// TTBR0 the closed successor must be bound with. It refuses nothing; the
/// host built and sealed the successor's tables before the arm.
pub struct Aarch64PrepareCross;

impl crate::exec_successor::PrepareCross for Aarch64PrepareCross {
    fn prepare_cross(
        &mut self,
        successor: &carrick_core_abi::service::ExecSuccessorManifestView,
    ) -> Result<u64, NativeProcessError> {
        Ok((u64::from(successor.asid.raw()) << 48) | successor.root.address().raw())
    }
}

pub struct Aarch64NativeProcessService<'a, X = HvcForkStockCrossing> {
    pub task: &'a CurrentTask,
    pub slot: SlotId,
    pub zone: &'a ZoneTables<Aarch64ParkedContext>,
    pub roots: &'a SharedReservations,
    pub carrier: NonZeroU64,
    pub crossing: X,
    pub words: Option<&'a (dyn LiveDescriptorWords + 'a)>,
    residency: Option<&'a carrick_el1_abi::FrameGrantResidencyTable>,
    /// Who writes this carrier's signal frames, as its MM portal publishes.
    signal_frames: carrick_el1_abi::SignalFrameCustody,
    /// Guest kernel counters for per-site process-entry census (#3270).
    pub(crate) counters: Option<&'a carrick_el1_abi::Counters>,
    /// Hosted test observer for every deadline written to `arm_signal_timer`.
    #[cfg(test)]
    pub(crate) armed_signal_timers: alloc::vec::Vec<u64>,
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
fn access_kind(access: &UserAccess<'_>) -> &'static str {
    match access {
        UserAccess::PrepareRead => "prepare-read",
        UserAccess::Write(HeldWrite::Prepare, _) => "prepare-write",
        UserAccess::Write(HeldWrite::Bytes(_), _) => "write",
        UserAccess::Write(HeldWrite::Source(_), _) => "write-from-source",
    }
}

/// Out of line: an operation's own pass runs beneath the access that reports.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[cold]
#[inline(never)]
fn report_user_target_fault(
    address: UserVa,
    len: carrick_guest_arch::GuestLen,
    kind: &str,
    raw: &carrick_core::mm::transaction::UserWriteError<NativeProcessError>,
) {
    crate::native_diagnostic::emit(format_args!(
        "user-target-fault address={:#x}+{:#x} access={kind} raw={raw:?}",
        address.raw(),
        len.raw(),
    ));
}

/// ARM mechanics for the shared exact-MM native user-write continuation.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
struct NativeWriteVenue<'a, X> {
    supply: Supply,
    turn: Option<&'a mut carrick_sched_core::ForkIntentSlot>,
    service: &'a Aarch64NativeProcessService<'a, X>,
    prepared: carrick_el1::fault::HardwarePreparedResolver,
    cow: crate::cow_resolver::HardwareCowResolver,
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl<X: ForkStockCrossing> NativeWriteVenue<'_, X> {
    #[inline(never)]
    fn publish_deferred_selection(
        &mut self,
        lane: &carrick_el1_abi::PortalGrantSlot,
        window: carrick_el1_abi::PortalGrantWindow,
        demand: carrick_el1_abi::NativeDemand,
    ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<NativeProcessError>> {
        use carrick_core::mm::transaction::VenueRefusal;
        let mm = window.operation.mm.raw();
        let access = crate::sched::object_wait::space_access(self.service.zone, self.service.slot);
        let index = access.find(mm).ok_or(NativeProcessError::Stale)?;
        let owner = carrick_sched_core::EditorHolder::from_slot(self.service.slot);
        let editor = access
            .try_begin_edit_in_turn(index, mm, owner, self.turn.as_deref_mut())
            .ok_or(VenueRefusal::EditorHeld)?;
        let sequence = window.operation.sequence.get();
        Err(if editor.publish_selection(|| match demand {
            carrick_el1_abi::NativeDemand::Cow => {
                lane.publish_cow_fault_selection(sequence, window)
            }
            carrick_el1_abi::NativeDemand::Backing => {
                lane.publish_fault_selection(sequence, window)
            }
        }) {
            NativeProcessError::SupplySelected
        } else {
            NativeProcessError::Busy
        }
        .into())
    }
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl<X: ForkStockCrossing> UserWriteVenue<Aarch64ParkedContext> for NativeWriteVenue<'_, X> {
    type Prepared = carrick_el1::fault::HardwarePreparedResolver;
    type Cow = crate::cow_resolver::HardwareCowResolver;
    type Error = NativeProcessError;

    fn turn(&mut self) -> Option<&mut carrick_sched_core::ForkIntentSlot> {
        self.turn.as_deref_mut()
    }
    fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
        SelectionVenues {
            prepared: &mut self.prepared,
            cow: &mut self.cow,
            residency: carrick_el1::isa::frame_grant_residency_guest(),
            slot: u32::from(self.service.slot.raw()),
        }
    }

    fn settle_completions(
        &mut self,
        _: carrick_core_abi::El1MmHandle,
    ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<Self::Error>> {
        // Host settlement runs at the next exact-MM exclusion; provisioning
        // adds an unmapped inventory extent and does not inspect old mappings.
        Ok(())
    }

    fn supply_cow(
        &mut self,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<Self::Error>> {
        let cpu = u64::from(self.service.slot.raw());
        // A supply the carrier refused is withdrawn before this returns; a
        // selection left published would be read by this CPU's next native
        // service as its own (#3040). The HVF host's supply crossing takes
        // no guest editor: it answers success only once it took the
        // selection, and a denial otherwise, which the crossing reads as
        // its own failure (#3096). Only the deferred publication below
        // acquires the editor and can return `EditorHeld`.
        let slot = self.service.fault_lane().ok_or(NativeProcessError::Stale)?;
        match slot
            .supply_cow_selection(window, || {
                self.service
                    .crossing
                    .cross_cow_supply(UserVa::new(window.fault_page), cpu)
            })
            .map_err(NativeProcessError::from_cow_supply)
        {
            // A native child's page (#2976): the native fault service
            // supplies it, as it does the child's own write. A write whose
            // caller runs that service publishes the selection here, and the
            // caller retains its operation while the service serves it,
            // exactly as `supply_backing` does.
            Err(NativeProcessError::NeedsSupply) if self.supply == Supply::Selects => {
                self.publish_deferred_selection(slot, window, carrick_el1_abi::NativeDemand::Cow)
            }
            result => result.map_err(carrick_core::mm::transaction::VenueRefusal::Failed),
        }
    }

    /// The page lies in an owed return (#3312): ring this MM's settlement
    /// doorbell, as the anonymous venue does for a call.
    fn settle_owed_returns(&mut self) -> carrick_core::mm::transaction::OwedSettlement {
        // The running carrier's fixed zone and shared roots: no venue field,
        // so the user-write chain's EL1 frame stays within its budget.
        // SAFETY: the carrier retains the zone at its fixed base for the run.
        let zone = unsafe {
            &*(carrick_el1_abi::EL1_ZONE_BASE as *const ZoneTables<Aarch64ParkedContext>)
        };
        carrick_el1::memory::settle_owed_for_transfer(
            self.service.task,
            carrick_el1::substrate::sched::object_wait::space_access(zone, self.service.slot),
            carrick_el1::memory::reservations::shared_guest(),
            u32::from(self.service.slot.raw()),
            carrick_el1::isa::aarch64::cross_hvc_return_settlement,
        )
    }

    fn supply_backing(
        &mut self,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Option<Result<(), carrick_core::mm::transaction::VenueRefusal<Self::Error>>> {
        if self.supply == Supply::Refuses {
            return None;
        }
        let Some(slot) = self.service.fault_lane() else {
            return Some(Err(NativeProcessError::Stale.into()));
        };
        Some(self.publish_deferred_selection(slot, window, carrick_el1_abi::NativeDemand::Backing))
    }

    fn copy(&mut self, held: &carrick_core::mm::transaction::HeldOutput<'_>, bytes: &[u8]) -> bool {
        let mut copy = crate::lifecycle::LinuxUserCopy(crate::file::ValidatedCopy {
            task: self.service.task,
            validator: &crate::file::HardwareValidator,
        });
        carrick_personality_linux::lifecycle::UserCopy::copy_out(&mut copy, held.address(), bytes)
            .is_done()
    }
}

impl<'a> Aarch64NativeProcessService<'a, HvcForkStockCrossing> {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    pub fn new(task: &'a CurrentTask, slot: SlotId) -> Result<Self, NativeProcessError> {
        let slots = unsafe {
            &*(carrick_el1_abi::EL1_MM_PORTAL_BASE as *const carrick_el1_abi::MmPortalSlots)
        };
        let carrier = slots.carrier().ok_or(NativeProcessError::Stale)?;
        let zone = unsafe {
            &*(carrick_el1_abi::EL1_ZONE_BASE
                as *const carrick_sched_core::ZoneTables<Aarch64ParkedContext>)
        };
        let roots = reservations::shared_guest();
        Ok(Self {
            task,
            slot,
            zone,
            roots,
            carrier,
            crossing: HvcForkStockCrossing,
            words: None,
            residency: None,
            signal_frames: slots.signal_frame_custody(),
            // SAFETY: fixed initialized EL1 ABI counters region.
            counters: Some(unsafe {
                &*(carrick_el1_abi::EL1_COUNTERS_BASE as *const carrick_el1_abi::Counters)
            }),
        })
    }
}

impl<'a, X: ForkStockCrossing> Aarch64NativeProcessService<'a, X> {
    #[inline(never)]
    fn access_user_target(
        &mut self,
        mm: &Mm,
        address: UserVa,
        len: carrick_guest_arch::GuestLen,
        access: UserAccess<'_>,
        turn: Option<&mut carrick_sched_core::ForkIntentSlot>,
    ) -> Result<(), NativeProcessError> {
        if self.task.mm.key.load(Ordering::Acquire) != mm.mm.raw().get() {
            return Err(NativeProcessError::Stale);
        }
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let ttbr0 = carrick_el1::isa::aarch64::hardware_live_ttbr();
            if ttbr0 & AARCH64_ROOT_ADDRESS_MASK != mm.root.address().raw() {
                return Err(NativeProcessError::Stale);
            }
            let owner = self.portal()?;
            let mm_key = ReservationMm::new(mm.mm.raw().get()).ok_or(NativeProcessError::Stale)?;
            let handle = owner
                .admitted_handle(mm_key, self.worker())
                .map_err(|error| {
                    NativeProcessError::from_user_write(
                        carrick_core::mm::transaction::UserWriteError::Owner(error),
                    )
                })?;
            let live = if let Some(words) = self.words {
                PreparedWords::Borrowed(words)
            } else {
                PreparedWords::Owned(Box::new(
                    super::mm_portal::production::current_mm_words(
                        ttbr0,
                        ttbr0,
                        &CURRENT_MM_MAINTENANCE,
                    )
                    .map_err(|_| NativeProcessError::Stale)?,
                ))
            };
            let mut venue = NativeWriteVenue {
                supply: access.supply(),
                turn,
                service: self,
                prepared: carrick_el1::fault::HardwarePreparedResolver,
                cow: crate::cow_resolver::HardwareCowResolver {
                    service_slot: Some(carrick_el1_abi::SlotId::new(self.slot.raw())),
                    completion: None,
                    publication: None,
                },
            };
            let kind = access_kind(&access);
            let target = carrick_core::mm::transaction::UserWriteTarget {
                handle,
                address,
                len,
                slot: self.slot,
            };
            let result = owner.access_user(target, access, &*live, &mut venue);
            result.map_err(|raw| {
                let error = NativeProcessError::from_user_write(raw);
                // #2976: several owner refusals collapse to `Fault`; name the
                // raw one, on the failure path only.
                if matches!(error, NativeProcessError::Fault) {
                    report_user_target_fault(address, len, kind, &raw);
                }
                error
            })
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            // The host arm copies directly, under no editor.
            let _ = turn;
            let (bytes, direction) = match &access {
                UserAccess::PrepareRead => (None, carrick_guest_arch::Access::Read),
                UserAccess::Write(HeldWrite::Bytes(bytes), _) => {
                    (Some(*bytes), carrick_guest_arch::Access::Write)
                }
                UserAccess::Write(..) => (None, carrick_guest_arch::Access::Write),
            };
            #[cfg(test)]
            let hooked = TEST_OWNER_ACCESS.with(|hook| {
                hook.borrow()
                    .as_ref()
                    .and_then(|access_user| access_user(mm, address, len, bytes, direction))
            });
            #[cfg(not(test))]
            let hooked: Option<Result<(), NativeProcessError>> = None;
            match (hooked, bytes) {
                (Some(result), _) => result?,
                (None, Some(bytes)) => {
                    let mut copy = crate::lifecycle::LinuxUserCopy(crate::file::ValidatedCopy {
                        task: self.task,
                        validator: &crate::file::HardwareValidator,
                    });
                    if !carrick_personality_linux::lifecycle::UserCopy::copy_out(
                        &mut copy, address, bytes,
                    )
                    .is_done()
                    {
                        return Err(NativeProcessError::Fault);
                    }
                    #[cfg(test)]
                    super::native_process_runtime::host_test_support::record_return_copyout(
                        address,
                        bytes.len(),
                    );
                }
                (None, None) => {
                    let validator = &crate::file::HardwareValidator;
                    let available = match direction {
                        carrick_guest_arch::Access::Read => {
                            crate::file::MemoryValidator::readable_bytes(
                                validator,
                                address.raw(),
                                len.raw() as usize,
                            )
                        }
                        _ => crate::file::MemoryValidator::writable_bytes(
                            validator,
                            address.raw(),
                            len.raw() as usize,
                        ),
                    };
                    if available != len.raw() as usize {
                        return Err(NativeProcessError::Fault);
                    }
                }
            }
            if let UserAccess::Write(HeldWrite::Source(source), _) = access {
                // SAFETY: a host fixture has no other editor of its memory.
                source(&unsafe {
                    carrick_core::mm::transaction::HeldOutput::under_editor(address, len)
                });
            }
            Ok(())
        }
    }

    pub fn with_crossing(
        task: &'a CurrentTask,
        slot: SlotId,
        zone: &'a ZoneTables<Aarch64ParkedContext>,
        roots: &'a SharedReservations,
        carrier: NonZeroU64,
        crossing: X,
    ) -> Self {
        Self {
            task,
            slot,
            zone,
            roots,
            carrier,
            crossing,
            words: None,
            residency: None,
            signal_frames: carrick_el1_abi::SignalFrameCustody::Carrier,
            counters: None,
            #[cfg(test)]
            armed_signal_timers: alloc::vec::Vec::new(),
        }
    }

    /// Bind a host-test [`carrick_el1_abi::Counters`] block to observe per-site
    /// process-entry census counts (#3270).
    pub fn with_counters(mut self, counters: &'a carrick_el1_abi::Counters) -> Self {
        self.counters = Some(counters);
        self
    }

    /// The carrier's published signal-frame custody (`new` reads it from
    /// the MM portal).
    pub fn with_signal_frame_custody(
        mut self,
        custody: carrick_el1_abi::SignalFrameCustody,
    ) -> Self {
        self.signal_frames = custody;
        self
    }

    pub fn with_words(mut self, words: &'a (dyn LiveDescriptorWords + 'a)) -> Self {
        self.words = Some(words);
        self
    }

    pub fn with_fault_residency(
        mut self,
        residency: &'a carrick_el1_abi::FrameGrantResidencyTable,
    ) -> Self {
        self.residency = Some(residency);
        self
    }

    fn worker(&self) -> u32 {
        u32::from(self.slot.raw())
    }

    fn portal(&self) -> Result<Portal<'_>, NativeFailure> {
        Ok(carrick_core::mm::transaction::MmPortal::for_zone(
            self.carrier,
            self.roots,
            self.zone,
        ))
    }

    /// Reserve carrier custody for an already-published child, or abort it
    /// (keeping it owed on contention, #3250). Out-of-line to stay within the
    /// EL1 individual-frame budget for `prepare_mm`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn reserve_prepared(
        &self,
        owner: &Portal<'_>,
        live: &PreparedWords<'a>,
        mut prepared: Box<Prepared>,
        custody: &[PortalForkCustody],
    ) -> Result<Box<Prepared>, super::native_process_runtime::PrepareMmError<Box<Prepared>>> {
        use super::native_process_runtime::PrepareMmError;
        let loan = prepared.loan;
        let index = prepared.index;
        let completion = prepared.child.completion();
        match AdmittedCustodyToken::reserve(
            &self.crossing,
            self.worker(),
            loan,
            completion,
            custody,
            index,
        ) {
            Ok(admitted) => {
                prepared.admitted = Some(admitted);
                Ok(prepared)
            }
            Err(e) => {
                if let Err(abort_err) = prepared.child.abort(owner, &**live, self.worker()) {
                    let abort_err = refused(NativeForkStage::Abort, abort_err);
                    if abort_err.failure().is_err() {
                        return Err(PrepareMmError::OwedAbort {
                            contention: abort_err,
                            prepared,
                        });
                    }
                    return Err(PrepareMmError::Refused(
                        NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::ForkReserveAbort,
                        ),
                    ));
                }
                owner.spaces.free(index);
                Err(PrepareMmError::Refused(abandon_loan(
                    &self.crossing,
                    self.worker(),
                    &loan,
                    Some(&**live),
                    e,
                )))
            }
        }
    }

    /// This call's live descriptor words for `parent`'s tables: the words
    /// the service was built with, or the hardware TTBR0's current-MM
    /// window. A fork prepares with them and an owed abort, maybe in a later
    /// call on another CPU, restores with its own call's (#3250), so they
    /// never outlive the call.
    fn live_words(&self, parent: &Mm) -> Result<PreparedWords<'a>, NativeProcessError> {
        if let Some(words) = self.words {
            return Ok(PreparedWords::Borrowed(words));
        }
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let ttbr0 = carrick_el1::isa::aarch64::hardware_live_ttbr();
            if ttbr0 & AARCH64_ROOT_ADDRESS_MASK != parent.root.address().raw() {
                return Err(NativeProcessError::Stale);
            }
            let words = super::mm_portal::production::current_mm_words(
                ttbr0,
                ttbr0,
                &CURRENT_MM_MAINTENANCE,
            )
            .map_err(|_| NativeProcessError::Stale)?;
            Ok(PreparedWords::Owned(Box::new(words)))
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = parent;
            Err(NativeProcessError::Stale)
        }
    }
}

impl<'a, X: ForkStockCrossing> NativeProcessService<'a, Aarch64ParkedContext>
    for Aarch64NativeProcessService<'a, X>
{
    type Mm = Mm;
    // Boxed: fork moves the prepared MM through several frames and refusal
    // paths; by value each move held another copy on the EL1 stack (#705).
    type PreparedMm = Box<Prepared>;
    type Born = Born;
    fn prepare_exec_successor_slot(
        &self,
        mm: ReservationMm,
    ) -> Result<Box<dyn ExecSuccessorSlot + 'a>, NativeProcessError> {
        crate::exec_successor::prepare_closed_exec_successor_slot::<
            PinnedExtent,
            LinuxReservationPolicy,
            NativeReservationGeometry,
            Aarch64Venue,
            Aarch64Mmu,
            Aarch64ParkedContext,
        >(
            self.zone,
            self.roots,
            self.carrier,
            self.worker(),
            mm,
            Aarch64Mmu,
        )
    }
    fn cancel_exec_successor(
        &self,
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    ) -> Result<(), NativeFailure> {
        crate::exec_successor::cancel_prepared_exec(receipt, |record| {
            self.crossing
                .cross_exec_cancel(record, u64::from(self.worker()))
        })
    }
    #[inline(never)]
    fn adopt_exec_successor(
        &self,
        identity: carrick_core_abi::service::ServiceIdentity,
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
        manifest: &carrick_core_abi::service::ExecSuccessorManifest,
        predecessor: carrick_el1_abi::ExecPredecessorCustody,
    ) -> Result<NativeExecSuccessor<Self::Mm, Aarch64ParkedContext>, NativeProcessError> {
        let adopted = crate::exec_successor::adopt_closed_exec_successor(
            self.zone,
            identity,
            receipt,
            manifest,
            predecessor,
            &mut Aarch64PrepareCross,
            |record| {
                self.crossing
                    .cross_exec_adopt(record, u64::from(self.worker()))
            },
        )?;
        let (successor, address) = (adopted.view, adopted.address);
        let mut native = carrick_sched_core::ThreadCtx::ZERO;
        native.pc = successor.entry.raw();
        native.sp_el0 = successor.stack_pointer.raw();
        Ok(NativeExecSuccessor {
            mm: address,
            address,
            words: Box::new(Aarch64ParkedContext::from_parts(native, address)),
        })
    }
    #[inline(never)]
    fn finish_exec_successor(
        &self,
        predecessor: super::native_process_runtime::NativeExecPredecessor,
        successor: AddressContext<RootGpa>,
        effects: carrick_el1_abi::ExecCommitEffects,
    ) -> Result<(), NativeProcessError> {
        // #3799 step 7: a borrowed predecessor is the lender's MM. This CPU
        // only leaves it: no close, no ASID invalidation, no retirement.
        let borrowed = matches!(
            predecessor,
            super::native_process_runtime::NativeExecPredecessor::Borrowed(_)
        );
        let predecessor = predecessor.address();
        let predecessor_mm = ReservationMm::new(predecessor.mm.raw().get()).ok_or(
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ExecPredecessorMm),
        )?;
        let successor_mm = ReservationMm::new(successor.mm.raw().get()).ok_or(
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ExecSuccessorMm),
        )?;
        let predecessor_index = self.zone.spaces.find(predecessor_mm.raw()).ok_or(
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ExecPredecessorSpace),
        )?;
        let successor_index = self.zone.spaces.find(successor_mm.raw()).ok_or(
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ExecSuccessorSpace),
        )?;
        let predecessor_grant = self
            .zone
            .spaces
            .grant(predecessor_index, predecessor_mm.raw())
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::ExecPredecessorGrant,
            ))?;
        if !borrowed {
            self.zone.spaces.close(predecessor_index);
        }

        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let idle = self.zone.spaces.idle_ttbr();
            if idle == 0 {
                return Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::ExecIdleRoot,
                ));
            }
            crate::sched::ThreadCpu::set_translation(&mut crate::sched::HardwareCpu, idle, idle);
        }
        self.zone.release_space(self.slot);
        Aarch64Venue::space_access(self.zone, self.slot).open(successor_index);
        let successor_grant = self
            .zone
            .install_space(self.slot, successor_mm.raw())
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::ExecSuccessorGrant,
            ))?;
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            crate::sched::ThreadCpu::set_translation(
                &mut crate::sched::HardwareCpu,
                successor_grant.ttbr0,
                successor_grant.ttbr1,
            );
            if !borrowed {
                crate::sched::ThreadCpu::invalidate_asid(
                    &mut crate::sched::HardwareCpu,
                    predecessor_grant.ttbr0,
                );
            }
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        let _ = (successor_grant, predecessor_grant);

        if !borrowed {
            RETIRED_SPACES.push(super::retired_spaces::RetiredSpace {
                carrier: self.carrier,
                zone: core::ptr::from_ref(self.zone).addr(),
                roots: core::ptr::from_ref(self.roots).addr(),
                mm: predecessor_mm,
            });
        }
        {
            let owner = self.portal().map_err(|_| {
                NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ExecPortal)
            })?;
            RETIRED_SPACES
                .drain_portal(
                    &owner,
                    self.zone,
                    carrick_sched_core::ZONE_SLOTS,
                    self.worker(),
                )
                .result
                .map_err(|_| {
                    NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::ExecRetiredSpaceDrain,
                    )
                })?;
        }
        self.crossing.cross_exec_settle(
            predecessor_mm,
            successor_mm,
            effects,
            u64::from(self.worker()),
        )
    }
    fn exec_ipc_binding(
        &self,
    ) -> Option<(
        carrick_el1_abi::ipc::IpcRegion<'_>,
        &carrick_el1_abi::ipc_tables::IpcTableMap,
    )> {
        self.crossing.ipc_binding()
    }
    fn exec_fd_map(&self) -> &[carrick_el1_abi::FdMapSlot] {
        self.crossing.fd_map()
    }
    fn exec_open_table(&self) -> &[carrick_el1_abi::DelegatedOpenFile] {
        self.crossing.open_table()
    }
    #[cfg(not(target_os = "none"))]
    fn signal_frequency(
        &mut self,
    ) -> Result<carrick_guest_arch::CounterFrequency, crate::native_process_runtime::NativeFailure>
    {
        let fallback = match NonZeroU64::new(1_000_000_000) {
            Some(hz) => hz,
            None => NonZeroU64::MIN,
        };
        Ok(self
            .zone
            .counter_frequency()
            .unwrap_or_else(|| carrick_guest_arch::CounterFrequency::new(fallback)))
    }
    #[cfg(not(target_os = "none"))]
    fn signal_now(
        &mut self,
    ) -> Result<carrick_guest_arch::CounterTick, crate::native_process_runtime::NativeFailure> {
        Ok(self.zone.latest_cpu_tick())
    }
    #[cfg(not(target_os = "none"))]
    fn signal_deadline(
        &mut self,
        nanos: u64,
    ) -> Result<carrick_guest_arch::Deadline, crate::native_process_runtime::NativeFailure> {
        let now = self.signal_now()?.raw();
        let freq = self.signal_frequency()?.raw().get();
        let ticks = (u128::from(nanos) * u128::from(freq)).div_ceil(1_000_000_000) as u64;
        Ok(carrick_guest_arch::Deadline(
            carrick_guest_arch::CounterTick::new(now.saturating_add(ticks)),
        ))
    }
    /// A hosted build has no ISA timer to program: as [`Self::signal_now`]
    /// reads the zone's tick, the deadline lives in the zone itself (the
    /// record's timer lease or the process alarm word), which the caller has
    /// already published before arming (#3821).
    #[cfg(not(target_os = "none"))]
    fn arm_signal_timer(
        &mut self,
        deadline: carrick_guest_arch::Deadline,
    ) -> Result<(), crate::native_process_runtime::NativeFailure> {
        #[cfg(test)]
        self.armed_signal_timers.push(deadline.0.raw());
        let _ = deadline;
        Ok(())
    }
    #[inline(never)]
    fn apply_fault_reply(
        &mut self,
        slot: &carrick_el1_abi::PortalGrantSlot,
        disposition: crate::native_process_runtime::FaultReplyDisposition,
    ) -> Result<(), carrick_core::mm::transaction::MmError> {
        use carrick_core::mm::transaction::MmError;
        // `Supplied` authenticates the host's retained reply, not continued
        // ownership of the faulting instruction. Replacement can make any
        // pre-claim identity below stale. Retry the unchanged fault so the
        // current mapping, rather than this old reply, decides its validity.
        let Some(window) = slot.window() else {
            return Ok(());
        };
        let applied = (|| {
            let accepted = 'apply: {
                if disposition == crate::native_process_runtime::FaultReplyDisposition::Cancel {
                    break 'apply None;
                }
                let owner = self.portal().map_err(|_| MmError::Stale)?;
                let target =
                    match carrick_core::mm::frames::grant_target(&owner, &window, self.worker()) {
                        Ok(target) => target,
                        Err(MmError::Stale) => break 'apply None,
                        Err(error) => return Err(error),
                    };
                let root = target.grant().ttbr0;
                let live = if let Some(words) = self.words {
                    PreparedWords::Borrowed(words)
                } else {
                    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
                    {
                        let words = match super::mm_portal::production::current_mm_words(
                            carrick_el1::isa::aarch64::hardware_live_ttbr(),
                            root,
                            &CURRENT_MM_MAINTENANCE,
                        ) {
                            Ok(words) => words,
                            Err(_) => break 'apply None,
                        };
                        PreparedWords::Owned(Box::new(words))
                    }
                    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
                    {
                        return Err(MmError::Core);
                    }
                };
                let residency = if let Some(residency) = self.residency {
                    residency
                } else {
                    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
                    {
                        carrick_el1::isa::frame_grant_residency_guest()
                    }
                    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
                    {
                        return Err(MmError::Core);
                    }
                };
                carrick_core::mm::frames::apply_grant::<Aarch64Mmu, _>(
                    slot,
                    &*live,
                    residency,
                    target,
                    || {
                        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
                        crate::sched::ThreadCpu::invalidate_asid(
                            &mut crate::sched::HardwareCpu,
                            root,
                        );
                        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
                        let _ = root;
                    },
                )
                .map(|receipt| match receipt.outcome {
                    carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome::Applied(_) => {
                        true
                    }
                    carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome::Refused(
                        reason,
                    ) => carrick_core::mm::frames::refusal_is_stale_selection(reason),
                    _ => false,
                })
            };
            Ok(accepted)
        })();
        let owner_handle = unsafe {
            // SAFETY: the retained reply was selected for this owner. This
            // candidate grants no new MM authority; the carrier authenticates
            // the stopped execution and exact root before settlement.
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                window.operation.carrier,
                window.operation.mm,
                window.operation.incarnation,
            )
        };
        settle_native_descriptor_reply(
            &self.crossing,
            self.slot,
            owner_handle,
            window.operation.sequence,
            slot,
        )?;
        // The carrier authenticated the full receipt. Retain only the retry
        // verdict across the crossing, not a by-value descriptor journal.
        if applied? != Some(false) {
            Ok(())
        } else {
            Err(MmError::Stale)
        }
    }

    fn service_mm_handle(&self, mm: &Mm) -> Result<carrick_core_abi::El1MmHandle, NativeFailure> {
        self.portal()?
            .admitted_handle(
                ReservationMm::new(mm.mm.raw().get()).ok_or(NativeFailure::Stale)?,
                u32::from(self.slot.raw()),
            )
            .map_err(|_| NativeFailure::Stale)
    }

    fn futex_shared_mapping(
        &mut self,
        mm: &Mm,
        address: UserVa,
    ) -> Result<Option<carrick_personality_linux::sched::SharedFutexClass>, NativeProcessError>
    {
        // The neutral MM owner authenticates the mapping, as on x86 CPL0;
        // this service supplies only its portal, the authenticated MM handle
        // and the current worker.
        let handle = self.service_mm_handle(mm)?;
        super::native_process_runtime::shared_futex_mapping(
            &self.portal()?,
            handle,
            self.worker(),
            address,
        )
    }

    /// The HVC root exit crossing becomes the host's whole-process terminal
    /// (`TrapError::NativeRootExit`), which ends every host and zone thread.
    fn root_exit_ends_run(&self) -> bool {
        true
    }

    /// The host-served root's live cwd and root, read once by the root
    /// fork seed crossing while the root is stopped in this fork (#1392).
    fn root_fork_seed(
        &mut self,
        capability: carrick_core_abi::service::ExecCapabilityId,
    ) -> Result<super::native_process_runtime::RootFsSeed, NativeProcessError> {
        use super::native_process_runtime::RootFsSeed;
        let mut record = super::native_process_runtime::FallibleBox::<
            carrick_core_abi::service::RootForkSeed,
        >::try_reserve()?
        .zeroed();
        record.request(capability);
        if self
            .crossing
            .cross_root_fork_seed(
                core::ptr::from_mut(&mut *record).addr() as u64,
                u64::from(self.worker()),
            )
            .is_err()
        {
            return Ok(RootFsSeed::Refused);
        }
        Ok(RootFsSeed::from_record(&record))
    }

    // The fork frame gate charges this frame by name.
    #[inline(never)]
    fn prepare_mm(
        &mut self,
        parent: &Self::Mm,
        words: &Aarch64ParkedContext,
        child_mm: MmGeneration,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<Self::PreparedMm, super::native_process_runtime::PrepareMmError<Self::PreparedMm>>
    {
        use super::native_process_runtime::PrepareMmError;
        if !words.authenticates(*parent) {
            return Err(PrepareMmError::Refused(NativeProcessError::Stale));
        }
        let owner = self.portal()?;
        // As on x86, a refused drain keeps its entry queued for the next
        // drain; an earlier child's retirement never refuses this fork.
        let _retry_at_next_drain = RETIRED_SPACES.drain_portal(
            &owner,
            self.zone,
            carrick_sched_core::ZONE_SLOTS,
            self.worker(),
        );
        let mm = ReservationMm::new(parent.mm.raw().get()).ok_or(NativeProcessError::Stale)?;
        let live = self.live_words(parent)?;
        let capacity = owner
            .fork_mapping_count(mm, self.worker())
            .map_err(|e| refused(NativeForkStage::MappingCount, e))?;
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
                    super::native_fork_refusal::record_fork_editor_refusal(refusal);
                    refused(NativeForkStage::ParentSpaceEdit, refusal.error)
                })?;
            let mut root = owner
                .root_for(handle, self.worker())
                .map_err(|e| refused(NativeForkStage::ParentRoot, e))?;
            if !root.fork_ready() {
                return Err(PrepareMmError::Refused(super::native_fork_refusal::busy(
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
            census_table::<Aarch64Mmu, _, _>(
                &LinuxForkPolicy,
                &*live,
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
            binding: common_entry::execution_binding(self.task),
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
        let crossed = self
            .crossing
            .cross_fork_stock(&raw mut exchange as *mut _ as u64, u64::from(self.worker()));
        let loan = match exchange.take(request) {
            Some(Ok(loan)) => {
                crossed?;
                loan
            }
            Some(Err(_)) => return Err(PrepareMmError::Refused(NativeProcessError::Exhausted)),
            None => {
                crossed?;
                return Err(PrepareMmError::Refused(NativeProcessError::Stale));
            }
        };
        // The carrier loaned this task's own live lifecycle record: a carrier
        // custody fault, a broken invariant. It can't be aborted (the carrier
        // would clear the live record) and must not be kept pending on this
        // execution, where the next fork would meet it (#3250). Fatal.
        if loan.lifecycle.page.raw() == self.task.metadata.lifecycle_page.load(Ordering::Acquire) {
            fatal();
        }
        let parent_page = self.task.lifecycle_refs().map(|(page, _)| page);
        #[cfg(all(not(target_os = "none"), any(test, feature = "host-test")))]
        let parent_page = parent_page.or_else(|| {
            // Host fixtures pin their page on the test heap rather than in
            // the EL1 metadata aperture checked by `lifecycle_refs`.
            let address = self.task.metadata.lifecycle_page.load(Ordering::Acquire);
            // SAFETY: every host fixture owns and retains this live page for
            // the service call; zero denotes an unbound task.
            (address != 0).then(|| unsafe { &*(address as *const ThreadLifecyclePage) })
        });
        let parent_page = parent_page.ok_or_else(|| {
            abandon_loan(
                &self.crossing,
                self.worker(),
                &loan,
                None,
                NativeProcessError::Stale,
            )
        })?;
        unsafe {
            ThreadLifecyclePage::initialize_fork_child_at(
                loan.lifecycle.page.raw() as *mut ThreadLifecyclePage,
                parent_page,
            );
            let controls = loan.lifecycle.controls.raw() as *mut ThreadControlSlot;
            for index in 0..=carrick_el1_abi::THREAD_POOL_ENTRIES {
                // The accepted loan already carries the owner's retained aliases.
                if (&*controls.add(index))
                    .reset_for_host_birth(carrick_el1_abi::BlockedMask(0))
                    .is_err()
                {
                    return Err(PrepareMmError::Refused(abandon_loan(
                        &self.crossing,
                        self.worker(),
                        &loan,
                        None,
                        NativeProcessError::Stale,
                    )));
                }
            }
        }
        let Some(asid) = loan.asid else {
            return Err(PrepareMmError::Refused(abandon_loan(
                &self.crossing,
                self.worker(),
                &loan,
                None,
                NativeProcessError::Stale,
            )));
        };
        let Some(root) = RootGpa::page_aligned(FrameGpa::new(
            loan.request.child_tables.base & AARCH64_ROOT_ADDRESS_MASK,
        )) else {
            return Err(PrepareMmError::Refused(abandon_loan(
                &self.crossing,
                self.worker(),
                &loan,
                None,
                NativeProcessError::Stale,
            )));
        };
        let ttbr0 = (u64::from(asid.raw()) << 48)
            | (loan.request.child_tables.base & AARCH64_ROOT_ADDRESS_MASK);
        let Some(index) = owner
            .spaces
            .publish_closed(child_mm.raw().get(), ttbr0, ttbr0)
        else {
            return Err(PrepareMmError::Refused(abandon_loan(
                &self.crossing,
                self.worker(),
                &loan,
                None,
                refused(
                    NativeForkStage::SpaceIndex,
                    super::native_fork_refusal::NativeForkCause::SpacesFull,
                ),
            )));
        };
        let boxed_prepared = match FallibleBox::try_reserve() {
            Ok(slot) => slot,
            Err(_) => {
                owner.spaces.free(index);
                return Err(PrepareMmError::Refused(abandon_loan(
                    &self.crossing,
                    self.worker(),
                    &loan,
                    None,
                    NativeProcessError::Exhausted,
                )));
            }
        };
        // Every refusal before the child is published releases the root and
        // the index together (#2919 review P0-1).
        let child_space = match ClosedChildSpace::publish(
            &owner,
            index,
            loan.request.child_mm,
            layout,
            self.worker(),
        ) {
            Ok(child_space) => child_space,
            Err(e) => {
                return Err(PrepareMmError::Refused(abandon_loan(
                    &self.crossing,
                    self.worker(),
                    &loan,
                    None,
                    refused(NativeForkStage::PublishRoot, e),
                )));
            }
        };
        let scratch = match ForkScratch::bounded(
            loan.request,
            mappings.len(),
            count.child,
            count.parent,
            count.live,
            count.custody,
        ) {
            Ok(scratch) => scratch,
            Err(e) => {
                child_space.release();
                return Err(PrepareMmError::Refused(abandon_loan(
                    &self.crossing,
                    self.worker(),
                    &loan,
                    None,
                    refused(NativeForkStage::Scratch, e),
                )));
            }
        };
        // A parent COW completion the carrier has not settled refuses as
        // `CowUnsettled` (#2890, #2947); see the arm below.
        let cow = match crate::mm_portal::carrier_cow_pool() {
            Ok(cow) => cow,
            Err(e) => {
                child_space.release();
                return Err(PrepareMmError::Refused(abandon_loan(
                    &self.crossing,
                    self.worker(),
                    &loan,
                    None,
                    refused(NativeForkStage::Prepare, e),
                )));
            }
        };
        let mut custody = Vec::new();
        // Kernel memory, not an admission limit: ENOMEM (#3085). Reserved
        // before prepare_and_publish_loaned_fork so the parent's editor is
        // never released between prepare and publish (#3079).
        if custody.try_reserve_exact(count.custody).is_err() {
            child_space.release();
            return Err(PrepareMmError::Refused(abandon_loan(
                &self.crossing,
                self.worker(),
                &loan,
                None,
                refused(
                    NativeForkStage::Custody,
                    super::native_fork_refusal::NativeForkCause::KernelMemory,
                ),
            )));
        }
        // Sampled before publish locks the roots: a node bank demand names
        // the capacity it found too small (#3085).
        let nodes = owner.roots.node_capacity();
        let child = match owner.prepare_and_publish_loaned_fork_with_intent(
            loan.request,
            scratch,
            &*live,
            cow,
            self.worker(),
            fork_intent,
        ) {
            Ok(child) => {
                let _ = child_space.keep();
                child
            }
            Err(super::mm_portal::LoanedForkError::Prepare(
                carrick_core::mm::transaction::MmError::CowUnsettled,
            )) => {
                child_space.release();
                // The fork released the parent's editor. A sibling holding it
                // now may complete more: wait for its release, observed
                // first. Otherwise this is carrier work, whose answer settles
                // the MM under the carrier's own exclusion, or answers at
                // once when an editor was admitted since; the rerun decides
                // again (Busy once, then success).
                let error = match owner.fork_parent_editor(
                    loan.request.operation.mm,
                    loan.request.operation.incarnation,
                    self.worker(),
                ) {
                    Some((editor, true)) => NativeProcessError::OwnerWait(editor),
                    _ => NativeProcessError::Busy,
                };
                return Err(PrepareMmError::Refused(abandon_loan(
                    &self.crossing,
                    self.worker(),
                    &loan,
                    None,
                    error,
                )));
            }
            Err(super::mm_portal::LoanedForkError::Prepare(e)) => {
                #[cfg(all(target_os = "none", target_arch = "aarch64"))]
                let alias = {
                    use carrick_mmu_core::aarch64::owner_fork::{
                        STAGE1_TABLES_ALIAS_BASE, STAGE1_TABLES_PRIMARY_SIZE,
                    };
                    use carrick_mmu_core::owner_mmu::OwnerMmu;
                    (e == carrick_core::mm::transaction::MmError::NoMemory
                        && loan.request.child_tables.len < STAGE1_TABLES_PRIMARY_SIZE)
                        .then(|| {
                            let va = UserVa::new(
                                STAGE1_TABLES_ALIAS_BASE + loan.request.child_tables.len,
                            );
                            (
                                va,
                                Aarch64Mmu::translate(
                                    &*live,
                                    parent.root,
                                    va,
                                    carrick_mmu_core::aarch64::LeafAccess::Read,
                                    false,
                                )
                                .map(|translation| {
                                    translation.map(|translation| translation.output)
                                }),
                            )
                        })
                };
                #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
                let alias = None;
                child_space.release();
                return Err(PrepareMmError::Refused(abandon_loan(
                    &self.crossing,
                    self.worker(),
                    &loan,
                    None,
                    super::native_fork_refusal::refused_prepare(e, &loan.request, alias),
                )));
            }
            Err(super::mm_portal::LoanedForkError::Publish(e)) => {
                child_space.release();
                if matches!(e, carrick_core::mm::transaction::MmError::Core) {
                    return Err(PrepareMmError::Refused(
                        NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::ForkPublishCore,
                        ),
                    ));
                }
                return Err(PrepareMmError::Refused(match refused_publish(e, nodes) {
                    PublishRefusal::Refused(error) => {
                        abandon_loan(&self.crossing, self.worker(), &loan, Some(&*live), error)
                    }
                    // The bank is supplied with the loan returned and no
                    // MM guard held; the fork then reruns against it.
                    PublishRefusal::NodeBank(demand) => match abandon_loan(
                        &self.crossing,
                        self.worker(),
                        &loan,
                        Some(&*live),
                        NativeProcessError::Busy,
                    ) {
                        NativeProcessError::Busy => {
                            // Observed before the supply: the wake for a
                            // grant or a held window it meets (#3085).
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
                        unreturned => unreturned,
                    },
                }));
            }
        };
        custody.extend_from_slice(child.custody());
        let completion = child.completion();
        let address = AddressContext {
            mm: child_mm,
            root,
            generation: ContextGeneration::new(completion.child.incarnation()),
        };
        let prepared = boxed_prepared.put(Prepared {
            loan,
            child,
            parent: *parent,
            address,
            index,
            admitted: None,
        });
        self.reserve_prepared(&owner, &live, prepared, &custody)
    }

    fn prepared_mm(&self, prepared: &Self::PreparedMm) -> Self::Mm {
        prepared.address
    }

    fn lend_vfork_lifecycle(
        &mut self,
        lender: &Mm,
        borrower: carrick_el1_abi::VforkBorrower,
    ) -> Result<
        (
            super::native_process_runtime::LentVforkLifecycle,
            NativeLifecycleResources<'a>,
        ),
        NativeProcessError,
    > {
        let _ = lender;
        let parent_page = self.task.lifecycle_refs().map(|(page, _)| page);
        #[cfg(all(not(target_os = "none"), any(test, feature = "host-test")))]
        let parent_page = parent_page.or_else(|| {
            let address = self.task.metadata.lifecycle_page.load(Ordering::Acquire);
            // SAFETY: every host fixture owns and retains this live page for
            // the service call; zero denotes an unbound task.
            (address != 0).then(|| unsafe { &*(address as *const ThreadLifecyclePage) })
        });
        let parent_page = parent_page.ok_or(NativeProcessError::Stale)?;
        // SAFETY: the crossing is HVC #6's fork-stock venue, whose lent
        // metadata every root maps.
        unsafe {
            super::fork_loan::lend_vfork_lifecycle(
                borrower,
                self.task.metadata.lifecycle_page.load(Ordering::Acquire),
                parent_page,
                super::fork_loan::LentControls::Retained,
                |exchange| {
                    self.crossing.cross_fork_stock(
                        core::ptr::from_mut(exchange) as u64,
                        u64::from(self.worker()),
                    )
                },
                // No record or window to lend is the fork-stock capacity
                // limit, as for a fork loan.
                |_| NativeProcessError::Exhausted,
            )
        }
    }
    fn return_vfork_lifecycle(
        &mut self,
        loan: super::native_process_runtime::LentVforkLifecycle,
    ) -> Result<
        (),
        (
            NativeProcessError,
            super::native_process_runtime::LentVforkLifecycle,
        ),
    > {
        super::fork_loan::return_vfork_lifecycle(loan, |exchange| {
            self.crossing.cross_fork_stock(
                core::ptr::from_mut(exchange) as u64,
                u64::from(self.worker()),
            )
        })
    }
    fn prepared_context(&self, prepared: &Self::PreparedMm) -> AddressContext<RootGpa> {
        prepared.address
    }

    fn child_lifecycle(&self, prepared: &Self::PreparedMm) -> NativeLifecycleResources<'a> {
        unsafe {
            NativeLifecycleResources {
                page: &*(prepared.loan.lifecycle.page.raw() as *const ThreadLifecyclePage),
                controls: core::slice::from_raw_parts(
                    prepared.loan.lifecycle.controls.raw() as *const ThreadControlSlot,
                    carrick_el1_abi::THREAD_POOL_ENTRIES + 1,
                ),
            }
        }
    }

    fn commit_mm(
        &mut self,
        mut prepared: Self::PreparedMm,
    ) -> Result<Self::Born, (NativeProcessError, Self::PreparedMm)> {
        let result = self
            .portal()
            .map_err(NativeProcessError::from)
            .and_then(|owner| {
                prepared
                    .child
                    .commit(&owner, self.worker())
                    .map_err(|e| refused(NativeForkStage::Commit, e))
            });
        match result {
            Ok(_) => match prepared.admitted.take() {
                Some(admitted) => Ok(Born { admitted }),
                None => Err((NativeProcessError::Stale, prepared)),
            },
            Err(e) => Err((e, prepared)),
        }
    }

    fn commit_child(
        &mut self,
        mut prepared: Self::PreparedMm,
        _child_task: core::num::NonZeroU64,
        _child_execution: core::num::NonZeroU64,
        child_entry_task: carrick_core_abi::EntryTaskKey,
    ) -> Result<Self::Born, (NativeProcessError, Self::PreparedMm)> {
        let Some(admitted) = prepared.admitted.as_mut() else {
            return Err((NativeProcessError::Stale, prepared));
        };
        let Some(commit) = admitted.commit.with_child_entry_task(child_entry_task) else {
            return Err((NativeProcessError::Invalid, prepared));
        };
        admitted.commit = commit;
        self.commit_mm(prepared)
    }

    fn abort_mm(
        &mut self,
        mut prepared: Self::PreparedMm,
    ) -> Result<(), (NativeProcessError, Self::PreparedMm)> {
        let owner = match self.portal() {
            Ok(owner) => owner,
            Err(e) => return Err((e.into(), prepared)),
        };
        let words = match self.live_words(&prepared.parent) {
            Ok(words) => words,
            Err(e) => return Err((e, prepared)),
        };
        if let Err(e) = prepared.child.abort(&owner, &*words, self.worker()) {
            return Err((refused(NativeForkStage::Abort, e), prepared));
        }
        owner.spaces.free(prepared.index);
        if !super::fork_loan::scrub_tables(&*words, &prepared.loan) {
            return Err((
                NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ForkAbortScrub),
                prepared,
            ));
        }
        if !abort_loan(&self.crossing, self.worker(), &prepared.loan) {
            return Err((
                NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ForkAbortLoan),
                prepared,
            ));
        }
        Ok(())
    }

    fn settle_mm(&mut self, born: Self::Born) -> Result<(), (NativeProcessError, Self::Born)> {
        if let Err(admitted) = born.admitted.consume(&self.crossing, self.slot, self.zone) {
            return Err((
                NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ForkSettleCustody),
                Born { admitted },
            ));
        }
        Ok(())
    }

    fn copy_status(
        &mut self,
        parent: &Self::Mm,
        address: UserVa,
        status: LinuxWaitStatus,
    ) -> Result<(), NativeProcessError> {
        let bytes = status.raw().to_ne_bytes();
        self.copy_signal_bytes(parent, address, &bytes)
    }

    fn quarantine_prepared(&mut self, prepared: Self::PreparedMm) {
        core::mem::forget(prepared);
        fatal();
    }

    fn quarantine_owed_abort(&mut self, owed: super::native_process_runtime::OwedForkAbort) {
        core::mem::forget(owed);
        fatal();
    }

    fn quarantine_fork(
        &mut self,
        prepared: NativeForkPreparation<'a, Self::Mm, Self::PreparedMm, Aarch64ParkedContext>,
    ) {
        core::mem::forget(prepared);
        fatal();
    }

    fn quarantine_born(&mut self, born: Self::Born) {
        core::mem::forget(born);
        super::dispatch::invalid_completion(super::dispatch::NativeInvariant::PhysicalCustody(
            super::dispatch::PhysicalCustodyInvariant::ForkCustodyRefused,
        ));
    }

    fn vacate_terminal_space(
        &mut self,
        source: BornInZoneSource<'a, Aarch64ParkedContext>,
    ) -> Result<(), NativeFailure> {
        if !core::ptr::eq(source.zone, self.zone) || source.slot != self.slot {
            return Err(NativeFailure::Stale);
        }
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let idle = self.zone.spaces.idle_ttbr();
            if idle == 0 {
                return Err(NativeFailure::Quarantined);
            }
            crate::sched::ThreadCpu::set_translation(&mut crate::sched::HardwareCpu, idle, idle);
        }
        Ok(())
    }

    fn release_terminal_space(&mut self, source: BornInZoneSource<'a, Aarch64ParkedContext>) {
        // No HVF waiter parks on the fork stock's release (ARM tables come
        // from per-MM arenas): a retiring space's quarantine returns at the
        // next drain, and nothing waits for it sooner.
        let _ = source.zone.release_space(source.slot);
    }

    fn retire_mm(&mut self, mm: Self::Mm) {
        let binding = common_entry::execution_binding(self.task);
        let source = carrick_el1_abi::BornInZoneSource {
            zone: self.zone,
            slot: self.slot,
        };
        if !carrick_core::entry::terminal_matches(
            binding,
            source,
            carrick_sched_core::TerminalPhase::PendingRetirement,
        ) || binding.mm.raw() != mm.mm.raw().get()
        {
            fatal();
        }
        let Some(index) = self.zone.spaces.find(binding.mm.raw()) else {
            fatal();
        };
        self.zone.spaces.close(index);
        let Some(mut retire) = carrick_el1_abi::NativeChildRetire::new(binding, mm) else {
            fatal();
        };
        if self
            .crossing
            .cross_child_retire(&raw mut retire as u64, u64::from(self.worker()))
            .is_err()
            || !matches!(retire.take(binding, mm), Some(Ok(())))
        {
            fatal();
        }
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let live = carrick_el1::isa::aarch64::hardware_live_ttbr();
            let idle = self.zone.spaces.idle_ttbr();
            if live & AARCH64_ROOT_ADDRESS_MASK != mm.root.address().raw() || idle == 0 {
                fatal();
            }
            crate::sched::ThreadCpu::set_translation(&mut crate::sched::HardwareCpu, idle, idle);
            crate::sched::ThreadCpu::invalidate_asid(&mut crate::sched::HardwareCpu, live);
        }
        self.zone.release_space(self.slot);
        RETIRED_SPACES.push(super::retired_spaces::RetiredSpace {
            carrier: self.carrier,
            zone: core::ptr::from_ref(self.zone).addr(),
            roots: core::ptr::from_ref(self.roots).addr(),
            mm: ReservationMm::new(binding.mm.raw()).unwrap_or_else(|| fatal()),
        });
        // The final child may be the run's last fork. Once its translation
        // has been released, let the shared MM owner retire the closed root
        // now; a still-borrowed root remains in the existing retirement queue.
        {
            let owner = self.portal().unwrap_or_else(|_| fatal());
            let _retained_for_later_drain = RETIRED_SPACES.drain_portal(
                &owner,
                self.zone,
                carrick_sched_core::ZONE_SLOTS,
                self.worker(),
            );
        }
        // The portal borrow ends before physical table/lifecycle clearing.
        if self
            .crossing
            .cross_child_reclaim(
                ReservationMm::new(binding.mm.raw()).unwrap_or_else(|| fatal()),
                u64::from(self.worker()),
            )
            .is_err()
        {
            fatal();
        }
    }

    /// On a carrier whose owner alone writes signal frames (the soft
    /// carrier), a frame reaches only an MM its portal admitted
    /// (`access_user_target`): a root opened on the legacy venue has none.
    /// HVF and x86 carriers deliver to every MM they run.
    fn signal_frames_reach(&self, mm: &Mm) -> bool {
        self.signal_frames.reaches(|| self.owner_reaches(mm))
    }

    /// The owner's user copies (`access_user_target`) work only through the
    /// MM's portal admission, on every carrier. A root the portal never
    /// admitted (the soft carrier's root, #2645 slice D; an HVF root with the
    /// descriptor lane off) has no owner to finish or prepare its copies.
    #[inline(never)]
    fn owner_reaches(&self, mm: &Mm) -> bool {
        self.portal().is_ok_and(|owner| {
            ReservationMm::new(mm.mm.raw().get())
                .is_some_and(|key| owner.admitted_handle(key, self.worker()).is_ok())
        })
    }

    #[inline(never)]
    fn copy_signal_bytes(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        self.access_user_target(
            mm,
            address,
            carrick_guest_arch::GuestLen::new(bytes.len() as u64),
            UserAccess::Write(HeldWrite::Bytes(bytes), Supply::Refuses),
            None,
        )
    }
    fn access_owned(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        len: carrick_guest_arch::GuestLen,
        access: UserAccess<'_>,
        turn: Option<&mut carrick_sched_core::ForkIntentSlot>,
    ) -> Result<(), NativeProcessError> {
        self.access_user_target(mm, address, len, access, turn)
    }
    fn copyout_fault(
        &self,
        address: UserVa,
    ) -> Option<(carrick_guest_arch::FaultInfo, NonZeroU64)> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let slots = unsafe {
                &*(carrick_el1_abi::EL1_MM_PORTAL_BASE as *const carrick_el1_abi::MmPortalSlots)
            };
            let slot = slots.grant(usize::from(self.slot.raw()))?;
            let mm = self.task.mm.key.load(Ordering::Acquire);
            // The lane's one published demand, named by the page it selected:
            // a copy that straddles into a later page selects that page, not
            // the copy's first address. A backing demand is a missing page; a
            // COW demand (a native child's inherited page, #2976) is a write
            // the live leaf refuses.
            let _ = address;
            let (sequence, window, demand) = slot.pending_native_demand(mm)?;
            Some((
                carrick_guest_arch::FaultInfo {
                    address: UserVa::new(window.fault_page),
                    access: carrick_guest_arch::Access::Write,
                    cause: match demand {
                        carrick_el1_abi::NativeDemand::Backing => {
                            carrick_guest_arch::FaultCause::Translation
                        }
                        carrick_el1_abi::NativeDemand::Cow => {
                            carrick_guest_arch::FaultCause::Permission
                        }
                    },
                },
                NonZeroU64::new(sequence)?,
            ))
        }
        #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
        {
            let _ = address;
            None
        }
    }
    fn fault_lane(&self) -> Option<&carrick_el1_abi::PortalGrantSlot> {
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            // SAFETY: boot maps the initialized per-CPU portal slots at EL1_MM_PORTAL_BASE.
            let slots = unsafe {
                &*(carrick_el1_abi::EL1_MM_PORTAL_BASE as *const carrick_el1_abi::MmPortalSlots)
            };
            slots.grant(usize::from(self.slot.raw()))
        }
        #[cfg(all(test, not(target_os = "none")))]
        {
            test_fault_lane::get(self.slot)
        }
        #[cfg(not(any(test, all(target_os = "none", target_arch = "aarch64"))))]
        {
            None
        }
    }
    fn copy_syscall_output(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        if self.task.mm.key.load(Ordering::Acquire) != mm.mm.raw().get() {
            return Err(NativeProcessError::Stale);
        }
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let ttbr0 = carrick_el1::isa::aarch64::hardware_live_ttbr();
            if ttbr0 & AARCH64_ROOT_ADDRESS_MASK != mm.root.address().raw() {
                return Err(NativeProcessError::Stale);
            }
        }
        let mut copy = crate::lifecycle::LinuxUserCopy(crate::file::ValidatedCopy {
            task: self.task,
            validator: &crate::file::HardwareValidator,
        });
        if carrick_personality_linux::lifecycle::UserCopy::copy_out(&mut copy, address, bytes)
            .is_done()
        {
            Ok(())
        } else {
            Err(NativeProcessError::Fault)
        }
    }
    fn copy_syscall_input(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        bytes: &mut [u8],
    ) -> Result<(), NativeProcessError> {
        if self.task.mm.key.load(Ordering::Acquire) != mm.mm.raw().get() {
            return Err(NativeProcessError::Stale);
        }
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let ttbr0 = carrick_el1::isa::aarch64::hardware_live_ttbr();
            if ttbr0 & AARCH64_ROOT_ADDRESS_MASK != mm.root.address().raw() {
                return Err(NativeProcessError::Stale);
            }
        }
        let mut copy = crate::file::ValidatedCopy {
            task: self.task,
            validator: &crate::file::HardwareValidator,
        };
        if crate::file::UserCopy::copy_in(&mut copy, bytes, address.raw()) {
            Ok(())
        } else {
            Err(NativeProcessError::Fault)
        }
    }
    fn copy_siginfo(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        info: &carrick_syscall_abi::LinuxSiginfo,
    ) -> Result<(), NativeProcessError> {
        // SAFETY: this canonical initialized ABI record owns all wire bytes.
        let bytes = unsafe {
            core::slice::from_raw_parts(info as *const _ as *const u8, core::mem::size_of_val(info))
        };
        self.copy_signal_bytes(mm, address, bytes)
    }
    fn wake_effects(&mut self, effects: WakeEffects) {
        crate::sched::object_wait::deliver_wake_effects(self.zone, self.slot, effects);
    }
    fn request_ingress_producer_boundary(&mut self) {
        self.task.linux.mark_pending_host_work();
    }
    // The fork frame gate charges this frame by name.
    #[inline(never)]
    fn fork_fd_table(
        &mut self,
        parent_table: u64,
        child_table: u64,
    ) -> Result<(), NativeProcessError> {
        super::file_table::fork_native_namespace(
            self.crossing.fd_map(),
            self.crossing.open_table(),
            self.crossing.ipc_binding(),
            parent_table,
            child_table,
        )
    }
    fn retire_fd_table(&mut self, table: u64) {
        super::file_table::retire_native_namespace(
            self.crossing.fd_map(),
            self.crossing.open_table(),
            self.crossing.ipc_binding(),
            table,
            self.task,
        )
        .unwrap_or_else(|_| fatal());
    }
}

pub fn cross_root_exit<X: ForkStockCrossing>(
    crossing: &mut X,
    task: &CurrentTask,
    status: LinuxWaitStatus,
    worker: u32,
) -> Result<(), NativeProcessError> {
    let binding = common_entry::execution_binding(task);
    let exit = carrick_core_abi::NativeRootExit::new(
        binding,
        status
            .terminal_status()
            .map_err(|_| NativeProcessError::Invalid)?,
    )
    .ok_or(NativeProcessError::Invalid)?;
    crossing.cross_root_exit(&exit as *const _ as u64, u64::from(worker))
}

#[track_caller]
fn fatal() -> ! {
    carrick_el1::ring_fatal!(
        carrick_el1_abi::EntryBindingFatalReason::EntryBinding,
        "el1_linux::aarch64_process",
        "native aarch64 process service failure"
    )
}

/// Host tests' stand-in for the boot-mapped per-CPU portal: the lane slots a
/// test's fault policy published to, by CPU slot.
#[cfg(all(test, not(target_os = "none")))]
pub(crate) mod test_fault_lane {
    std::thread_local! {
        static LANES: core::cell::Cell<*const carrick_el1_abi::MmPortalSlots> =
            const { core::cell::Cell::new(core::ptr::null()) };
    }
    /// Name `slots` as this thread's per-CPU portal until the next call. The
    /// test keeps `slots` alive while any service of this thread may read it.
    pub(crate) fn set(slots: Option<&carrick_el1_abi::MmPortalSlots>) {
        LANES.with(|lanes| lanes.set(slots.map_or(core::ptr::null(), core::ptr::from_ref)));
    }
    pub(crate) fn get<'a>(
        slot: carrick_sched_core::SlotId,
    ) -> Option<&'a carrick_el1_abi::PortalGrantSlot> {
        let slots = LANES.with(core::cell::Cell::get);
        // SAFETY: `set`'s caller keeps the named portal alive while services
        // of this thread run (test-only).
        unsafe { slots.as_ref() }?.grant(usize::from(slot.raw()))
    }
}
