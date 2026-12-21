//! Native process custody over the shared guest owner and compact zone.
//! Root admission adopts the existing execution incarnation as a local process
//! incarnation; it does not import a host TaskSerial or launcher credentials.
extern crate alloc;
mod fold_marker;
mod futex;
mod service;
mod vfork_loans;
pub use futex::private_anonymous_futex_mapping;
pub(crate) mod thread_stock;
use super::{
    native_fork_refusal::{NativeForkStage, at_busy_site, busy},
    native_process_custody::{ProcessResources, ProcessWake, RetainedProcessCustody},
    native_process_entry::{self, CopiedWaitOutcome, ForkTryError, PreparedFork, WaitWork},
    native_process_signals::{NativeExitSignals, NativeProcessSignals},
    process_owner::{GuestProcessOwner, GuestTask, GuestTaskMetadata, NativeProcessCustody},
};
use alloc::{boxed::Box, collections::BTreeMap, string::String, sync::Arc, vec, vec::Vec};

/// Compact sorted-vector map for tiny per-process / per-wait tables in the
/// ring image, avoiding per-`(K, V)` `BTreeMap` monomorphization bloat (#3405).
struct SmallMap<K, V>(Vec<(K, V)>);

impl<K, V> Default for SmallMap<K, V> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<K: Ord, V> SmallMap<K, V> {
    const fn new() -> Self {
        Self(Vec::new())
    }
    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.len()
    }
    fn clear(&mut self) {
        self.0.clear();
    }
    fn get(&self, key: &K) -> Option<&V> {
        let index = self.0.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(&self.0[index].1)
    }
    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let index = self.0.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(&mut self.0[index].1)
    }
    fn contains_key(&self, key: &K) -> bool {
        self.0.binary_search_by(|(k, _)| k.cmp(key)).is_ok()
    }

    fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.0.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(index) => Some(core::mem::replace(&mut self.0[index].1, value)),
            Err(index) => {
                self.0.insert(index, (key, value));
                None
            }
        }
    }
    fn get_or_insert_with(&mut self, key: K, f: impl FnOnce() -> V) -> &mut V {
        match self.0.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(index) => &mut self.0[index].1,
            Err(index) => {
                self.0.insert(index, (key, f()));
                &mut self.0[index].1
            }
        }
    }
    fn remove(&mut self, key: &K) -> Option<V> {
        let index = self.0.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(self.0.remove(index).1)
    }
    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.0.iter().map(|(k, v)| (k, v))
    }
}

/// Compact sorted-vector set for tiny wait-tracking sets in the ring image (#3405).
struct SmallSet<K>(Vec<K>);

impl<K: Ord> SmallSet<K> {
    const fn new() -> Self {
        Self(Vec::new())
    }
    fn insert(&mut self, key: K) -> bool {
        match self.0.binary_search(&key) {
            Ok(_) => false,
            Err(index) => {
                self.0.insert(index, key);
                true
            }
        }
    }
    fn remove(&mut self, key: &K) -> bool {
        match self.0.binary_search(key) {
            Ok(index) => {
                self.0.remove(index);
                true
            }
            Err(_) => false,
        }
    }
}
use carrick_el1::lock::SpinLock;
use carrick_el1_abi::{
    BornInZoneSource, CurrentTask, EntryHandoffReceipt, EntryIdentity, EntryRef, ExecutionBinding,
    Lifecycle, ThreadControlSlot, ThreadLifecyclePage,
};
use carrick_guest_arch::{AddressContext, MmGeneration, ProcessContext, RootGpa, UserVa};
use carrick_personality_linux::ipc::namespace::{
    IpcError, IpcNamespace, MsgrcvOutcome, MsgsndOutcome, SemopOutcome,
};
use carrick_personality_linux::lifecycle::LinuxWaitStatus;
use carrick_personality_linux::{
    abi::entry::SyscallResult,
    ipc::{
        IpcOutcome, LinuxMsginfo, LinuxMsqidDs, LinuxSembuf, LinuxSemidDs, LinuxSeminfo,
        MsgrcvResult, ProcessIpcVenue,
    },
    lifecycle::{
        LifecycleOutcome, LinuxWaitOptions, ProcessForkChildTid, ProcessForkParent, ProcessNative,
        ProcessWaitId, ProcessWaitPid,
    },
};
#[cfg(test)]
use carrick_sched_core::BoundedSpin;
use carrick_sched_core::object_wait::OwnerEntry;
use carrick_sched_core::process::{
    ChildExitSignal, TaskId, TaskIdentity, TaskKey, TaskRusage, TaskSerial, WaitTarget,
};
use carrick_sched_core::process::{
    birth::BirthAttachment,
    exit::ExitMember,
    identity_allocator::{
        ClaimKind, InternalIdentity, NamespaceTable, SerialAllocator, VisibleIdentity,
        VisibleNamespace,
    },
    wait::{TaskWakeGeneration, WaitJobControl, WaitQuery, WaitSelection},
};
use carrick_sched_core::{Handback, RecordRef, SlotId, ThreadIdentity, WakeEffects, ZoneTables};
use core::{
    num::{NonZeroU32, NonZeroU64},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

/// Linux's opaque unsigned-int entropy flags. Unknown bits reach the shared
/// handler so EINVAL is decided before output preparation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeEntropyFlags(u32);
impl NativeEntropyFlags {
    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Register adaptation ends at this typed ISA-to-shared boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeEntropyArgs {
    pub address: UserVa,
    pub length: carrick_guest_arch::GuestLen,
    pub flags: NativeEntropyFlags,
}

/// Bound the request; the exact-MM owner prepares its accessible prefix.
/// A missing hardware leaf can still be a valid lazy or COW output mapping.
pub fn native_entropy_stage(
    args: NativeEntropyArgs,
) -> (
    UserVa,
    usize,
    NativeEntropyFlags,
    carrick_guest_arch::GuestLen,
) {
    let capacity =
        args.length
            .raw()
            .min(carrick_core_abi::service::entropy::MAX_ENTROPY_BYTES as u64) as usize;
    let capacity = if carrick_guest_arch::lower_half_range(args.address.raw(), capacity as u64) {
        capacity
    } else {
        0
    };
    (args.address, capacity, args.flags, args.length)
}

/// Who settles a closing member's installed IPC adapter operation (#2620).
/// The member's own owner entry settles an object park and retires; it
/// never replays the parked call. A retained service settles its adapter at
/// its own service checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClosingAdapterOwner {
    /// No adapter operation is installed.
    None,
    /// An in-ring object park (a ring `epoll_pwait`, pipe or eventfd wait)
    /// woken or interrupted by the close; the entry cancels the operation.
    ObjectPark,
    /// A retained service holds the operation and owns its settlement.
    RetainedService,
}

impl ClosingAdapterOwner {
    /// Whether the member retires at this owner entry rather than running
    /// its saved call again.
    const fn retires_at_owner_entry(self) -> bool {
        matches!(self, Self::None | Self::ObjectPark)
    }
}

/// Outcome of re-entering the shared process owner after an ISA switches in
/// a record with retained lifecycle work.
pub enum NativeResume {
    NoPending,
    /// The retained checkpoint already records the syscall instruction.
    RetrySavedSyscall,
    /// Physical supply completed for user memory needed to stage the current
    /// syscall. Re-enter the exact SVC instruction instead of returning to
    /// EL0 after it.
    RetrySyscall,
    Returned(SyscallResult),
    Left(Option<LinuxWaitStatus>),
    Invalid,
}
/// Last native-service owner entered by this admitted dispatch. Diagnostic
/// provenance only: it grants no binding, retry or completion authority.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NativeServicePhase {
    #[default]
    Unspecified,
    Capability,
    Payload,
    Member,
    Birth,
    Mm,
    Bind,
    Publication,
    Notice,
    Park,
    Completion,
    Settlement,
}
// Empty-checkpoint hint only; masks and contexts remain in their exact owners.
static NATIVE_SIGNAL_CONTINUATIONS: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
const LOCK_SPINS: u32 = 100_000;

fn signal_record_exists<C: ProcessContext>(zone: &ZoneTables<C>, record: RecordRef) -> bool {
    if zone.live(record).is_some() {
        return true;
    }
    let retained = zone.record(record.id);
    if retained.incarnation() == record.incarnation
        && retained.claim() == carrick_sched_core::Claim::Free
        && retained.home().is_none()
        && retained.has_native_execution_owner()
        && !retained.is_cancelled()
    {
        return true;
    }
    retained.incarnation() == record.incarnation
        && retained.claim() == carrick_sched_core::Claim::Free
        && retained.home().is_some_and(|slot| {
            zone.slot(slot).current().is_none() && zone.slot(slot).host_record() == Some(record.id)
        })
}

#[derive(Default)]
pub(super) struct PendingSignalWakes {
    interrupts: Vec<RecordRef>,
    wake_channels: Vec<Arc<WaitChannel>>,
    fatal_signal_work: bool,
}

impl PendingSignalWakes {
    fn is_empty(&self) -> bool {
        self.interrupts.is_empty() && self.wake_channels.is_empty() && !self.fatal_signal_work
    }
}

enum SignalWakeScope {
    /// `kill()` just enqueued a process-directed signal: kick every member
    /// that can take a deliverable signal (restricted to members not blocking
    /// `sig` when a preferred member is named), plus publish the process wait
    /// channel.
    Enqueued(Option<carrick_signal_core::policy::Signal>),
    /// A member retired with process-directed signals remaining (#3981):
    /// re-offer them to every remaining live member that does not block one of
    /// them, without disturbing members that block all remaining signals or
    /// waking solely for unrelated signals.
    ProcessPending(carrick_signal_core::SignalSet),
}

/// Collect eligible member interrupts and wait-channel wakes for a
/// process-directed signal while `graph` is held. Shared by `kill()`,
/// `retire_thread_identity()`, and `fold_host_receipts()` (#3981).
#[inline(never)]
fn collect_signal_member_wakes<'a, M: Clone, C: ProcessContext>(
    graph: &Graph<'a, M, C>,
    target_key: TaskKey,
    target_signals: &NativeProcessSignals<'a, carrick_personality_linux::abi::signal::LinuxSiginfo>,
    zone: &'a ZoneTables<C>,
    scope: SignalWakeScope,
    excluded: &[RecordRef],
    wakes: &mut PendingSignalWakes,
) {
    let mut wake_target = false;
    if let Ok(row) = graph.owner.task(target_key) {
        let is_init = row.metadata().namespace_pid == 1;
        row.native().resources().for_each_live_signal_member(
            target_key,
            zone,
            |signal_record, zone_record, control| {
                if excluded.contains(&signal_record)
                    || zone_record.is_some_and(|record| excluded.contains(&record))
                {
                    return;
                }
                let mask = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                    carrick_signal_core::SignalSet::from_bits(control.blocked().0),
                );
                let should_wake = match scope {
                    SignalWakeScope::Enqueued(preferred_signal) => {
                        wakes.fatal_signal_work |= target_signals
                            .has_default_terminating_deliverable_with_init(
                                signal_record,
                                mask,
                                is_init,
                            );
                        preferred_signal.is_none_or(|signal| !mask.contains(signal))
                            && target_signals.has_deliverable_with_init(
                                signal_record,
                                mask,
                                is_init,
                            )
                    }
                    SignalWakeScope::ProcessPending(remaining) => {
                        if graph.exiting_raw(&signal_record) {
                            false
                        } else {
                            wakes.fatal_signal_work |= target_signals
                                .has_default_terminating_process_pending_with_init(
                                    remaining, mask, is_init,
                                );
                            target_signals
                                .has_deliverable_process_pending_with_init(remaining, mask, is_init)
                        }
                    }
                };
                if should_wake {
                    wake_target = true;
                    if let Some(zone_record) = zone_record
                        && !wakes.interrupts.contains(&zone_record)
                    {
                        wakes.interrupts.push(zone_record);
                    }
                }
            },
        );
    }
    if wake_target {
        for channel in graph.pending.ipc_channels(&target_key) {
            if !wakes
                .wake_channels
                .iter()
                .any(|existing| Arc::ptr_eq(existing, &channel))
            {
                wakes.wake_channels.push(channel);
            }
        }
    }
    let publish_process_channel = match scope {
        SignalWakeScope::Enqueued(_) => true,
        SignalWakeScope::ProcessPending(_) => wake_target,
    };
    if publish_process_channel
        && let Some(channel) = graph
            .owner
            .task(target_key)
            .ok()
            .and_then(|t| t.native().resources().channel.clone())
        && !wakes
            .wake_channels
            .iter()
            .any(|existing| Arc::ptr_eq(existing, &channel))
    {
        wakes.wake_channels.push(channel);
    }
}

fn interrupt_member_wait<
    'a,
    M: Clone,
    C: ProcessContext,
    S: NativeProcessService<'a, C, Mm = M>,
>(
    runtime: &NativeProcessRuntime<'a, M, C>,
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    service: &mut S,
    record: RecordRef,
    #[cfg(test)] probe: Option<&(dyn Fn(u32) + Sync)>,
) -> Result<(), NativeFailure> {
    runtime.cancel_service(record, slot, service)?;
    if !runtime.graph.lock().has_member_wait(&record) {
        let mut effects = WakeEffects::default();
        let passes = carrick_sched_core::OwedPasses::new();
        let claimed = zone.interrupt_parked_futex(
            record,
            slot,
            carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64,
            &NativeBucketWait {
                lifetime: core::marker::PhantomData,
                #[cfg(test)]
                probe,
            },
            &mut effects,
            &passes,
        );
        service.send_owed_passes(passes);
        if claimed {
            service.wake_effects(effects);
            return Ok(());
        }
    }
    request_signal_reschedule(zone, service, record);
    Ok(())
}

fn request_signal_reschedule<'a, C: ProcessContext, S: NativeProcessService<'a, C>>(
    zone: &ZoneTables<C>,
    service: &mut S,
    record: RecordRef,
) {
    if !signal_record_exists(zone, record) {
        return;
    }
    let owned = zone.record(record.id);
    let target = match owned.claim() {
        carrick_sched_core::Claim::OnCpu { slot, .. }
        | carrick_sched_core::Claim::OnCpuRequested { slot, .. } => Some(slot),
        carrick_sched_core::Claim::Free => owned.home(),
        _ => None,
    };
    if let Some(slot) = target {
        let mut effects = WakeEffects::default();
        effects.request_reschedule(slot);
        service.wake_effects(effects);
    }
}

fn publish_signal_channel<'a, C: ProcessContext, S: NativeProcessService<'a, C>>(
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    service: &mut S,
    channel: &Arc<WaitChannel>,
    #[cfg(test)] probe: Option<&(dyn Fn(u32) + Sync)>,
) -> Result<(), NativeFailure> {
    let address = WaitChannel::address(channel);
    let guard = zone.short_lock(
        ZoneTables::<C>::bucket_of_with_context(channel.mm, address),
        &NativeBucketWait {
            lifetime: core::marker::PhantomData,
            #[cfg(test)]
            probe,
        },
    );
    channel
        .generation
        .publish()
        .map_err(|_| NativeFailure::Exhausted)?;
    let mut effects = WakeEffects::default();
    zone.wake_placed(
        guard,
        channel.mm,
        address,
        u32::MAX,
        u32::MAX,
        slot,
        &mut effects,
    );
    service.wake_effects(effects);
    Ok(())
}

fn owned_control<'a>(
    page: &'a ThreadLifecyclePage,
    leader: &'a ThreadControlSlot,
    address: u64,
) -> Option<&'a ThreadControlSlot> {
    if leader as *const _ as u64 == address {
        return Some(leader);
    }
    for index in 0..page.entry_count() {
        let (generation, state) = page.state(index)?;
        if !matches!(
            state,
            carrick_el1_abi::EntryState::Born | carrick_el1_abi::EntryState::Published
        ) {
            continue;
        }
        let entry = EntryRef::new(index as u32, generation);
        if page.control_address(entry) == Some(address) {
            // SAFETY: the retained lifecycle owner licenses this address for
            // this live entry. Stock is not reclaimed while the entry is live.
            let control = unsafe { &*(address as *const ThreadControlSlot) };
            return (control.entry() == Some(entry)).then_some(control);
        }
    }
    None
}

/// Retained private task metadata. Slot zero belongs to a host-admitted leader;
/// shared pool births use the exact entry index plus one, including fork leaders.
#[derive(Clone, Copy)]
pub struct NativeLifecycleResources<'a> {
    pub page: &'a ThreadLifecyclePage,
    pub controls: &'a [ThreadControlSlot],
}

/// The lifecycle record and control window a carrier lent to one borrowing
/// vfork child (#3799, the director's option (A)): the child runs on its
/// lender's MM and owns only this record. Not `Clone`: the loan is returned
/// once ([`NativeProcessService::return_vfork_lifecycle`]) or moves to the
/// child's own MM at its exec commit. Made only from the carrier's answered
/// lend record, for the borrower the request named.
///
/// Only the neutral runtime makes, reads or spends one. Another crate
/// names the type in a service signature and nothing more: it cannot read
/// an answer into a loan,
///
/// ```compile_fail,E0624
/// use carrick_el1_abi::{VforkBorrower, VforkLifecycleExchange};
/// use carrick_el1_linux::native_process_runtime::LentVforkLifecycle;
/// let borrower = VforkBorrower::from_wire(0x1_0000_0002).unwrap();
/// let answer = VforkLifecycleExchange::lend(borrower);
/// let _ = LentVforkLifecycle::from_answer(borrower, &answer);
/// ```
///
/// build one from parts,
///
/// ```compile_fail,E0451
/// use carrick_el1_linux::native_process_runtime::LentVforkLifecycle;
/// let _ = LentVforkLifecycle {
///     id: core::num::NonZeroU64::MIN,
///     borrower: todo!(),
///     lifecycle: todo!(),
/// };
/// ```
///
/// or derive a return request from one it was handed:
///
/// ```compile_fail,E0624
/// use carrick_el1_linux::native_process_runtime::LentVforkLifecycle;
/// fn forge(loan: &LentVforkLifecycle) {
///     let _ = loan.return_request();
/// }
/// ```
#[derive(Debug)]
pub struct LentVforkLifecycle {
    id: NonZeroU64,
    borrower: carrick_el1_abi::VforkBorrower,
    lifecycle: carrick_el1_abi::ForkLifecycleLoan,
}

impl LentVforkLifecycle {
    /// Read the carrier's answer to `borrower`'s lend request. `None` for a
    /// record the carrier never answered (a crossing integrity fault), or
    /// one answered for another borrower than the request named.
    pub(crate) fn from_answer(
        borrower: carrick_el1_abi::VforkBorrower,
        answer: &carrick_el1_abi::VforkLifecycleExchange,
    ) -> Option<Result<Self, carrick_el1_abi::ForkStockRefusal>> {
        if !answer.names(borrower) {
            return None;
        }
        Some(answer.take_lend()?.map(|(id, lifecycle, _)| Self {
            id,
            borrower,
            lifecycle,
        }))
    }
    /// A host fixture's loan: its venue double lends heap storage, which
    /// the wire record's aperture check would refuse.
    #[cfg(all(not(target_os = "none"), any(test, feature = "host-test")))]
    pub(crate) fn for_host_fixture(
        id: NonZeroU64,
        borrower: carrick_el1_abi::VforkBorrower,
    ) -> Self {
        Self {
            id,
            borrower,
            lifecycle: carrick_el1_abi::ForkLifecycleLoan::ARM_DEFAULT,
        }
    }
    /// The borrower the loan was made for, for the host fixture's venue.
    #[cfg(all(not(target_os = "none"), any(test, feature = "host-test")))]
    pub(crate) fn borrower(&self) -> carrick_el1_abi::VforkBorrower {
        self.borrower
    }
    pub(crate) fn lifecycle(&self) -> carrick_el1_abi::ForkLifecycleLoan {
        self.lifecycle
    }
    /// The return request for exactly this loan and borrower.
    pub(crate) fn return_request(&self) -> carrick_el1_abi::VforkLifecycleExchange {
        carrick_el1_abi::VforkLifecycleExchange::return_loan(self.id, self.borrower)
    }
    /// Consume the loan against the carrier's answer to its return request.
    /// A refused or unanswered return hands the loan back unchanged.
    pub(crate) fn returned(
        self,
        answer: &carrick_el1_abi::VforkLifecycleExchange,
    ) -> Result<(), (Option<carrick_el1_abi::ForkStockRefusal>, Self)> {
        match answer.take_return(self.id) {
            Some(Ok(())) => Ok(()),
            Some(Err(refusal)) => Err((Some(refusal), self)),
            None => Err((None, self)),
        }
    }
}

/// The MM an exec's caller ran on (#3799 step 7). A borrowing vfork child's
/// predecessor is its lender's MM: the exec commit leaves it open and
/// installed for the lender, and nothing of it is retired.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeExecPredecessor {
    /// The caller's own MM: closed and retired by the commit.
    Owned(AddressContext<RootGpa>),
    /// The lender's MM a vfork child borrowed: the commit only leaves it.
    Borrowed(AddressContext<RootGpa>),
}

impl NativeExecPredecessor {
    pub fn address(self) -> AddressContext<RootGpa> {
        match self {
            Self::Owned(address) | Self::Borrowed(address) => address,
        }
    }
}
impl<'a> NativeLifecycleResources<'a> {
    pub fn born_slot(&self, entry: EntryRef) -> Option<&'a ThreadControlSlot> {
        self.page.pool_control(self.controls, entry.index())
    }
}
/// Select the execution venue for an EL1 exit through [`carrick_el1::substrate::sched::NativeEntryVenue`].
/// Both `OwnerEntry::Syscall` and `OwnerEntry::Exception` service parks belong
/// only to `NativeEntryVenue::NativeProcess(_)`; a host-loaded `SignalOwner`
/// keeps its host executor for forwarded syscalls, IRQ host work and first-touch
/// supply, and delivers declined permission faults in-ring.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) fn native_entry_owned(
    source: BornInZoneSource<'_, carrick_el1_abi::Aarch64ParkedContext>,
    current: &CurrentTask,
    page: &ThreadLifecyclePage,
    control: &ThreadControlSlot,
    entry: OwnerEntry,
) -> bool {
    let venue = carrick_el1::substrate::sched::NativeEntryVenue::select_service_with_lifecycle(
        source.zone,
        source.slot,
        current,
        page,
        control,
    );
    match entry {
        OwnerEntry::Syscall | OwnerEntry::Exception => {
            matches!(
                venue,
                carrick_el1::substrate::sched::NativeEntryVenue::NativeProcess(_)
            )
        }
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum NativeServiceQuarantine {
    HandoffAuthentication,
    MemberWaitInstalled,
    ClaimOverflow,
    ClosedGateNoExitRow,
    DuplicateNoticeQueue,
    DuplicateNoticeCleanup,
    RetainedServiceMissing,
    RetainedServiceUnexpectedResume,
    RetainedSignalWaitMissing,
    RetainedLifecycleMissing,
    RetainedHostCustody,
    RetainedLifecycleOutcome,
    AdapterOperationTake,
    AdapterOperationRestore,
    HostCompletionQueue,
    /// A service-operation park was refused, not as host contention, with
    /// this error (#3247).
    ServiceParkRefused(carrick_sched_core::object_wait::ObjectWaitError),
    /// A notice-wait park was refused, not as a holder change, a retired
    /// holder or host contention, with this error (#3247).
    NoticeParkRefused(carrick_sched_core::object_wait::ObjectWaitError),
    ParkResultMissing,
    RetainOperation,
    RequeueRefused,
    ReleaseRefused,
    HandoffReceipt,
    ExecPayloadOwnerWait,
    HostFileOwnerWait,
    RetryExecStageOperation,
    MissingOperation,
    IpcOperationToken,
    IpcOperationBinding,
    IpcOperationUnpin,
    IpcOperationRelease,
    IpcProgressOverflow,
    ClosingStatusMissing,
    ClosingHostCustody,
    ClosingLifecycleOutcome,
    /// An exec adoption on a record whose service park was not ended. The
    /// adoption runs inside the exec service's own resume, after
    /// `consume_service_park`, so `SERVICE_PARK` is clear there by
    /// construction (#3368 P1, invariant successor-clean).
    ExecAdoptServiceParked,
    /// A lane retiring its own record while that record's service park is
    /// still set. An owner terminal under a live service wakes the service
    /// first, and the record's native entry resumes (and consumes) it
    /// before any terminal retire runs on the lane (#3368 P1, invariant
    /// terminal-release).
    TerminalServiceParked,
    ServiceBindBusy,
    ServiceCancelBusy,
    ServiceBirthReadBusy,
    ServiceBirthProbeBusy,
    OwnerWaitPublishBusy,
    ServicePublishBusy,
    NoticePublishBusy,
    NoticePublishDuplicate,
    SignalWaitAdapter,
    RetainedServiceControl,
    NoticeAbortBusy,
    NoticeConsumeBusy,
    ParkCancelBusy,
    ParkReadyBusy,
    ParkConsumeBusy,
    OwnerWaitFinishBusy,
    WaitCompletionBusy,
    ServiceRecordRebindBusy,
    ReturnWorkHandoff,
    SignalReturnWork,
    SignalDeferralOutcome,
    AdapterOperationIdentity,
    ServiceOutcome,
    OwnerWaitParkRefused,
    /// An owed fork abort met contention that named no holder's release
    /// (#3708): every production abort refusal names its wait, so this is
    /// a broken invariant, never a requeue-retry.
    OwedForkAbortUnnamedContention,
    ExecAdoption,
    WaitRecordMissing,
    WaitHandoffStart,
    WaitEnqueue,
    WaitHandoffReceipt,
    AdapterResultOperationTake,
    CompletionRequestMismatch,
    FaultReplyCancellation,
    ThreadStockReply,
    RelativeFutexReply,
    ClockReplyDecode,
    ClockReplyVariant,
    ClockOperationResult,
    UnexpectedWaitResult,
    CarrierContinuation,
    CarrierWorkRefused,
    EntropyReplyMissing,
    UnexpectedBackingFault,
    UnexpectedFailureResult,
    CrossingSupplied,
    HostFileReplyMissing,
    ExceptionSupplied,
    ExecSupplied,
    ExecPreparedConsumed,
    UnexpectedExecPrepared,
    ExecCancelled,
    CompletionLifecycleOutcome,
    UserWriteMmCore,
    BirthControlResetUnclaim,
    BirthAffinityUnclaim,
    BirthVisibleTidUnclaim,
    BirthRecordUnclaim,
    ForkPublicationAbort,
    BirthReservationRelease,
    BirthMmSettle,
    ChildGraphLookup,
    ChildRegistryRegistration,
    ChildNativeOwnership,
    ChildRequeue,
    SignalCompletionRoute,
    ForkLoanScrub,
    ForkLoanAbort,
    ExecPredecessorMm,
    ExecSuccessorMm,
    ExecPredecessorSpace,
    ExecSuccessorSpace,
    ExecPredecessorGrant,
    ExecIdleRoot,
    ExecSuccessorGrant,
    ExecPortal,
    ExecRetiredSpaceDrain,
    ForkPublishCore,
    ForkInvalidRootAbort,
    ForkReserveAbort,
    ForkAbortScrub,
    ForkAbortLoan,
    ForkSettleCustody,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum NativeProcessError {
    Invalid,
    Stale,
    Exhausted,
    /// Kernel memory for the operation could not be allocated: Linux
    /// `ENOMEM` (`fork(2)`: "failed to allocate the necessary kernel
    /// structures"), distinct from `Exhausted`'s resource-limit `EAGAIN`.
    NoMemory,
    Fault,
    OwnerWait(carrick_core_abi::PortalOwnerWait),
    ForkRefused(super::native_fork_refusal::NativeForkRefusal),
    Unsupported,
    /// A copy met a page with no backing yet. A copy may not select a page
    /// for the fault service (nothing would take the selection): its owner
    /// prepares the range, which answers [`Self::SupplySelected`] (#3004).
    NeedsSupply,
    /// A preparation published this CPU's fault selection for the range.
    /// The caller runs `ServiceOperation::Fault` with that selection
    /// (`copyout_fault`) and reruns its operation once supply lands.
    SupplySelected,
    GroupExitCustody,
    Busy,
    Quarantined,
    ServiceQuarantined(NativeServiceQuarantine),
    NoChild,
}
impl NativeProcessError {
    /// Preserve owner contention and preparation requests on every ISA.
    pub fn from_user_write(
        failure: carrick_core::mm::transaction::UserWriteError<NativeProcessError>,
    ) -> NativeProcessError {
        use carrick_core::mm::transaction::{MmError, UserWriteError};
        match failure {
            UserWriteError::Owner(MmError::Wait(wait)) => NativeProcessError::OwnerWait(wait),
            UserWriteError::Owner(MmError::Busy) | UserWriteError::Busy => NativeProcessError::Busy,
            UserWriteError::Owner(MmError::Stale) => NativeProcessError::Stale,
            UserWriteError::Owner(MmError::Invalid) => NativeProcessError::Invalid,
            UserWriteError::Owner(MmError::Core) => {
                NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::UserWriteMmCore)
            }
            UserWriteError::Owner(MmError::UnsupportedExecutableCow) => {
                NativeProcessError::Unsupported
            }
            UserWriteError::UnsupportedSupply => NativeProcessError::NeedsSupply,
            UserWriteError::Owner(_) | UserWriteError::Fault => NativeProcessError::Fault,
            UserWriteError::Mechanics(error) => error,
            UserWriteError::InvalidSource => NativeProcessError::Invalid,
        }
    }

    /// The one reading of a lane's copy-on-write supply refusal, on both
    /// ISAs (#3040). The slot holds none of the lane's selection after any of
    /// them. A supply that refused nothing, or a slot another selection
    /// occupies, is contention; a crossing's own refusal is kept.
    pub fn from_cow_supply(
        refusal: carrick_core_abi::CowSupplyRefusal<NativeProcessError>,
    ) -> NativeProcessError {
        use carrick_core_abi::CowSupplyRefusal;
        match refusal {
            CowSupplyRefusal::SlotOccupied | CowSupplyRefusal::Unserved(None) => {
                NativeProcessError::Busy
            }
            CowSupplyRefusal::Unserved(Some(error)) => error,
            CowSupplyRefusal::Invalid => NativeProcessError::Invalid,
            CowSupplyRefusal::Lost => NativeProcessError::Stale,
        }
    }

    /// The same reading for a user-write venue's supply crossing whose
    /// carrier takes the MM's editor (the x86 carrier, #3096): a crossing
    /// that reported no refusal met the editor held elsewhere, which the
    /// shared protocol answers with the editor release it observed before
    /// the crossing. A carrier that never takes the guest editor (HVF) has
    /// no such answer and keeps [`Self::from_cow_supply`].
    pub fn venue_cow_supply(
        refusal: carrick_core_abi::CowSupplyRefusal<NativeProcessError>,
    ) -> carrick_core::mm::transaction::VenueRefusal<NativeProcessError> {
        use carrick_core::mm::transaction::VenueRefusal;
        match refusal {
            carrick_core_abi::CowSupplyRefusal::Unserved(None) => VenueRefusal::EditorHeld,
            refusal => VenueRefusal::Failed(Self::from_cow_supply(refusal)),
        }
    }

    /// Separate owner contention from a refusal with a Linux answer.
    /// Contention is "not now": the caller parks on the owner's release or
    /// retains its syscall, and has no errno or run failure to report.
    pub fn failure(self) -> Result<NativeFailure, NativeContention> {
        match self {
            Self::Invalid => Ok(NativeFailure::Invalid),
            Self::Stale => Ok(NativeFailure::Stale),
            Self::Exhausted => Ok(NativeFailure::Exhausted),
            Self::NoMemory => Ok(NativeFailure::NoMemory),
            // A copy that needed a page supplied (a native child's inherited
            // copy-on-write page, or an untouched one) and was not allowed to
            // prepare it: a caller that can prepare matches `NeedsSupply`
            // before it gets here, as a signal frame does. The others keep the
            // answer they had before #3283, a fault, never a run failure
            // (#3304). Their own preparation is #3304's follow-up.
            Self::Fault | Self::NeedsSupply => Ok(NativeFailure::Fault),
            Self::ForkRefused(refusal) => refusal.error().failure(),
            // A supply request that reaches a refusal answer has no owner
            // left to serve it: the operation is unsupported where it ran.
            Self::Unsupported | Self::SupplySelected => Ok(NativeFailure::Unsupported),
            Self::GroupExitCustody => Ok(NativeFailure::GroupExitCustody),
            Self::Quarantined => Ok(NativeFailure::Quarantined),
            Self::ServiceQuarantined(reason) => Ok(NativeFailure::ServiceQuarantined(reason)),
            Self::NoChild => Ok(NativeFailure::NoChild),
            Self::OwnerWait(wait) => Err(NativeContention {
                owner_wait: Some(wait),
            }),
            Self::Busy => Err(NativeContention::BUSY),
        }
    }
}

/// A native refusal that has a Linux errno and a run-failure reason. Owner
/// contention has neither, so it is not representable here (#2306).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum NativeFailure {
    Invalid,
    Stale,
    Exhausted,
    NoMemory,
    Fault,
    Unsupported,
    GroupExitCustody,
    Quarantined,
    ServiceQuarantined(NativeServiceQuarantine),
    NoChild,
}
impl NativeFailure {
    pub fn run_failure_reason(self) -> carrick_core_abi::NativeRunFailureReason {
        use NativeServiceQuarantine as Q;
        use carrick_core_abi::NativeRunFailureReason as R;
        use carrick_sched_core::object_wait::ObjectWaitError as ParkError;
        match self {
            Self::Invalid => R::NativeInvalid,
            Self::Stale => R::NativeStale,
            Self::Exhausted => R::NativeExhausted,
            Self::NoMemory => R::NativeNoMemory,
            Self::Fault => R::NativeFault,
            Self::Unsupported => R::NativeUnsupported,
            Self::Quarantined => R::NativeQuarantined,
            Self::ServiceQuarantined(quarantine) => match quarantine {
                Q::HandoffAuthentication => R::ServiceQuarantinedHandoffAuthentication,
                Q::MemberWaitInstalled => R::ServiceQuarantinedMemberWaitInstalled,
                Q::ClaimOverflow => R::ServiceQuarantinedClaimOverflow,
                Q::ClosedGateNoExitRow => R::ServiceQuarantinedClosedGateNoExitRow,
                Q::DuplicateNoticeQueue => R::ServiceQuarantinedDuplicateNoticeQueue,
                Q::DuplicateNoticeCleanup => R::ServiceQuarantinedDuplicateNoticeCleanup,
                Q::RetainedServiceMissing => R::ServiceQuarantinedRetainedServiceMissing,
                Q::RetainedServiceUnexpectedResume => {
                    R::ServiceQuarantinedRetainedServiceUnexpectedResume
                }
                Q::RetainedSignalWaitMissing => R::ServiceQuarantinedRetainedSignalWaitMissing,
                Q::RetainedLifecycleMissing => R::ServiceQuarantinedRetainedLifecycleMissing,
                Q::RetainedHostCustody => R::ServiceQuarantinedRetainedHostCustody,
                Q::RetainedLifecycleOutcome => R::ServiceQuarantinedRetainedLifecycleOutcome,
                Q::AdapterOperationTake => R::ServiceQuarantinedAdapterOperationTake,
                Q::AdapterOperationRestore => R::ServiceQuarantinedAdapterOperationRestore,
                Q::HostCompletionQueue => R::ServiceQuarantinedHostCompletionQueue,
                Q::ServiceParkRefused(ParkError::Busy) => R::ServiceQuarantinedServiceParkBusy,
                Q::ServiceParkRefused(ParkError::Stale) => R::ServiceQuarantinedServiceParkStale,
                Q::ServiceParkRefused(ParkError::Changed) => {
                    R::ServiceQuarantinedServiceParkChanged
                }
                Q::ServiceParkRefused(ParkError::Occupied) => {
                    R::ServiceQuarantinedServiceParkOccupied
                }
                Q::ServiceParkRefused(ParkError::Exhausted) => {
                    R::ServiceQuarantinedServiceParkExhausted
                }
                Q::NoticeParkRefused(ParkError::Busy) => R::ServiceQuarantinedNoticeParkBusy,
                Q::NoticeParkRefused(ParkError::Stale) => R::ServiceQuarantinedNoticeParkStale,
                Q::NoticeParkRefused(ParkError::Changed) => R::ServiceQuarantinedNoticeParkChanged,
                Q::NoticeParkRefused(ParkError::Occupied) => {
                    R::ServiceQuarantinedNoticeParkOccupied
                }
                Q::NoticeParkRefused(ParkError::Exhausted) => {
                    R::ServiceQuarantinedNoticeParkExhausted
                }
                Q::ParkResultMissing => R::ServiceQuarantinedParkResultMissing,
                Q::RetainOperation => R::ServiceQuarantinedRetainOperation,
                Q::RequeueRefused => R::ServiceQuarantinedRequeueRefused,
                Q::ReleaseRefused => R::ServiceQuarantinedReleaseRefused,
                Q::HandoffReceipt => R::ServiceQuarantinedHandoffReceipt,
                Q::ExecPayloadOwnerWait => R::ServiceQuarantinedExecPayloadOwnerWait,
                Q::HostFileOwnerWait => R::ServiceQuarantinedHostFileOwnerWait,
                Q::RetryExecStageOperation => R::ServiceQuarantinedRetryExecStageOperation,
                Q::MissingOperation => R::ServiceQuarantinedMissingOperation,
                Q::IpcOperationToken => R::ServiceQuarantinedIpcOperationToken,
                Q::IpcOperationBinding => R::ServiceQuarantinedIpcOperationBinding,
                Q::IpcOperationUnpin => R::ServiceQuarantinedIpcOperationUnpin,
                Q::IpcOperationRelease => R::ServiceQuarantinedIpcOperationRelease,
                Q::IpcProgressOverflow => R::ServiceQuarantinedIpcProgressOverflow,
                Q::ClosingStatusMissing => R::ServiceQuarantinedClosingStatusMissing,
                Q::ClosingHostCustody => R::ServiceQuarantinedClosingHostCustody,
                Q::ClosingLifecycleOutcome => R::ServiceQuarantinedClosingLifecycleOutcome,
                Q::ExecAdoptServiceParked => R::ExecAdoptServiceParked,
                Q::TerminalServiceParked => R::TerminalServiceParked,
                Q::ServiceBindBusy => R::ServiceQuarantinedServiceBindBusy,
                Q::ServiceCancelBusy => R::ServiceQuarantinedServiceCancelBusy,
                Q::ServiceBirthReadBusy => R::ServiceQuarantinedServiceBirthReadBusy,
                Q::ServiceBirthProbeBusy => R::ServiceQuarantinedServiceBirthProbeBusy,
                Q::OwnerWaitPublishBusy => R::ServiceQuarantinedOwnerWaitPublishBusy,
                Q::ServicePublishBusy => R::ServiceQuarantinedServicePublishBusy,
                Q::NoticePublishBusy => R::ServiceQuarantinedNoticePublishBusy,
                Q::NoticePublishDuplicate => R::ServiceQuarantinedNoticePublishDuplicate,
                Q::SignalWaitAdapter => R::ServiceQuarantinedSignalWaitAdapter,
                Q::RetainedServiceControl => R::ServiceQuarantinedRetainedServiceControl,
                Q::NoticeAbortBusy => R::ServiceQuarantinedNoticeAbortBusy,
                Q::NoticeConsumeBusy => R::ServiceQuarantinedNoticeConsumeBusy,
                Q::ParkCancelBusy => R::ServiceQuarantinedParkCancelBusy,
                Q::ParkReadyBusy => R::ServiceQuarantinedParkReadyBusy,
                Q::ParkConsumeBusy => R::ServiceQuarantinedParkConsumeBusy,
                Q::OwnerWaitFinishBusy => R::ServiceQuarantinedOwnerWaitFinishBusy,
                Q::WaitCompletionBusy => R::ServiceQuarantinedWaitCompletionBusy,
                Q::ServiceRecordRebindBusy => R::ServiceQuarantinedServiceRecordRebindBusy,
                Q::ReturnWorkHandoff => R::ServiceQuarantinedReturnWorkHandoff,
                Q::SignalReturnWork => R::ServiceQuarantinedSignalReturnWork,
                Q::SignalDeferralOutcome => R::ServiceQuarantinedSignalDeferralOutcome,
                Q::AdapterOperationIdentity => R::ServiceQuarantinedAdapterOperationIdentity,
                Q::ServiceOutcome => R::ServiceQuarantinedServiceOutcome,
                Q::OwnerWaitParkRefused => R::ServiceQuarantinedOwnerWaitParkRefused,
                Q::OwedForkAbortUnnamedContention => {
                    R::ServiceQuarantinedOwedForkAbortUnnamedContention
                }
                Q::ExecAdoption => R::ServiceQuarantinedExecAdoption,
                Q::WaitRecordMissing => R::ServiceQuarantinedWaitRecordMissing,
                Q::WaitHandoffStart => R::ServiceQuarantinedWaitHandoffStart,
                Q::WaitEnqueue => R::ServiceQuarantinedWaitEnqueue,
                Q::WaitHandoffReceipt => R::ServiceQuarantinedWaitHandoffReceipt,
                Q::AdapterResultOperationTake => R::ServiceQuarantinedAdapterResultOperationTake,
                Q::CompletionRequestMismatch => R::ServiceQuarantinedCompletionRequestMismatch,
                Q::FaultReplyCancellation => R::ServiceQuarantinedFaultReplyCancellation,
                Q::ThreadStockReply => R::ServiceQuarantinedThreadStockReply,
                Q::RelativeFutexReply => R::ServiceQuarantinedRelativeFutexReply,
                Q::ClockReplyDecode => R::ServiceQuarantinedClockReplyDecode,
                Q::ClockReplyVariant => R::ServiceQuarantinedClockReplyVariant,
                Q::ClockOperationResult => R::ServiceQuarantinedClockOperationResult,
                Q::UnexpectedWaitResult => R::ServiceQuarantinedUnexpectedWaitResult,
                Q::CarrierContinuation => R::ServiceQuarantinedCarrierContinuation,
                Q::CarrierWorkRefused => R::ServiceQuarantinedCarrierWorkRefused,
                Q::EntropyReplyMissing => R::ServiceQuarantinedEntropyReplyMissing,
                Q::UnexpectedBackingFault => R::ServiceQuarantinedUnexpectedBackingFault,
                Q::UnexpectedFailureResult => R::ServiceQuarantinedUnexpectedFailureResult,
                Q::CrossingSupplied => R::ServiceQuarantinedCrossingSupplied,
                Q::HostFileReplyMissing => R::ServiceQuarantinedHostFileReplyMissing,
                Q::ExceptionSupplied => R::ServiceQuarantinedExceptionSupplied,
                Q::ExecSupplied => R::ServiceQuarantinedExecSupplied,
                Q::ExecPreparedConsumed => R::ServiceQuarantinedExecPreparedConsumed,
                Q::UnexpectedExecPrepared => R::ServiceQuarantinedUnexpectedExecPrepared,
                Q::ExecCancelled => R::ServiceQuarantinedExecCancelled,
                Q::CompletionLifecycleOutcome => R::ServiceQuarantinedCompletionLifecycleOutcome,
                Q::UserWriteMmCore => R::ServiceQuarantinedUserWriteMmCore,
                Q::BirthControlResetUnclaim => R::ServiceQuarantinedBirthControlResetUnclaim,
                Q::BirthAffinityUnclaim => R::ServiceQuarantinedBirthAffinityUnclaim,
                Q::BirthVisibleTidUnclaim => R::ServiceQuarantinedBirthVisibleTidUnclaim,
                Q::BirthRecordUnclaim => R::ServiceQuarantinedBirthRecordUnclaim,
                Q::ForkPublicationAbort => R::ServiceQuarantinedForkPublicationAbort,
                Q::BirthReservationRelease => R::ServiceQuarantinedBirthReservationRelease,
                Q::BirthMmSettle => R::ServiceQuarantinedBirthMmSettle,
                Q::ChildGraphLookup => R::ServiceQuarantinedChildGraphLookup,
                Q::ChildRegistryRegistration => R::ServiceQuarantinedChildRegistryRegistration,
                Q::ChildNativeOwnership => R::ServiceQuarantinedChildNativeOwnership,
                Q::ChildRequeue => R::ServiceQuarantinedChildRequeue,
                Q::SignalCompletionRoute => R::ServiceQuarantinedSignalCompletionRoute,
                Q::ForkLoanScrub => R::ServiceQuarantinedForkLoanScrub,
                Q::ForkLoanAbort => R::ServiceQuarantinedForkLoanAbort,
                Q::ExecPredecessorMm => R::ServiceQuarantinedExecPredecessorMm,
                Q::ExecSuccessorMm => R::ServiceQuarantinedExecSuccessorMm,
                Q::ExecPredecessorSpace => R::ServiceQuarantinedExecPredecessorSpace,
                Q::ExecSuccessorSpace => R::ServiceQuarantinedExecSuccessorSpace,
                Q::ExecPredecessorGrant => R::ServiceQuarantinedExecPredecessorGrant,
                Q::ExecIdleRoot => R::ServiceQuarantinedExecIdleRoot,
                Q::ExecSuccessorGrant => R::ServiceQuarantinedExecSuccessorGrant,
                Q::ExecPortal => R::ServiceQuarantinedExecPortal,
                Q::ExecRetiredSpaceDrain => R::ServiceQuarantinedExecRetiredSpaceDrain,
                Q::ForkPublishCore => R::ServiceQuarantinedForkPublishCore,
                Q::ForkInvalidRootAbort => R::ServiceQuarantinedForkInvalidRootAbort,
                Q::ForkReserveAbort => R::ServiceQuarantinedForkReserveAbort,
                Q::ForkAbortScrub => R::ServiceQuarantinedForkAbortScrub,
                Q::ForkAbortLoan => R::ServiceQuarantinedForkAbortLoan,
                Q::ForkSettleCustody => R::ServiceQuarantinedForkSettleCustody,
            },
            Self::NoChild => R::NativeNoChild,
            Self::GroupExitCustody => R::X86GroupExitCustody,
        }
    }
    pub fn errno(self) -> i64 {
        match self {
            Self::Invalid | Self::Stale => -22,
            Self::Exhausted => -11,
            Self::NoMemory => -12,
            Self::Fault => -14,
            Self::Unsupported | Self::GroupExitCustody => -38,
            Self::Quarantined | Self::ServiceQuarantined(_) => -5,
            Self::NoChild => -10,
        }
    }
}
impl From<NativeFailure> for NativeProcessError {
    fn from(failure: NativeFailure) -> Self {
        match failure {
            NativeFailure::Invalid => Self::Invalid,
            NativeFailure::Stale => Self::Stale,
            NativeFailure::Exhausted => Self::Exhausted,
            NativeFailure::NoMemory => Self::NoMemory,
            NativeFailure::Fault => Self::Fault,
            NativeFailure::Unsupported => Self::Unsupported,
            NativeFailure::GroupExitCustody => Self::GroupExitCustody,
            NativeFailure::Quarantined => Self::Quarantined,
            NativeFailure::ServiceQuarantined(reason) => Self::ServiceQuarantined(reason),
            NativeFailure::NoChild => Self::NoChild,
        }
    }
}

/// Owner contention: the memory owner is mid-edit (with the exact release to
/// enrol on) or a carrier lease is held. It has no errno; the holder's
/// release reruns the owned operation. It names no contention kinds of its
/// own: those stay `NativeProcessError::{OwnerWait, Busy}`, so this view adds
/// no vocabulary to the authority-debt contention census.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct NativeContention {
    owner_wait: Option<carrick_core_abi::PortalOwnerWait>,
}
impl NativeContention {
    /// A held carrier lease: wait for the carrier, not an owner release.
    pub const BUSY: Self = Self { owner_wait: None };
    /// The owner release to enrol on; `None` waits for the carrier instead.
    pub const fn owner_wait(self) -> Option<carrick_core_abi::PortalOwnerWait> {
        self.owner_wait
    }
}
impl From<NativeContention> for NativeProcessError {
    fn from(contention: NativeContention) -> Self {
        contention.owner_wait.map_or(Self::Busy, Self::OwnerWait)
    }
}

/// The refusal of an operation that is itself the contention owner: the
/// existing owner-service retention (`retry_guest_input`, `finish_copyout`,
/// `begin_return_work`). Those park every owner wait and Busy they meet, so
/// contention they return is the one refusal of a second retained operation
/// on a member that already holds one: broken custody, never a holder to
/// wait for.
fn retention_failure(error: NativeProcessError) -> NativeFailure {
    error.failure().unwrap_or(NativeFailure::Quarantined)
}

/// Why a wait's output copy is retained rather than answered: contention,
/// or an output page the native fault service must supply first (#3326).
#[derive(Clone, Copy, Debug)]
enum WaitCopyRetention {
    Contention(NativeContention),
    Supply,
}

/// A wait output copy's refusal. Unlike [`NativeProcessError::failure`], a
/// copy that needs supply is retained, never EFAULT: the wait prepares its
/// output and reruns.
fn wait_copy_failure(error: NativeProcessError) -> Result<NativeFailure, WaitCopyRetention> {
    match error {
        NativeProcessError::NeedsSupply => Err(WaitCopyRetention::Supply),
        error => error.failure().map_err(WaitCopyRetention::Contention),
    }
}

/// Pre-reserved single-item heap allocation for EL1 structures.
///
/// Uses `Vec::try_reserve_exact(1)` and converts to `Box<T>` via boxed slice,
/// allowing fallible allocation before unrecoverable state transitions.
pub struct FallibleBox<T>(Vec<T>);

impl<T> FallibleBox<T> {
    pub fn try_reserve() -> Result<Self, NativeProcessError> {
        #[cfg(test)]
        if INJECT_TRY_RESERVE_FAILURE
            .try_with(|cell| cell.get())
            .unwrap_or(false)
        {
            return Err(NativeProcessError::Exhausted);
        }
        let mut vec = Vec::new();
        vec.try_reserve_exact(1)
            .map_err(|_| NativeProcessError::Exhausted)?;
        Ok(Self(vec))
    }

    pub fn put(mut self, value: T) -> Box<T> {
        self.0.push(value);
        let raw = Box::into_raw(self.0.into_boxed_slice()).cast::<T>();
        // SAFETY: `self.0` had length and capacity 1, so `raw` is a valid Box<T> allocation.
        unsafe { Box::from_raw(raw) }
    }
}

impl<T: zerocopy::FromZeros> FallibleBox<T> {
    pub fn zeroed(mut self) -> Box<T> {
        // SAFETY: reserved typed storage; FromZeros proves all-zero validity.
        unsafe {
            self.0.as_mut_ptr().write_bytes(0, 1);
            self.0.set_len(1);
            Box::from_raw(Box::into_raw(self.0.into_boxed_slice()).cast::<T>())
        }
    }
}

pub fn try_box<T>(value: T) -> Result<Box<T>, NativeProcessError> {
    FallibleBox::try_reserve().map(|slot| slot.put(value))
}

#[cfg(test)]
std::thread_local! {
    static INJECT_TRY_RESERVE_FAILURE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// RAII guard scoping allocator fault-injection in `FallibleBox::try_reserve`
/// to the current thread. Resets failure injection on drop (even during unwinding).
///
/// In-test fork preparation (`prepare_mm`) runs synchronously on the calling
/// thread without switching executors, so thread-local scoping isolates the fault
/// without leaking into parallel test threads.
#[cfg(test)]
pub struct InjectTryReserveFailure;

#[cfg(test)]
impl InjectTryReserveFailure {
    pub fn activate() -> Self {
        let _ = INJECT_TRY_RESERVE_FAILURE.try_with(|cell| cell.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for InjectTryReserveFailure {
    fn drop(&mut self) {
        let _ = INJECT_TRY_RESERVE_FAILURE.try_with(|cell| cell.set(false));
    }
}

/// Resolve delivery against the original MM before releasing its reply pin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultReplyDisposition {
    Apply,
    Cancel,
}

/// Who retires a member with no pool entry (a host-admitted leader) when
/// its process closes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntrylessRetirement {
    /// A host thread executes the member and owes the Kernel its
    /// retirement: the ring routes the exit to it and waits for its receipt.
    HostThread,
    /// No host thread exists for the member. The ring retires it as a
    /// losing member of the close; its execution lane only applies that
    /// verdict (#2780).
    Ring,
}

/// Physical crossings are outside graph guards. commit_mm is only the final
/// guest-core root publication; preparation has already performed descriptor
/// work. A failed settlement retains the closed child and never queues it.
pub trait NativeProcessService<'a, C: ProcessContext> {
    type Mm: Clone;
    /// A prepared, unpublished child. It outlives the call that prepared it
    /// when its abort meets contention (an [`OwedForkAbort`], #3250), so it
    /// holds no borrow of that call.
    type PreparedMm: Send + 'static;
    type Born;
    fn prepare_exec_successor_slot(
        &self,
        _mm: carrick_core_abi::ReservationMm,
    ) -> Result<Box<dyn ExecSuccessorSlot + 'a>, NativeProcessError> {
        Err(NativeProcessError::Unsupported)
    }
    fn adopt_exec_successor(
        &self,
        _identity: carrick_core_abi::service::ServiceIdentity,
        _receipt: carrick_core_abi::service::ExecAdoptionReceipt,
        _manifest: &carrick_core_abi::service::ExecSuccessorManifest,
        _predecessor: carrick_el1_abi::ExecPredecessorCustody,
    ) -> Result<NativeExecSuccessor<Self::Mm, C>, NativeProcessError> {
        Err(NativeProcessError::Unsupported)
    }
    fn cancel_exec_successor(
        &self,
        _receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    ) -> Result<(), NativeFailure> {
        Err(NativeFailure::Unsupported)
    }
    /// After graph publication has made the successor authoritative, switch
    /// the physical execution to it and settle the retained predecessor.
    /// Refusal is terminal: the consuming adoption crossing was the point of
    /// no return, so callers must complete all validation before it.
    fn finish_exec_successor(
        &self,
        _predecessor: NativeExecPredecessor,
        _successor: AddressContext<RootGpa>,
        _effects: carrick_el1_abi::ExecCommitEffects,
    ) -> Result<(), NativeProcessError> {
        Err(NativeProcessError::Unsupported)
    }
    /// The same admitted descriptor namespace used by fork and metadata.
    fn exec_ipc_binding(
        &self,
    ) -> Option<(
        carrick_el1_abi::ipc::IpcRegion<'_>,
        &carrick_el1_abi::ipc_tables::IpcTableMap,
    )> {
        None
    }
    fn exec_fd_map(&self) -> &[carrick_el1_abi::FdMapSlot] {
        &[]
    }
    fn exec_open_table(&self) -> &[carrick_el1_abi::DelegatedOpenFile] {
        &[]
    }
    /// Physical transports may consume the published notice before enrollment.
    /// Return true to unwind and requeue through the existing owner checkpoint,
    /// even when the carrier has already acknowledged the ticket. No graph or
    /// MM editor is held here; the pending service retains its allocation.
    fn native_service_doorbell(&mut self) -> bool {
        false
    }
    /// Authenticate the admitted MM incarnation, never the address generation.
    fn service_mm_handle(
        &self,
        mm: &Self::Mm,
    ) -> Result<carrick_core_abi::El1MmHandle, NativeFailure>;
    fn prepare_mm(
        &mut self,
        parent: &Self::Mm,
        words: &C,
        child: MmGeneration,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<Self::PreparedMm, PrepareMmError<Self::PreparedMm>>;
    /// The live cwd and root of the host-served root, read once for a child
    /// the root is forking (the #1393(a) `RootOnly` seed). A venue without
    /// the seed crossing fails closed: the child's cwd is unknown and its
    /// path calls stay unrouted.
    fn root_fork_seed(
        &mut self,
        capability: carrick_core_abi::service::ExecCapabilityId,
    ) -> Result<RootFsSeed, NativeProcessError> {
        let _ = capability;
        Ok(RootFsSeed::Refused)
    }
    /// #3799 step 4: lend the vfork child `borrower` a lifecycle record and
    /// control window on `lender`'s MM, initialised for one fork leader. No
    /// child MM is prepared: the child runs on `lender`. The crossing is
    /// issued by the execution running on `lender`'s exact context. A venue
    /// without the loan refuses, and the clone fails closed.
    fn lend_vfork_lifecycle(
        &mut self,
        lender: &Self::Mm,
        borrower: carrick_el1_abi::VforkBorrower,
    ) -> Result<(LentVforkLifecycle, NativeLifecycleResources<'a>), NativeProcessError> {
        let _ = (lender, borrower);
        Err(NativeProcessError::Unsupported)
    }
    /// Return `loan` (an aborted clone, or the borrower's exit before its
    /// exec commit), from the execution still running on the lender's MM.
    /// The carrier clears the record. A refusal is a broken invariant.
    fn return_vfork_lifecycle(
        &mut self,
        loan: LentVforkLifecycle,
    ) -> Result<(), (NativeProcessError, LentVforkLifecycle)> {
        Err((NativeProcessError::Unsupported, loan))
    }
    fn prepared_mm(&self, prepared: &Self::PreparedMm) -> Self::Mm;
    fn prepared_context(&self, prepared: &Self::PreparedMm) -> AddressContext<RootGpa>;
    fn fork_child_context(&self, parent: C, prepared: &Self::PreparedMm) -> C {
        parent.fork_child(self.prepared_context(prepared))
    }
    #[inline(never)]
    fn fork_child_context_boxed(&self, parent: &C, prepared: &Self::PreparedMm) -> Box<C> {
        Box::new(self.fork_child_context(*parent, prepared))
    }
    fn child_lifecycle(&self, prepared: &Self::PreparedMm) -> NativeLifecycleResources<'a>;
    fn commit_mm(
        &mut self,
        prepared: Self::PreparedMm,
    ) -> Result<Self::Born, (NativeProcessError, Self::PreparedMm)>;
    fn commit_child(
        &mut self,
        prepared: Self::PreparedMm,
        child_task: core::num::NonZeroU64,
        child_execution: core::num::NonZeroU64,
        child_entry_task: carrick_core_abi::EntryTaskKey,
    ) -> Result<Self::Born, (NativeProcessError, Self::PreparedMm)> {
        let _ = (child_task, child_execution, child_entry_task);
        self.commit_mm(prepared)
    }
    fn abort_mm(
        &mut self,
        prepared: Self::PreparedMm,
    ) -> Result<(), (NativeProcessError, Self::PreparedMm)>;
    fn settle_mm(&mut self, born: Self::Born) -> Result<(), (NativeProcessError, Self::Born)>;
    fn copy_status(
        &mut self,
        parent: &Self::Mm,
        address: UserVa,
        status: LinuxWaitStatus,
    ) -> Result<(), NativeProcessError>;
    fn quarantine_prepared(&mut self, prepared: Self::PreparedMm);
    /// An owed fork abort (#3250) this service can't run as its own: a
    /// foreign prepared type, another parent, or a second owed abort. A
    /// broken invariant, so it never returns an errno.
    fn quarantine_owed_abort(&mut self, owed: OwedForkAbort) {
        core::mem::forget(owed);
        super::dispatch::invalid_completion(super::dispatch::NativeInvariant::PhysicalCustody(
            super::dispatch::PhysicalCustodyInvariant::OwedForkAbortForeign,
        ))
    }
    /// Preserve both guest admission and MM preparation if rollback refuses.
    fn quarantine_fork(
        &mut self,
        prepared: NativeForkPreparation<'a, Self::Mm, Self::PreparedMm, C>,
    );
    fn quarantine_born(&mut self, born: Self::Born);
    /// Detach the executing CPU from its process translation before a member
    /// receipt can permit another CPU to retire that process's root.
    fn vacate_terminal_space(
        &mut self,
        source: BornInZoneSource<'a, C>,
    ) -> Result<(), NativeFailure>;
    /// After [`Self::vacate_terminal_space`] and the member's retirement,
    /// publish the executing CPU's slot absence. The ISA tells the owner of
    /// a retiring space's retained custody (x86: the fork quarantine the
    /// stock's release waiters wait on, #3030) that this absence happened.
    fn release_terminal_space(&mut self, source: BornInZoneSource<'a, C>);
    fn retire_mm(&mut self, mm: Self::Mm);
    fn apply_fault_reply(
        &mut self,
        slot: &carrick_el1_abi::PortalGrantSlot,
        disposition: FaultReplyDisposition,
    ) -> Result<(), carrick_core::mm::transaction::MmError> {
        if disposition == FaultReplyDisposition::Cancel && slot.window().is_none() {
            Ok(())
        } else {
            Err(carrick_core::mm::transaction::MmError::Core)
        }
    }
    /// Authenticate a shared futex on private anonymous storage. Shared file or
    /// shared anonymous backing needs an object key and remains unrouted here.
    fn futex_shared_private(
        &mut self,
        _mm: &Self::Mm,
        _address: UserVa,
    ) -> Result<bool, NativeProcessError> {
        Ok(false)
    }
    fn counter_frequency(
        &self,
    ) -> Result<carrick_personality_linux::sched::FutexFrequency, NativeProcessError> {
        #[cfg(target_os = "none")]
        {
            use carrick_guest_arch::InterruptBackend;
            carrick_el1::isa::signal_clock()
                .frequency()
                .map(|hz| carrick_personality_linux::sched::FutexFrequency::from_hz(hz.raw().get()))
                .map_err(|_| NativeProcessError::Unsupported)
        }
        #[cfg(not(target_os = "none"))]
        {
            Err(NativeProcessError::Unsupported)
        }
    }
    fn wake_effects(&mut self, effects: WakeEffects);
    /// Send the idle-scan passes a lock-taking zone operation owed (#3083)
    /// through [`Self::wake_effects`], the image's SGI or IPI venue.
    fn send_owed_passes(&mut self, passes: carrick_sched_core::OwedPasses) {
        let mut effects = WakeEffects::default();
        passes.fold_into(&mut effects);
        if effects.sgi.iter().any(|word| *word != 0) {
            self.wake_effects(effects);
        }
    }
    /// A guest drain opened ingress capacity for an owned host admission.
    fn request_ingress_producer_boundary(&mut self);
    /// Plain fork copies descriptors into a graph-issued table identity.
    fn child_file_table(&self, _parent_table: u64, issued: u64) -> u64 {
        issued
    }
    fn fork_fd_table(
        &mut self,
        _parent_table: u64,
        _child_table: u64,
    ) -> Result<(), NativeProcessError> {
        Ok(())
    }
    fn retire_fd_table(&mut self, _table: u64) {}
    /// The root exit crossing terminates every remaining thread of the run,
    /// so a root `exit_group` may complete while siblings are still live.
    /// Their census and pool entries stay with the host, which retires them
    /// at run teardown; this owner cancels only the records it executes.
    fn root_exit_ends_run(&self) -> bool {
        false
    }
    /// Who retires a member of the process on `page` that has no pool entry:
    /// its leader, or a host birth. A leader the ring schedules has no host
    /// thread to route its exit to (#3972, #4258 edge 5).
    fn entryless_retirement(&self, page: &ThreadLifecyclePage) -> EntrylessRetirement {
        if page.leader_is_ring_owned() {
            EntrylessRetirement::Ring
        } else {
            EntrylessRetirement::HostThread
        }
    }
    fn signal_deadline(
        &mut self,
        nanos: u64,
    ) -> Result<carrick_guest_arch::Deadline, NativeFailure> {
        #[cfg(not(target_os = "none"))]
        {
            let _ = nanos;
            Err(NativeFailure::Unsupported)
        }
        #[cfg(target_os = "none")]
        {
            let mut backend = carrick_el1::isa::signal_clock();
            use carrick_guest_arch::InterruptBackend;
            let now = backend
                .counter()
                .map_err(|_| NativeFailure::Unsupported)?
                .raw();
            let frequency = backend
                .frequency()
                .map_err(|_| NativeFailure::Unsupported)?
                .raw()
                .get();
            let ticks = (u128::from(nanos) * u128::from(frequency)).div_ceil(1_000_000_000);
            let ticks = u64::try_from(ticks).map_err(|_| NativeFailure::Invalid)?;
            Ok(carrick_guest_arch::Deadline(
                carrick_guest_arch::CounterTick::new(now.saturating_add(ticks)),
            ))
        }
    }
    /// The signal clock's counter frequency, for converting a remaining or
    /// absolute monotonic interval between nanoseconds and counter ticks.
    fn signal_frequency(&mut self) -> Result<carrick_guest_arch::CounterFrequency, NativeFailure> {
        #[cfg(not(target_os = "none"))]
        {
            Err(NativeFailure::Unsupported)
        }
        #[cfg(target_os = "none")]
        {
            use carrick_guest_arch::InterruptBackend;
            carrick_el1::isa::signal_clock()
                .frequency()
                .map_err(|_| NativeFailure::Unsupported)
        }
    }
    fn arm_signal_timer(
        &mut self,
        deadline: carrick_guest_arch::Deadline,
    ) -> Result<(), NativeFailure> {
        #[cfg(not(target_os = "none"))]
        {
            let _ = deadline;
            Err(NativeFailure::Unsupported)
        }
        #[cfg(target_os = "none")]
        {
            use carrick_guest_arch::InterruptBackend;
            carrick_el1::isa::signal_clock()
                .arm_timer(Some(deadline))
                .map_err(|_| NativeFailure::Unsupported)
        }
    }
    fn signal_now(&mut self) -> Result<carrick_guest_arch::CounterTick, NativeFailure> {
        #[cfg(not(target_os = "none"))]
        {
            Err(NativeFailure::Unsupported)
        }
        #[cfg(target_os = "none")]
        {
            use carrick_guest_arch::InterruptBackend;
            carrick_el1::isa::signal_clock()
                .counter()
                .map_err(|_| NativeFailure::Unsupported)
        }
    }
    fn copy_signal_bytes(
        &mut self,
        _mm: &Self::Mm,
        _address: UserVa,
        _bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        Err(NativeProcessError::Unsupported)
    }
    /// Exact-MM bounded output for ring operations. Preserve an owner wait
    /// instead of collapsing it into a guest address fault.
    fn copy_owned_bytes(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        self.copy_signal_bytes(mm, address, bytes)
    }
    /// Whether the memory owner can write or prepare `mm`'s user memory at
    /// all ([`Self::copy_owned_bytes`], [`Self::prepare_owned_write`],
    /// [`Self::prepare_owned_read`]). A copy the owner cannot reach has no
    /// one to wait for: the refusal where it was tried is the answer.
    fn owner_reaches(&self, _mm: &Self::Mm) -> bool {
        true
    }
    /// Whether [`Self::copy_signal_frame_bytes`] can reach `mm` at all: the
    /// owner path writes a signal frame only into an owner-admitted MM.
    fn signal_frames_reach(&self, _mm: &Self::Mm) -> bool {
        true
    }
    /// Exact-MM signal-frame output for retained handler-setup continuations.
    fn copy_signal_frame_bytes(
        &mut self,
        mm: &Self::Mm,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        self.copy_signal_bytes(mm, address, bytes)
    }
    /// Hook invoked once an owner-wait suspension has enrolled and parked.
    fn note_owner_wait_parked(&mut self) {}
    fn prepare_owned_write(
        &mut self,
        _mm: &Self::Mm,
        _request: carrick_core::mm::transaction::CopyoutRequest,
    ) -> Result<(), NativeProcessError> {
        Err(NativeProcessError::Unsupported)
    }
    fn prepare_owned_read(
        &mut self,
        _mm: &Self::Mm,
        _request: carrick_core::user_copy::GuestCopyRequest,
    ) -> Result<(), NativeProcessError> {
        Err(NativeProcessError::Unsupported)
    }
    fn copyout_fault(
        &self,
        _address: UserVa,
    ) -> Option<(carrick_guest_arch::FaultInfo, NonZeroU64)> {
        None
    }
    /// This CPU's fault-selection lane: the portal slot the shared fault
    /// policy publishes a selection to while the faulting thread still runs
    /// here. ISA mechanics only (where the per-CPU portal lives). The shared
    /// runtime moves a selection off it into the request's own reply slot
    /// before park (#3393), so no service ever reads a CPU lane. Required:
    /// a venue without a lane says `None` and can send no selected fault.
    fn fault_lane(&self) -> Option<&carrick_el1_abi::PortalGrantSlot>;
    /// Copy a completed syscall's output to the caller's user memory on the
    /// selected record's live address space, with EL0 permissions. The
    /// staging step already made the range writable (fault supply first), so
    /// this is the plain user copy a ring pipe read uses; a range a sibling
    /// made unwritable since (a concurrent fork's COW) faults, and the call
    /// reports EFAULT.
    fn copy_syscall_output(
        &mut self,
        _mm: &Self::Mm,
        _address: UserVa,
        _bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        Err(NativeProcessError::Unsupported)
    }
    /// Copy a syscall's input from the caller's user memory on the selected
    /// record's live address space, with EL0 permissions: the next record
    /// of a socket send the ring continues (#2414). Its staging proved the
    /// whole range readable, so this is the plain user copy staging uses; a
    /// range a sibling unmapped since faults.
    fn copy_syscall_input(
        &mut self,
        _mm: &Self::Mm,
        _address: UserVa,
        _bytes: &mut [u8],
    ) -> Result<(), NativeProcessError> {
        Err(NativeProcessError::Unsupported)
    }
    fn copy_siginfo(
        &mut self,
        _mm: &Self::Mm,
        _address: UserVa,
        _info: &carrick_syscall_abi::LinuxSiginfo,
    ) -> Result<(), NativeProcessError> {
        Err(NativeProcessError::Unsupported)
    }
}

/// Ring-owned publication of an exec successor before any host preparation.
/// Dropping an uncommitted token retires both publications.
pub trait ExecSuccessorSlot: Send {
    fn mm(&self) -> carrick_core_abi::ReservationMm;
    fn root_generation(&self) -> core::num::NonZeroU64;
    fn prepare_adoption(&self) -> Result<carrick_core_abi::El1MmHandle, NativeProcessError>;
    fn commit(self: Box<Self>);
}

/// The closed successor made installable by one consuming host receipt.
/// Kept boxed at call sites: an ISA context is too large for EL1 frames.
pub struct NativeExecSuccessor<M, C: ProcessContext> {
    pub mm: M,
    pub address: AddressContext<RootGpa>,
    pub words: Box<C>,
}
/// Fixture identity seeding lives in a test-support module so production
/// terminal-custody sites stay countable (`xtask lint-source`).
#[cfg(any(test, feature = "host-test"))]
mod test_support;
#[cfg(any(test, feature = "host-test"))]
pub(crate) use test_support::seed_fixture_namespace;

/// The errno setpgid(2)/setsid(2) answer for a refused group change.
fn process_group_change_errno(refusal: crate::process_owner::ProcessGroupChangeRefusal) -> i64 {
    use crate::process_owner::ProcessGroupChangeRefusal as R;
    match refusal {
        R::Unknown => carrick_personality_linux::identity::ESRCH,
        R::NoSuchGroup | R::InUse => carrick_personality_linux::identity::EPERM,
        R::Revision => carrick_personality_linux::identity::ENOMEM,
    }
}
fn namespace_error(
    error: carrick_sched_core::process::identity_allocator::IdError,
) -> NativeProcessError {
    use carrick_sched_core::process::identity_allocator::IdError;
    match error {
        IdError::StorageRequired | IdError::Exhausted => NativeProcessError::Exhausted,
        _ => NativeProcessError::Stale,
    }
}
pub struct NativeClaim<'a> {
    namespace: &'a NamespaceTable,
    claims: Vec<(InternalIdentity, ClaimKind)>,
}
impl NativeClaim<'_> {
    fn release_thread(&mut self, raw: i32) {
        if let Some(index) = self
            .claims
            .iter()
            .position(|(id, kind)| id.get() == raw && matches!(kind, ClaimKind::Thread))
        {
            let (number, kind) = self.claims.swap_remove(index);
            self.namespace
                .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
                    ns.release(number, kind)
                });
        }
    }
}
impl Drop for NativeClaim<'_> {
    fn drop(&mut self) {
        self.namespace
            .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
                for &(number, kind) in &self.claims {
                    ns.release(number, kind);
                }
            });
    }
}
/// Exact in-zone key retained by the parent wait owner through terminal wake.
#[derive(Clone, Copy)]
pub struct ProcessWaitChannel {
    pub mm: carrick_el1_abi::EntryMmKey,
    pub address: core::num::NonZeroU64,
}
struct WaitChannel {
    generation: ProcessWake,
    mm: u64,
}
impl WaitChannel {
    fn address(this: &Arc<Self>) -> u64 {
        Arc::as_ptr(this) as u64
    }
    fn exit_reservation_address(this: &Arc<Self>) -> u64 {
        (Arc::as_ptr(this) as u64) | 1
    }
}
/// One issued execution: a task id at an exact snapshot generation. This is
/// an execution key, never a process incarnation; a [`TaskKey`] and the birth
/// receipt the host owes come from the control slot's birth identity.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct IssuedExecution {
    id: TaskId,
    generation: carrick_core_abi::SnapshotGeneration,
}
/// An unadopted lifecycle member has real guest record custody but no issued
/// snapshot generation. Never manufacture an execution to index that member.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum NativeThreadIdentity {
    Issued(IssuedExecution),
    Born(TaskId),
}
impl NativeThreadIdentity {
    fn from_binding(binding: ExecutionBinding) -> Result<Self, NativeFailure> {
        let id = carrick_personality_linux::identity::task_id_from_linux_pid(
            i32::try_from(binding.task.raw()).map_err(|_| NativeFailure::Invalid)?,
        )
        .map_err(|_| NativeFailure::Invalid)?;
        Ok(if binding.generation.issued() {
            Self::Issued(IssuedExecution {
                id,
                generation: binding.generation,
            })
        } else {
            Self::Born(id)
        })
    }
    /// The first execution of a process the ring itself forked.
    fn ring_born(id: TaskId) -> Self {
        Self::Issued(IssuedExecution {
            id,
            generation: carrick_core_abi::SnapshotGeneration::INITIAL,
        })
    }
    fn id(self) -> TaskId {
        match self {
            Self::Issued(execution) => execution.id,
            Self::Born(id) => id,
        }
    }
    fn issued(self) -> Option<IssuedExecution> {
        match self {
            Self::Issued(execution) => Some(execution),
            Self::Born(_) => None,
        }
    }
}

#[derive(::core::clone::Clone)]
pub struct NativeMember<'a, C: ProcessContext> {
    thread: NativeThreadIdentity,
    process: TaskKey,
    zone: &'a ZoneTables<C>,
    record: RecordRef,
    control: Arc<carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>>,
    signal_projection: Option<
        Arc<
            super::native_process_signals::NativeSignalProjection<
                'a,
                carrick_personality_linux::abi::signal::LinuxSiginfo,
            >,
        >,
    >,
    /// The exact birth receipt host retirement owes for this member.
    expected_host: carrick_core::terminal::ThreadBirthIdentity,
    /// True while this member executes host-loaded (`!has_native_execution_owner`)
    /// and drops its temporary `AdmissionHome` `ZoneRecord` between EL1 calls.
    host_loaded: bool,
}
impl<C: ProcessContext> ExitMember for NativeMember<'_, C> {
    fn exit_task(&self) -> TaskKey {
        self.process
    }
}
fn retain_member_control(
    control: &ThreadControlSlot,
) -> Result<Arc<carrick_core::lifecycle::MemberControlCustody<'_, ThreadControlSlot>>, NativeFailure>
{
    carrick_core::lifecycle::MemberControlCustody::retain(control)
        .map(Arc::new)
        .map_err(|_| NativeFailure::Stale)
}
fn pool_host_identity(
    page: &ThreadLifecyclePage,
    entry: EntryRef,
) -> Result<carrick_core::terminal::ThreadBirthIdentity, NativeFailure> {
    let identity = page.identity(entry).ok_or(NativeFailure::Stale)?;
    carrick_core::terminal::ThreadBirthIdentity::from_parts(
        carrick_core_abi::EntryTaskKey::from_raw(u64::from(identity.tid)),
        identity.birth,
        carrick_core_abi::EntryThreadGeneration::from_raw(identity.thread_serial),
    )
    .ok_or(NativeFailure::Stale)
}

/// The exact birth identity a member's control slot records: the pool entry
/// for an in-zone birth, else the identity the host published when it
/// allocated the slot. Never an execution binding: its snapshot generation
/// versions a CPU state and moves on every host settlement.
fn member_host_identity(
    page: &ThreadLifecyclePage,
    control: &ThreadControlSlot,
) -> Result<carrick_core::terminal::ThreadBirthIdentity, NativeFailure> {
    match control.entry() {
        Some(entry) => pool_host_identity(page, entry),
        None => control.host_birth_identity().ok_or(NativeFailure::Stale),
    }
}

/// The process key of a host-admitted leader: its tid and the process
/// incarnation the host recorded in the leader's control slot at birth.
fn host_admitted_process(
    id: TaskId,
    control: &ThreadControlSlot,
) -> Result<TaskKey, NativeProcessError> {
    let birth = control
        .host_birth_identity()
        .ok_or(NativeProcessError::Stale)?;
    if birth.task().raw() != id.raw() as u64 {
        return Err(NativeProcessError::Stale);
    }
    Ok(TaskKey {
        id,
        serial: birth.birth().task_serial(),
    })
}

/// Retained by the process resources, indexed by the exact member record.
/// The summary counts only custody that still needs a return checkpoint.
struct InterruptedChildWait<C: ProcessContext> {
    thread: NativeThreadIdentity,
    words: Option<Box<C>>,
}
impl<C: ProcessContext> Drop for InterruptedChildWait<C> {
    fn drop(&mut self) {
        NATIVE_SIGNAL_CONTINUATIONS.fetch_sub(1, Ordering::Release);
    }
}

/// A dequeued signal handler continuation retained on the exact member record
/// while its stack frame write waits on address-space contention (#2070).
pub(crate) struct PendingSignalDelivery {
    expected_host: carrick_core::terminal::ThreadBirthIdentity,
    pub(crate) sig: carrick_signal_core::policy::Signal,
    pub(crate) info: Option<carrick_syscall_abi::LinuxSiginfo>,
    pub(crate) action: carrick_signal_core::policy::Action,
    pub(crate) saved_mask: carrick_signal_core::policy::SigBlockMask,
    pub(crate) thread_blocked: carrick_signal_core::policy::SigBlockMask,
    /// The owner refused the memory this delivery's frame needs: its rerun
    /// is the frame-failure verdict (`force_delivery_fault`), not another
    /// frame attempt (#3004).
    pub(crate) frame_refused: bool,
}
impl PendingSignalDelivery {
    pub(crate) fn new(
        expected_host: carrick_core::terminal::ThreadBirthIdentity,
        sig: carrick_signal_core::policy::Signal,
        info: Option<carrick_syscall_abi::LinuxSiginfo>,
        action: carrick_signal_core::policy::Action,
        saved_mask: carrick_signal_core::policy::SigBlockMask,
        thread_blocked: carrick_signal_core::policy::SigBlockMask,
    ) -> Self {
        NATIVE_SIGNAL_CONTINUATIONS.fetch_add(1, Ordering::Release);
        Self {
            expected_host,
            sig,
            info,
            action,
            saved_mask,
            thread_blocked,
            frame_refused: false,
        }
    }
}
impl Drop for PendingSignalDelivery {
    fn drop(&mut self) {
        NATIVE_SIGNAL_CONTINUATIONS.fetch_sub(1, Ordering::Release);
    }
}

pub(crate) enum SignalCopyDeferral {
    Portal(carrick_core_abi::PortalOwnerWait),
    Service,
    /// The frame range was prepared and this CPU's fault selection names
    /// its first unbacked page: the fault service supplies it, then the
    /// retained delivery reruns (#3004).
    Supply {
        fault: carrick_guest_arch::FaultInfo,
        sequence: NonZeroU64,
    },
}

/// One record's retained private-mapping byte sources: the one its next
/// exact `mmap` retry consumes, and any it will not (a reply replaced before
/// its retry, or one whose retry changed its arguments), which that retry
/// retires so the carrier releases them.
#[derive(Default)]
struct MapStash {
    live: Option<(
        carrick_personality_linux::native_host_file::NativeMapKey,
        carrick_core_abi::HostBackingIdentity,
    )>,
    orphans: Vec<carrick_core_abi::HostBackingIdentity>,
}

impl MapStash {
    /// Orphans one record can owe at once; older ones stay in the carrier
    /// until the MM is torn down (its source bound still holds).
    const MAX_ORPHANS: usize = carrick_core_abi::host_file::MAX_MAP_RELEASES;

    fn orphan(&mut self, source: carrick_core_abi::HostBackingIdentity) {
        if self.orphans.len() < Self::MAX_ORPHANS {
            self.orphans.push(source);
        }
    }

    fn retain(
        &mut self,
        key: carrick_personality_linux::native_host_file::NativeMapKey,
        source: carrick_core_abi::HostBackingIdentity,
    ) {
        if let Some((_, replaced)) = self.live.replace((key, source)) {
            self.orphan(replaced);
        }
    }
}

/// #2876: a process's armed `ITIMER_REAL`, on the guest signal counter.
/// Per process, never per thread: a fork child starts without one (its
/// resources are fresh) and an exec survivor keeps its resources, so the
/// timer survives exec as setitimer(2) requires.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RealTimer {
    /// The counter tick of the next expiry.
    due: u64,
    /// The reload, in ticks; zero is a one-shot timer.
    interval_ticks: u64,
    /// The reload as set, so `getitimer` reads back the exact interval.
    interval_ns: u64,
}

impl RealTimer {
    /// The timer after an expiry observed at `now`: a one-shot timer ends,
    /// an interval timer moves to its first due point after `now` (missed
    /// periods coalesce into the one pending SIGALRM).
    fn after_expiry(self, now: u64) -> Option<Self> {
        if self.interval_ticks == 0 {
            return None;
        }
        let missed = now.saturating_sub(self.due) / self.interval_ticks;
        Some(Self {
            due: self
                .due
                .saturating_add(self.interval_ticks.saturating_mul(missed.saturating_add(1))),
            ..self
        })
    }
}

fn nanos_to_ticks(nanos: u64, frequency: u64) -> u64 {
    u64::try_from((u128::from(nanos) * u128::from(frequency)).div_ceil(1_000_000_000))
        .unwrap_or(u64::MAX)
}

fn ticks_to_nanos(ticks: u64, frequency: u64) -> u64 {
    u64::try_from((u128::from(ticks) * 1_000_000_000).div_ceil(u128::from(frequency)))
        .unwrap_or(u64::MAX)
}

/// Arm this vCPU's hardware timer for the earliest deadline owed on `slot`:
/// `zone.hardware_deadline(slot)` (timed parks and the carrier's earliest
/// process alarm), any optional pending deadline not yet admitted to the timer
/// index (`extra`), and any active preemption slice (`zone.slice_end`) while
/// work is queued on `slot`. Never raises an earlier armed deadline recorded in
/// `zone.slot(slot).timer_cval()`, and keeps `timer_cval()` synchronized on
/// every write (#3821, #3820).
fn arm_slot_hardware_timer<'a, C: ProcessContext, S: NativeProcessService<'a, C>>(
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    service: &mut S,
    extra: Option<u64>,
) -> Result<(), NativeFailure> {
    let mut want = zone.hardware_deadline(slot);
    if let Some(extra) = extra {
        want = Some(want.map_or(extra, |current| current.min(extra)));
    }
    let slot_state = zone.slot(slot);
    if slot_state.queued() != 0 {
        let now = service.signal_now()?.raw();
        let frequency = service.signal_frequency()?.raw().get();
        let slice_ticks = nanos_to_ticks(carrick_sched_core::PREEMPT_SLICE_NS, frequency);
        if let Some(slice_end) = zone.slice_end(slot, now, slice_ticks) {
            want = Some(want.map_or(slice_end, |current| current.min(slice_end)));
        }
    }
    let Some(cval) = want.map(|ticks| ticks.max(1)) else {
        return Ok(());
    };
    let armed = slot_state.timer_cval();
    if armed != 0 && cval >= armed {
        return Ok(());
    }
    service.arm_signal_timer(carrick_guest_arch::Deadline(
        carrick_guest_arch::CounterTick::new(cval),
    ))?;
    slot_state.set_timer_cval(cval);
    Ok(())
}

#[derive(Default)]
struct ProcessCpuState {
    retired_ticks: carrick_sched_core::CpuTickPair,
    last_process_cpu_ns: core::sync::atomic::AtomicU64,
}

pub struct NativeResources<'a, M, C: ProcessContext> {
    _control_custody: carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>,
    zone: &'a ZoneTables<C>,
    record: RecordRef,
    control: &'a ThreadControlSlot,
    page: &'a ThreadLifecyclePage,
    members: Vec<NativeMember<'a, C>>,
    thread_stock: Option<thread_stock::NativeThreadStock<'a, C>>,
    mm: M,
    address: AddressContext<RootGpa>,
    interrupted_child_waits: SmallMap<RecordRef, InterruptedChildWait<C>>,
    pending_signal_deliveries: SmallMap<RecordRef, Box<PendingSignalDelivery>>,
    /// Private file byte sources the host-file venue retained for one
    /// record's `mmap`, consumed by that record's next delegated mmap.
    map_stash: SmallMap<RecordRef, MapStash>,
    /// Consumed on the child's first return to user mode, after its MM split.
    pending_child_tid: Option<UserVa>,
    signals: NativeProcessSignals<'a, carrick_personality_linux::abi::signal::LinuxSiginfo>,
    _thread_claim: NativeClaim<'a>,
    channel: Option<Arc<WaitChannel>>,
    usage: TaskRusage,
    cpu: Box<ProcessCpuState>,
    file_table: u64,
    /// Highest issued snapshot generation for the process's thread-group
    /// leader, so a non-leader exec advances monotonically (#3435).
    execution_generation: carrick_core_abi::SnapshotGeneration,
    /// #3250: a prepared fork child whose abort met contention. This process
    /// owes its abort: the next fork of any of its threads runs it first,
    /// exactly once, and its exit runs it before the MM retires.
    owed_fork_abort: Option<OwedForkAbort>,
    /// #3799: the lifecycle record this process borrowed as a vfork child.
    /// While it is `Some`, `mm` is the lender's MM: the process returns the
    /// record at its exit and never retires `mm`. Its exec commit moves the
    /// record to its own MM and clears this.
    vfork_lifecycle: Option<Box<LentVforkLifecycle>>,
    /// This process's `ITIMER_REAL` (#2876).
    real_timer: Option<RealTimer>,
}

/// Refusal from [`NativeProcessService::prepare_mm`].
///
/// `OwedAbort` carries an already-published child whose post-publish abort
/// met contention ("not now", #3250): the neutral runtime stores `prepared`
/// as the parent's owed fork abort and returns `contention` so the fork
/// reruns and aborts it first, never quarantining it.
#[derive(Debug)]
pub enum PrepareMmError<P> {
    Refused(NativeProcessError),
    OwedAbort {
        contention: NativeProcessError,
        prepared: P,
    },
}

impl<P> From<NativeProcessError> for PrepareMmError<P> {
    fn from(error: NativeProcessError) -> Self {
        Self::Refused(error)
    }
}

impl<P> From<NativeFailure> for PrepareMmError<P> {
    fn from(error: NativeFailure) -> Self {
        Self::Refused(error.into())
    }
}

#[cfg(test)]
impl<P> PrepareMmError<P> {
    pub(crate) fn into_refused(self) -> NativeProcessError {
        match self {
            Self::Refused(error) => error,
            Self::OwedAbort { contention, .. } => {
                panic!("expected PrepareMmError::Refused, got OwedAbort({contention:?})")
            }
        }
    }
}

/// A prepared fork child whose abort met contention (#3250), owed by its
/// parent process. The neutral runtime hosts more than one service type, so
/// the prepared child is held as `Any`; `NativeProcessEntry::run_owed_fork_abort`
/// downcasts it to the running service's `PreparedMm`, and a foreign type or
/// another parent is a broken invariant (fatal), never an errno.
///
/// Only the neutral runtime builds or opens an [`OwedForkAbort`]; another
/// crate cannot construct one:
///
/// ```compile_fail,E0451
/// use carrick_el1_linux::native_process_runtime::OwedForkAbort;
/// let _ = OwedForkAbort {
///     parent: todo!(),
///     prepared: Box::new(0u8),
/// };
/// ```
///
/// nor read its fields:
///
/// ```compile_fail,E0616
/// use carrick_el1_linux::native_process_runtime::OwedForkAbort;
/// fn inspect(owed: OwedForkAbort) {
///     let _ = owed.parent;
/// }
/// ```
pub struct OwedForkAbort {
    parent: TaskKey,
    prepared: Box<dyn core::any::Any + Send>,
}

impl OwedForkAbort {
    fn owe<P: Send + 'static>(parent: TaskKey, prepared: P) -> Self {
        Self {
            parent,
            prepared: Box::new(prepared),
        }
    }

    /// The owed child as `&P`, if this parent owes a `P`: read in place,
    /// for an owed abort's contention to name its own child (#3708).
    fn peek_as<P: Send + 'static>(&self, parent: TaskKey) -> Option<&P> {
        if self.parent != parent {
            return None;
        }
        self.prepared.downcast_ref::<P>()
    }

    /// The owed child as `P`, if this parent owes a `P`.
    fn take_as<P: Send + 'static>(self, parent: TaskKey) -> Result<P, Self> {
        if self.parent != parent {
            return Err(self);
        }
        match self.prepared.downcast::<P>() {
            Ok(prepared) => Ok(*prepared),
            Err(prepared) => Err(Self {
                parent: self.parent,
                prepared,
            }),
        }
    }
}

#[cfg(test)]
impl OwedForkAbort {
    /// A slot holding `prepared` for `parent`, to witness the foreign-type
    /// and foreign-parent refusals.
    pub(crate) fn for_test<P: Send + 'static>(parent: TaskKey, prepared: P) -> Self {
        Self::owe(parent, prepared)
    }
}

#[cfg(test)]
impl<'a, M: Clone, C: ProcessContext> NativeProcessRuntime<'a, M, C> {
    /// #3250 witness: name another parent in the root's owed abort, as a
    /// slot moved to the wrong process would.
    pub(crate) fn reparent_root_owed_fork_abort_for_test(
        &self,
        parent: impl FnOnce(TaskKey) -> TaskKey,
    ) {
        let mut graph = self.graph.lock();
        let root = graph.root_key;
        let owed = graph
            .owner
            .task_mut(root)
            .expect("the root's row")
            .native_mut()
            .resources_mut()
            .owed_fork_abort
            .as_mut()
            .expect("the root owes an abort");
        owed.parent = parent(root);
    }

    /// #3708 witness: read the root's owed prepared child as `P` in place.
    pub(crate) fn with_root_owed_fork_abort_for_test<P: Send + 'static, R>(
        &self,
        read: impl FnOnce(&P) -> R,
    ) -> Option<R> {
        let mut graph = self.graph.lock();
        let root = graph.root_key;
        let row = graph.owner.task_mut(root).ok()?;
        let owed = row.native_mut().resources_mut().owed_fork_abort.as_ref()?;
        owed.peek_as::<P>(root).map(read)
    }

    /// #3250 witness: whether the root process owes a fork abort.
    pub(crate) fn root_owes_fork_abort_for_test(&self) -> bool {
        let mut graph = self.graph.lock();
        let root = graph.root_key;
        graph
            .owner
            .task_mut(root)
            .is_ok_and(|row| row.native_mut().resources_mut().owed_fork_abort.is_some())
    }
}
fn live_cpu_now<C: ProcessContext>(
    zone: &ZoneTables<C>,
) -> Option<carrick_guest_arch::CounterTick> {
    #[cfg(target_os = "none")]
    {
        let _ = zone;
        carrick_guest_arch::InterruptBackend::counter(&mut carrick_el1::isa::signal_clock()).ok()
    }
    #[cfg(not(target_os = "none"))]
    {
        let tick = zone.latest_cpu_tick();
        (tick.raw() != 0).then_some(tick)
    }
}
impl<'a, M, C: ProcessContext> NativeResources<'a, M, C> {
    #[inline(never)]
    fn retire_record_cpu(
        &mut self,
        record: RecordRef,
        now: Option<carrick_guest_arch::CounterTick>,
    ) {
        let sampled = self.zone.sample_record_cpu_ticks(record, now);
        self.cpu.retired_ticks = self.cpu.retired_ticks.saturating_add(sampled);
    }

    #[inline(never)]
    fn process_cpu_ticks(
        &self,
        now: Option<carrick_guest_arch::CounterTick>,
    ) -> carrick_sched_core::CpuTickPair {
        let mut total = self.cpu.retired_ticks;
        for member in &self.members {
            total = total.saturating_add(self.zone.sample_record_cpu_ticks(member.record, now));
        }
        total
    }

    /// Own `(user, system)` CPU nanoseconds: retired usage and every live
    /// member sampled at `now`.
    #[inline(never)]
    fn process_cpu_nanos(
        &self,
        frequency: carrick_guest_arch::CounterFrequency,
        now: carrick_guest_arch::CounterTick,
    ) -> (u64, u64) {
        let ticks = self.process_cpu_ticks(Some(now));
        let nanos = |time: core::time::Duration| u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        (
            nanos(self.usage.user_time).saturating_add(ticks.user_nanos(frequency)),
            nanos(self.usage.system_time).saturating_add(ticks.system_nanos(frequency)),
        )
    }

    fn member_rusage(&self, record: RecordRef) -> TaskRusage {
        let Some(frequency) = self.zone.counter_frequency() else {
            return TaskRusage::default();
        };
        let ticks = self
            .zone
            .sample_record_cpu_ticks(record, live_cpu_now(self.zone));
        TaskRusage {
            user_time: core::time::Duration::from_nanos(ticks.user_nanos(frequency)),
            system_time: core::time::Duration::from_nanos(ticks.system_nanos(frequency)),
        }
    }
}
pub type NativeForkPreparation<'a, M, P, C> = PreparedFork<
    VisibleNamespace,
    carrick_personality_linux::identity::TaskUid,
    RetainedProcessCustody<NativeResources<'a, M, C>>,
    P,
>;

mod birth_seal {
    /// Only this runtime names a fork's birth form.
    pub trait Sealed {}
}

/// How a fork's child gets its MM (#3799 plan B step 3). `fork_publish`
/// reaches the child's MM only through this trait, so a second birth form
/// (a vfork child borrowing its lender's MM) is one more implementation,
/// never a second publication path. Sealed: only this module implements it.
/// Today's one implementation, [`CowBirth`], is the service's own prepared
/// copy-on-write MM, moved unchanged.
pub(crate) trait BirthMm<'a, C: ProcessContext, S: NativeProcessService<'a, C>>:
    birth_seal::Sealed + Sized
{
    /// The committed birth `settle` and `quarantine_born` take.
    type Born;
    fn context(&self, service: &S) -> AddressContext<RootGpa>;
    fn lifecycle(&self, service: &S) -> NativeLifecycleResources<'a>;
    fn child_context_boxed(&self, service: &S, parent: &C) -> Box<C>;
    fn mm(&self, service: &S) -> S::Mm;
    fn commit(
        self,
        service: &mut S,
        child_task: NonZeroU64,
        child_execution: NonZeroU64,
        child_entry_task: carrick_core_abi::EntryTaskKey,
    ) -> Result<Self::Born, (NativeProcessError, Self)>;
    fn abort(self, service: &mut S) -> Result<(), (NativeProcessError, Self)>;
    /// The abort contention deferred, owed by `parent` (#3250).
    fn owe(self, parent: TaskKey) -> OwedForkAbort;
    fn quarantine(self, service: &mut S);
    fn quarantine_fork(prepared: NativeForkPreparation<'a, S::Mm, Self, C>, service: &mut S);
    /// Settle the committed birth. A borrowed birth hands back its
    /// lifecycle loan: the child's row holds it until its exec or exit.
    fn settle(
        born: Self::Born,
        service: &mut S,
    ) -> Result<Option<LentVforkLifecycle>, (NativeProcessError, Self::Born)>;
    fn quarantine_born(born: Self::Born, service: &mut S);
}

/// A fork child's own copy-on-write MM, prepared by the service.
pub(crate) struct CowBirth<P>(P);

impl<P> birth_seal::Sealed for CowBirth<P> {}

impl<'a, C: ProcessContext, S: NativeProcessService<'a, C>> BirthMm<'a, C, S>
    for CowBirth<S::PreparedMm>
{
    // Every delegation inlines: the move keeps the service's own frames
    // (the EL1 frame budget names `settle_mm`) exactly where they were.
    type Born = S::Born;
    #[inline(always)]
    fn context(&self, service: &S) -> AddressContext<RootGpa> {
        service.prepared_context(&self.0)
    }
    #[inline(always)]
    fn lifecycle(&self, service: &S) -> NativeLifecycleResources<'a> {
        service.child_lifecycle(&self.0)
    }
    #[inline(always)]
    fn child_context_boxed(&self, service: &S, parent: &C) -> Box<C> {
        service.fork_child_context_boxed(parent, &self.0)
    }
    #[inline(always)]
    fn mm(&self, service: &S) -> S::Mm {
        service.prepared_mm(&self.0)
    }
    #[inline(always)]
    fn commit(
        self,
        service: &mut S,
        child_task: NonZeroU64,
        child_execution: NonZeroU64,
        child_entry_task: carrick_core_abi::EntryTaskKey,
    ) -> Result<S::Born, (NativeProcessError, Self)> {
        service
            .commit_child(self.0, child_task, child_execution, child_entry_task)
            .map_err(|(error, prepared)| (error, Self(prepared)))
    }
    #[inline(always)]
    fn abort(self, service: &mut S) -> Result<(), (NativeProcessError, Self)> {
        service
            .abort_mm(self.0)
            .map_err(|(error, prepared)| (error, Self(prepared)))
    }
    #[inline(always)]
    fn owe(self, parent: TaskKey) -> OwedForkAbort {
        // The owed abort reruns as the service's own prepared type
        // (`run_owed_fork_abort`'s `take_as::<S::PreparedMm>`).
        OwedForkAbort::owe(parent, self.0)
    }
    #[inline(always)]
    fn quarantine(self, service: &mut S) {
        service.quarantine_prepared(self.0);
    }
    #[inline(always)]
    fn quarantine_fork(prepared: NativeForkPreparation<'a, S::Mm, Self, C>, service: &mut S) {
        service.quarantine_fork(prepared.map_mm(|birth| birth.0));
    }
    #[inline(always)]
    fn settle(
        born: S::Born,
        service: &mut S,
    ) -> Result<Option<LentVforkLifecycle>, (NativeProcessError, S::Born)> {
        service.settle_mm(born).map(|()| None)
    }
    #[inline(always)]
    fn quarantine_born(born: S::Born, service: &mut S) {
        service.quarantine_born(born);
    }
}

/// A vfork child's birth on its lender's MM (#3799 step 5): no child MM is
/// prepared, committed or settled. The child owns only the lifecycle record
/// the carrier lent it. Constructible only by `fork_borrowed`, for a caller
/// that suspends until the loan ends.
pub(crate) struct BorrowedBirth<'a, M>(Box<BorrowedBirthParts<'a, M>>);

/// Boxed: `fork_publish` moves its birth through several frames, and the
/// EL1 and CPL0 stacks are small (#705).
struct BorrowedBirthParts<'a, M> {
    lender_mm: M,
    address: AddressContext<RootGpa>,
    loan: LentVforkLifecycle,
    lifecycle: NativeLifecycleResources<'a>,
}

impl<M> birth_seal::Sealed for BorrowedBirth<'_, M> {}

/// The graph's loan and the carrier's lifecycle custody disagree: fatal
/// under its own wire code, never an errno (#3837 ruling 3).
#[cold]
#[inline(never)]
fn vfork_loan_mismatch() -> ! {
    super::dispatch::invalid_completion(super::dispatch::NativeInvariant::PhysicalCustody(
        super::dispatch::PhysicalCustodyInvariant::VforkLoanMismatch,
    ))
}

impl<'a, C: ProcessContext, S: NativeProcessService<'a, C>> BirthMm<'a, C, S>
    for BorrowedBirth<'a, S::Mm>
{
    type Born = Self;
    fn context(&self, _: &S) -> AddressContext<RootGpa> {
        self.0.address
    }
    fn lifecycle(&self, _: &S) -> NativeLifecycleResources<'a> {
        self.0.lifecycle
    }
    #[inline(never)]
    fn child_context_boxed(&self, _: &S, parent: &C) -> Box<C> {
        Box::new(parent.fork_child(self.0.address))
    }
    fn mm(&self, _: &S) -> S::Mm {
        self.0.lender_mm.clone()
    }
    fn commit(
        self,
        _: &mut S,
        _: NonZeroU64,
        _: NonZeroU64,
        _: carrick_core_abi::EntryTaskKey,
    ) -> Result<Self, (NativeProcessError, Self)> {
        // The lender's MM is already committed and open; the loan names
        // the borrower since its lend crossing.
        Ok(self)
    }
    #[inline(never)]
    fn abort(self, service: &mut S) -> Result<(), (NativeProcessError, Self)> {
        let BorrowedBirthParts {
            lender_mm,
            address,
            loan,
            lifecycle,
        } = *self.0;
        service.return_vfork_lifecycle(loan).map_err(|(_, loan)| {
            // A refused return is never contention: the caller quarantines.
            (
                NativeProcessError::Invalid,
                Self(Box::new(BorrowedBirthParts {
                    lender_mm,
                    address,
                    loan,
                    lifecycle,
                })),
            )
        })
    }
    fn owe(self, _: TaskKey) -> OwedForkAbort {
        // `abort` never answers contention, so nothing is ever owed.
        vfork_loan_mismatch()
    }
    fn quarantine(self, _: &mut S) {
        vfork_loan_mismatch()
    }
    fn quarantine_fork(_: NativeForkPreparation<'a, S::Mm, Self, C>, _: &mut S) {
        vfork_loan_mismatch()
    }
    #[inline(never)]
    fn settle(
        born: Self,
        _: &mut S,
    ) -> Result<Option<LentVforkLifecycle>, (NativeProcessError, Self)> {
        Ok(Some(born.0.loan))
    }
    fn quarantine_born(_: Self, _: &mut S) {
        vfork_loan_mismatch()
    }
}
impl<'a, M: Clone, C: ProcessContext> ProcessResources for NativeResources<'a, M, C> {
    type Context = C;
    type Claim = NativeClaim<'a>;
    type Event = ();
    type Transaction = NonZeroU64;
    type Member = NativeMember<'a, C>;
    type Resources = M;
    type SignalTarget = NativeExitSignals<
        'a,
        carrick_personality_linux::abi::signal::LinuxSiginfo,
        &'a ThreadControlSlot,
    >;
    fn wait_event(&self, _: WaitJobControl, _: bool) -> Option<()> {
        None
    }
    fn own_members_and_resources(&self) -> (Vec<Self::Member>, M) {
        (self.members.clone(), self.mm.clone())
    }
    fn signal_target(&self) -> Self::SignalTarget {
        self.signals.exit_source(self.control)
    }
    fn autoreaps_children(&self) -> bool {
        self.signals.autoreaps_children()
    }
    fn own_rusage(&self) -> TaskRusage {
        let Some(frequency) = self.zone.counter_frequency() else {
            return self.usage;
        };
        let ticks = self.process_cpu_ticks(live_cpu_now(self.zone));
        TaskRusage {
            user_time: self
                .usage
                .user_time
                .saturating_add(core::time::Duration::from_nanos(
                    ticks.user_nanos(frequency),
                )),
            system_time: self
                .usage
                .system_time
                .saturating_add(core::time::Duration::from_nanos(
                    ticks.system_nanos(frequency),
                )),
        }
    }
}
type Custody<'a, M, C> = RetainedProcessCustody<NativeResources<'a, M, C>>;
type NativeIdentityTask<'a, M, C> =
    GuestTask<VisibleNamespace, carrick_personality_linux::identity::TaskUid, Custody<'a, M, C>>;
type Owner<'a, M, C> = GuestProcessOwner<
    VisibleNamespace,
    carrick_personality_linux::identity::TaskUid,
    Custody<'a, M, C>,
>;

#[cfg(test)]
#[test]
fn arm_process_registry_moves_bounded_handles() {
    type Native = Custody<'static, AddressContext<RootGpa>, carrick_el1_abi::Aarch64ParkedContext>;
    // Registry insertion/removal must not copy an ISA save area on the EL1
    // stack. The retirement row retains the same owned execution custody.
    type Task =
        NativeIdentityTask<'static, AddressContext<RootGpa>, carrick_el1_abi::Aarch64ParkedContext>;
    assert!(core::mem::size_of::<Task>() <= 64);
    assert!(core::mem::size_of::<super::process_owner::GuestRetiring<Native>>() <= 128);
}
/// The exact thread that parked a continuation. Only that thread's entry may
/// resume it; a sibling's syscall runs normally.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ContinuationOwner {
    control: usize,
    tid: u32,
}
impl ContinuationOwner {
    fn of(control: &ThreadControlSlot, tid: u32) -> Self {
        Self {
            control: core::ptr::from_ref(control).addr(),
            tid,
        }
    }
}

struct PendingWait {
    caller: TaskKey,
    owner: ContinuationOwner,
    query: WaitQuery,
    status: UserVa,
    output: PendingWaitOutput,
    /// The caller's channel generation sampled under the graph guard that
    /// selected this park: a registry `WaitPrecheck`, or the scan that found
    /// a sibling's birth reservation held. Only a later publication wakes it.
    /// `None`: a host request refused the park, so the owner's next entry
    /// reruns the wait without a publication.
    observed: Option<TaskWakeGeneration>,
    /// A contended `WNOHANG` wait reruns as `WNOHANG` once released.
    nohang: bool,
    channel: Arc<WaitChannel>,
}
#[derive(Clone, Copy)]
enum PendingWaitOutput {
    Wait4 { rusage: UserVa },
    WaitId { nowait: bool },
}
struct ExitWakeCustody {
    channel: Arc<WaitChannel>,
}
enum OutstandingExitReceipt<'a> {
    Pool {
        entry: carrick_el1_abi::EntryRef,
        control: Arc<carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>>,
        expected_host: carrick_core::terminal::ThreadBirthIdentity,
    },
    Adopted {
        birth: carrick_core::terminal::ThreadBirthIdentity,
        control: Arc<carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>>,
    },
    RingEntryless {
        birth: carrick_core::terminal::ThreadBirthIdentity,
        control: Arc<carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>>,
        retirement: Arc<RingMemberRetirement>,
    },
    HostBorn {
        identity: carrick_core::terminal::ThreadBirthIdentity,
        index: usize,
    },
}

/// Shared by the registry row and a Closing snapshot of that exact row.
/// Only removal of that row publishes this private typed retirement receipt.
struct RingMemberRetirement {
    registration:
        SpinLock<Option<carrick_core::terminal::RingMemberRegistration<NativeRegistryRingBrand>>>,
    receipt: SpinLock<
        Option<
            carrick_core::terminal::RingLeaderIdentityRetirementReceipt<NativeRegistryRingBrand>,
        >,
    >,
}

struct NativeRegistryRingBrand;
struct NativeRegistryRingSeal(());
impl carrick_core::terminal::RingRegistryBrand for NativeRegistryRingBrand {
    type Seal = NativeRegistryRingSeal;
}

impl RingMemberRetirement {
    fn registered(control: &ThreadControlSlot) -> Self {
        // The real owner's private seal binds this unique token to its row.
        let registration = control.host_birth_identity().and_then(|birth| {
            carrick_core::terminal::RingMemberRegistration::<NativeRegistryRingBrand>::register(
                &NativeRegistryRingSeal(()),
                control,
                birth,
            )
        });
        Self {
            registration: SpinLock::new(registration),
            receipt: SpinLock::new(None),
        }
    }

    fn receipt(
        &self,
    ) -> Option<carrick_core::terminal::RingLeaderIdentityRetirementReceipt<NativeRegistryRingBrand>>
    {
        *self.receipt.lock()
    }
}

struct PendingExit<'a> {
    operation: PendingCloseOperation<'a>,
    caller: Arc<carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>>,
    channel: Arc<WaitChannel>,
    wake: Option<ExitWakeCustody>,
    outstanding: Vec<OutstandingExitReceipt<'a>>,
    members: carrick_core::terminal::MemberSet,
    custody: Option<
        carrick_core::terminal::TerminalCustody<
            carrick_core::terminal::Process,
            carrick_core::terminal::Closing,
        >,
    >,
    /// Exact `SpaceWaitCause::Editor` queue key when this exit owner parked to
    /// wait for a concurrent `SpaceEditor` on its retiring MM to drop (#4170).
    editor_wait: Option<carrick_sched_core::object_wait::ObjectWaitKey>,
}

struct PendingExecAdoption<'a> {
    request: carrick_core_abi::service::ServiceRequest,
    receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    pending: Box<service::PendingService<'a>>,
    abort_wait: Option<carrick_sched_core::object_wait::ObjectWaitKey>,
}

enum PendingCloseOperation<'a> {
    Exit {
        status: LinuxWaitStatus,
        entry: OwnerEntry,
    },
    Exec(PendingExecAdoption<'a>),
}

/// What joining a pending close as a losing member left for its caller to
/// finish once the graph lock is released.
struct LosingMemberJoin {
    notification: Option<carrick_core::terminal::TerminalNotification>,
    host_fallback: Option<carrick_core::terminal::ThreadTerminalIdentity>,
}

enum PendingCloseAdmission<'a> {
    Exit(carrick_core::terminal::ProcessExitAdmission<'a, ThreadLifecyclePage>),
    Exec(carrick_core::terminal::ProcessExecAdmission<'a, ThreadLifecyclePage>),
}

// Pool entries and the carrier's bounded record registry are the maximum
// member population. A concurrent retirement may lower live() after the
// snapshot without reducing the receipts Closing still owes.
const MEMBER_SET_CAPACITY: usize =
    carrick_el1_abi::THREAD_POOL_ENTRIES + carrick_sched_core::ZONE_RECORDS;

impl<'a> PendingExit<'a> {
    fn completed_receipts(
        &self,
        page: &ThreadLifecyclePage,
    ) -> Option<carrick_core::terminal::CompletedMemberReceipts> {
        self.readiness(page)?.ok()
    }

    fn observations<'s>(
        &'s self,
        pool: &mut Vec<carrick_core::terminal::PoolMemberObservation<'s>>,
        host: &mut Vec<carrick_core::terminal::HostMemberObservation<'s>>,
    ) {
        for receipt in &self.outstanding {
            match receipt {
                OutstandingExitReceipt::Pool {
                    entry,
                    control,
                    expected_host,
                } => pool.push(carrick_core::terminal::PoolMemberObservation {
                    entry: *entry,
                    member: control.control(),
                    expected_host: *expected_host,
                }),
                OutstandingExitReceipt::Adopted { birth, control } => {
                    host.push(carrick_core::terminal::HostMemberObservation::Adopted {
                        birth: *birth,
                        member: control.control(),
                    });
                }
                OutstandingExitReceipt::RingEntryless { .. } => {}
                OutstandingExitReceipt::HostBorn { identity, index } => {
                    host.push(carrick_core::terminal::HostMemberObservation::HostBorn {
                        identity: *identity,
                        index: *index,
                    });
                }
            }
        }
    }

    /// Whether the owner may settle now. When it may not, the owner records
    /// why on its page for the census (park path only). Out of line: the
    /// verdict must not grow the bounded EL1 exit frame.
    #[inline(never)]
    fn ready_or_record(&self, page: &ThreadLifecyclePage, is_owner: bool) -> bool {
        let verdict = self.readiness(page);
        let ready = self
            .custody
            .as_ref()
            .zip(verdict.as_ref().and_then(|result| result.as_ref().ok()))
            .is_some_and(|(custody, receipts)| custody.can_settle(page, receipts));
        if !ready
            && is_owner
            && let Some(verdict) = verdict
        {
            page.record_closing_verdict(verdict.err());
        }
        ready
    }

    /// The owner's readiness verdict: the exact member receipts, or the
    /// first observation that is not one. `None` without Closing custody.
    fn readiness(
        &self,
        page: &ThreadLifecyclePage,
    ) -> Option<
        Result<
            carrick_core::terminal::CompletedMemberReceipts,
            carrick_core::terminal::ReadinessFailure,
        >,
    > {
        let mut ring = Vec::new();
        for (position, receipt) in self.outstanding.iter().enumerate() {
            if let OutstandingExitReceipt::RingEntryless {
                birth,
                control,
                retirement,
            } = receipt
            {
                let observed = retirement.receipt();
                if !observed.is_some_and(|receipt| receipt.acknowledges(*birth))
                    || control.control().host_birth_identity() != Some(*birth)
                    || control.entry().is_some()
                {
                    return Some(Err(carrick_core::terminal::ReadinessFailure::Adopted {
                        position,
                        kind: carrick_core::lifecycle::recorded_member_exit_kind(
                            control.control(),
                            None,
                        ),
                        observed: control.control().host_retirement(),
                        expected: *birth,
                    }));
                }
                if let Some(observed) = observed {
                    ring.push(carrick_core::terminal::RingEntrylessObservation::<
                        NativeRegistryRingBrand,
                    >::after_registry_retirement(
                        observed, control.control()
                    ));
                }
            }
        }
        let mut pool = Vec::new();
        let mut host = Vec::new();
        self.observations(&mut pool, &mut host);
        let seal = NativeRegistryRingSeal(());
        let closing =
            carrick_core::terminal::BrandedRingClosing::<NativeRegistryRingBrand>::from_registry(
                &seal,
                self.custody.as_ref()?,
            );
        Some(closing.observe_members_verdict(page, &self.members, &pool, &host, &ring))
    }

    fn exec(&self) -> Option<&PendingExecAdoption<'a>> {
        match &self.operation {
            PendingCloseOperation::Exec(exec) => Some(exec),
            PendingCloseOperation::Exit { .. } => None,
        }
    }

    fn exec_mut(&mut self) -> Option<&mut PendingExecAdoption<'a>> {
        match &mut self.operation {
            PendingCloseOperation::Exec(exec) => Some(exec),
            PendingCloseOperation::Exit { .. } => None,
        }
    }
}

#[derive(::core::clone::Clone)]
enum PendingIpcPayload {
    Msgsnd {
        msqid: i32,
        mtype: i64,
        data: Vec<u8>,
        msgflg: i32,
    },
    Msgrcv {
        msqid: i32,
        msgp: UserVa,
        msgsz: usize,
        msgtyp: i64,
        msgflg: i32,
    },
    Semop {
        semid: i32,
        ops: Vec<(u16, i16, i16)>,
        timeout_deadline: Option<carrick_guest_arch::Deadline>,
        blocking_sem: Option<(u16, bool)>,
    },
}

#[allow(dead_code)]
struct PendingIpc {
    caller: TaskKey,
    owner: ContinuationOwner,
    channel: Arc<WaitChannel>,
    precheck_gen: TaskWakeGeneration,
    payload: PendingIpcPayload,
}

enum ContinuationPark {
    Parked,
    Rescan,
    Interrupted,
}

enum PendingChildContinuation {
    Wait(PendingWait),
    Vfork(PendingVfork),
    /// A fork parked on a sibling's birth reservation release. Its owned
    /// operation is the saved clone SVC itself, which reruns on resume.
    Fork,
    /// A raw `exit` parked on a sibling's refundable exit reservation release.
    /// Its owned operation is the saved `exit` syscall, which reruns on resume.
    ExitReservation,
}

enum PendingContinuation {
    Ipc(PendingIpc),
}

/// A vfork(2) parent suspended until its exact child execs or exits. The
/// child's release (exec commit or exit) ends its `Graph::vfork_loans` loan
/// and publishes this parent's channel; the parent then returns `pid`.
struct PendingVfork {
    child: TaskKey,
    pid: u32,
}

type IpcWaitChannels = Arc<SpinLock<Vec<(u64, Arc<WaitChannel>)>>>;

#[derive(Clone, Copy)]
enum PendingSignalKind {
    Suspend,
    Wait {
        set: carrick_signal_core::SignalSet,
        info: UserVa,
    },
    /// nanosleep/clock_nanosleep: only the deadline or a deliverable signal
    /// ends it; `EINTR` writes the unslept interval to a relative `remaining`.
    Sleep {
        remaining: Option<UserVa>,
    },
}
/// What [`NativeProcessEntry::park_signal_wait`] did with a signal-channel
/// wait decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignalPark {
    /// The member parked (or yielded with its wait retained).
    Parked,
    /// The channel moved after the decision's snapshot: decide again.
    Rerun,
    /// The member's group is closing and has requested this member's exit
    /// (#3081). Linux ends every thread at `exit_group`, whatever it is
    /// blocked in, so the wait ends here and is never parked: the member
    /// returns toward its checkpoint, which retires it.
    GroupExiting,
}
struct PendingSignalWait {
    kind: PendingSignalKind,
    channel: Arc<WaitChannel>,
    deadline: Option<carrick_guest_arch::Deadline>,
}
// One member cannot suspend on a signal and on external service at once.
// Keep both in the same owner table. Service custody has its own box inside the
// out-of-line tree node so removal never moves its large retained record across
// the EL1 completion frames; tree operations move only small custody handles.
enum MemberWait<'a> {
    Signal(PendingSignalWait),
    Service(Box<service::PendingService<'a>>),
}

#[derive(Default)]
struct MemberWaitState<'a> {
    relative_futex_wait: Option<carrick_personality_linux::sched::RelativeFutexWait>,
    /// An `epoll_pwait` that accepted its mask and timeout and then waited
    /// for an operation slot, retained for its rerun the same way.
    accepted_epoll_wait: Option<carrick_core_abi::wait::AcceptedWait>,
    wait: Option<MemberWait<'a>>,
    suspend_mask: Option<carrick_signal_core::policy::SigBlockMask>,
    /// The carrier's answer to this member's last unmanaged thread-stock
    /// demand, retained from its `CarrierWork` completion to the clone's
    /// rerun (#1974). The next syscall entry moves it out whatever that
    /// syscall is; a signal frame or teardown discards it with
    /// `relative_futex_wait` (`discard_rerun_answers`).
    thread_stock_reply: Option<carrick_core_abi::service::CarrierWorkReply>,
    /// This member's raw `exit` parked on a peer's refundable exit
    /// reservation. It is exiting: until it retires it takes no signal at
    /// any user-return gate, as an exiting Linux thread never does, so its
    /// resumed retry reruns `exit` rather than a handler (#2974).
    raw_exit: bool,
    /// Linear ownership of a fork intent currently published on this member's
    /// parent space entry while the retained clone is parked (#3633).
    fork_intent: Option<carrick_sched_core::ForkIntentClaim>,
}
impl MemberWaitState<'_> {
    fn is_empty(&self) -> bool {
        !self.raw_exit
            && self.relative_futex_wait.is_none()
            && self.accepted_epoll_wait.is_none()
            && self.wait.is_none()
            && self.suspend_mask.is_none()
            && self.thread_stock_reply.is_none()
            && self.fork_intent.is_none()
    }
}

// Every continuation remains separately typed and keyed, while one tree
// implementation serves process operations, member child/vfork waits, terminal
// custody, and member waits.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum PendingKey {
    /// One parked IPC operation per thread: siblings park independently.
    Operation(TaskKey, ContinuationOwner),
    ChildWait(TaskKey, ContinuationOwner),
    Exit(TaskKey),
    Member(RecordRef),
}
enum PendingState<'a> {
    Operation(PendingContinuation),
    ChildWait(PendingChildContinuation),
    Exit(Box<PendingExit<'a>>),
    Member(MemberWaitState<'a>),
}
#[derive(Default)]
struct PendingTable<'a> {
    rows: BTreeMap<PendingKey, Box<PendingState<'a>>>,
}
impl<'a> PendingTable<'a> {
    #[inline(never)]
    fn insert_row(&mut self, key: PendingKey, state: PendingState<'a>) {
        self.rows.insert(key, Box::new(state));
    }
    #[inline(never)]
    fn take_row(&mut self, key: &PendingKey) -> Option<PendingState<'a>> {
        self.rows.remove(key).map(|row| *row)
    }
    /// Every IPC object channel a thread of `key` is parked on.
    fn ipc_channels(&self, key: &TaskKey) -> Vec<Arc<WaitChannel>> {
        self.rows
            .iter()
            .filter_map(|(row_key, state)| match (row_key, state.as_ref()) {
                (
                    PendingKey::Operation(process, _),
                    PendingState::Operation(PendingContinuation::Ipc(pending)),
                ) if process == key => Some(pending.channel.clone()),
                _ => None,
            })
            .collect()
    }
    #[cfg(test)]
    fn contains_key(&self, key: &TaskKey) -> bool {
        self.rows.keys().any(|row_key| {
            matches!(
                row_key,
                PendingKey::Operation(process, _) | PendingKey::ChildWait(process, _)
                    if process == key
            )
        })
    }
    fn has_child_wait(&self, key: &TaskKey, owner: ContinuationOwner) -> bool {
        self.rows.contains_key(&PendingKey::ChildWait(*key, owner))
    }
    fn insert_child_wait(
        &mut self,
        key: TaskKey,
        owner: ContinuationOwner,
        pending: PendingChildContinuation,
    ) {
        self.insert_row(
            PendingKey::ChildWait(key, owner),
            PendingState::ChildWait(pending),
        );
    }
    /// A retained wait that never enrolled reruns at its owner's next entry.
    fn rerun_child_wait(&mut self, key: &TaskKey, owner: ContinuationOwner) {
        if let Some(PendingState::ChildWait(PendingChildContinuation::Wait(pending))) = self
            .rows
            .get_mut(&PendingKey::ChildWait(*key, owner))
            .map(|row| &mut **row)
        {
            pending.observed = None;
        }
    }
    fn remove_child_wait(
        &mut self,
        key: &TaskKey,
        owner: ContinuationOwner,
    ) -> Option<PendingChildContinuation> {
        match self.take_row(&PendingKey::ChildWait(*key, owner))? {
            PendingState::ChildWait(pending) => Some(pending),
            _ => unreachable!(),
        }
    }
    pub(super) fn remove_member_child_waits(&mut self, key: &TaskKey, control: usize) {
        self.rows.retain(|row_key, _| {
            !matches!(
                row_key,
                PendingKey::ChildWait(process, owner)
                    if process == key && owner.control == control
            )
        });
    }
    pub(super) fn remove_process_child_waits(&mut self, key: &TaskKey) {
        self.rows.retain(
            |row_key, _| !matches!(row_key, PendingKey::ChildWait(process, _) if process == key),
        );
    }
    fn parked_ipc_by(&self, key: &TaskKey, owner: ContinuationOwner) -> bool {
        self.rows.contains_key(&PendingKey::Operation(*key, owner))
    }
    /// Whether `key`'s retained wait/vfork/IPC continuation belongs to this thread.
    fn parked_by(&self, key: &TaskKey, owner: ContinuationOwner) -> bool {
        self.has_child_wait(key, owner) || self.parked_ipc_by(key, owner)
    }
    fn insert(&mut self, key: TaskKey, owner: ContinuationOwner, pending: PendingContinuation) {
        self.insert_row(
            PendingKey::Operation(key, owner),
            PendingState::Operation(pending),
        );
    }
    fn remove(&mut self, key: &TaskKey, owner: ContinuationOwner) -> Option<PendingContinuation> {
        match self.take_row(&PendingKey::Operation(*key, owner))? {
            PendingState::Operation(pending) => Some(pending),
            _ => unreachable!(),
        }
    }
    fn remove_process_operations(&mut self, key: &TaskKey) {
        self.rows.retain(
            |row_key, _| !matches!(row_key, PendingKey::Operation(process, _) if process == key),
        );
    }
    fn exit(&self, key: &TaskKey) -> Option<&PendingExit<'a>> {
        match self.rows.get(&PendingKey::Exit(*key))?.as_ref() {
            PendingState::Exit(pending) => Some(pending),
            _ => None,
        }
    }
    fn exit_mut(&mut self, key: &TaskKey) -> Option<&mut PendingExit<'a>> {
        match self.rows.get_mut(&PendingKey::Exit(*key))?.as_mut() {
            PendingState::Exit(pending) => Some(pending),
            _ => None,
        }
    }
    fn has_exit(&self, key: &TaskKey) -> bool {
        self.rows.contains_key(&PendingKey::Exit(*key))
    }
    fn insert_exit(&mut self, key: TaskKey, pending: PendingExit<'a>) {
        self.insert_row(PendingKey::Exit(key), PendingState::Exit(Box::new(pending)));
    }
    fn remove_exit(&mut self, key: &TaskKey) -> Option<PendingExit<'a>> {
        match self.take_row(&PendingKey::Exit(*key))? {
            PendingState::Exit(pending) => Some(*pending),
            _ => unreachable!(),
        }
    }
    fn exec(&self, key: &TaskKey) -> Option<&PendingExecAdoption<'a>> {
        match self.rows.get(&PendingKey::Exit(*key))?.as_ref() {
            PendingState::Exit(pending) => pending.exec(),
            _ => None,
        }
    }
    fn exec_mut(&mut self, key: &TaskKey) -> Option<&mut PendingExecAdoption<'a>> {
        match self.rows.get_mut(&PendingKey::Exit(*key))?.as_mut() {
            PendingState::Exit(pending) => pending.exec_mut(),
            _ => None,
        }
    }
    fn remove_settled_exec(
        &mut self,
        key: &TaskKey,
        page: &ThreadLifecyclePage,
    ) -> Option<(
        PendingExecAdoption<'a>,
        carrick_core::terminal::TerminalCustody<
            carrick_core::terminal::Process,
            carrick_core::terminal::Settled,
        >,
    )> {
        if self.exec(key)?.abort_wait.is_some() {
            return None;
        }
        let receipts = self.exit(key)?.completed_receipts(page)?;
        match self.take_row(&PendingKey::Exit(*key))? {
            PendingState::Exit(mut pending) => {
                let custody = pending.custody.take()?.settle(page, receipts).ok()?;
                match pending.operation {
                    PendingCloseOperation::Exec(exec) => Some((exec, custody)),
                    PendingCloseOperation::Exit { .. } => None,
                }
            }
            _ => None,
        }
    }
    fn member(&self, record: &RecordRef) -> Option<&MemberWaitState<'a>> {
        match self.rows.get(&PendingKey::Member(*record))?.as_ref() {
            PendingState::Member(state) => Some(state),
            _ => unreachable!(),
        }
    }
    fn member_mut(&mut self, record: &RecordRef) -> Option<&mut MemberWaitState<'a>> {
        match self.rows.get_mut(&PendingKey::Member(*record))?.as_mut() {
            PendingState::Member(state) => Some(state),
            _ => unreachable!(),
        }
    }
    #[inline(never)]
    fn member_state(&mut self, record: RecordRef) -> &mut MemberWaitState<'a> {
        match self
            .rows
            .entry(PendingKey::Member(record))
            .or_insert_with(|| Box::new(PendingState::Member(MemberWaitState::default())))
            .as_mut()
        {
            PendingState::Member(state) => state,
            _ => unreachable!(),
        }
    }
    fn take_member(&mut self, record: &RecordRef) -> Option<MemberWaitState<'a>> {
        match self.take_row(&PendingKey::Member(*record))? {
            PendingState::Member(state) => Some(state),
            _ => unreachable!(),
        }
    }
    fn insert_member(&mut self, record: RecordRef, state: MemberWaitState<'a>) {
        if !state.is_empty() {
            self.insert_row(PendingKey::Member(record), PendingState::Member(state));
        }
    }
    fn remove_member(&mut self, record: &RecordRef) {
        self.take_row(&PendingKey::Member(*record));
    }
    fn rehome_member_pending(
        &mut self,
        old_record: RecordRef,
        new_record: RecordRef,
        same_host: bool,
    ) {
        if old_record == new_record && same_host {
            return;
        }
        let Some(state) = self.take_member(&old_record) else {
            return;
        };
        if same_host {
            self.insert_member(new_record, state);
        } else if state.suspend_mask.is_some() {
            NATIVE_SIGNAL_CONTINUATIONS.fetch_sub(1, Ordering::Release);
        }
    }
    #[cfg(test)]
    fn len(&self) -> usize {
        self.rows
            .keys()
            .filter(|key| matches!(key, PendingKey::Operation(..) | PendingKey::ChildWait(..)))
            .count()
    }
}

struct Graph<'a, M: Clone, C: ProcessContext> {
    owner: Owner<'a, M, C>,
    root_key: TaskKey,
    namespace: &'a NamespaceTable,
    visible_namespace: VisibleNamespace,
    serials: SerialAllocator,
    pending: PendingTable<'a>,
    _root_roles: NativeClaim<'a>,
    uts: carrick_personality_linux::sysinfo::LinuxUtsname,
    ipc: Arc<SpinLock<IpcNamespace>>,
    /// Live vfork loans, keyed by the exact borrowing child and naming the
    /// suspended lender: the one decider of a lender MM's tenancy (#3799).
    /// The child's exec commit or exit ends its loan before publishing the
    /// lender's channel.
    vfork_loans: vfork_loans::VforkLoans,
    /// Processes whose child wait found their own birth reservation held by
    /// a sibling's in-flight fork and parked on the process channel (#2095).
    /// The fork owner removes its row after releasing or rolling back the
    /// reservation and publishes that channel.
    birth_waiters: SmallSet<TaskKey>,
}
impl<'a, M: Clone, C: ProcessContext> Graph<'a, M, C> {
    fn take_relative_futex_wait(
        &mut self,
        record: &RecordRef,
    ) -> Option<carrick_personality_linux::sched::RelativeFutexWait> {
        let state = self.pending.member_mut(record)?;
        let operation = state.relative_futex_wait.take();
        if state.is_empty() {
            self.pending.remove_member(record);
        }
        operation
    }

    fn take_accepted_epoll_wait(
        &mut self,
        record: &RecordRef,
    ) -> Option<carrick_core_abi::wait::AcceptedWait> {
        let state = self.pending.member_mut(record)?;
        let wait = state.accepted_epoll_wait.take();
        if state.is_empty() {
            self.pending.remove_member(record);
        }
        wait
    }

    /// A retiring member's retained per-call state goes with it: its
    /// relative futex wait, its accepted epoll wait and any thread-stock
    /// answer its rerun never read.
    fn retire_member_retained(&mut self, record: &RecordRef) {
        if let Some(state) = self.pending.member_mut(record) {
            state.raw_exit = false;
        }
        let _ = self.take_relative_futex_wait(record);
        let _ = self.take_accepted_epoll_wait(record);
        let _ = self.take_thread_stock_reply(record);
    }

    #[inline(never)]
    fn retain_thread_stock_reply(
        &mut self,
        record: RecordRef,
        reply: carrick_core_abi::service::CarrierWorkReply,
    ) {
        self.member_wait_state(record).thread_stock_reply = Some(reply);
    }

    fn take_thread_stock_reply(
        &mut self,
        record: &RecordRef,
    ) -> Option<carrick_core_abi::service::CarrierWorkReply> {
        let state = self.pending.member_mut(record)?;
        let reply = state.thread_stock_reply.take();
        if state.is_empty() {
            self.pending.remove_member(record);
        }
        reply
    }

    /// Whether this member's raw exit is in flight (`MemberWaitState::raw_exit`).
    fn exiting_raw(&self, record: &RecordRef) -> bool {
        self.pending
            .member(record)
            .is_some_and(|state| state.raw_exit)
    }

    fn has_member_wait(&self, record: &RecordRef) -> bool {
        self.pending
            .member(record)
            .is_some_and(|state| state.wait.is_some())
    }

    // Signal-mask restoration and external service share the same retained
    // member row. Keep allocation/publication in one bounded slow path.
    #[inline(never)]
    fn member_wait_state(&mut self, record: RecordRef) -> &mut MemberWaitState<'a> {
        self.pending.member_state(record)
    }

    #[inline(never)]
    fn insert_member_wait(&mut self, record: RecordRef, wait: MemberWait<'a>) {
        self.member_wait_state(record).wait = Some(wait);
    }

    #[inline(never)]
    fn take_member_wait(&mut self, record: &RecordRef) -> Option<MemberWait<'a>> {
        let state = self.pending.member_mut(record)?;
        let wait = state.wait.take();
        if state.is_empty() {
            self.pending.remove_member(record);
        }
        wait
    }

    fn has_suspend_mask(&self, record: &RecordRef) -> bool {
        self.pending
            .member(record)
            .is_some_and(|state| state.suspend_mask.is_some())
    }

    #[inline(never)]
    fn insert_suspend_mask(
        &mut self,
        record: RecordRef,
        mask: carrick_signal_core::policy::SigBlockMask,
    ) -> Option<carrick_signal_core::policy::SigBlockMask> {
        self.member_wait_state(record).suspend_mask.replace(mask)
    }

    #[inline(never)]
    fn remove_suspend_mask(
        &mut self,
        record: &RecordRef,
    ) -> Option<carrick_signal_core::policy::SigBlockMask> {
        let state = self.pending.member_mut(record)?;
        let mask = state.suspend_mask.take();
        if state.is_empty() {
            self.pending.remove_member(record);
        }
        mask
    }

    #[inline(never)]
    fn store_fork_intent(&mut self, record: RecordRef, claim: carrick_sched_core::ForkIntentClaim) {
        let replaced = self.member_wait_state(record).fork_intent.replace(claim);
        assert!(
            replaced.is_none(),
            "record already retained a fork intent claim"
        );
    }

    #[inline(never)]
    fn take_fork_intent(
        &mut self,
        record: &RecordRef,
    ) -> Option<carrick_sched_core::ForkIntentClaim> {
        let state = self.pending.member_mut(record)?;
        let claim = state.fork_intent.take();
        if state.is_empty() {
            self.pending.remove_member(record);
        }
        claim
    }

    fn service_wait(&self, record: &RecordRef) -> Option<&service::PendingService<'a>> {
        match self.pending.member(record)?.wait.as_ref()? {
            MemberWait::Service(pending) => Some(pending.as_ref()),
            MemberWait::Signal(_) => None,
        }
    }

    fn service_wait_mut(&mut self, record: &RecordRef) -> Option<&mut service::PendingService<'a>> {
        match self.pending.member_mut(record)?.wait.as_mut()? {
            MemberWait::Service(pending) => Some(pending.as_mut()),
            MemberWait::Signal(_) => None,
        }
    }

    fn remove_service_wait(
        &mut self,
        record: &RecordRef,
    ) -> Option<Box<service::PendingService<'a>>> {
        self.service_wait(record)?;
        match self.take_member_wait(record)? {
            MemberWait::Service(pending) => Some(pending),
            MemberWait::Signal(_) => unreachable!(),
        }
    }

    fn remove_signal_wait(&mut self, record: &RecordRef) -> Option<PendingSignalWait> {
        if !matches!(
            self.pending.member(record)?.wait.as_ref(),
            Some(MemberWait::Signal(_))
        ) {
            return None;
        }
        match self.take_member_wait(record)? {
            MemberWait::Signal(pending) => Some(pending),
            MemberWait::Service(_) => unreachable!(),
        }
    }
}
impl<'a, M: Clone, C: ProcessContext> Drop for Graph<'a, M, C> {
    fn drop(&mut self) {
        NATIVE_SIGNAL_CONTINUATIONS.fetch_sub(
            self.pending.rows
                .values()
                .filter(|state| matches!(state.as_ref(), PendingState::Member(member) if member.suspend_mask.is_some()))
                .count(),
            Ordering::Release,
        );
    }
}
pub struct NativeProcessRuntime<'a, M: Clone, C: ProcessContext> {
    graph: SpinLock<Graph<'a, M, C>>,
    zone: &'a ZoneTables<C>,
    exec_capability: Arc<carrick_core_abi::service::ExecCapabilityId>,
    ipc_channels: IpcWaitChannels,
    /// The next poll call's ring serial
    /// ([`carrick_core_abi::host_file::HostCallSerial`], #2414).
    host_call_serials: core::sync::atomic::AtomicU64,
    #[cfg(test)]
    signal_check_hook: SpinLock<Option<Box<dyn FnOnce() + Send + 'a>>>,
    #[cfg(test)]
    closing_race_hook: SpinLock<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    service_cancel_hook: SpinLock<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    pool_control_hook: SpinLock<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    pool_retained_hook: SpinLock<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    settle_race_hook: SpinLock<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    raw_exit_after_commit_hook: SpinLock<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    retire_before_unregister_hook: SpinLock<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    yield_receipt_race_hook: SpinLock<Option<Box<dyn FnOnce() + Send + 'a>>>,
    registry: RegistryPointer<'a, M, C>,
}

/// The runtime's registry pointer (#3224). Its lock is held only to copy
/// the pointer in or out, never across a body: a holder that went on to take
/// the registry's state lock under it would close a cycle with
/// `register_root`, which publishes this pointer under that state lock.
struct RegistryPointer<'a, M: Clone, C: ProcessContext>(
    SpinLock<Option<&'a NativeProcessRegistry<'a, M, C>>>,
);

impl<'a, M: Clone, C: ProcessContext> RegistryPointer<'a, M, C> {
    fn new() -> Self {
        Self(SpinLock::new(None))
    }

    /// The registry, copied out: the pointer's lock is already released.
    fn get(&self) -> Option<&'a NativeProcessRegistry<'a, M, C>> {
        *self.0.lock()
    }

    fn set(&self, registry: Option<&'a NativeProcessRegistry<'a, M, C>>) {
        *self.0.lock() = registry;
    }
}

/// An exact execution incarnation within one carrier. A task or MM number
/// alone never selects a process owner across independent roots.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::Eq,
    ::core::cmp::Ord,
    ::core::cmp::PartialEq,
    ::core::cmp::PartialOrd,
)]
struct NativeExecutionKey {
    carrier: usize,
    task: NativeThreadIdentity,
    // Keep one thread incarnation contiguous across MM/root rehomes.
    thread_generation: u64,
    mm: u64,
    root: u64,
    address_generation: u64,
}

impl NativeExecutionKey {
    fn binding(self) -> ExecutionBinding {
        use carrick_core_abi::entry::{
            EntryMmKey, EntryTaskKey, EntryThreadGeneration, SnapshotGeneration,
        };
        ExecutionBinding {
            task: EntryTaskKey::from_raw(self.task.id().raw() as u64),
            generation: self
                .task
                .issued()
                .map_or(SnapshotGeneration::UNISSUED, |execution| {
                    execution.generation
                }),
            mm: EntryMmKey::from_raw(self.mm),
            thread_generation: EntryThreadGeneration::from_raw(self.thread_generation),
        }
    }

    fn new<C: ProcessContext>(
        zone: &ZoneTables<C>,
        binding: ExecutionBinding,
        address: AddressContext<RootGpa>,
    ) -> Result<Self, NativeProcessError> {
        let task = NativeThreadIdentity::from_binding(binding)?;
        if binding.mm.raw() != address.mm.raw().get() {
            return Err(NativeProcessError::Stale);
        }
        Ok(Self {
            carrier: core::ptr::from_ref(zone).addr(),
            task,
            mm: address.mm.raw().get(),
            thread_generation: binding.thread_generation.raw(),
            root: address.root.address().raw(),
            address_generation: address.generation.raw().get(),
        })
    }
}

enum NativeThreadAdmission {
    CurrentEntry,
    AdmittedBirth,
}

struct NativeThreadRegistration<'a, C: ProcessContext> {
    admission: NativeThreadAdmission,
    source: BornInZoneSource<'a, C>,
    address: AddressContext<RootGpa>,
    page: &'a ThreadLifecyclePage,
    control: &'a ThreadControlSlot,
    record: carrick_sched_core::RecordId,
    key: NativeExecutionKey,
    visible_pid: u32,
    visible_tid: u32,
    host_issued: Option<IssuedHostThread>,
}

type NativeRecordKey = (usize, u32, u64);
type NativeGroupKey = (usize, u64, u64, usize, u32);

struct NativeChildRegistration {
    parent_binding: ExecutionBinding,
    parent_address: AddressContext<RootGpa>,
    child: TaskKey,
    thread_generation: u64,
    address: AddressContext<RootGpa>,
    record: RecordRef,
}

struct NativeOwnerMember<'a, M: Clone, C: ProcessContext> {
    runtime: Arc<NativeProcessRuntime<'a, M, C>>,
    process: TaskKey,
    address: AddressContext<RootGpa>,
    record: RecordRef,
    control: Arc<carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>>,
    retirement: Arc<RingMemberRetirement>,
}

impl<'a, M: Clone, C: ProcessContext> Clone for NativeOwnerMember<'a, M, C> {
    fn clone(&self) -> Self {
        Self {
            runtime: self.runtime.clone(),
            process: self.process,
            address: self.address,
            record: self.record,
            control: self.control.clone(),
            retirement: self.retirement.clone(),
        }
    }
}

impl<M: Clone, C: ProcessContext> carrick_core::terminal::RingRegistryRow<NativeRegistryRingBrand>
    for NativeOwnerMember<'_, M, C>
{
    fn ring_member(&self) -> &dyn carrick_core::lifecycle::MemberControl {
        self.control.control()
    }

    fn ring_registration(
        &self,
    ) -> impl core::ops::Deref<
        Target = Option<carrick_core::terminal::RingMemberRegistration<NativeRegistryRingBrand>>,
    > {
        self.retirement.registration.lock()
    }

    fn take_ring_registration(
        &self,
    ) -> Option<carrick_core::terminal::RingMemberRegistration<NativeRegistryRingBrand>> {
        self.retirement.registration.lock().take()
    }
}

/// Delivery scope for a signal admitted to a registered member (#3821, #3981).
enum MemberSignalScope {
    /// Directed to one thread (`tkill`, `tgkill`, thread-scope external event).
    Thread,
    /// Process-directed signal delivered either straight to the shared inbox or
    /// temporarily reserved on the observing member for wait-interruption
    /// priority.
    Process(ProcessSignalDelivery),
}

enum ProcessSignalDelivery {
    Inbox,
    ClaimedByMember,
}

/// One signal admitted to a registered member (#3821 shares this with
/// external ingress).
struct MemberSignal {
    signal: carrick_signal_core::policy::Signal,
    info: Option<carrick_syscall_abi::LinuxSiginfo>,
    scope: MemberSignalScope,
    /// A host fault is never init-protected.
    host_fault: bool,
}

/// The wake work an admitted signal owes once the guards are dropped.
struct AdmittedSignal<'a, M: Clone, C: ProcessContext> {
    runtime: Arc<NativeProcessRuntime<'a, M, C>>,
    record: RecordRef,
    interrupt: bool,
    ipc_channels: Vec<Arc<WaitChannel>>,
    channel: Option<Arc<WaitChannel>>,
}

struct NativeRegistryState<'a, M: Clone, C: ProcessContext> {
    members: BTreeMap<NativeExecutionKey, NativeOwnerMember<'a, M, C>>,
    groups: BTreeMap<NativeGroupKey, (Arc<NativeProcessRuntime<'a, M, C>>, TaskKey)>,
    records: BTreeMap<NativeRecordKey, NativeExecutionKey>,
    by_process: BTreeMap<(usize, TaskKey), (NativeGroupKey, Vec<NativeExecutionKey>)>,
    /// The retiring ring members whose exact rows a sibling's
    /// `fold_host_receipts` removed before their own lanes unregistered
    /// ([`MemberUnregister::Folded`]).
    folded: fold_marker::RingFoldMarkers,
}

/// The admitted owner kind of a thread's group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeThreadGroupOwner {
    Unowned,
    Root,
    ForkChild,
}

/// What exact registry removal found for one retiring member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
enum MemberUnregister {
    /// This call removed the member's exact row from all three indexes.
    Removed,
    /// The group's close already removed every row of the process,
    /// this member's included, after the member left `resources.members`.
    GroupClosed,
    /// A sibling's `fold_host_receipts` already removed this exact row
    /// through `remove_exact_ring_member` (minting its ring receipt) after
    /// the member published its host retirement: the race settled it.
    Folded,
    /// The process is still registered, but the member's row is missing or
    /// its indexes disagree.
    Inconsistent,
}

/// Shared owner registry. Each admitted root owns an independent process
/// graph; children retain their parent's graph through exact member indices.
pub struct NativeProcessRegistry<'a, M: Clone, C: ProcessContext> {
    state: SpinLock<NativeRegistryState<'a, M, C>>,
}

impl<'a, M: Clone, C: ProcessContext> NativeProcessRegistry<'a, M, C> {
    /// Consume host retirement receipts when a sibling next enters the ring.
    /// HostRetiring records the exit path before the shared entry is reaped;
    /// the exact receipt arrives only after kernel and runtime withdrawal.
    pub(super) fn fold_host_receipts(
        &self,
        runtime: &NativeProcessRuntime<'a, M, C>,
        process: TaskKey,
    ) -> PendingSignalWakes {
        let carrier = core::ptr::from_ref(runtime.zone).addr();
        let mut state = self.state.lock();
        let Some((_, keys)) = state.by_process.get(&(carrier, process)) else {
            return PendingSignalWakes::default();
        };
        // Only a published receipt can complete a member; the common entry
        // takes no graph lock.
        if !keys.iter().any(|key| {
            state
                .members
                .get(key)
                .is_some_and(|member| member.control.host_retirement().is_some())
        }) {
            return PendingSignalWakes::default();
        }
        let Some(page) = runtime
            .graph
            .lock()
            .owner
            .task(process)
            .ok()
            .map(|row| row.native().resources().page)
        else {
            return PendingSignalWakes::default();
        };
        let completed: Vec<_> = keys
            .iter()
            .filter_map(|key| {
                let member = state.members.get(key)?;
                let receipt = member.control.host_retirement()?;
                let birth = member_host_identity(page, member.control.control()).ok()?;
                receipt.acknowledges(birth).then_some((
                    *key,
                    member.record,
                    member.control.visible_tid(),
                    core::ptr::from_ref(member.control.control()).addr(),
                ))
            })
            .collect();
        if completed.is_empty() {
            return PendingSignalWakes::default();
        }
        let mut excluded: Vec<RecordRef> =
            completed.iter().map(|(_, record, _, _)| *record).collect();
        let mut wakes = PendingSignalWakes::default();
        let state = &mut *state;
        for (key, record, visible_tid, control_addr) in completed {
            // Prove the row exact before anything is retired. A row whose
            // indexes disagree stays filed, with its graph membership
            // intact, for its own lane's `unregister_member` to classify:
            // a fold never quarantines, and never hides an index fault.
            let record_key = Self::record_key(runtime.zone, record);
            let Some(exact) =
                carrick_core::terminal::ExactRingRow::<NativeRegistryRingBrand, _, _, _>::prove(
                    &NativeRegistryRingSeal(()),
                    &mut state.members,
                    &mut state.records,
                    &mut state.by_process,
                    key,
                    record_key,
                    (carrier, process),
                )
            else {
                continue;
            };
            let mut graph = runtime.graph.lock();
            if let Ok(row) = graph.owner.task_mut(process) {
                if let Some(tid) = visible_tid {
                    row.remove_thread(tid);
                    if let Ok(tid) = i32::try_from(tid) {
                        carrick_signal_core::wait::clear_non_interrupting_for(tid);
                    }
                }
                carrick_signal_core::wait::clear_non_interrupting_for(key.task.id().raw());
                let resources = row.native_mut().resources_mut();
                resources.interrupted_child_waits.remove(&record);
                resources.pending_signal_deliveries.remove(&record);
                // A thread that died between the venue's reply and its retry:
                // its sources stay in the carrier until the MM is torn down.
                resources.map_stash.remove(&record);
                resources._thread_claim.release_thread(key.task.id().raw());
                let now = live_cpu_now(resources.zone);
                let mut retired_records = Vec::new();
                resources.members.retain(|member| {
                    let keep = member.record != record && member.thread.id() != key.task.id();
                    if !keep {
                        retired_records.push(member.record);
                    }
                    keep
                });
                let mut remaining = carrick_signal_core::SignalSet::EMPTY;
                let signals = resources.signals.clone();
                for retired_record in retired_records {
                    resources.retire_record_cpu(retired_record, now);
                    remaining =
                        remaining.union(resources.signals.discard_thread_pending(retired_record));
                    if !excluded.contains(&retired_record) {
                        excluded.push(retired_record);
                    }
                }
                if !remaining.is_empty() {
                    collect_signal_member_wakes(
                        &graph,
                        process,
                        &signals,
                        runtime.zone,
                        SignalWakeScope::ProcessPending(remaining),
                        &excluded,
                        &mut wakes,
                    );
                }
            }
            graph.retire_member_retained(&record);
            graph
                .pending
                .remove_member_child_waits(&process, control_addr);
            drop(graph);
            // The one exact removal every registry remover shares: it mints
            // the ring receipt a Closing owner's `PendingExit` waits on.
            let (member, receipt, lane) = exact.remove();
            *member.retirement.receipt.lock() = receipt;
            // A member still retiring on its own ring lane settles on this
            // exact fold instead of an index fault.
            state
                .folded
                .record(fold_marker::RingFoldMarker::of(process, record_key), lane);
        }
        wakes
    }

    /// Entry-less members that owe a host receipt, each with the exact birth
    /// identity its control slot records. A member whose slot records no
    /// birth identity cannot be owed an exact receipt: refuse the snapshot.
    #[allow(clippy::type_complexity)]
    fn adopted_members(
        state: &NativeRegistryState<'a, M, C>,
        runtime: &NativeProcessRuntime<'a, M, C>,
        process: TaskKey,
        caller: ExecutionBinding,
        page: &ThreadLifecyclePage,
    ) -> Result<
        Vec<(
            carrick_core::terminal::ThreadBirthIdentity,
            &'a ThreadControlSlot,
            RecordRef,
            Arc<RingMemberRetirement>,
        )>,
        NativeFailure,
    > {
        let carrier = core::ptr::from_ref(runtime.zone).addr();
        let Some((_, keys)) = state.by_process.get(&(carrier, process)) else {
            return Ok(Vec::new());
        };
        let mut adopted = Vec::new();
        for key in keys {
            let binding = key.binding();
            if binding == caller || !binding.issued() {
                continue;
            }
            let Some(member) = state.members.get(key) else {
                continue;
            };
            let control = member.control.control();
            // Core gives each exact identity one receipt kind. In-zone
            // completion owes neither a pool nor a host receipt.
            if member.control.entry().is_some()
                || carrick_el1_abi::Lifecycle::expected_exit_receipt(
                    page,
                    control,
                    member.control.entry(),
                ) != carrick_core::lifecycle::ExpectedExitReceipt::Host
            {
                continue;
            }
            let birth = control.host_birth_identity().ok_or(NativeFailure::Stale)?;
            adopted.push((birth, control, member.record, member.retirement.clone()));
        }
        Ok(adopted)
    }

    pub const fn new() -> Self {
        Self {
            state: SpinLock::new(NativeRegistryState {
                members: BTreeMap::new(),
                groups: BTreeMap::new(),
                records: BTreeMap::new(),
                by_process: BTreeMap::new(),
                folded: fold_marker::RingFoldMarkers::new(),
            }),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.state.lock().members.is_empty()
    }

    fn record_key(zone: &ZoneTables<C>, record: RecordRef) -> NativeRecordKey {
        (
            core::ptr::from_ref(zone).addr(),
            record.id.raw(),
            record.incarnation,
        )
    }

    fn group_key(
        zone: &ZoneTables<C>,
        address: AddressContext<RootGpa>,
        page: &ThreadLifecyclePage,
        visible_pid: u32,
    ) -> NativeGroupKey {
        (
            core::ptr::from_ref(zone).addr(),
            address.mm.raw().get(),
            address.root.address().raw(),
            core::ptr::from_ref(page).addr(),
            visible_pid,
        )
    }

    pub fn register_root(
        &'a self,
        runtime: Arc<NativeProcessRuntime<'a, M, C>>,
        source: BornInZoneSource<'a, C>,
        current: &CurrentTask,
        address: AddressContext<RootGpa>,
    ) -> Result<(), NativeProcessError> {
        if !core::ptr::eq(runtime.zone, source.zone) {
            return Err(NativeProcessError::Stale);
        }
        let binding = super::common_entry::execution_binding(current);
        let key = NativeExecutionKey::new(source.zone, binding, address)?;
        let execution = key.task.issued().ok_or(NativeProcessError::Invalid)?;
        // The admitted root row was keyed by the leader's birth identity.
        let process = runtime
            .graph
            .lock()
            .owner
            .tasks()
            .get(&execution.id)
            .filter(|row| current.owns_control_slot(row.native().resources().control))
            .map(|row| row.key())
            .ok_or(NativeProcessError::Stale)?;
        let owned = runtime
            .task_binding(process)
            .ok_or(NativeProcessError::Stale)?;
        if owned.address != address {
            return Err(NativeProcessError::Stale);
        }
        let (page, visible_pid, control) = {
            let graph = runtime.graph.lock();
            let row = graph
                .owner
                .task(process)
                .map_err(|_| NativeProcessError::Stale)?;
            (
                row.native().resources().page,
                row.metadata().namespace_pid,
                row.native().resources().control,
            )
        };
        let mut state = self.state.lock();
        let record_key = Self::record_key(source.zone, owned.record);
        let group_key = Self::group_key(source.zone, address, page, visible_pid);
        if state.members.contains_key(&key)
            || state.records.contains_key(&record_key)
            || state.groups.contains_key(&group_key)
        {
            return Err(NativeProcessError::Busy);
        }
        let retained = retain_member_control(control)?;
        // Root registration, like child publication, transfers the still-Free
        // home record to the native owner before it can become runnable.
        if !source.zone.mark_native_owned(owned.record.id) {
            return Err(NativeProcessError::Stale);
        }
        state.members.insert(
            key,
            NativeOwnerMember {
                runtime: runtime.clone(),
                process,
                address,
                record: owned.record,
                control: retained,
                retirement: Arc::new(RingMemberRetirement::registered(control)),
            },
        );
        state.groups.insert(group_key, (runtime.clone(), process));
        state
            .by_process
            .insert((key.carrier, process), (group_key, vec![key]));
        state.records.insert(record_key, key);
        runtime.registry.set(Some(self));
        state
            .members
            .get(&key)
            .ok_or(NativeProcessError::Stale)?
            .control
            .commit_native_signal_owner();
        Ok(())
    }

    /// Renew retained execution custody (including Born -> issued adoption).
    /// The process key and address incarnation remain owned by the same graph.
    #[inline(never)]
    pub fn rehome_entry(
        &self,
        source: BornInZoneSource<'a, C>,
        current: &CurrentTask,
        address: AddressContext<RootGpa>,
        page: &ThreadLifecyclePage,
        control: &ThreadControlSlot,
    ) -> Result<Option<Arc<NativeProcessRuntime<'a, M, C>>>, NativeProcessError> {
        let binding = super::common_entry::execution_binding(current);
        let host_identity = member_host_identity(page, control)?;
        let key = NativeExecutionKey::new(source.zone, binding, address)?;
        let pid = current.visible_pid().ok_or(NativeProcessError::Stale)?;
        let record = source
            .zone
            .slot(source.slot)
            .current()
            .or_else(|| source.zone.slot(source.slot).host_record())
            .ok_or(NativeProcessError::Stale)?;
        carrick_core::entry::prepare_handoff(binding, source, record)
            .ok_or(NativeProcessError::Stale)?;
        let reference = source.zone.record_ref(record);
        let mut state = self.state.lock();
        let (runtime, process) = state
            .groups
            .get(&Self::group_key(source.zone, address, page, pid))
            .cloned()
            .ok_or(NativeProcessError::Stale)?;
        let mut graph = runtime.graph.lock();
        let resources = graph
            .owner
            .task_mut(process)
            .map_err(|_| NativeProcessError::Stale)?
            .native_mut()
            .resources_mut();
        if !core::ptr::eq(resources.page, page)
            || resources.address != address
            || (control.entry().is_none()
                && core::ptr::eq(resources.control, control) != (process.id == key.task.id()))
            || !current.owns_lifecycle_page(page)
            || !current.owns_control_slot(control)
        {
            return Err(NativeProcessError::Stale);
        }
        let Some(member_index) = resources
            .members
            .iter()
            .position(|member| core::ptr::eq(member.control.control(), control))
        else {
            return Ok(None);
        };
        if resources.members[member_index].thread.id() != key.task.id() {
            return Err(NativeProcessError::Stale);
        }
        let old_record = resources.members[member_index].record;
        let old_expected_host = resources.members[member_index].expected_host;
        let (_, keys) = state
            .by_process
            .get(&(key.carrier, process))
            .ok_or(NativeProcessError::Stale)?;
        let key_index = keys.iter().position(|candidate| {
            state
                .members
                .get(candidate)
                .is_some_and(|member| member.record == old_record)
        });
        let Some(key_index) = key_index else {
            return Ok(None);
        };
        let old_key = keys[key_index];
        if old_key.thread_generation != key.thread_generation {
            return Err(NativeProcessError::Stale);
        }
        if old_record != reference && signal_record_exists(source.zone, old_record) {
            return Err(NativeProcessError::Busy);
        }
        let record_key = Self::record_key(source.zone, reference);
        if (old_key != key && state.members.contains_key(&key))
            || (old_record != reference && state.records.contains_key(&record_key))
        {
            return Err(NativeProcessError::Busy);
        }
        let mut member = state
            .members
            .get(&old_key)
            .cloned()
            .ok_or(NativeProcessError::Stale)?;
        member.record = reference;
        let service_rebind = if old_record != reference {
            control
                .service
                .prepare_record_rebind(process, binding.thread_generation, old_record, reference)
                .map_err(|error| {
                    service::service_protocol_error(
                        error,
                        NativeServiceQuarantine::ServiceRecordRebindBusy,
                    )
                })?
        } else {
            None
        };
        // Every refusing check precedes publication under both owner guards.
        // An adopted receipt is the slot's birth identity: renewing the
        // execution binding leaves the receipt Closing owes unchanged.
        if let Some(pending) = graph.pending.exit_mut(&process) {
            if pending.outstanding.iter().any(|receipt| {
                matches!(receipt,
                    OutstandingExitReceipt::Adopted { birth, control: expected }
                    | OutstandingExitReceipt::RingEntryless { birth, control: expected, .. }
                    if core::ptr::eq(expected.control(), control) && *birth != host_identity)
            }) {
                return Err(NativeProcessError::Stale);
            }
            for receipt in &mut pending.outstanding {
                if let OutstandingExitReceipt::Pool {
                    control: expected,
                    expected_host,
                    ..
                } = receipt
                    && core::ptr::eq(expected.control(), control)
                {
                    *expected_host = host_identity;
                }
            }
        }
        state
            .by_process
            .get_mut(&(key.carrier, process))
            .ok_or(NativeProcessError::Stale)?
            .1[key_index] = key;
        if old_record != reference || old_key != key {
            graph
                .pending
                .remove_member_child_waits(&process, core::ptr::from_ref(control).addr());
        }
        let resources = graph
            .owner
            .task_mut(process)
            .map_err(|_| NativeProcessError::Stale)?
            .native_mut()
            .resources_mut();
        if core::ptr::eq(resources.control, control) {
            resources.record = reference;
        }
        if old_record != reference || old_key != key {
            resources.interrupted_child_waits.remove(&old_record);
            resources.map_stash.remove(&old_record);
        }
        if old_record != reference {
            if let Some(pending) = resources.pending_signal_deliveries.remove(&old_record)
                && pending.expected_host == host_identity
            {
                resources
                    .pending_signal_deliveries
                    .insert(reference, pending);
            }
        } else if resources
            .pending_signal_deliveries
            .get(&old_record)
            .is_some_and(|pending| pending.expected_host != host_identity)
        {
            resources.pending_signal_deliveries.remove(&old_record);
        }
        if old_record != reference {
            if core::ptr::eq(resources.control, control) {
                source
                    .zone
                    .counters
                    .leader_rehomes
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
            let now = live_cpu_now(resources.zone);
            resources.retire_record_cpu(old_record, now);
            if let Some(projection) = &resources.members[member_index].signal_projection {
                projection.rehome(reference);
            }
        }
        resources.members[member_index].record = reference;
        resources.members[member_index].thread = key.task;
        resources.members[member_index].expected_host = host_identity;
        resources.members[member_index].host_loaded = !source
            .zone
            .record(reference.id)
            .has_native_execution_owner();
        graph.pending.rehome_member_pending(
            old_record,
            reference,
            old_expected_host == host_identity,
        );
        state.members.remove(&old_key);
        state
            .records
            .remove(&Self::record_key(source.zone, old_record));
        state.members.insert(key, member);
        state.records.insert(record_key, key);
        if let Some(rebind) = service_rebind {
            rebind.commit();
        }
        drop(graph);
        Ok(Some(runtime))
    }

    pub fn for_entry(
        &self,
        source: BornInZoneSource<'_, C>,
        current: &CurrentTask,
        address: AddressContext<RootGpa>,
    ) -> Result<Arc<NativeProcessRuntime<'a, M, C>>, NativeProcessError> {
        let binding = super::common_entry::execution_binding(current);
        let key = NativeExecutionKey::new(source.zone, binding, address)?;
        let runtime = self
            .state
            .lock()
            .members
            .get(&key)
            .map(|member| member.runtime.clone())
            .ok_or(NativeProcessError::Stale)?;
        Ok(runtime)
    }

    pub fn for_record(
        &self,
        zone: &ZoneTables<C>,
        record: RecordRef,
    ) -> Option<Arc<NativeProcessRuntime<'a, M, C>>> {
        let state = self.state.lock();
        let key = state.records.get(&Self::record_key(zone, record))?;
        state.members.get(key).map(|member| member.runtime.clone())
    }

    /// How many live vfork loans hold the MM of `record`'s process: zero
    /// while it is `Owned`.
    #[cfg(test)]
    pub(crate) fn vfork_holders_for_test(
        &self,
        zone: &ZoneTables<C>,
        record: RecordRef,
    ) -> Option<u32> {
        let state = self.state.lock();
        let key = state.records.get(&Self::record_key(zone, record))?;
        let member = state.members.get(key)?;
        let tenancy = member.runtime.graph.lock().vfork_loans.tenancy_on(
            member.process,
            carrick_el1_abi::ReservationMm::new(member.address.mm.raw().get())?,
        );
        Some(match tenancy {
            vfork_loans::MmTenancy::Owned => 0,
            vfork_loans::MmTenancy::Lent { holders } => holders.get(),
        })
    }

    /// Classify a retained record against its own graph, including roots whose
    /// visible PID is not 1. An unregistered record is not a native child.
    pub fn record_is_fork_child(&self, zone: &ZoneTables<C>, record: RecordRef) -> bool {
        let state = self.state.lock();
        let Some(member) = state
            .records
            .get(&Self::record_key(zone, record))
            .and_then(|key| state.members.get(key))
        else {
            return false;
        };
        member.process != member.runtime.graph.lock().root_key
    }

    /// Exact wait-interruption predicate, sampled once after futex enrollment.
    /// The caller holds the wait bucket. Signal senders release graph custody
    /// before acquiring that bucket; selection retains the canonical signal
    /// queue lock, so a sender cannot miss enrollment and this pending probe.
    pub(crate) fn futex_interrupt_pending(
        &self,
        zone: &ZoneTables<C>,
        record: RecordRef,
        binding: ExecutionBinding,
    ) -> bool {
        let state = self.state.lock();
        let Some(member) = state
            .records
            .get(&Self::record_key(zone, record))
            .and_then(|key| state.members.get(key))
        else {
            // A host-loaded member parks on a fresh home record that this
            // index never saw, so no close interrupt can target it. Find the
            // exact executing member through the live member index instead.
            return Self::binding_members(&state, zone, binding)
                .any(|member| member.control.host_exit_requested());
        };
        // Closing may race the interval after enrollment but before park
        // publication. The member interrupt cannot claim that record yet;
        // reject the park under the same bucket-held final check.
        if member.control.host_exit_requested() {
            return true;
        }
        let graph = member.runtime.graph.lock();
        let Ok(row) = graph.owner.task(member.process) else {
            return false;
        };
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(member.control.blocked().0),
        );
        row.native()
            .resources()
            .signals()
            .has_deliverable(record, blocked)
    }

    /// Cheap read-only signal checkpoint predicate before an ARM hardware
    /// context is saved. The record index and process graph remain the same
    /// authority used by the delivery owner; a stale record is never treated
    /// as an empty signal set.
    pub fn signal_checkpoint_needed(&self, zone: &ZoneTables<C>, record: RecordRef) -> bool {
        if NATIVE_SIGNAL_CONTINUATIONS.load(Ordering::Acquire) == 0
            && signal_record_exists(zone, record)
        {
            let control_address = zone.record(record.id).identity().control_slot;
            if control_address != 0 {
                // SAFETY: an authenticated live or host-owned zone record
                // retains its published control slot in lifecycle custody.
                let control = unsafe { &*(control_address as *const ThreadControlSlot) };
                if control.native_signal_owner()
                    && control.zone_record() == Some(record)
                    && !control.forwarded_wait_mask_armed()
                    && !control.host_exit_requested()
                {
                    let pending = super::native_process_signals::pending_summary_word();
                    let blocked = control.blocked().0;
                    let forced = carrick_signal_core::policy::Signal::BUS.bit()
                        | carrick_signal_core::policy::Signal::SEGV.bit()
                        | carrick_signal_core::policy::Signal::KILL.bit();
                    if pending & (!blocked | forced) == 0 {
                        return false;
                    }
                }
            }
        }
        let state = self.state.lock();
        let Some(key) = state.records.get(&Self::record_key(zone, record)) else {
            return true;
        };
        let Some(member) = state.members.get(key) else {
            return true;
        };
        let graph = member.runtime.graph.lock();
        let Ok(row) = graph.owner.task(member.process) else {
            return true;
        };
        if graph.has_suspend_mask(&record)
            || row
                .native()
                .resources()
                .interrupted_child_waits
                .contains_key(&record)
            || row
                .native()
                .resources()
                .pending_signal_deliveries
                .contains_key(&record)
            || member.control.forwarded_wait_mask_armed()
            || member.control.host_exit_requested()
        {
            return true;
        }
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(member.control.blocked().0),
        );
        row.native()
            .resources()
            .signals()
            .has_return_work(record, blocked)
    }

    fn external_member<'s>(
        state: &'s NativeRegistryState<'a, M, C>,
        zone: &ZoneTables<C>,
        event: carrick_el1_abi::ExternalSignalRecord,
    ) -> Option<&'s NativeOwnerMember<'a, M, C>> {
        let key = state.records.get(&Self::record_key(zone, event.record()))?;
        let member = state.members.get(key)?;
        let binding = key.binding();
        (event.matches_live(
            carrick_core_abi::EntryEventIdentity::from_binding(binding),
            binding,
            member.record,
        ) && signal_record_exists(zone, member.record))
        .then_some(member)
    }

    fn external_event_member<'s>(
        state: &'s NativeRegistryState<'a, M, C>,
        zone: &ZoneTables<C>,
        event: carrick_el1_abi::ExternalSignalRecord,
    ) -> Option<&'s NativeOwnerMember<'a, M, C>> {
        if event.scope() == carrick_el1_abi::ExternalSignalScope::Thread {
            return Self::external_member(state, zone, event);
        }
        // A process-directed event may outlive the polling thread or an
        // execve MM replacement. Authenticate the observed execution identity
        // and the durable process birth serial in their respective domains,
        // then choose a surviving member of that exact process. When the
        // observing thread is still a live member of this process and does
        // not block the signal, honour its wait-interruption claim first.
        let target = event.process_target()?;
        if !event.identity().issued()
            || !event.identity().matches(event.binding())
            || !event.binding().issued()
        {
            return None;
        }
        let process_id = i32::try_from(target.id().raw())
            .ok()
            .and_then(|id| carrick_personality_linux::identity::task_id_from_linux_pid(id).ok())?;
        let target_process = TaskKey {
            id: process_id,
            serial: target.birth().task_serial(),
        };
        if let Some(member) = Self::external_member(state, zone, event) {
            if member.process != target_process {
                return None;
            }
            let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                carrick_signal_core::SignalSet::from_bits(member.control.blocked().0),
            );
            if !blocked.contains(event.signal()) {
                return Some(member);
            }
        }
        if let Some(record_member) = state
            .records
            .get(&Self::record_key(zone, event.record()))
            .and_then(|key| state.members.get(key))
            && record_member.process != target_process
        {
            return None;
        }
        let carrier = core::ptr::from_ref(zone).addr();
        NativeThreadIdentity::from_binding(event.binding()).ok()?;
        if Self::binding_members(state, zone, event.binding())
            .any(|member| member.process != target_process)
        {
            return None;
        }
        let (_, keys) = state.by_process.get(&(carrier, target_process))?;
        let mut fallback = None;
        for key in keys {
            let Some(member) = state.members.get(key) else {
                continue;
            };
            fallback.get_or_insert(member);
            let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                carrick_signal_core::SignalSet::from_bits(member.control.blocked().0),
            );
            if !blocked.contains(event.signal()) {
                return Some(member);
            }
        }
        fallback
    }

    /// Every registered incarnation of the exact thread `binding` executes on
    /// this carrier, across its MM and root rehomes.
    fn binding_members<'s>(
        state: &'s NativeRegistryState<'a, M, C>,
        zone: &ZoneTables<C>,
        binding: ExecutionBinding,
    ) -> impl Iterator<Item = &'s NativeOwnerMember<'a, M, C>> {
        let carrier = core::ptr::from_ref(zone).addr();
        NativeThreadIdentity::from_binding(binding)
            .ok()
            .into_iter()
            .flat_map(move |task| {
                let start = NativeExecutionKey {
                    carrier,
                    task,
                    thread_generation: binding.thread_generation.raw(),
                    mm: 0,
                    root: 0,
                    address_generation: 0,
                };
                let end = NativeExecutionKey {
                    mm: u64::MAX,
                    root: u64::MAX,
                    address_generation: u64::MAX,
                    ..start
                };
                state.members.range(start..=end).map(|(_, member)| member)
            })
    }

    /// Resolve one ingress event through the exact live member index. A tid,
    /// MM, or record slot on its own is never authority to admit a signal.
    pub fn for_external_event(
        &self,
        zone: &ZoneTables<C>,
        event: carrick_el1_abi::ExternalSignalRecord,
    ) -> Option<Arc<NativeProcessRuntime<'a, M, C>>> {
        let state = self.state.lock();
        let member = Self::external_event_member(&state, zone, event)?;
        let graph = member.runtime.graph.lock();
        let row = graph.owner.task(member.process).ok()?;
        let resources = row.native().resources();
        if !resources.page.gate().serves_ring() || resources.address != member.address {
            return None;
        }
        Some(member.runtime.clone())
    }

    /// Consume one authenticated external event into the native pending owner.
    /// Admission and the live lifecycle check share the registry guard, so a
    /// recycled member cannot receive an event between lookup and enqueue.
    pub fn admit_external_event<S: NativeProcessService<'a, C, Mm = M>>(
        &self,
        zone: &'a ZoneTables<C>,
        event: carrick_el1_abi::ExternalSignalRecord,
        publishing_slot: SlotId,
        service: &mut S,
    ) -> Result<bool, NativeProcessError> {
        let state = self.state.lock();
        let Some(member) = Self::external_event_member(&state, zone, event) else {
            return Ok(false);
        };
        let claimed_by_member = Self::external_member(&state, zone, event)
            .is_some_and(|claimed| claimed.record == member.record);
        let graph = member.runtime.graph.lock();
        let Ok(row) = graph.owner.task(member.process) else {
            return Ok(false);
        };
        let resources = row.native().resources();
        if !resources.page.gate().serves_ring() || resources.address != member.address {
            return Ok(false);
        }
        let info = match event.source() {
            carrick_el1_abi::ExternalSignalSource::IntervalTimer => Some(
                carrick_syscall_abi::LinuxSiginfo::kernel(event.signal().number()),
            ),
            carrick_el1_abi::ExternalSignalSource::PosixTimer => {
                let timer = event.timer_info();
                Some(carrick_syscall_abi::LinuxSiginfo::timer(
                    event.signal().number(),
                    timer.id,
                    timer.overrun,
                    timer.value,
                ))
            }
            carrick_el1_abi::ExternalSignalSource::Terminal
            | carrick_el1_abi::ExternalSignalSource::HostFault
            | carrick_el1_abi::ExternalSignalSource::InZoneIpc => None,
        };
        let scope = match event.scope() {
            carrick_el1_abi::ExternalSignalScope::Thread => MemberSignalScope::Thread,
            carrick_el1_abi::ExternalSignalScope::Process if claimed_by_member => {
                MemberSignalScope::Process(ProcessSignalDelivery::ClaimedByMember)
            }
            carrick_el1_abi::ExternalSignalScope::Process => {
                MemberSignalScope::Process(ProcessSignalDelivery::Inbox)
            }
        };
        let Some(admitted) = Self::enqueue_member_signal(
            &graph,
            member,
            MemberSignal {
                signal: event.signal(),
                info,
                scope,
                host_fault: event.source() == carrick_el1_abi::ExternalSignalSource::HostFault,
            },
        )?
        else {
            return Ok(false);
        };
        drop(graph);
        drop(state);
        Self::publish_admitted_signal(admitted, zone, publishing_slot, service)?;
        Ok(true)
    }

    /// Enqueue one signal for `member`'s process (or thread), under the
    /// registry and graph guards the caller holds, so a recycled member can
    /// never receive it. `None`: the init process's default action protects
    /// it. The wake work the enqueue owes is returned for
    /// [`Self::publish_admitted_signal`] once both guards are dropped.
    fn enqueue_member_signal(
        graph: &Graph<'a, M, C>,
        member: &NativeOwnerMember<'a, M, C>,
        admitted: MemberSignal,
    ) -> Result<Option<AdmittedSignal<'a, M, C>>, NativeProcessError> {
        let row = graph
            .owner
            .task(member.process)
            .map_err(|_| NativeProcessError::Stale)?;
        let resources = row.native().resources();
        let signals = resources.signals().clone();
        let channel = resources.channel.clone();
        let signal = admitted.signal;
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(member.control.blocked().0),
        );
        let action = signals.action(signal);
        if row.metadata().namespace_pid == 1
            && !blocked.contains(signal)
            && action.disposition == carrick_signal_core::policy::Disposition::Default
            && !admitted.host_fault
            && carrick_signal_core::policy::is_init_protected_default_signal(signal.number())
        {
            return Ok(None);
        }
        match admitted.scope {
            MemberSignalScope::Thread => {
                signals.enqueue_thread(member.record, signal, admitted.info);
            }
            MemberSignalScope::Process(ProcessSignalDelivery::ClaimedByMember)
                if !blocked.contains(signal)
                    && carrick_signal_core::policy::action_interrupts_wait(signal, action) =>
            {
                signals.enqueue_reserved_process(member.record, signal, admitted.info);
            }
            MemberSignalScope::Process(_) => {
                signals
                    .enqueue(member.process, signal, admitted.info)
                    .map_err(|_| NativeProcessError::Stale)?;
            }
        }
        let interrupt = signals.has_deliverable_with_init(
            member.record,
            blocked,
            row.metadata().namespace_pid == 1,
        );
        let ipc_channels = if interrupt {
            graph.pending.ipc_channels(&member.process)
        } else {
            Vec::new()
        };
        Ok(Some(AdmittedSignal {
            runtime: member.runtime.clone(),
            record: member.record,
            interrupt,
            ipc_channels,
            channel,
        }))
    }

    /// The wake work of one admitted signal, with no registry or graph guard
    /// held: its IPC waits, the chosen member's wait, the process channel.
    fn publish_admitted_signal<S: NativeProcessService<'a, C, Mm = M>>(
        admitted: AdmittedSignal<'a, M, C>,
        zone: &'a ZoneTables<C>,
        publishing_slot: SlotId,
        service: &mut S,
    ) -> Result<(), NativeProcessError> {
        for channel in admitted.ipc_channels {
            publish_signal_channel(
                zone,
                publishing_slot,
                service,
                &channel,
                #[cfg(test)]
                None,
            )?;
        }
        if admitted.interrupt {
            interrupt_member_wait(
                &admitted.runtime,
                zone,
                publishing_slot,
                service,
                admitted.record,
                #[cfg(test)]
                None,
            )?;
        }
        if let Some(channel) = admitted.channel {
            publish_signal_channel(
                zone,
                publishing_slot,
                service,
                &channel,
                #[cfg(test)]
                None,
            )?;
        }
        Ok(())
    }

    /// Raise SIGALRM for every process on `zone` whose in-ring `ITIMER_REAL`
    /// is due, once a timer expiry claimed the carrier's process alarm
    /// (#3821). This is what delivers the alarm on time to a process whose
    /// members all run user code or wait outside a signal wait (`read`,
    /// `futex`, `epoll_wait`, `wait4`, ...): the vCPU whose timer fired drains
    /// it here, at its next ingress drain. Each expiry and reload commits
    /// under the process graph's lock, as a member's own signal-wait
    /// decision commits it, so one due point raises one SIGALRM. Every timer
    /// still armed is republished, so the zone word stays the earliest.
    /// The signal is process-directed and goes to a member that does not
    /// block it, as an external interval-timer event does.
    pub fn serve_process_alarms<S: NativeProcessService<'a, C, Mm = M>>(
        &self,
        zone: &'a ZoneTables<C>,
        publishing_slot: SlotId,
        service: &mut S,
    ) -> Result<usize, NativeProcessError> {
        if !zone.take_process_alarm() {
            return Ok(0);
        }
        let now = service
            .signal_now()
            .map_err(|_| NativeProcessError::Stale)?
            .raw();
        let alarm = carrick_signal_core::policy::Signal::ALRM;
        let carrier = core::ptr::from_ref(zone).addr();
        let mut owed = Vec::new();
        let mut republished = false;
        let state = self.state.lock();
        for (&(member_carrier, process), (_, keys)) in &state.by_process {
            if member_carrier != carrier {
                continue;
            }
            let mut fallback = None;
            let mut chosen = None;
            for member in keys.iter().filter_map(|key| state.members.get(key)) {
                fallback.get_or_insert(member);
                let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                    carrick_signal_core::SignalSet::from_bits(member.control.blocked().0),
                );
                if !blocked.contains(alarm) {
                    chosen = Some(member);
                    break;
                }
            }
            let Some(member) = chosen.or(fallback) else {
                continue;
            };
            let mut graph = member.runtime.graph.lock();
            let Ok(row) = graph.owner.task_mut(process) else {
                continue;
            };
            let resources = row.native_mut().resources_mut();
            let Some(timer) = resources.real_timer else {
                continue;
            };
            if now < timer.due {
                zone.publish_process_alarm(timer.due);
                republished = true;
                continue;
            }
            if !resources.page.gate().serves_ring() || resources.address != member.address {
                // Not served in ring at this address now: its next ring
                // entry's own decision raises it.
                continue;
            }
            resources.real_timer = timer.after_expiry(now);
            if let Some(next) = resources.real_timer {
                zone.publish_process_alarm(next.due);
                republished = true;
            }
            if let Some(admitted) = Self::enqueue_member_signal(
                &graph,
                member,
                MemberSignal {
                    signal: alarm,
                    info: Some(carrick_syscall_abi::LinuxSiginfo::kernel(alarm.number())),
                    scope: MemberSignalScope::Process(ProcessSignalDelivery::Inbox),
                    host_fault: false,
                },
            )? {
                owed.push(admitted);
            }
        }
        drop(state);
        if republished {
            arm_slot_hardware_timer(zone, publishing_slot, service, None)
                .map_err(|_| NativeProcessError::Stale)?;
        }
        let raised = owed.len();
        for admitted in owed {
            Self::publish_admitted_signal(admitted, zone, publishing_slot, service)?;
        }
        Ok(raised)
    }

    /// Drain the one shared transport at a guest boundary. Every published
    /// record is claimed once; stale bindings are refused without selecting a
    /// different task by numeric signal target.
    pub fn drain_external_ingress<S: NativeProcessService<'a, C, Mm = M>>(
        &self,
        zone: &'a ZoneTables<C>,
        queue: &carrick_el1_abi::SharedSignalIngressQueue,
        publishing_slot: SlotId,
        service: &mut S,
    ) -> Result<usize, NativeProcessError> {
        let mut admitted = 0;
        let mut drained = false;
        for _ in 0..carrick_el1_abi::SIGNAL_INGRESS_CAPACITY {
            let Some(event) = queue.take() else {
                break;
            };
            drained = true;
            if self.admit_external_event(zone, event, publishing_slot, service)? {
                admitted += 1;
            }
        }
        if drained && queue.backpressure_waiting() {
            service.request_ingress_producer_boundary();
        }
        // A claimed process alarm is ingress the carrier raised itself.
        admitted += self.serve_process_alarms(zone, publishing_slot, service)?;
        Ok(admitted)
    }

    /// The exact admitted process address for a published thread-group
    /// member. The group's page and visible PID prevent MM-only adoption.
    pub fn group_address(
        &self,
        zone: &ZoneTables<C>,
        address: AddressContext<RootGpa>,
        page: &ThreadLifecyclePage,
        visible_pid: u32,
    ) -> Option<AddressContext<RootGpa>> {
        let group = Self::group_key(zone, address, page, visible_pid);
        let (runtime, process) = self.state.lock().groups.get(&group).cloned()?;
        runtime.task_binding(process).map(|binding| binding.address)
    }

    /// The process binding of the admitted thread group a scheduler record's
    /// identity names: its exact MM and lifecycle page. An unregistered record
    /// carries neither the namespace PID nor its root incarnation (#1958).
    pub fn group_binding(
        &self,
        zone: &ZoneTables<C>,
        mm: u64,
        page: u64,
    ) -> Option<carrick_el1_abi::ProcessBinding> {
        let carrier = core::ptr::from_ref(zone).addr();
        let page = usize::try_from(page).ok()?;
        let (pid, runtime, process) = {
            let state = self.state.lock();
            let mut groups = state
                .groups
                .range((carrier, mm, 0, 0, 0)..=(carrier, mm, u64::MAX, usize::MAX, u32::MAX))
                .filter(|((_, _, _, group_page, _), _)| *group_page == page);
            let (&(_, _, _, _, pid), (runtime, process)) = groups.next()?;
            // One MM and page name one admitted group; anything else is no
            // binding to publish.
            if groups.next().is_some() {
                return None;
            }
            (pid, runtime.clone(), *process)
        };
        let (visible_pid, address) = runtime.process_binding(process)?;
        (visible_pid == pid && address.mm.raw().get() == mm).then_some(
            carrick_el1_abi::ProcessBinding {
                visible_pid: NonZeroU32::new(pid)?,
                root_generation: address.generation,
            },
        )
    }

    /// Classify the admitted thread group at whatever address incarnation.
    /// Root and fork-child groups have distinct exec authority until native
    /// child exec is implemented.
    #[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
    pub(super) fn thread_group_owner(
        &self,
        zone: &ZoneTables<C>,
        page: &ThreadLifecyclePage,
        visible_pid: u32,
    ) -> NativeThreadGroupOwner {
        let carrier = core::ptr::from_ref(zone).addr();
        let page = core::ptr::from_ref(page).addr();
        let owner = self
            .state
            .lock()
            .groups
            .range((carrier, 0, 0, 0, 0)..=(carrier, u64::MAX, u64::MAX, usize::MAX, u32::MAX))
            .find_map(|(&(_, _, _, group_page, pid), (runtime, process))| {
                (group_page == page && pid == visible_pid).then(|| (runtime.clone(), *process))
            });
        let Some((runtime, process)) = owner else {
            return NativeThreadGroupOwner::Unowned;
        };
        if runtime.graph.lock().root_key == process {
            NativeThreadGroupOwner::Root
        } else {
            NativeThreadGroupOwner::ForkChild
        }
    }

    fn register_child(
        &self,
        parent: &NativeProcessRuntime<'a, M, C>,
        child: NativeChildRegistration,
    ) -> Result<(), NativeProcessError> {
        let parent_key =
            NativeExecutionKey::new(parent.zone, child.parent_binding, child.parent_address)?;
        let mut state = self.state.lock();
        let runtime = state
            .members
            .get(&parent_key)
            .ok_or(NativeProcessError::Stale)?
            .runtime
            .clone();
        if !core::ptr::eq(Arc::as_ptr(&runtime), parent) {
            return Err(NativeProcessError::Stale);
        }
        let child_key = NativeExecutionKey {
            carrier: core::ptr::from_ref(parent.zone).addr(),
            task: NativeThreadIdentity::ring_born(child.child.id),
            mm: child.address.mm.raw().get(),
            thread_generation: child.thread_generation,
            root: child.address.root.address().raw(),
            address_generation: child.address.generation.raw().get(),
        };
        let record_key = Self::record_key(parent.zone, child.record);
        let (page, visible_pid, control) = {
            let graph = runtime.graph.lock();
            let row = graph
                .owner
                .task(child.child)
                .map_err(|_| NativeProcessError::Stale)?;
            (
                row.native().resources().page,
                row.metadata().namespace_pid,
                row.native().resources().control,
            )
        };
        let group_key = Self::group_key(parent.zone, child.address, page, visible_pid);
        if state.members.contains_key(&child_key)
            || state.records.contains_key(&record_key)
            || state.groups.contains_key(&group_key)
        {
            return Err(NativeProcessError::Busy);
        }
        state.members.insert(
            child_key,
            NativeOwnerMember {
                runtime: runtime.clone(),
                process: child.child,
                address: child.address,
                record: child.record,
                control: retain_member_control(control)?,
                retirement: Arc::new(RingMemberRetirement::registered(control)),
            },
        );
        state
            .groups
            .insert(group_key, (runtime.clone(), child.child));
        state.by_process.insert(
            (child_key.carrier, child.child),
            (group_key, vec![child_key]),
        );
        state.records.insert(record_key, child_key);
        state
            .members
            .get(&child_key)
            .ok_or(NativeProcessError::Stale)?
            .control
            .commit_native_signal_owner();
        Ok(())
    }

    /// Authenticate an existing thread-lifecycle member before lending its
    /// process owner. An equal MM key without the exact lifecycle publication
    /// cannot confer membership.
    #[inline(never)]
    pub fn register_thread(
        &self,
        source: BornInZoneSource<'a, C>,
        current: &CurrentTask,
        address: AddressContext<RootGpa>,
        page: &'a ThreadLifecyclePage,
        control: &'a ThreadControlSlot,
    ) -> Result<Arc<NativeProcessRuntime<'a, M, C>>, NativeProcessError> {
        let binding = super::common_entry::execution_binding(current);
        let key = NativeExecutionKey::new(source.zone, binding, address)?;
        let visible_pid = current.visible_pid().ok_or(NativeProcessError::Stale)?;
        if current.metadata.lifecycle_page.load(Ordering::Acquire)
            != core::ptr::from_ref(page).addr() as u64
            || current.metadata.control_slot.load(Ordering::Acquire)
                != core::ptr::from_ref(control).addr() as u64
        {
            return Err(NativeProcessError::Stale);
        }
        let record = source
            .zone
            .slot(source.slot)
            .current()
            .or_else(|| source.zone.slot(source.slot).host_record())
            .ok_or(NativeProcessError::Stale)?;
        carrick_core::entry::prepare_handoff(binding, source, record)
            .ok_or(NativeProcessError::Stale)?;
        if control.zone_record() != Some(source.zone.record_ref(record)) {
            return Err(NativeProcessError::Stale);
        }
        let (visible_tid, host_issued) = if let Some(entry) = control.entry() {
            let born = page.born_record(entry).ok_or(NativeProcessError::Stale)?;
            let identity = page.identity(entry).ok_or(NativeProcessError::Stale)?;
            if page.control_address(entry) != Some(core::ptr::from_ref(control).addr() as u64)
                || u64::from(identity.tid) != binding.task.raw()
                || identity.thread_serial != binding.thread_generation.raw()
                || born.clone_flags & 0x0001_0000 == 0
            {
                return Err(NativeProcessError::Stale);
            }
            (identity.visible_tid, None)
        } else {
            let issued = IssuedHostThread::authenticate(
                source,
                binding,
                visible_pid,
                page,
                control,
                record,
            )?;
            (issued.visible_tid, Some(issued))
        };
        let (runtime, closing) = self.register_thread_member(NativeThreadRegistration {
            admission: NativeThreadAdmission::CurrentEntry,
            source,
            address,
            page,
            control,
            record,
            key,
            visible_pid,
            visible_tid,
            host_issued,
        })?;
        if closing {
            current.linux.mark_pending_host_work();
        }
        Ok(runtime)
    }

    fn register_thread_member(
        &self,
        registration: NativeThreadRegistration<'a, C>,
    ) -> Result<(Arc<NativeProcessRuntime<'a, M, C>>, bool), NativeProcessError> {
        let NativeThreadRegistration {
            admission,
            source,
            address,
            page,
            control,
            record,
            key,
            visible_pid,
            visible_tid,
            host_issued,
        } = registration;
        // Births were issued by this carrier before publication. Admission
        // authenticates the exact member; it does not reconstruct issuance
        // from a lifecycle-page snapshot.
        let group_key = Self::group_key(source.zone, address, page, visible_pid);
        let mut state = self.state.lock();
        // A Born member already owns its live unit. Terminal close may
        // reserve topology while this admitted participant finishes publication.
        if !page.gate().serves_ring() && matches!(admission, NativeThreadAdmission::CurrentEntry) {
            return Err(NativeProcessError::Stale);
        }
        let (runtime, process) = state
            .groups
            .get(&group_key)
            .cloned()
            .ok_or(NativeProcessError::Stale)?;
        let record_key = Self::record_key(source.zone, source.zone.record_ref(record));
        if state.members.contains_key(&key) || state.records.contains_key(&record_key) {
            return Err(NativeProcessError::Busy);
        }
        if !state.by_process.contains_key(&(key.carrier, process)) {
            return Err(NativeProcessError::Stale);
        }
        let host_identity = member_host_identity(page, control)?;
        let process_members = &mut state
            .by_process
            .get_mut(&(key.carrier, process))
            .ok_or(NativeProcessError::Stale)?
            .1;
        process_members
            .try_reserve(1)
            .map_err(|_| NativeProcessError::Exhausted)?;
        let (closing, registry_control) = {
            let mut graph = runtime.graph.lock();
            let row = graph
                .owner
                .task_mut(process)
                .map_err(|_| NativeProcessError::Stale)?;
            let already_owned = if let Some(issued) = host_issued {
                issued.authorize_group(source, row, address, page, control)?
            } else {
                let resources = row.native_mut().resources_mut();
                if !core::ptr::eq(resources.page, page) {
                    return Err(NativeProcessError::Stale);
                }
                let imported = resources
                    .members
                    .iter()
                    .find(|member| member.thread.id() == key.task.id());
                if imported.is_some_and(|member| {
                    !core::ptr::eq(member.control.control(), control)
                        || (member.record != source.zone.record_ref(record)
                            && signal_record_exists(source.zone, member.record))
                }) {
                    return Err(NativeProcessError::Stale);
                }
                imported.is_some()
            };
            // Prepare every fallible acquisition under registry -> graph custody.
            // Existing members already own their pending projection: taking a
            // second writer would contend with our own retained membership.
            let registry_control = retain_member_control(control)?;
            let prepared_member = if already_owned {
                None
            } else {
                // The commit below pushes one member row and one namespace
                // claim. A stock-managed pool reserved both at admission
                // (`thread_stock::reserve_birth_rows`); any other issuer
                // reserves here, where a miss is still a refusal (#2734).
                let resources = row.native_mut().resources_mut();
                resources
                    .members
                    .try_reserve(1)
                    .map_err(|_| NativeProcessError::Exhausted)?;
                resources
                    ._thread_claim
                    .claims
                    .try_reserve(1)
                    .map_err(|_| NativeProcessError::Exhausted)?;
                let retained = retain_member_control(control)?;
                let pending = carrick_el1_abi::NativePendingCustody::try_admit(retained.clone())
                    .map_err(|_| NativeProcessError::Busy)?;
                Some((retained, pending))
            };
            let prepared_thread = if row.credentials_for(visible_tid).is_err() {
                // Only the new member inherits credentials. Existing group
                // payloads remain owned in place, regardless of their size.
                let mut thread = row
                    .threads
                    .threads
                    .iter()
                    .find(|thread| thread.tid == row.metadata().namespace_pid)
                    .cloned()
                    .ok_or(NativeProcessError::Invalid)?;
                thread.tid = visible_tid;
                row.threads
                    .threads
                    .try_reserve(1)
                    .map_err(|_| NativeProcessError::Exhausted)?;
                Some(thread)
            } else {
                None
            };
            // Resolve the existing member before consuming the birth, too.
            let member_index = if already_owned {
                Some(
                    row.native()
                        .resources()
                        .members
                        .iter()
                        .position(|member| member.thread.id() == key.task.id())
                        .ok_or(NativeProcessError::Stale)?,
                )
            } else {
                None
            };

            // Claim the member's tid in the shared namespace table before the
            // birth is consumed; dropping the claim on refusal releases it.
            let mut namespace_claim = if already_owned {
                None
            } else {
                let mut claims = Vec::new();
                claims
                    .try_reserve_exact(1)
                    .map_err(|_| NativeProcessError::Exhausted)?;
                let number = source
                    .zone
                    .namespace()
                    .with_view(&carrick_sched_core::ShortLockSpin, |view| {
                        view.claim_related(key.task.id().raw(), ClaimKind::Thread)
                    })
                    .map_err(namespace_error)?;
                claims.push((number, ClaimKind::Thread));
                Some(NativeClaim {
                    namespace: source.zone.namespace(),
                    claims,
                })
            };

            // Commit. No contended or fallible acquisition follows the birth
            // consumption; a refusal above drops all provisional custody.
            if host_issued.is_some() && !page.release_adopted_host_birth(host_identity) {
                return Err(NativeProcessError::Stale);
            }
            if let Some(thread) = prepared_thread {
                row.threads.threads.push(thread);
            }
            let host_loaded = !source.zone.record(record).has_native_execution_owner();
            let mut replaced_pending = None;
            if let Some(index) = member_index {
                let member = &mut row.native_mut().resources_mut().members[index];
                let old_record = member.record;
                let new_record = source.zone.record_ref(record);
                let replaced = member.thread != key.task || old_record != new_record;
                member.thread = key.task;
                member.record = new_record;
                if old_record != member.record
                    && let Some(projection) = &member.signal_projection
                {
                    projection.rehome(member.record);
                }
                member.expected_host = host_identity;
                member.host_loaded = host_loaded;
                if replaced {
                    let resources = row.native_mut().resources_mut();
                    if old_record != new_record {
                        let now = live_cpu_now(resources.zone);
                        resources.retire_record_cpu(old_record, now);
                    }
                    resources.interrupted_child_waits.remove(&old_record);
                    resources.pending_signal_deliveries.remove(&old_record);
                    resources.map_stash.remove(&old_record);
                    replaced_pending = Some((old_record, new_record));
                }
            } else if let Some((retained, pending)) = prepared_member {
                retained.commit_registration();
                let projection = row
                    .native()
                    .resources()
                    .signals
                    .project_member(source.zone.record_ref(record), pending);
                row.native_mut().resources_mut().members.push(NativeMember {
                    thread: key.task,
                    process,
                    zone: source.zone,
                    record: source.zone.record_ref(record),
                    signal_projection: Some(projection),
                    control: retained,
                    expected_host: host_identity,
                    host_loaded,
                });
            }
            if let Some(claim) = namespace_claim.as_mut() {
                row.native_mut()
                    .resources_mut()
                    ._thread_claim
                    .claims
                    .append(&mut claim.claims);
            }
            row.native().resources().sync_non_interrupting_signals();
            if let Some((old_record, new_record)) = replaced_pending {
                graph
                    .pending
                    .rehome_member_pending(old_record, new_record, false);
            }
            (graph.pending.has_exit(&process), registry_control)
        };
        process_members.push(key);
        state.members.insert(
            key,
            NativeOwnerMember {
                runtime: runtime.clone(),
                process,
                address,
                record: source.zone.record_ref(record),
                control: registry_control.clone(),
                retirement: Arc::new(RingMemberRetirement::registered(control)),
            },
        );
        state.records.insert(record_key, key);
        registry_control.commit_native_signal_owner();
        drop(state);
        if closing && key.binding().issued() {
            control.request_host_exit();
        }
        Ok((runtime, closing))
    }

    /// Retain a Born thread before it can be selected by any CPU. This consumes
    /// its real issued scheduler identity, never a synthetic CurrentTask/frame.
    fn register_native_birth(
        &self,
        runtime: &NativeProcessRuntime<'a, M, C>,
        process: TaskKey,
        source: BornInZoneSource<'a, C>,
        reference: RecordRef,
    ) -> Result<bool, NativeProcessError> {
        let retained = source.zone.record(reference.id);
        if !core::ptr::eq(runtime.zone, source.zone)
            || retained.incarnation() != reference.incarnation
            || retained.claim() != carrick_sched_core::Claim::Free
            || !retained.has_native_execution_owner()
        {
            return Err(NativeProcessError::Stale);
        }
        let identity = retained.identity();
        let (address, page, control, visible_pid, visible_tid) = {
            let graph = runtime.graph.lock();
            let row = graph
                .owner
                .task(process)
                .map_err(|_| NativeProcessError::Stale)?;
            let resources = row.native().resources();
            let control = resources
                .owned_control(identity.control_slot)
                .ok_or(NativeProcessError::Stale)?;
            let entry = control.entry().ok_or(NativeProcessError::Stale)?;
            let pool = resources
                .page
                .identity(entry)
                .ok_or(NativeProcessError::Stale)?;
            let born = resources
                .page
                .born_record(entry)
                .ok_or(NativeProcessError::Stale)?;
            if pool.tid as u64 != identity.tid
                || pool.thread_serial != identity.serial
                || identity.mm != resources.address.mm.raw().get()
                || identity.lifecycle_page != resources.page as *const _ as u64
                || control.zone_record() != Some(reference)
                || born.clone_flags & carrick_abi::LINUX_CLONE_THREAD == 0
                || !row.has_thread(pool.visible_tid)
            {
                return Err(NativeProcessError::Stale);
            }
            (
                resources.address,
                resources.page,
                control,
                row.metadata().namespace_pid,
                pool.visible_tid,
            )
        };
        let key = NativeExecutionKey::new(
            source.zone,
            ExecutionBinding {
                task: carrick_core_abi::EntryTaskKey::from_raw(identity.tid),
                generation: carrick_core_abi::SnapshotGeneration::from_raw(identity.generation),
                mm: carrick_core_abi::EntryMmKey::from_raw(identity.mm),
                thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(
                    identity.serial,
                ),
            },
            address,
        )?;
        let (registered, closing) = self.register_thread_member(NativeThreadRegistration {
            admission: NativeThreadAdmission::AdmittedBirth,
            source,
            address,
            page,
            control,
            record: reference.id,
            key,
            visible_pid,
            visible_tid,
            host_issued: None,
        })?;
        if !core::ptr::eq(Arc::as_ptr(&registered), runtime) {
            return Err(NativeProcessError::Stale);
        }
        Ok(closing)
    }

    fn unregister_member(
        &self,
        runtime: &NativeProcessRuntime<'a, M, C>,
        process: TaskKey,
        record: RecordRef,
    ) -> MemberUnregister {
        let mut state = self.state.lock();
        runtime.graph.lock().retire_member_retained(&record);
        let carrier = core::ptr::from_ref(runtime.zone).addr();
        let key = state.members.iter().find_map(|(key, member)| {
            (key.carrier == carrier && member.process == process && member.record == record)
                .then_some(*key)
        });
        let record_key = Self::record_key(runtime.zone, record);
        if state
            .folded
            .consume(fold_marker::RingFoldMarker::of(process, record_key))
        {
            // A sibling's entry folded this member's published host
            // retirement through the exact removal first (#4022).
            return if key.is_none() && !state.records.contains_key(&record_key) {
                MemberUnregister::Folded
            } else {
                MemberUnregister::Inconsistent
            };
        }
        let Some(key) = key else {
            // A retiring member leaves `resources.members` before it reaches
            // this registry lock. A sibling's group close in that window
            // finds no live member and removes every row of the process
            // (`unregister_process`), this one included: the close settled
            // it. A process that is still registered without this row is an
            // index fault.
            let closed = !state.by_process.contains_key(&(carrier, process))
                && !state
                    .records
                    .contains_key(&Self::record_key(runtime.zone, record));
            return if closed {
                MemberUnregister::GroupClosed
            } else {
                MemberUnregister::Inconsistent
            };
        };
        let state = &mut *state;
        let Some((member, receipt, _)) = carrick_core::terminal::remove_exact_ring_member::<
            NativeRegistryRingBrand,
            _,
            _,
            _,
            _,
            _,
        >(
            &NativeRegistryRingSeal(()),
            &mut state.members,
            &mut state.records,
            &mut state.by_process,
            key,
            Self::record_key(runtime.zone, record),
            (carrier, process),
        ) else {
            return MemberUnregister::Inconsistent;
        };
        *member.retirement.receipt.lock() = receipt;
        MemberUnregister::Removed
    }

    /// A retiring member that a sibling's `fold_host_receipts` already
    /// retired from the graph and the registry finds nothing of its own to
    /// unregister: its lane consumes the fold's marker here.
    fn settle_folded(
        &self,
        runtime: &NativeProcessRuntime<'a, M, C>,
        process: TaskKey,
        record: RecordRef,
    ) {
        let record_key = Self::record_key(runtime.zone, record);
        let _ = self
            .state
            .lock()
            .folded
            .consume(fold_marker::RingFoldMarker::of(process, record_key));
    }

    #[cfg(test)]
    pub(crate) fn unregister_root_for_test(&self, runtime: &NativeProcessRuntime<'a, M, C>) {
        let key = runtime.graph.lock().root_key;
        self.unregister_process(runtime, key);
    }

    fn unregister_process(&self, runtime: &NativeProcessRuntime<'a, M, C>, process: TaskKey) {
        let mut state = self.state.lock();
        let carrier = core::ptr::from_ref(runtime.zone).addr();
        state.folded.drop_process(carrier, process);
        let Some((group, members)) = state.by_process.remove(&(carrier, process)) else {
            return;
        };
        for key in members {
            if let Some(member) = state.members.remove(&key) {
                runtime.graph.lock().retire_member_retained(&member.record);
                state
                    .records
                    .remove(&Self::record_key(runtime.zone, member.record));
            }
        }
        state.groups.remove(&group);
    }
}

/// Proof that a non-pooled thread carries an exact host-issued execution
/// binding and retained control slot for an already-admitted thread group.
#[derive(Clone, Copy)]
struct IssuedHostThread {
    key: IssuedExecution,
    visible_pid: u32,
    visible_tid: u32,
    file_table: u64,
    record: RecordRef,
}

impl IssuedHostThread {
    fn authenticate<C: ProcessContext>(
        source: BornInZoneSource<'_, C>,
        binding: ExecutionBinding,
        visible_pid: u32,
        page: &ThreadLifecyclePage,
        control: &ThreadControlSlot,
        record: carrick_sched_core::RecordId,
    ) -> Result<Self, NativeProcessError> {
        if !binding.issued() || control.entry().is_some() {
            return Err(NativeProcessError::Stale);
        }
        let key = NativeThreadIdentity::from_binding(binding)?
            .issued()
            .ok_or(NativeProcessError::Stale)?;
        let visible_tid = control.visible_tid().ok_or(NativeProcessError::Stale)?;
        // The slot's birth identity names this exact thread and a published
        // host-birth slot. The binding's snapshot generation is not part of it.
        let birth = control
            .host_birth_identity()
            .ok_or(NativeProcessError::Stale)?;
        if birth.task() != binding.task
            || birth.thread() != binding.thread_generation
            || !(0..carrick_el1_abi::THREAD_POOL_ENTRIES)
                .any(|index| page.host_birth_identity(index) == Some(birth))
        {
            return Err(NativeProcessError::Stale);
        }
        let record_ref = source.zone.record_ref(record);
        if control.zone_record() != Some(record_ref) {
            return Err(NativeProcessError::Stale);
        }
        let identity = source.zone.record(record).identity();
        if identity.tid != binding.task.raw()
            || identity.generation != binding.generation.raw()
            || identity.serial != binding.thread_generation.raw()
            || identity.mm != binding.mm.raw()
            || identity.lifecycle_page != core::ptr::from_ref(page).addr() as u64
            || identity.control_slot != core::ptr::from_ref(control).addr() as u64
        {
            return Err(NativeProcessError::Stale);
        }
        Ok(Self {
            key,
            visible_pid,
            visible_tid,
            file_table: identity.file_table,
            record: record_ref,
        })
    }

    fn authorize_group<'a, M: Clone, C: ProcessContext>(
        self,
        source: BornInZoneSource<'a, C>,
        row: &NativeIdentityTask<'a, M, C>,
        address: AddressContext<RootGpa>,
        page: &ThreadLifecyclePage,
        control: &ThreadControlSlot,
    ) -> Result<bool, NativeProcessError> {
        let namespace_pid = row.metadata().namespace_pid;
        if self.visible_pid != namespace_pid || self.visible_tid == namespace_pid {
            return Err(NativeProcessError::Stale);
        }
        let resources = row.native().resources();
        if !core::ptr::eq(resources.page, page)
            || resources.address != address
            || resources.file_table != self.file_table
            || core::ptr::eq(resources.control, control)
            || !resources.page.gate().serves_ring()
            || resources.page.live() <= 1
        {
            return Err(NativeProcessError::Stale);
        }
        if let Some(existing) = resources
            .members
            .iter()
            .find(|member| member.thread.id() == self.key.id)
        {
            if existing.thread != NativeThreadIdentity::Issued(self.key)
                || !core::ptr::eq(existing.control.control(), control)
                || (existing.record != self.record
                    && signal_record_exists(source.zone, existing.record))
            {
                return Err(NativeProcessError::Stale);
            }
            return Ok(true);
        }
        if resources.members.iter().any(|member| {
            core::ptr::eq(member.control.control(), control) || member.record == self.record
        }) || resources.members.len() >= resources.page.live() as usize
            || row.credentials_for(self.visible_tid).is_ok()
        {
            return Err(NativeProcessError::Stale);
        }
        Ok(false)
    }
}

impl<'a, M: Clone, C: ProcessContext> Default for NativeProcessRegistry<'a, M, C> {
    fn default() -> Self {
        Self::new()
    }
}
pub struct NativeRecordBinding<M, C: ProcessContext> {
    pub key: TaskKey,
    pub visible_pid: u32,
    pub mm: M,
    pub address: AddressContext<RootGpa>,
    pub words: C,
    pub record: RecordRef,
}
fn custody<'a, M: Clone, C: ProcessContext>(
    resources: NativeResources<'a, M, C>,
) -> Custody<'a, M, C> {
    resources.sync_non_interrupting_signals();
    let mut custody = RetainedProcessCustody::new(resources);
    let channel = Arc::new(WaitChannel {
        generation: custody.wake(),
        mm: custody.resources().record_identity_mm(),
    });
    custody.resources().page.publish_exit_reservation_wait(
        carrick_core_abi::EntryMmKey::from_raw(channel.mm),
        WaitChannel::exit_reservation_address(&channel),
    );
    custody.resources_mut().channel = Some(channel);
    custody
}
impl<'a, M, C: ProcessContext> NativeResources<'a, M, C> {
    /// Resolve only controls licensed by this TaskKey's retained member custody
    /// or its live pool entry. Numeric tids alone never license a pointer.
    fn affinity_control(&self, tid: u32) -> Option<&ThreadControlSlot> {
        if self.control.visible_tid() == Some(tid) {
            return Some(self.control);
        }
        if let Some(member) = self
            .members
            .iter()
            .find(|m| m.control.visible_tid() == Some(tid))
        {
            return Some(member.control.control());
        }
        let entry = self.page.entry_ref_for_visible_tid(tid)?;
        let address = self.page.control_address(entry)?;
        owned_control(self.page, self.control, address)
    }
    fn live_pool_entry(&self, index: usize) -> Option<EntryRef> {
        let (generation, state) = self.page.state(index)?;
        matches!(
            state,
            carrick_el1_abi::EntryState::Born | carrick_el1_abi::EntryState::Published
        )
        .then_some(EntryRef::new(index as u32, generation))
    }
    fn is_live_member_control(&self, member: &NativeMember<'a, C>) -> bool {
        let control = member.control.control();
        if carrick_core::lifecycle::MemberControl::exit_custody(control).exit_claimed_or_terminal()
            || control.host_retirement().is_some()
        {
            return false;
        }
        match control.entry() {
            Some(entry) => self.live_pool_entry(entry.index()) == Some(entry),
            // Registration consumes the page's host-birth receipt. Retained
            // control custody owns liveness after adoption, until exit above.
            None => control.host_birth_identity() == Some(member.expected_host),
        }
    }
    fn owned_control(&self, address: u64) -> Option<&'a ThreadControlSlot> {
        if self.control as *const _ as u64 == address {
            return Some(self.control);
        }
        if let Some(member) = self.members.iter().find(|member| {
            member.control.control() as *const _ as u64 == address
                && self.is_live_member_control(member)
        }) {
            return Some(member.control.control());
        }
        owned_control(self.page, self.control, address)
    }
    fn authenticated_signal_member(
        &self,
        process_key: TaskKey,
        zone: &'a ZoneTables<C>,
        member: &NativeMember<'a, C>,
    ) -> Option<(RecordRef, Option<RecordRef>, &'a ThreadControlSlot)> {
        let control = member.control.control();
        if member.process != process_key || !self.is_live_member_control(member) {
            return None;
        }
        let record = control.zone_record().unwrap_or(member.record);
        if !signal_record_exists(zone, record) {
            // A live host-loaded SignalOwner (host-born or pool-born and
            // host-adopted) releases its temporary AdmissionHome zone record
            // between EL1 calls while SignalShared retains its queue and
            // projection under `member.record`. Ring-owned NativeOwner
            // members (`!member.host_loaded`) stay fail-closed when their
            // permanent ZoneRecord is freed, and absent zone_record stays
            // `None` so CPU clock lookups cannot sample a released or recycled
            // slot.
            return (member.host_loaded && control.native_signal_owner()).then_some((
                member.record,
                None,
                control,
            ));
        }
        let thread = zone.record(record.id).identity();
        (thread.tid == member.thread.id().raw() as u64
            && thread.serial == member.expected_host.thread().raw()
            && thread.mm == self.address.mm.raw().get()
            && thread.lifecycle_page == self.page as *const _ as u64
            && thread.control_slot == control as *const _ as u64
            && (record != member.record
                // A host load of a resident root renews the record's
                // generation before the root's next entry renews this one.
                || member
                    .thread
                    .issued()
                    .is_none_or(|issued| thread.generation >= issued.generation.raw())))
        .then_some((member.record, Some(record), control))
    }
    fn live_signal_member(
        &self,
        process_key: TaskKey,
        leader_tid: u32,
        zone: &'a ZoneTables<C>,
        visible_tid: u32,
    ) -> Option<(RecordRef, Option<RecordRef>, &'a ThreadControlSlot)> {
        if visible_tid == leader_tid {
            // The process leader is not necessarily the caller: a
            // sibling's tgkill(tgid, leader_tid, ...) names the leader's
            // exact retained control, never the caller's current record.
            let record = self.control.zone_record().unwrap_or(self.record);
            if signal_record_exists(zone, record) {
                return Some((self.record, Some(record), self.control));
            }
            if let Some(resolved) = self
                .members
                .iter()
                .find(|member| core::ptr::eq(member.control.control(), self.control))
                .and_then(|member| self.authenticated_signal_member(process_key, zone, member))
            {
                return Some(resolved);
            }
        }
        for member in &self.members {
            if member.control.visible_tid() == Some(visible_tid)
                && let Some(resolved) = self.authenticated_signal_member(process_key, zone, member)
            {
                return Some(resolved);
            }
        }
        for index in 0..self.page.entry_count() {
            let Some(entry) = self.live_pool_entry(index) else {
                continue;
            };
            let Some(identity) = self.page.identity(entry) else {
                continue;
            };
            if identity.visible_tid != visible_tid {
                continue;
            }
            let Some(address) = self.page.control_address(entry) else {
                continue;
            };
            let Some(control) = owned_control(self.page, self.control, address) else {
                continue;
            };
            let Some(record) = control.zone_record() else {
                continue;
            };
            let Some(live) = zone.live(record) else {
                continue;
            };
            let thread = live.identity();
            if thread.tid != u64::from(identity.tid)
                || thread.serial != identity.thread_serial
                || thread.mm != self.address.mm.raw().get()
                || thread.lifecycle_page != self.page as *const _ as u64
                || thread.control_slot != address
            {
                continue;
            }
            return Some((record, Some(record), control));
        }
        None
    }
    fn for_each_live_signal_member(
        &self,
        process_key: TaskKey,
        zone: &'a ZoneTables<C>,
        mut visit: impl FnMut(RecordRef, Option<RecordRef>, &'a ThreadControlSlot),
    ) {
        let leader = self.control.zone_record().unwrap_or(self.record);
        let leader_member = if signal_record_exists(zone, leader) {
            Some((self.record, Some(leader), self.control))
        } else {
            self.members
                .iter()
                .find(|member| core::ptr::eq(member.control.control(), self.control))
                .and_then(|member| self.authenticated_signal_member(process_key, zone, member))
        };
        let leader_zone = if let Some((signal_record, zone_record, control)) = leader_member {
            visit(signal_record, zone_record, control);
            zone_record
        } else {
            None
        };
        for member in &self.members {
            if core::ptr::eq(member.control.control(), self.control) {
                continue;
            }
            if let Some((signal_record, zone_record, control)) =
                self.authenticated_signal_member(process_key, zone, member)
                && zone_record.is_none_or(|record| Some(record) != leader_zone)
            {
                visit(signal_record, zone_record, control);
            }
        }
        for index in 0..self.page.entry_count() {
            let Some(entry) = self.live_pool_entry(index) else {
                continue;
            };
            let Some(address) = self.page.control_address(entry) else {
                continue;
            };
            let Some(control) = owned_control(self.page, self.control, address) else {
                continue;
            };
            if self
                .members
                .iter()
                .any(|member| core::ptr::eq(member.control.control(), control))
            {
                continue;
            }
            if let Some(record) = control.zone_record()
                && Some(record) != leader_zone
                && signal_record_exists(zone, record)
            {
                visit(record, Some(record), control);
            }
        }
    }
    pub fn file_table(&self) -> u64 {
        self.file_table
    }
    /// Stage this exact process's descriptor cutover. The caller must retain
    /// the returned prepared authority until the ring transaction commits or
    /// rolls back; no descriptor changes before that commit.
    pub fn prepare_close_on_exec<'b>(
        &self,
        exact_task: TaskKey,
        fd_map: &'b [carrick_el1_abi::FdMapSlot],
        open_table: &'b [carrick_el1_abi::DelegatedOpenFile],
    ) -> Result<
        carrick_fd_core::exec::PreparedCloseOnExec<crate::file_table::NativeCloseOnExecStage<'b>>,
        crate::file_table::NativeExecFdError,
    > {
        if !self
            .members
            .iter()
            .any(|member| member.process == exact_task)
        {
            return Err(crate::file_table::NativeExecFdError::InvalidTable);
        }
        carrick_fd_core::exec::prepare_close_on_exec(
            exact_task,
            crate::file_table::NativeTableCustody::capture(
                exact_task,
                self.file_table,
                fd_map,
                open_table,
            )?,
        )
        .map_err(|error| match error.into_parts().0 {
            carrick_fd_core::exec::PreparationError::WrongTask => {
                crate::file_table::NativeExecFdError::InvalidTable
            }
            carrick_fd_core::exec::PreparationError::Venue(error) => error,
        })
    }
    fn record_identity_mm(&self) -> u64 {
        self.zone.record(self.record.id).identity().mm
    }
    pub fn signals(
        &self,
    ) -> &NativeProcessSignals<'a, carrick_personality_linux::abi::signal::LinuxSiginfo> {
        &self.signals
    }
    pub fn signals_mut(
        &mut self,
    ) -> &mut NativeProcessSignals<'a, carrick_personality_linux::abi::signal::LinuxSiginfo> {
        &mut self.signals
    }
    pub fn sync_non_interrupting_signals(&self) {
        let non_interrupting = self.signals.non_interrupting_signals();
        let mask = carrick_el1_abi::BlockedMask(non_interrupting.bits());
        self.control.set_non_interrupting(mask);
        if let Some(tid) = self.control.visible_tid()
            && let Ok(tid) = i32::try_from(tid)
        {
            carrick_signal_core::wait::publish_non_interrupting_for(tid, non_interrupting);
        }
        for member in &self.members {
            member.control.set_non_interrupting(mask);
            carrick_signal_core::wait::publish_non_interrupting_for(
                member.thread.id().raw(),
                non_interrupting,
            );
            if let Some(tid) = member.control.visible_tid()
                && let Ok(tid) = i32::try_from(tid)
            {
                carrick_signal_core::wait::publish_non_interrupting_for(tid, non_interrupting);
            }
        }
    }
}
impl<'a, M: Clone, C: ProcessContext> NativeProcessRuntime<'a, M, C> {
    // Used only by the metadata-window tests gated off macOS (#1910).
    #[cfg(all(test, not(target_os = "macos")))]
    pub(super) fn identity_number_reserved(&self, id: TaskId) -> bool {
        self.graph
            .lock()
            .namespace
            .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
                ns.is_reserved_number(id.raw())
            })
    }

    /// Force cursor wrap without creating or releasing any identity. Tests
    /// still allocate through the production fork entry point.
    // Used only by the metadata-window tests gated off macOS (#1910).
    #[cfg(all(test, not(target_os = "macos")))]
    pub(super) fn set_next_identity_for_test(&self, id: TaskId) {
        self.graph
            .lock()
            .namespace
            .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
                ns.set_next(id.raw())
            });
    }

    #[cfg(test)]
    pub(super) fn install_closing_race_hook(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.closing_race_hook.lock() = Some(hook);
    }
    #[cfg(test)]
    pub(super) fn install_pool_control_hook(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.pool_control_hook.lock() = Some(hook);
    }
    #[cfg(test)]
    pub(super) fn install_pool_retained_hook(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.pool_retained_hook.lock() = Some(hook);
    }
    #[cfg(test)]
    pub(super) fn install_settle_race_hook(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.settle_race_hook.lock() = Some(hook);
    }
    #[cfg(test)]
    pub(super) fn install_yield_receipt_race_hook(&self, hook: Box<dyn FnOnce() + Send + 'a>) {
        *self.yield_receipt_race_hook.lock() = Some(hook);
    }
    #[cfg(test)]
    pub(super) fn install_raw_exit_after_commit_hook(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.raw_exit_after_commit_hook.lock() = Some(hook);
    }
    pub fn zone(&self) -> &'a ZoneTables<C> {
        self.zone
    }
    /// Snapshot the sighand of the exact faulting task incarnation.
    pub fn current_signals(
        &self,
        current: &CurrentTask,
    ) -> Option<NativeProcessSignals<'a, carrick_personality_linux::abi::signal::LinuxSiginfo>>
    {
        let binding = super::common_entry::execution_binding(current);
        let page = current.metadata.lifecycle_page.load(Ordering::Acquire);
        let control_address = current.metadata.control_slot.load(Ordering::Acquire);
        let graph = self.graph.lock();
        let (_, row) = graph.owner.tasks().iter().find(|(_, row)| {
            let resources = row.native().resources();
            resources.address.mm.raw().get() == binding.mm.raw()
                && resources.page as *const _ as u64 == page
        })?;
        let resources = row.native().resources();
        let control = resources.owned_control(control_address)?;
        let record = control
            .zone_record()
            .or_else(|| core::ptr::eq(resources.control, control).then_some(resources.record))?;
        if !signal_record_exists(self.zone, record) {
            return None;
        }
        let thread = self.zone.record(record.id).identity();
        (thread.tid == binding.task.raw()
            && thread.serial == binding.thread_generation.raw()
            && thread.generation == binding.generation.raw()
            && thread.mm == binding.mm.raw()
            && thread.control_slot == control as *const _ as u64)
            .then(|| resources.signals().clone())
    }
    /// Admit carrier-retained control storage for a fresh native root and
    /// return its uncommitted [`carrick_el1_abi::RingStockClaim`]. Callers
    /// with a subsequent fallible registration step (such as
    /// `REGISTRY.register_root`) commit the claim only after registration
    /// succeeds; dropping the claim on any failure rolls back `serving`
    /// atomically without publishing `SERVING_RING_STOCK` (#4114).
    pub fn admit_thread_stock_claim(
        &self,
        lifecycle: NativeLifecycleResources<'a>,
    ) -> Result<carrick_el1_abi::RingStockClaim<'a>, NativeProcessError> {
        self.admit_root_thread_stock_inner(lifecycle)
            .map_err(|error| match error {
                thread_stock::RootStockAdmissionError::HostStocked => NativeProcessError::Invalid,
                thread_stock::RootStockAdmissionError::Error(error) => error,
            })
    }

    /// Admit carrier-retained control storage for a fresh native root if the
    /// host ledger has not already claimed or stocked the page, returning
    /// `Ok(None)` without mutating the page when the host ledger owns it.
    pub fn admit_root_thread_stock_if_unclaimed(
        &self,
        lifecycle: NativeLifecycleResources<'a>,
    ) -> Result<Option<carrick_el1_abi::RingStockClaim<'a>>, NativeProcessError> {
        match self.admit_root_thread_stock_inner(lifecycle) {
            Ok(claim) => Ok(Some(claim)),
            Err(thread_stock::RootStockAdmissionError::HostStocked) => Ok(None),
            Err(thread_stock::RootStockAdmissionError::Error(error)) => Err(error),
        }
    }

    fn admit_root_thread_stock_inner(
        &self,
        lifecycle: NativeLifecycleResources<'a>,
    ) -> Result<carrick_el1_abi::RingStockClaim<'a>, thread_stock::RootStockAdmissionError> {
        let mut graph = self.graph.lock();
        let key = graph.root_key;
        let resources = graph
            .owner
            .task_mut(key)
            .map_err(|_| thread_stock::RootStockAdmissionError::Error(NativeProcessError::Stale))?
            .native_mut()
            .resources_mut();
        if !core::ptr::eq(lifecycle.page, resources.page)
            || lifecycle.controls.len() != carrick_el1_abi::THREAD_POOL_ENTRIES + 1
            || resources.thread_stock.is_some()
        {
            return Err(thread_stock::RootStockAdmissionError::Error(
                NativeProcessError::Invalid,
            ));
        }
        let (stock, claim) = thread_stock::NativeThreadStock::new_root(
            lifecycle.page,
            lifecycle.controls,
            self.zone,
            resources.record,
        )?;
        resources.thread_stock = Some(stock);
        Ok(claim)
    }

    /// Commit a previously admitted root [`carrick_el1_abi::RingStockClaim`]
    /// and install its linear [`carrick_el1_abi::RingStockOwner`] into this
    /// root's `NativeThreadStock`. Refuses without committing if the claim does
    /// not match this root's page or the stock was already committed (#4118).
    pub fn commit_thread_stock(
        &self,
        claim: carrick_el1_abi::RingStockClaim<'a>,
    ) -> Result<(), NativeProcessError> {
        let mut graph = self.graph.lock();
        let key = graph.root_key;
        let resources = graph
            .owner
            .task_mut(key)
            .map_err(|_| NativeProcessError::Stale)?
            .native_mut()
            .resources_mut();
        let Some(stock) = resources.thread_stock.as_mut() else {
            return Err(NativeProcessError::Invalid);
        };
        if !claim.is_for(resources.page) {
            return Err(NativeProcessError::Invalid);
        }
        stock.commit_claim(claim)
    }

    /// Admit carrier-retained control storage for a fresh native root and
    /// immediately commit ring-stock ownership.
    pub fn admit_thread_stock(
        &self,
        lifecycle: NativeLifecycleResources<'a>,
    ) -> Result<(), NativeProcessError> {
        let claim = self.admit_thread_stock_claim(lifecycle)?;
        self.commit_thread_stock(claim)
    }

    /// Import only retained, published thread records. The lifecycle census
    /// must account for exactly these members plus the leader; admission never
    /// edits the count or supplies missing host tasks.
    fn imported_members(
        zone: &'a ZoneTables<C>,
        page: &'a ThreadLifecyclePage,
        leader: &'a ThreadControlSlot,
        process: TaskKey,
        mm: u64,
        file_table: u64,
    ) -> Result<Vec<(NativeMember<'a, C>, NonZeroU32, u64)>, NativeProcessError> {
        let mut members = Vec::new();
        for index in 0..page.entry_count() {
            let (generation, state) = page.state(index).ok_or(NativeProcessError::Stale)?;
            if !matches!(
                state,
                carrick_el1_abi::EntryState::Born | carrick_el1_abi::EntryState::Published
            ) {
                continue;
            }
            let entry = EntryRef::new(index as u32, generation);
            let identity = page.identity(entry).ok_or(NativeProcessError::Stale)?;
            let born = page.born_record(entry).ok_or(NativeProcessError::Stale)?;
            let address = page
                .control_address(entry)
                .filter(|address| {
                    *address != 0
                        && address.is_multiple_of(core::mem::align_of::<ThreadControlSlot>() as u64)
                })
                .ok_or(NativeProcessError::Stale)?;
            let control = owned_control(page, leader, address).ok_or(NativeProcessError::Stale)?;
            let record = control.zone_record().ok_or(NativeProcessError::Stale)?;
            if !signal_record_exists(zone, record) {
                return Err(NativeProcessError::Stale);
            }
            let retained = zone.record(record.id).identity();
            let visible = NonZeroU32::new(identity.visible_tid).ok_or(NativeProcessError::Stale)?;
            let member_binding = ExecutionBinding {
                task: carrick_core_abi::EntryTaskKey::from_raw(u64::from(identity.tid)),
                generation: carrick_core_abi::SnapshotGeneration::from_raw(retained.generation),
                mm: carrick_core_abi::EntryMmKey::from_raw(mm),
                thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(
                    identity.thread_serial,
                ),
            };
            let thread = NativeThreadIdentity::from_binding(member_binding)?;
            if born.clone_flags & 0x0001_0000 == 0
                || retained.tid != u64::from(identity.tid)
                || retained.serial != identity.thread_serial
                || retained.mm != mm
                || retained.file_table != file_table
                || retained.lifecycle_page != page as *const _ as u64
                || retained.control_slot != address
                || control.visible_tid() != Some(visible.get())
                || thread.id() == process.id
                || members.iter().any(
                    |(member, tid, _): &(NativeMember<'a, C>, NonZeroU32, u64)| {
                        member.thread.id() == thread.id() || *tid == visible
                    },
                )
            {
                return Err(NativeProcessError::Stale);
            }
            members.push((
                NativeMember {
                    thread,
                    process,
                    zone,
                    record,
                    signal_projection: None,
                    control: retain_member_control(control)?,
                    expected_host: member_host_identity(page, control)?,
                    host_loaded: !zone.record(record.id).has_native_execution_owner(),
                },
                visible,
                identity.thread_serial,
            ));
        }
        if page.live() as usize != 1 + members.len() || page.claimed_count() != 0 {
            return Err(NativeProcessError::Invalid);
        }
        Ok(members)
    }

    /// Fixtures importing existing MM records must account for those records
    /// before exercising production allocation. Active launch paths bind their
    /// retained owner before issuing MMs and never perform this import.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn admit_fixture_root<B: carrick_mmu_core::owner_mmu::OwnerForkMmu>(
        source: BornInZoneSource<'a, C>,
        current: &'a CurrentTask,
        page: &'a ThreadLifecyclePage,
        control: &'a ThreadControlSlot,
        mm: M,
        address: AddressContext<RootGpa>,
        words: C,
    ) -> Result<Self, NativeProcessError> {
        source.zone.mm_issuer().observe_existing(address.mm);
        seed_fixture_namespace(source.zone, current, page);
        // These fixtures hand-publish root identities without host issuance.
        // Account for those exact values in setup, never in production admission.
        source.zone.serial_issuer().advance_past(
            NonZeroU64::new(current.mm.thread_generation.load(Ordering::Acquire))
                .ok_or(NativeProcessError::Invalid)?,
        );
        source.zone.serial_issuer().advance_past(
            NonZeroU64::new(
                control
                    .host_birth_identity()
                    .ok_or(NativeProcessError::Stale)?
                    .birth()
                    .raw(),
            )
            .ok_or(NativeProcessError::Invalid)?,
        );
        let runtime =
            Self::admit_fresh_root::<B>(source, current, page, control, mm, address, words)?;
        runtime.give_fixture_root_a_cwd();
        Ok(runtime)
    }

    /// Fixtures that exec their root row through the native exec owner (a
    /// route production never takes for the host-served root, whose exec
    /// keeps the host route) give that row the `/` such an exec resolves
    /// from. Production admission leaves the root's row without a cwd.
    #[cfg(any(test, feature = "host-test"))]
    pub(crate) fn give_fixture_root_a_cwd(&self) {
        let mut graph = self.graph.lock();
        let root = graph.root_key;
        if let Ok(task) = graph.owner.task_mut(root) {
            task.fs = Some(carrick_personality_linux::task_fs::TaskFs::default());
        }
    }

    /// #3250 witnesses: put the abort `owed` builds from the root's key in
    /// the root process's owed-abort slot, as a contended abort leaves it.
    #[cfg(test)]
    pub(crate) fn owe_root_fork_abort_for_test(&self, owed: impl FnOnce(TaskKey) -> OwedForkAbort) {
        let mut graph = self.graph.lock();
        let root = graph.root_key;
        let owed = owed(root);
        graph
            .owner
            .task_mut(root)
            .expect("the root's row")
            .native_mut()
            .resources_mut()
            .owed_fork_abort = Some(owed);
    }

    /// Race one unrelated publication on `process`'s signal wake channel
    /// against the next signal-wait enrollment: the owner's pre-park check
    /// has passed, so enrollment must observe a stale generation and rescan.
    // Its only caller, the native exec fixture, does not build on macOS.
    #[cfg(all(test, not(target_os = "macos")))]
    pub(crate) fn publish_signal_channel_before_next_park(
        &self,
        process: TaskKey,
    ) -> Arc<core::sync::atomic::AtomicBool> {
        let fired = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let channel = self
            .graph
            .lock()
            .owner
            .task(process)
            .ok()
            .and_then(|row| row.native().resources().channel.clone());
        if let Some(channel) = channel {
            let witness = fired.clone();
            *self.signal_check_hook.lock() = Some(Box::new(move || {
                let _ = channel.generation.publish();
                witness.store(true, Ordering::Release);
            }));
        }
        fired
    }

    /// Publish `signal` to `record` of `process` right after its next
    /// deliverable check finds nothing: queue it on the thread and publish the
    /// process's signal wake channel, as an ingress publication does.
    // Its only caller, the native exec fixture, does not build on macOS.
    #[cfg(all(test, not(target_os = "macos")))]
    #[allow(clippy::unwrap_used)]
    pub(crate) fn publish_signal_after_next_empty_check(
        &self,
        process: TaskKey,
        record: carrick_sched_core::RecordRef,
        signal: carrick_signal_core::policy::Signal,
    ) -> Arc<core::sync::atomic::AtomicBool> {
        let fired = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let graph = self.graph.lock();
        let resources = graph.owner.task(process).unwrap().native().resources();
        let channel = resources.channel.clone().unwrap();
        let witness = fired.clone();
        resources
            .signals()
            .after_next_empty_check(Box::new(move |signals| {
                signals.enqueue_thread(record, signal, None);
                let _ = channel.generation.publish();
                witness.store(true, Ordering::Release);
            }));
        fired
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn admit_fresh_root<B: carrick_mmu_core::owner_mmu::OwnerForkMmu>(
        source: BornInZoneSource<'a, C>,
        current: &'a CurrentTask,
        page: &'a ThreadLifecyclePage,
        control: &'a ThreadControlSlot,
        mm: M,
        address: AddressContext<RootGpa>,
        words: C,
    ) -> Result<Self, NativeProcessError> {
        let binding = super::common_entry::execution_binding(current);
        let record = source
            .zone
            .slot(source.slot)
            .current()
            .or_else(|| source.zone.slot(source.slot).host_record())
            .ok_or(NativeProcessError::Stale)?;
        carrick_core::entry::prepare_handoff(binding, source, record)
            .ok_or(NativeProcessError::Stale)?;
        let identity = source.zone.record(record).identity();
        let visible = current
            .visible_pid()
            .and_then(NonZeroU32::new)
            .ok_or(NativeProcessError::Invalid)?;
        let id = i32::try_from(binding.task.raw())
            .ok()
            .and_then(|id| carrick_personality_linux::identity::task_id_from_linux_pid(id).ok())
            .ok_or(NativeProcessError::Invalid)?;
        let key = host_admitted_process(id, control)?;
        let execution = NativeThreadIdentity::from_binding(binding)?;
        if execution.id() != id || execution.issued().is_none() {
            return Err(NativeProcessError::Invalid);
        }
        if !words.authenticates(address)
            || address.mm.raw().get() != binding.mm.raw()
            || identity.lifecycle_page != page as *const _ as u64
            || identity.control_slot != control as *const _ as u64
            || current.metadata.lifecycle_page.load(Ordering::Acquire) != identity.lifecycle_page
            || current.metadata.control_slot.load(Ordering::Acquire) != identity.control_slot
        {
            return Err(NativeProcessError::Stale);
        }
        let index = source
            .zone
            .spaces
            .find(binding.mm.raw())
            .ok_or(NativeProcessError::Stale)?;
        if source
            .zone
            .spaces
            .grant(index, binding.mm.raw())
            .is_none_or(|grant| B::root(grant.ttbr0).ok() != Some(address.root))
        {
            return Err(NativeProcessError::Stale);
        }
        let imported = Self::imported_members(
            source.zone,
            page,
            control,
            key,
            binding.mm.raw(),
            identity.file_table,
        )?;
        let ns = source.zone.namespace();
        let visible_namespace = ns
            .with_view(&carrick_sched_core::ShortLockSpin, |view| {
                view.visible_domain(id.raw())
            })
            .ok_or(NativeProcessError::Stale)?;
        let number = ns.with_view(&carrick_sched_core::ShortLockSpin, |view| {
            let kinds = [
                ClaimKind::Task,
                ClaimKind::Thread,
                ClaimKind::ProcessGroup,
                ClaimKind::Session,
            ];
            let number = view
                .claim_related(id.raw(), kinds[0])
                .map_err(namespace_error)?;
            for (index, kind) in kinds.iter().enumerate().skip(1) {
                if let Err(error) = view.claim_related(id.raw(), *kind) {
                    for previous in &kinds[..index] {
                        view.release(number, *previous);
                    }
                    return Err(namespace_error(error));
                }
            }
            Ok(number)
        })?;
        let task_claim = NativeClaim {
            namespace: ns,
            claims: vec![(number, ClaimKind::Task)],
        };
        let mut thread_claim = NativeClaim {
            namespace: ns,
            claims: vec![(number, ClaimKind::Thread)],
        };
        let root_roles = NativeClaim {
            namespace: ns,
            claims: vec![
                (number, ClaimKind::ProcessGroup),
                (number, ClaimKind::Session),
            ],
        };
        for (member, _, _) in &imported {
            let number = ns
                .with_view(&carrick_sched_core::ShortLockSpin, |view| {
                    view.claim_related(member.thread.id().raw(), ClaimKind::Thread)
                })
                .map_err(namespace_error)?;
            thread_claim.claims.push((number, ClaimKind::Thread));
        }
        // Births were issued by this carrier before publication. Admission
        // authenticates the exact member; it does not reconstruct issuance
        // from a lifecycle-page snapshot.
        let serials = SerialAllocator::new();
        let file_table = if identity.file_table != 0 {
            identity.file_table
        } else {
            1
        };
        // The tree's capability names its root task, never the descriptor
        // table a host-routed root exec replaces (#936).
        let exec_capability = Arc::new(carrick_core_abi::service::ExecCapabilityId::of_root_task(
            key.serial,
        ));
        let mut members = vec![NativeMember {
            thread: execution,
            process: key,
            zone: source.zone,
            record: source.zone.record_ref(record),
            signal_projection: None,
            control: retain_member_control(control)?,
            expected_host: member_host_identity(page, control)?,
            host_loaded: !source.zone.record(record).has_native_execution_owner(),
        }];
        members.extend(imported.iter().map(|(member, _, _)| member.clone()));
        let signals = NativeProcessSignals::fresh_root(key, page);
        for member in &mut members {
            let pending = carrick_el1_abi::NativePendingCustody::try_admit(member.control.clone())
                .map_err(|_| NativeProcessError::Busy)?;
            member.signal_projection = Some(signals.project_member(member.record, pending));
        }
        source
            .zone
            .cpu_adopt_unadmitted(source.slot, source.zone.record_ref(record));
        let resources = NativeResources {
            _control_custody: carrick_core::lifecycle::MemberControlCustody::retain(control)
                .map_err(|_| NativeProcessError::Stale)?,
            zone: source.zone,
            record: source.zone.record_ref(record),
            control,
            page,
            members,
            thread_stock: None,
            mm,
            address,
            interrupted_child_waits: SmallMap::new(),
            pending_signal_deliveries: SmallMap::new(),
            map_stash: SmallMap::new(),
            pending_child_tid: None,
            signals,
            _thread_claim: thread_claim,
            channel: None,
            usage: TaskRusage::default(),
            cpu: Box::default(),
            file_table,
            execution_generation: binding.generation,
            owed_fork_abort: None,
            vfork_lifecycle: None,
            real_timer: None,
        };
        let mut owner = Owner::new();
        let mut initial = GuestTask::new(
            GuestTaskMetadata {
                key,
                container: visible_namespace,
                namespace_pid: visible.get(),
                identity: TaskIdentity::led_by(id),
                namespace_process_group: visible.get(),
                namespace_session: visible.get(),
                receipt_uid: |uid| uid,
                exit_signal: ChildExitSignal::SIGCHLD,
                diagnostic_name: String::from("native-root"),
            },
            None,
            Box::new(words),
            custody(resources),
            task_claim,
        );
        // Process admission is independent of affinity service. Until the
        // carrier publishes its topology the scheduler venue declines affinity;
        // retain a host-seeded mask, or leave raw control storage unpublished.
        if let Some(carrier_mask) = source.zone.carrier_affinity_mask() {
            control.initialize_affinity(carrick_core::affinity::CpuAffinity::from_words(&[
                carrier_mask,
            ]));
        }
        initial.init_leader(
            visible.get(),
            carrick_personality_linux::identity::TaskCredentials::ROOT,
            [0u8; 16],
        );
        // The host-served root's cwd and root live in its host task; its row
        // holds none (a #1393(a) `RootOnly` row), so nothing can copy a
        // placeholder from it. Its children are seeded at their fork.
        initial.fs = None;
        for (_, tid, _) in &imported {
            initial
                .spawn_thread(visible.get(), tid.get())
                .map_err(|_| NativeProcessError::Invalid)?;
        }
        owner
            .seed_initial(initial)
            .map_err(|_| NativeProcessError::Invalid)?;

        #[cfg(target_arch = "x86_64")]
        let uts = carrick_personality_linux::sysinfo::LinuxUtsname::carrick_x86_64();
        #[cfg(not(target_arch = "x86_64"))]
        let uts = carrick_personality_linux::sysinfo::LinuxUtsname::carrick_aarch64();
        if !control.publish_visible_tid(visible.get()) {
            return Err(NativeProcessError::Stale);
        }
        let root_identity = carrick_core_abi::carrier_capabilities::RootIdentity::new(
            NonZeroU32::new(visible.get()).ok_or(NativeProcessError::Invalid)?,
        );
        match page.root_identity() {
            Some(published) if published == root_identity => {}
            None if page.publish_root_identity(root_identity) => {}
            _ => return Err(NativeProcessError::Stale),
        }
        if !page.publish_visible_namespace(visible_namespace) {
            return Err(NativeProcessError::Stale);
        }
        let root_zone_creds = zone_credentials(
            &carrick_personality_linux::identity::TaskCredentials::ROOT,
            1,
        );
        // Admission owns the root's slots exclusively until `Self` exists;
        // the graph it is about to seed holds exactly these credentials.
        control.publish_credentials(|| root_zone_creds);
        for (member, _, _) in &imported {
            member
                .control
                .control()
                .publish_credentials(|| root_zone_creds);
        }
        for member in &owner
            .task(key)
            .map_err(|_| NativeProcessError::Stale)?
            .native()
            .resources()
            .members
        {
            member.control.commit_registration();
        }
        let ipc = Arc::new(SpinLock::new(IpcNamespace::default()));
        let ipc_channels = Arc::new(SpinLock::new(Vec::new()));
        Ok(Self {
            graph: SpinLock::new(Graph {
                owner,
                root_key: key,
                namespace: ns,
                visible_namespace,
                serials,
                pending: PendingTable::default(),
                _root_roles: root_roles,
                uts,
                ipc,
                vfork_loans: vfork_loans::VforkLoans::new(),
                birth_waiters: SmallSet::new(),
            }),
            zone: source.zone,
            exec_capability,
            ipc_channels,
            #[cfg(test)]
            signal_check_hook: SpinLock::new(None),
            #[cfg(test)]
            closing_race_hook: SpinLock::new(None),
            #[cfg(test)]
            service_cancel_hook: SpinLock::new(None),
            #[cfg(test)]
            pool_control_hook: SpinLock::new(None),
            #[cfg(test)]
            pool_retained_hook: SpinLock::new(None),
            #[cfg(test)]
            settle_race_hook: SpinLock::new(None),
            #[cfg(test)]
            raw_exit_after_commit_hook: SpinLock::new(None),
            #[cfg(test)]
            retire_before_unregister_hook: SpinLock::new(None),
            #[cfg(test)]
            yield_receipt_race_hook: SpinLock::new(None),
            registry: RegistryPointer::new(),
            host_call_serials: core::sync::atomic::AtomicU64::new(1),
        })
    }
    pub fn enter<'r, S: NativeProcessService<'a, C, Mm = M>>(
        &'r self,
        source: BornInZoneSource<'a, C>,
        current: &'a CurrentTask,
        words: C,
        service: &'r mut S,
    ) -> Result<NativeProcessEntry<'r, 'a, M, C, S>, NativeProcessError> {
        if !core::ptr::eq(source.zone, self.zone) {
            return Err(NativeProcessError::Stale);
        }
        let binding = super::common_entry::execution_binding(current);
        let record = source
            .zone
            .slot(source.slot)
            .current()
            .or_else(|| source.zone.slot(source.slot).host_record())
            .ok_or(NativeProcessError::Stale)?;
        carrick_core::entry::prepare_handoff(binding, source, record)
            .ok_or(NativeProcessError::Stale)?;
        let thread = source.zone.record(record).identity();
        let mut graph = self.graph.lock();
        let key = graph
            .owner
            .tasks()
            .iter()
            .find_map(|(_, row)| {
                let resources = row.native().resources();
                (resources.address.mm.raw().get() == thread.mm
                    && resources.page as *const _ as u64 == thread.lifecycle_page)
                    .then_some(row.key())
            })
            .ok_or(NativeProcessError::Stale)?;
        let row = graph
            .owner
            .task_mut(key)
            .map_err(|_| NativeProcessError::Stale)?;
        if !words.authenticates(row.native().resources().address) {
            return Err(NativeProcessError::Stale);
        }
        let control = owned_control(
            row.native().resources().page,
            row.native().resources().control,
            thread.control_slot,
        )
        .ok_or(NativeProcessError::Stale)?;
        control.bind_zone_record(source.zone.record_ref(record));
        let caller_address = row.native().resources().address;
        *row.context_mut() = words;
        let resources = row.native().resources();
        if current.metadata.lifecycle_page.load(Ordering::Acquire)
            != resources.page as *const _ as u64
            || current.metadata.control_slot.load(Ordering::Acquire)
                != resources.control as *const _ as u64
        {
            return Err(NativeProcessError::Stale);
        }
        let slot = Some(resources.control);
        let calling_tid = resources
            .control
            .visible_tid()
            .ok_or(NativeProcessError::Stale)?;
        row.credentials_for(calling_tid)
            .map_err(|_| NativeProcessError::Stale)?;
        let retained = graph.pending.member(&source.zone.record_ref(record));
        let owner_continuation = graph
            .pending
            .parked_by(&key, ContinuationOwner::of(control, calling_tid))
            || graph
                .pending
                .exit(&key)
                .is_some_and(|pending| core::ptr::eq(pending.caller.control(), control))
            || retained.is_some_and(|state| matches!(state.wait, Some(MemberWait::Signal(_))));
        let relative_futex_pending =
            retained.is_some_and(|state| state.relative_futex_wait.is_some());
        let accepted_epoll_pending =
            retained.is_some_and(|state| state.accepted_epoll_wait.is_some());
        let thread_stock_pending = retained.is_some_and(|state| state.thread_stock_reply.is_some());
        drop(graph);
        Ok(NativeProcessEntry {
            runtime: self,
            source,
            current,
            binding,
            record: source.zone.record_ref(record),
            control,
            _control_custody: Some(
                carrick_core::lifecycle::MemberControlCustody::retain(control)
                    .map_err(|_| NativeProcessError::Stale)?,
            ),
            key,
            caller_address,
            words: Box::new(words),
            service,
            handoff: None,
            root_exit: None,
            run_failure: None,
            last_forced_fault: false,
            #[cfg(test)]
            publication_wait_probe: None,
            #[cfg(test)]
            exit_notification_probe: None,
            calling_tid,
            slot,
            owner_continuation,
            relative_futex_pending,
            accepted_epoll_pending,
            thread_stock_pending,
            thread_stock_reply: None,
            signal_work_deferred: false,
            copyout_ready: None,
            adapter_ready: None,
            service_phase: NativeServicePhase::Unspecified,
            exit_venue: service::EntryExitVenue::DirectCarrierExit,
        })
    }
    /// Enter through the exact process registry. A non-leader thread retains
    /// its own execution binding and context, while process operations name
    /// the graph row of its authenticated thread group.
    #[inline(never)]
    pub fn enter_registered<'r, S: NativeProcessService<'a, C, Mm = M>>(
        &'r self,
        registry: &NativeProcessRegistry<'a, M, C>,
        source: BornInZoneSource<'a, C>,
        current: &'a CurrentTask,
        address: AddressContext<RootGpa>,
        words: &C,
        service: &'r mut S,
    ) -> Result<Box<NativeProcessEntry<'r, 'a, M, C, S>>, NativeProcessError> {
        let AuthenticatedProcessEntry {
            binding,
            record,
            control: member_control,
            process,
            calling_tid,
            owner_continuation,
            relative_futex_pending,
            accepted_epoll_pending,
            thread_stock_pending,
        } = self.authenticate_registered(registry, source, current, address, words)?;
        let mut entry = Box::new(NativeProcessEntry {
            runtime: self,
            source,
            current,
            binding,
            record,
            control: member_control,
            _control_custody: Some(
                carrick_core::lifecycle::MemberControlCustody::retain(member_control)
                    .map_err(|_| NativeProcessError::Stale)?,
            ),
            key: process,
            caller_address: address,
            words: Box::new(*words),
            service,
            handoff: None,
            root_exit: None,
            run_failure: None,
            last_forced_fault: false,
            #[cfg(test)]
            publication_wait_probe: None,
            #[cfg(test)]
            exit_notification_probe: None,
            calling_tid,
            slot: Some(member_control),
            owner_continuation,
            relative_futex_pending,
            accepted_epoll_pending,
            thread_stock_pending,
            thread_stock_reply: None,
            signal_work_deferred: false,
            copyout_ready: None,
            adapter_ready: None,
            service_phase: NativeServicePhase::Unspecified,
            exit_venue: service::EntryExitVenue::DirectCarrierExit,
        });
        let fold_wakes = registry.fold_host_receipts(self, process);
        if !fold_wakes.is_empty()
            && let Err(error) = entry.publish_signal_wakes(fold_wakes)
        {
            entry.run_failure = Some(error.run_failure_reason().at_caller());
        }
        // Every registered entry, on either ISA, imports the standard
        // signals an in-zone host completion admitted on its control before
        // it serves or resumes anything: the one carrier-to-native transfer.
        entry.import_in_zone_standard_signals()?;
        Ok(entry)
    }

    #[inline(never)]
    fn authenticate_registered(
        &self,
        registry: &NativeProcessRegistry<'a, M, C>,
        source: BornInZoneSource<'a, C>,
        current: &'a CurrentTask,
        address: AddressContext<RootGpa>,
        words: &C,
    ) -> Result<AuthenticatedProcessEntry<'a>, NativeProcessError> {
        if !core::ptr::eq(source.zone, self.zone) {
            return Err(NativeProcessError::Stale);
        }
        let binding = super::common_entry::execution_binding(current);
        let member_key = NativeExecutionKey::new(source.zone, binding, address)?;
        let member = registry
            .state
            .lock()
            .members
            .get(&member_key)
            .cloned()
            .ok_or(NativeProcessError::Stale)?;
        if !core::ptr::eq(Arc::as_ptr(&member.runtime), self)
            || !words.authenticates(member.address)
        {
            return Err(NativeProcessError::Stale);
        }
        let record = source
            .zone
            .slot(source.slot)
            .current()
            .or_else(|| source.zone.slot(source.slot).host_record())
            .ok_or(NativeProcessError::Stale)?;
        carrick_core::entry::prepare_handoff(binding, source, record)
            .ok_or(NativeProcessError::Stale)?;
        let mut graph = self.graph.lock();
        let row = graph
            .owner
            .task_mut(member.process)
            .map_err(|_| NativeProcessError::Stale)?;
        let resources = row.native().resources();
        if resources.address.mm != address.mm
            || resources.address.root != address.root
            || current.metadata.lifecycle_page.load(Ordering::Acquire)
                != core::ptr::from_ref(resources.page).addr() as u64
            || current.visible_pid() != Some(row.metadata().namespace_pid)
            || resources
                .page
                .root_identity()
                .map(|identity| identity.pid().get())
                != Some(row.metadata().namespace_pid)
        {
            return Err(NativeProcessError::Stale);
        }
        let member_control = resources
            .members
            .iter()
            .find(|m| m.thread == member_key.task)
            .map(|m| m.control.control())
            .ok_or(NativeProcessError::Stale)?;
        if current.metadata.control_slot.load(Ordering::Acquire)
            != member_control as *const _ as u64
        {
            return Err(NativeProcessError::Stale);
        }
        let record_ref = source.zone.record_ref(record);
        member_control.bind_zone_record(record_ref);
        if core::ptr::eq(member_control, resources.control) {
            if resources.record != record_ref {
                return Err(NativeProcessError::Stale);
            }
            *row.context_mut() = *words;
        }
        let calling_tid = member_control
            .visible_tid()
            .ok_or(NativeProcessError::Stale)?;
        row.credentials_for(calling_tid)
            .map_err(|_| NativeProcessError::Stale)?;
        let retained = graph.pending.member(&record_ref);
        let owner_continuation = graph.pending.parked_by(
            &member.process,
            ContinuationOwner::of(member_control, calling_tid),
        ) || graph
            .pending
            .exit(&member.process)
            .is_some_and(|pending| core::ptr::eq(pending.caller.control(), member_control))
            || retained.is_some_and(|state| matches!(state.wait, Some(MemberWait::Signal(_))));
        let relative_futex_pending =
            retained.is_some_and(|state| state.relative_futex_wait.is_some());
        let accepted_epoll_pending =
            retained.is_some_and(|state| state.accepted_epoll_wait.is_some());
        let thread_stock_pending = retained.is_some_and(|state| state.thread_stock_reply.is_some());
        drop(graph);
        Ok(AuthenticatedProcessEntry {
            binding,
            record: record_ref,
            control: member_control,
            process: member.process,
            calling_tid,
            owner_continuation,
            relative_futex_pending,
            accepted_epoll_pending,
            thread_stock_pending,
        })
    }
    /// The cwd and root of the root's child `visible`, or of the root.
    #[cfg(test)]
    pub(crate) fn task_fs_for_test(
        &self,
        visible: Option<u32>,
    ) -> Option<Option<carrick_personality_linux::task_fs::TaskFs>> {
        let root = self.graph.lock().root_key;
        let key = match visible {
            Some(pid) => self.namespace_child_key(root, pid)?,
            None => root,
        };
        Some(self.graph.lock().owner.task(key).ok()?.fs.clone())
    }
    /// The leader credentials and umask of the root's child `visible`.
    #[cfg(test)]
    pub(crate) fn task_identity_for_test(
        &self,
        visible: u32,
    ) -> Option<(carrick_personality_linux::identity::TaskCredentials, u32)> {
        let root = self.graph.lock().root_key;
        let key = self.namespace_child_key(root, visible)?;
        self.task_identity_of_for_test(key)
    }
    /// [`Self::task_identity_for_test`] of any live task, a grandchild
    /// included.
    #[cfg(test)]
    pub(crate) fn task_identity_of_for_test(
        &self,
        key: TaskKey,
    ) -> Option<(carrick_personality_linux::identity::TaskCredentials, u32)> {
        let graph = self.graph.lock();
        let task = graph.owner.task(key).ok()?;
        Some((task.leader_credentials().ok()?.clone(), task.umask))
    }
    /// Apply `update` to the leader credentials of the root's child
    /// `visible`, as its own `setresuid`/`setresgid` would.
    #[cfg(test)]
    pub(crate) fn update_task_identity_for_test(
        &self,
        visible: u32,
        update: impl FnOnce(
            &mut carrick_personality_linux::identity::TaskCredentials,
        ) -> Result<(), i64>,
    ) -> Result<(), i64> {
        let root = self.graph.lock().root_key;
        let key = self
            .namespace_child_key(root, visible)
            .ok_or(carrick_personality_linux::identity::ESRCH)?;
        let mut graph = self.graph.lock();
        let task = graph
            .owner
            .task_mut(key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        let leader = task.metadata().namespace_pid;
        update(task.credentials_for_mut(leader)?)
    }
    pub fn namespace_child_key(&self, caller: TaskKey, visible: u32) -> Option<TaskKey> {
        self.graph
            .lock()
            .owner
            .namespace_child_key(caller, visible)
            .ok()
            .flatten()
    }
    /// Resolve the process and exact saved thread context.
    ///
    /// # Safety
    /// The caller must hold exclusive execution custody of this record after
    /// scheduler selection, so no other executor can mutate its saved context.
    pub unsafe fn record_binding(&self, record: RecordRef) -> Option<NativeRecordBinding<M, C>> {
        let live = self.zone.live(record)?;
        let identity = live.identity();
        let graph = self.graph.lock();
        let (_, row) = graph.owner.tasks().iter().find(|(_, row)| {
            let resources = row.native().resources();
            resources.address.mm.raw().get() == identity.mm
                && resources.page as *const _ as u64 == identity.lifecycle_page
        })?;
        let resources = row.native().resources();
        // SAFETY: the caller selected this exact Queued/OnCpu record after the
        // scheduler handed it exclusive context custody. Fresh births initialized it.
        let words = unsafe { *live.ctx_mut() };
        Some(NativeRecordBinding {
            key: row.key(),
            visible_pid: row.metadata().namespace_pid,
            mm: resources.mm.clone(),
            address: resources.address,
            words,
            record,
        })
    }

    /// Resolve only the process identity needed to re-enter a selected record.
    /// The saved register words remain in the exclusively owned zone record.
    ///
    /// # Safety
    /// The scheduler must own the selected record until entry completes.
    pub unsafe fn resume_visible_pid(&self, record: RecordRef) -> Option<u32> {
        let live = self.zone.live(record)?;
        let identity = live.identity();
        let graph = self.graph.lock();
        let (_, row) = graph.owner.tasks().iter().find(|(_, row)| {
            let resources = row.native().resources();
            resources.address.mm.raw().get() == identity.mm
                && resources.page as *const _ as u64 == identity.lifecycle_page
        })?;
        Some(row.metadata().namespace_pid)
    }
    /// A process row's namespace PID and admitted address, without its
    /// context or MM handle.
    pub fn process_binding(&self, key: TaskKey) -> Option<(u32, AddressContext<RootGpa>)> {
        let graph = self.graph.lock();
        let row = graph.owner.task(key).ok()?;
        Some((
            row.metadata().namespace_pid,
            row.native().resources().address,
        ))
    }
    pub fn task_binding(&self, key: TaskKey) -> Option<NativeRecordBinding<M, C>> {
        let graph = self.graph.lock();
        let row = graph.owner.task(key).ok()?;
        let resources = row.native().resources();
        Some(NativeRecordBinding {
            key,
            visible_pid: row.metadata().namespace_pid,
            mm: resources.mm.clone(),
            address: resources.address,
            words: *row.context(),
            record: resources.record,
        })
    }
    pub fn task_parent(&self, key: TaskKey) -> Option<Option<TaskKey>> {
        let graph = self.graph.lock();
        let row = graph.owner.task(key).ok()?;
        Some(row.parent())
    }
    /// Capability retained by this native process tree at root admission.
    /// Fork changes descriptor-table identity, but inherits this tree-owned
    /// file/loader capability without consulting a live root task row.
    pub fn exec_capability(&self) -> Option<carrick_core_abi::service::ExecCapabilityId> {
        Some(*self.exec_capability)
    }

    #[cfg(test)]
    pub(crate) fn weak_exec_capability(
        &self,
    ) -> alloc::sync::Weak<carrick_core_abi::service::ExecCapabilityId> {
        Arc::downgrade(&self.exec_capability)
    }
}
/// The outcome of the root fork seed crossing (#1392).
pub enum RootFsSeed {
    /// The host-served root's live cwd and root at this fork.
    Seeded(carrick_personality_linux::task_fs::TaskFs),
    /// The carrier did not serve the seed (for example its run's exec
    /// service already retired). The child's cwd is then
    /// unknown, and its path and exec crossings are left unrouted (counted
    /// ENOSYS), never resolved against a guessed cwd.
    Refused,
}

impl RootFsSeed {
    /// Decode the carrier reply through one owner for both ISA transports.
    pub fn from_record(record: &carrick_core_abi::service::RootForkSeed) -> Self {
        use carrick_personality_linux::task_fs::{TaskFs, TaskPath};
        let Some((cwd, root)) = record.served() else {
            return Self::Refused;
        };
        let Some(cwd) = TaskPath::new(cwd) else {
            return Self::Refused;
        };
        let root = match root {
            Some(root) => match TaskPath::new(root) {
                Some(root) => Some(root),
                None => return Self::Refused,
            },
            None => None,
        };
        Self::Seeded(TaskFs { cwd, root })
    }
}

/// Where a fork's child takes its cwd and root from (#3079).
enum ForkParentFs {
    /// The parent's ring row, copied with the rest of the reservation.
    Row(Option<carrick_personality_linux::task_fs::TaskFs>),
    /// A host-served root's live in its host task (the #1393(a) `RootOnly`
    /// row): read by one crossing once the child's MM is prepared, so a
    /// fork that reruns on contention never pays it.
    RootSeedOwed,
}

/// What a fork reserves and captures from its parent before preparing the
/// child MM. Boxed so the frame live across `prepare_mm` holds one pointer.
struct ForkReservation<'a, M> {
    snapshot: carrick_sched_core::process::birth::BirthSnapshot,
    permit: carrick_sched_core::process::exit::ReservedTaskSet<NonZeroU64>,
    child_key: TaskKey,
    thread_serial: NonZeroU64,
    child_mm: MmGeneration,
    visible: VisibleIdentity,
    claim: NativeClaim<'a>,
    thread_claim: NativeClaim<'a>,
    parent_mm: M,
    /// The context the caller runs on: a borrowing vfork child's own.
    parent_address: AddressContext<RootGpa>,
    identity: TaskIdentity,
    group: u32,
    session: u32,
    signals: super::native_process_signals::NativeForkSignals<
        carrick_personality_linux::abi::signal::LinuxSiginfo,
    >,
    parent_creds: carrick_personality_linux::identity::TaskCredentials,
    parent_rlimits: carrick_sched_core::process::RlimitSet,
    parent_umask: u32,
    parent_fs: ForkParentFs,
    parent_personality: u64,
    parent_dumpable: u32,
    parent_no_new_privs: bool,
    parent_comm: [u8; 16],
    parent_affinity: carrick_core::affinity::CpuAffinity,
    parent_container: VisibleNamespace,
    parent_identity: ForkCaller,
    blocked: carrick_personality_linux::abi::thread::BlockedMask,
    parent_page: &'a ThreadLifecyclePage,
    parent_file_table: u64,
}
/// The forking caller's identity, read from a live record (#3958).
#[derive(Clone, Copy)]
struct ForkCaller {
    /// The `BornRecord` caller task word paired with `identity.serial`.
    task: u64,
    identity: ThreadIdentity,
}

/// The process's leader record while its retained incarnation is live;
/// once a ring-owned leader retired as a zombie (its index released and
/// possibly reused), the surviving caller's own record switched in on this
/// slot, which must belong to the leader's address space.
fn fork_caller_identity<C: ProcessContext>(
    source: BornInZoneSource<'_, C>,
    leader: RecordRef,
    process_task: u64,
) -> Option<ForkCaller> {
    let record = source.zone.record(leader.id);
    if record.incarnation() == leader.incarnation {
        return Some(ForkCaller {
            task: process_task,
            identity: record.identity(),
        });
    }
    // The caller runs on this slot: switched in and holding its `OnCpu`
    // claim, or, with nothing switched in, the slot's loaded home record.
    let lane = source.zone.slot(source.slot);
    let caller = match lane.current() {
        Some(current) => {
            let caller = source.zone.record(current);
            if !matches!(caller.claim(), carrick_sched_core::Claim::OnCpu { slot, .. } if slot == source.slot)
            {
                return None;
            }
            caller
        }
        None => {
            let caller = source.zone.record(lane.host_record()?);
            if caller.claim() != carrick_sched_core::Claim::Free
                || caller.home() != Some(source.slot)
            {
                return None;
            }
            caller
        }
    };
    let identity = caller.identity();
    Some(ForkCaller {
        task: identity.tid,
        identity,
    })
}

/// A service admission carries its native ordinal and refusal accounting
/// authority together, including calls rejected before publishing a ticket.
#[derive(Clone, Copy)]
pub struct NativeServiceCall<'a> {
    ordinal: carrick_guest_arch::NativeOrdinal,
    counters: &'a carrick_el1_abi::Counters,
}

impl<'a> NativeServiceCall<'a> {
    pub fn new(
        ordinal: carrick_guest_arch::NativeOrdinal,
        counters: &'a carrick_el1_abi::Counters,
    ) -> Self {
        Self { ordinal, counters }
    }
}

/// Authenticated admission snapshot; presence hints never own operations.
struct AuthenticatedProcessEntry<'a> {
    binding: ExecutionBinding,
    record: RecordRef,
    control: &'a ThreadControlSlot,
    process: TaskKey,
    calling_tid: u32,
    owner_continuation: bool,
    relative_futex_pending: bool,
    accepted_epoll_pending: bool,
    thread_stock_pending: bool,
}

pub struct NativeProcessEntry<
    'r,
    'a,
    M: Clone,
    C: ProcessContext,
    S: NativeProcessService<'a, C, Mm = M>,
> {
    runtime: &'r NativeProcessRuntime<'a, M, C>,
    source: BornInZoneSource<'a, C>,
    current: &'a CurrentTask,
    binding: ExecutionBinding,
    record: RecordRef,
    control: &'a ThreadControlSlot,
    _control_custody: Option<carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>>,
    key: TaskKey,
    caller_address: AddressContext<RootGpa>,
    words: Box<C>,
    service: &'r mut S,
    handoff: Option<EntryHandoffReceipt<C>>,
    root_exit: Option<LinuxWaitStatus>,
    run_failure: Option<carrick_core_abi::NativeRunFailureCause>,
    last_forced_fault: bool,
    #[cfg(test)]
    pub(crate) publication_wait_probe: Option<&'r (dyn Fn(u32) + Sync)>,
    #[cfg(test)]
    exit_notification_probe: Option<&'r (dyn Fn() + Sync)>,
    calling_tid: u32,
    slot: Option<&'a ThreadControlSlot>,
    // Captured by native admission under its existing graph guard. Ordinary
    // syscall dispatch does not acquire another graph lock for this checkpoint.
    owner_continuation: bool,
    // Absence is captured under admission's graph guard; custody stays in the row.
    relative_futex_pending: bool,
    // Captured the same way for a retained accepted `epoll_pwait`.
    accepted_epoll_pending: bool,
    // Captured the same way for a retained thread-stock answer (#1974).
    thread_stock_pending: bool,
    // The retained answer this entry's syscall may read, moved out of the
    // member row when the entry began; it dies with the entry.
    thread_stock_reply: Option<carrick_core_abi::service::CarrierWorkReply>,
    // A shared return checkpoint observed real work before a concurrent host
    // could drain its doorbell. Keep that refusal with this admitted owner.
    signal_work_deferred: bool,
    copyout_ready: Option<Box<service::OwnedCopyout<'a>>>,
    adapter_ready: Option<Box<service::AdapterPreparation>>,
    service_phase: NativeServicePhase,
    exit_venue: service::EntryExitVenue,
}

impl<'r, 'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    NativeProcessEntry<'r, 'a, M, C, S>
{
    fn finish_output_outcome(
        &mut self,
        result: Result<NativeResume, NativeProcessError>,
    ) -> LifecycleOutcome {
        match self.drain_copyout(result) {
            Ok(NativeResume::Returned(result)) => returned(result.raw()),
            Ok(NativeResume::Left(None)) => LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                result: SyscallResult::new(0),
            },
            Ok(NativeResume::NoPending) => {
                // A cancellation can win before park publishes. The service
                // has dropped output and returned terminal custody; it has
                // not completed this syscall with an errno.
                if let Some(outcome) = self.resume_pending_lifecycle() {
                    return outcome;
                }
                match self.cancel_owner_wait() {
                    Ok(outcome) => outcome,
                    Err(error) => self.run_failed(error.run_failure_reason()),
                }
            }
            Ok(_) => self.run_failed(NativeFailure::Quarantined.run_failure_reason()),
            Err(error) => match retention_failure(error) {
                failure @ (NativeFailure::Invalid
                | NativeFailure::Stale
                | NativeFailure::Quarantined) => self.run_failed(failure.run_failure_reason()),
                failure => self.fail(failure),
            },
        }
    }
    /// Classify the already authenticated process, without consulting a slot
    /// whose scheduler custody may have changed during dispatch completion.
    pub fn is_fork_child(&self) -> bool {
        self.key != self.runtime.graph.lock().root_key
    }

    /// Saved words owned by this admitted member, before executor handback.
    pub fn resume_context(&self) -> &C {
        &self.words
    }
    pub fn resume_context_mut(&mut self) -> &mut C {
        &mut self.words
    }
    pub fn resume_signal_control(&self) -> &'a ThreadControlSlot {
        self.control
    }

    /// Refusal provenance for the existing terminal diagnostic transport.
    pub fn native_service_phase(&self) -> NativeServicePhase {
        self.service_phase
    }

    /// Move standard signals admitted by an in-zone host completion into the
    /// shared native pending owner for this exact thread. The atomic take is
    /// the only carrier-to-native transfer; `enqueue_thread` provides Linux
    /// standard-signal coalescence and disposition selection from here on.
    pub fn import_in_zone_standard_signals(&mut self) -> Result<(), NativeProcessError> {
        if !self.control.has_in_zone_standard_signal() {
            return Ok(());
        }
        let graph = self.runtime.graph.lock();
        let row = graph
            .owner
            .task(self.key)
            .map_err(|_| NativeProcessError::Stale)?;
        let signals = row.native().resources().signals().clone();
        drop(graph);
        let mut pending = self.control.take_in_zone_standard_signals();
        while let Some(number) = pending.lowest() {
            let Some(signal) = carrick_signal_core::policy::Signal::from_number(number) else {
                break;
            };
            signals.enqueue_thread(self.record, signal, None);
            pending = pending.without(signal);
        }
        Ok(())
    }

    /// A scheduler handoff can replace the task on this slot while an older
    /// native entry is still unwinding. That entry cannot select signals or
    /// publish a frame for its successor's registers and address space.
    pub(crate) fn matches_signal_return(
        &self,
        task: &CurrentTask,
        control: &ThreadControlSlot,
    ) -> bool {
        self.binding == crate::common_entry::execution_binding(task)
            && core::ptr::eq(self.control, control)
            && !self
                .source
                .zone
                .record(self.record.id)
                .needs_native_checkpoint()
    }

    /// Record an actual refusal by this signal owner. Final return consumes
    /// the observation when its obligation transfers to the service token.
    pub(crate) fn defer_signal_return_for_work(&mut self) {
        self.signal_work_deferred = true;
    }

    /// Test pending native work before the ISA saves FP/SIMD for delivery.
    /// A suspended mask needs its restoration even if no signal is pending.
    pub fn signal_checkpoint_needed(&self) -> bool {
        if self.control.forwarded_wait_mask_armed() || self.control.host_exit_requested() {
            return true;
        }
        let graph = self.runtime.graph.lock();
        // An exiting member owes no signal checkpoint (`raw_exit`).
        if graph.exiting_raw(&self.record) {
            return false;
        }
        let Ok(row) = graph.owner.task(self.key) else {
            return true;
        };
        if graph.has_suspend_mask(&self.record)
            || row
                .native()
                .resources()
                .interrupted_child_waits
                .contains_key(&self.record)
            || row
                .native()
                .resources()
                .pending_signal_deliveries
                .contains_key(&self.record)
        {
            return true;
        }
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
        );
        row.native()
            .resources()
            .signals()
            .has_return_work(self.record, blocked)
    }
}
// Enrollment and committed settlement wait only for another party's short
// bucket section. No graph guard is retained while acquiring this lock.
struct NativeBucketWait<'a> {
    lifetime: core::marker::PhantomData<&'a ()>,
    #[cfg(test)]
    probe: Option<&'a (dyn Fn(u32) + Sync)>,
}
impl carrick_sched_core::ShortLockWait for NativeBucketWait<'_> {
    fn wait_short(&self, _attempt: u32) {
        #[cfg(test)]
        if let Some(probe) = self.probe {
            probe(_attempt);
        }
        core::hint::spin_loop();
    }
}
fn returned(value: i64) -> LifecycleOutcome {
    LifecycleOutcome::Returned {
        result: SyscallResult::new(value),
        work: false,
    }
}
/// A wait owner that refuses because a child's topology is reserved is
/// contention; any other refusal is stale custody.
fn map_wait_owner_error<E>(
    error: super::process_owner::GuestProcessError<E>,
) -> Result<NativeContention, NativeFailure> {
    match error {
        super::process_owner::GuestProcessError::Wait(
            carrick_sched_core::process::wait::WaitError::Busy(_),
        ) => Ok(NativeContention::BUSY),
        _ => Err(NativeFailure::Stale),
    }
}
/// Whether a wait owner refused only because `caller`'s own topology is
/// reserved: a sibling's in-flight birth (`reserve_birth`), whose owner
/// publishes the caller's channel after release. Contention is "not now".
fn wait_reserved_by_sibling_birth<E>(
    error: &super::process_owner::GuestProcessError<E>,
    caller: TaskKey,
) -> bool {
    matches!(
        error,
        super::process_owner::GuestProcessError::Wait(
            carrick_sched_core::process::wait::WaitError::Busy(task),
        ) if *task == caller.id
    )
}
/// Whether a birth reservation refused only because a sibling's in-flight
/// birth already holds `caller`'s own task: its owner publishes the caller's
/// channel after release (`fork_owned`).
fn birth_reserved_by_sibling<E>(
    error: &super::process_owner::GuestProcessError<E>,
    caller: TaskKey,
) -> bool {
    match error {
        super::process_owner::GuestProcessError::Reservation(
            carrick_sched_core::process::exit::TaskSetError::Busy(task),
        ) => *task == caller.id,
        _ => false,
    }
}
/// One step of a child wait refused by a sibling's birth reservation.
enum ContendedWait {
    Rescan,
    Done(LifecycleOutcome),
}
impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    NativeProcessEntry<'_, 'a, M, C, S>
{
    pub fn calling_tid(&self) -> u32 {
        self.calling_tid
    }
    fn continuation_owner(&self) -> ContinuationOwner {
        ContinuationOwner::of(self.control, self.calling_tid)
    }
    /// Whether this entering thread parked the process's retained operation.
    pub(super) fn owns_parked_operation(&self) -> bool {
        self.runtime
            .graph
            .lock()
            .pending
            .parked_by(&self.key, self.continuation_owner())
    }
    pub fn set_calling_tid(&mut self, tid: u32) {
        self.calling_tid = tid;
    }
    pub fn set_slot_for_test(&mut self, slot: &'a ThreadControlSlot) {
        self.slot = Some(slot);
    }
    pub fn take_run_failure(&mut self) -> Option<carrick_core_abi::NativeRunFailureCause> {
        self.run_failure.take()
    }
    /// Record a terminal run failure raised at the caller's site.
    #[track_caller]
    fn run_failed(&mut self, reason: carrick_core_abi::NativeRunFailureReason) -> LifecycleOutcome {
        self.discard_rerun_answers();
        self.run_failure = Some(reason.at_caller());
        if let Some(record) = self
            .source
            .zone
            .slot(self.source.slot)
            .current()
            .or_else(|| self.source.zone.slot(self.source.slot).host_record())
        {
            self.handoff = {
                let passes = carrick_sched_core::OwedPasses::new();
                let owed =
                    carrick_core::entry::retire_current(self.binding, self.source, record, &passes);
                self.service.send_owed_passes(passes);
                owed
            };
        }
        // No graph exit or MM retirement is claimed. Even if lane retirement
        // refuses, the authenticated carrier report stops this incomplete run.
        LifecycleOutcome::Transferred {
            progress: carrick_core::Served::Idle,
            result: SyscallResult::new(0),
        }
    }
    fn send_thread_signal(
        &mut self,
        group: Option<NonZeroU32>,
        selector: carrick_personality_linux::signal::SignalThreadSelector,
        request: carrick_personality_linux::signal::SignalRequest,
        info: carrick_personality_linux::signal::SignalInfo,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        use carrick_personality_linux::abi::signal::LINUX_ESRCH;
        let sig = request.number();
        let visible = selector
            .positive()
            .ok_or(carrick_syscall_abi::LINUX_EINVAL)?;
        let graph = self.runtime.graph.lock();
        let mut selected = None;
        for row in graph.owner.tasks().values() {
            if group.is_some_and(|group| group.get() != row.metadata().namespace_pid) {
                continue;
            }
            let resources = row.native().resources();
            if let Some((signal_record, zone_record, control)) = resources.live_signal_member(
                row.key(),
                row.metadata().namespace_pid,
                self.source.zone,
                visible.get(),
            ) {
                selected = Some((
                    row.key(),
                    signal_record,
                    zone_record,
                    control,
                    resources.signals().clone(),
                    resources.channel.clone(),
                ));
                break;
            }
        }
        let (target_key, signal_record, zone_record, control, signals, channel) =
            selected.ok_or(LINUX_ESRCH)?;
        use carrick_personality_linux::signal::SignalTargetScope;
        info.check_target(if target_key == self.key {
            SignalTargetScope::CallingProcess
        } else {
            SignalTargetScope::OtherProcess
        })?;
        if sig == 0 {
            return Ok(());
        }
        let Some(signal) = request.signal() else {
            return Ok(());
        };
        let sender = graph
            .owner
            .task(self.key)
            .map_err(|_| LINUX_ESRCH)?
            .metadata()
            .namespace_pid;
        let info = info.payload(signal).unwrap_or_else(|| {
            carrick_personality_linux::abi::signal::LinuxSiginfo::kill(
                sig,
                carrick_personality_linux::abi::signal::LINUX_SI_TKILL,
                sender as i32,
                0,
            )
        });
        signals.enqueue_thread(signal_record, signal, Some(info));
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(control.blocked().0),
        );
        let target_is_init = graph
            .owner
            .task(target_key)
            .is_ok_and(|row| row.metadata().namespace_pid == 1);
        if signal == carrick_signal_core::policy::Signal::KILL
            || signals.has_default_terminating_deliverable_with_init(
                signal_record,
                blocked,
                target_is_init,
            )
        {
            self.current.linux.mark_native_signal_work();
        }
        let interrupt = signals.has_deliverable_with_init(signal_record, blocked, target_is_init);
        let ipc_channels = if interrupt {
            graph.pending.ipc_channels(&target_key)
        } else {
            Vec::new()
        };
        drop(graph);
        for channel in ipc_channels {
            self.publish_channel(&channel)
                .map_err(|e| carrick_syscall_abi::LinuxErrno::new(-e.errno() as i32))?;
        }
        if interrupt && let Some(zone_record) = zone_record {
            self.interrupt_signal_record(zone_record);
        }
        if let Some(channel) = channel {
            self.publish_channel(&channel)
                .map_err(|e| carrick_syscall_abi::LinuxErrno::new(-e.errno() as i32))?;
        }
        Ok(())
    }

    fn publish_signal_wakes(&mut self, wakes: PendingSignalWakes) -> Result<(), NativeFailure> {
        if wakes.fatal_signal_work {
            self.current.linux.mark_native_signal_work();
        }
        for record in wakes.interrupts {
            self.interrupt_signal_record(record);
        }
        let mut first_error = None;
        for channel in wakes.wake_channels {
            if let Err(error) = self.publish_channel(&channel)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    // Dependency: owned interrupt cancellation. Parked object operations retain
    // their pending signals until their owner resumes; a single-entry futex
    // wait (`UserReturn`) wakes with `-EINTR` on deliverable signal arrival.
    fn interrupt_signal_record(&mut self, record: RecordRef) {
        if let Err(error) = self.interrupt_member_record(record) {
            self.run_failure = Some(error.run_failure_reason().at_caller());
        }
    }

    fn interrupt_member_record(&mut self, record: RecordRef) -> Result<(), NativeFailure> {
        interrupt_member_wait(
            self.runtime,
            self.source.zone,
            self.source.slot,
            self.service,
            record,
            #[cfg(test)]
            self.publication_wait_probe,
        )
    }

    /// See [`NativeProcessRuntime::give_fixture_root_a_cwd`].
    #[cfg(test)]
    pub(crate) fn give_fixture_root_a_cwd(&self) {
        self.runtime.give_fixture_root_a_cwd();
    }
    pub fn take_root_exit(&mut self) -> Option<LinuxWaitStatus> {
        self.root_exit.take()
    }
    pub fn task_id(&self) -> u32 {
        self.key.id.raw() as u32
    }
    /// The admitted owner kind of this entry's thread group: the run's root,
    /// or a fork child (including its exec successor), which has no host task.
    pub fn thread_group_owner(&self) -> NativeThreadGroupOwner {
        if self.is_root_process() {
            NativeThreadGroupOwner::Root
        } else {
            NativeThreadGroupOwner::ForkChild
        }
    }
    pub fn is_root_process(&self) -> bool {
        let graph = self.runtime.graph.lock();
        self.key == graph.root_key
            && graph
                .owner
                .task(self.key)
                .is_ok_and(|row| row.parent().is_none())
    }
    /// [`ProcessNative::fork`]'s body: every errno it answers leaves as an
    /// `Err`, so the caller counts it once.
    fn fork_answer(
        &mut self,
        mut child_tid: ProcessForkChildTid,
    ) -> Result<LifecycleOutcome, super::native_fork_refusal::ForkAnswer> {
        use super::native_fork_refusal::ForkAnswer;
        // A suspended parent is woken by the child's in-ring release, which
        // an EL1 waker can place only for a native-owned record. A
        // host-loaded caller (the root's host thread) is not placeable from
        // the child's slot, and the carrier admits such wakes only from a
        // terminal child, so its suspension could outlive the child's exec.
        // The child is a copy-on-write fork, so suspension only orders
        // execution: such a caller returns the pid at once instead.
        if child_tid.parent == ProcessForkParent::SuspendedUntilExecOrExit
            && !self.source.zone.record(self.record.id).is_native_owned()
        {
            child_tid.parent = ProcessForkParent::Runs;
        }
        let mut fork_intent = carrick_sched_core::ForkIntentSlot::from_zone(
            self.source.zone,
            self.record,
            self.runtime.graph.lock().take_fork_intent(&self.record),
        );
        let pid = loop {
            let forked = self.fork_owned(child_tid, &mut fork_intent);
            // A sibling's birth holds the reservation and this fork enrolled
            // on its release: park on that release, not on carrier work.
            // SiblingBirth is not one of the three kept waits, so give up any
            // fork intent before parking (#3633).
            if let Some(observed) = super::native_fork_refusal::sibling_birth(&forked) {
                let gave_up = if let Some(claim) = fork_intent.take_claim() {
                    self.give_up_fork_intent(claim);
                    true
                } else {
                    false
                };
                super::native_fork_refusal::record_fork_rerun_cause_direct(if gave_up {
                    carrick_el1_abi::ForkRerunCause::IntentGiveUp
                } else {
                    carrick_el1_abi::ForkRerunCause::Other
                });
                match self.park_contended_fork(observed) {
                    // The release already published: rerun at once.
                    Ok(None) => {
                        fork_intent = carrick_sched_core::ForkIntentSlot::from_zone(
                            self.source.zone,
                            self.record,
                            None,
                        );
                        continue;
                    }
                    Ok(Some(outcome)) => return Ok(outcome),
                    Err(failure) => return Err(ForkAnswer::bare(failure)),
                }
            }
            let error = match forked {
                Ok(pid) => {
                    // Published forks normally clear their intent under the
                    // publish editor hold; abandon any leftover claim from a
                    // non-portal test service so the word is always zero.
                    if let Some(claim) = fork_intent.take_claim() {
                        self.abandon_fork_intent(claim);
                    }
                    super::native_fork_refusal::record_fork_completed();
                    break pid;
                }
                Err(error) => super::native_fork_refusal::observe_process_error(error),
            };
            match error.failure() {
                Ok(failure) => {
                    if let Some(claim) = fork_intent.take_claim() {
                        self.abandon_fork_intent(claim);
                    }
                    return Err(ForkAnswer::of(error, failure));
                }
                // A refused fork has published no child: contention reruns it.
                Err(contention) => {
                    let policy = super::native_fork_refusal::fork_intent_policy(&error);
                    let keep = policy == super::native_fork_refusal::ForkIntentPolicy::Keep;
                    let gave_up = if !keep && let Some(claim) = fork_intent.take_claim() {
                        self.give_up_fork_intent(claim);
                        true
                    } else {
                        false
                    };
                    super::native_fork_refusal::record_fork_rerun_cause(&error, gave_up);
                    if keep && let Some(claim) = fork_intent.take_claim() {
                        // Store before parking so any concurrent cancel or
                        // group exit sees and abandons the claim.
                        self.runtime
                            .graph
                            .lock()
                            .store_fork_intent(self.record, claim);
                    }
                    match self.retain_syscall(contention) {
                        Ok(None) => {
                            let retained = if keep {
                                self.runtime.graph.lock().take_fork_intent(&self.record)
                            } else {
                                None
                            };
                            fork_intent = carrick_sched_core::ForkIntentSlot::from_zone(
                                self.source.zone,
                                self.record,
                                retained,
                            );
                            continue;
                        }
                        Ok(Some(outcome)) => return Ok(outcome),
                        Err(failure) => {
                            if keep {
                                self.abandon_own_fork_intent();
                            }
                            return Err(ForkAnswer::bare(failure));
                        }
                    }
                }
            }
        };
        if child_tid.parent == ProcessForkParent::SuspendedUntilExecOrExit {
            return self.vfork_suspend(pid).map_err(ForkAnswer::bare);
        }
        Ok(returned(i64::from(pid)))
    }
    fn fail(&self, failure: NativeFailure) -> LifecycleOutcome {
        returned(failure.errno())
    }
    /// Contention is "not now" (#2306). Retain this exact syscall in the
    /// existing owner-service continuation: an owner wait enrols on that
    /// owner's release, and Busy publishes carrier work and parks until it
    /// settles. The syscall then reruns from its saved registers, so only a
    /// call that has committed nothing may use this. `None` means the owner
    /// released before enrolment: the caller reruns its operation in place.
    fn retain_syscall(
        &mut self,
        contention: NativeContention,
    ) -> Result<Option<LifecycleOutcome>, NativeFailure> {
        let outcome = self
            .retry_guest_input(
                carrick_core_abi::service::ServiceOperation::CarrierWork {
                    entry: OwnerEntry::Syscall,
                    demand: carrick_core_abi::service::CarrierDemand::Work,
                },
                None,
                contention.owner_wait(),
            )
            .map_err(retention_failure)?;
        Ok(match outcome {
            LifecycleOutcome::Redispatch => None,
            outcome => Some(outcome),
        })
    }
    /// A wait's status or siginfo copy met an output page that needs
    /// supply, such as one shared copy-on-write with a live child (#3326).
    /// Linux copies the page as the kernel writes it, so this is not EFAULT:
    /// prepare the output for writing and retain the exact syscall while the
    /// native fault service supplies it, as a refused clear-child-tid word is
    /// (#2359). No child has been consumed, so the rerun selects again. A
    /// range the owner refuses is EFAULT from the preparation.
    ///
    /// The wait's own answer, out of line and cold: the wait copy's stack
    /// chain gains no frame or result slot (`frame_budget.rs`, "native wait
    /// copy").
    #[cold]
    #[inline(never)]
    fn supply_wait_output(
        &mut self,
        status: UserVa,
        output: PendingWaitOutput,
    ) -> Result<LifecycleOutcome, NativeFailure> {
        let len = match output {
            PendingWaitOutput::WaitId { .. } => carrick_syscall_abi::LINUX_SIGINFO_SIZE as u64,
            PendingWaitOutput::Wait4 { .. } => core::mem::size_of::<i32>() as u64,
        };
        self.prepare_guest_input(
            carrick_core::user_copy::GuestCopyRequest {
                address: status,
                len: carrick_guest_arch::GuestLen::new(len),
                access: carrick_guest_arch::Access::Write,
            },
            &mut |_| {},
        )
        .map_err(retention_failure)
    }
    fn wait4_query(
        &self,
        pid: ProcessWaitPid,
        options: LinuxWaitOptions,
    ) -> Result<WaitQuery, NativeFailure> {
        if options.bits() & !LinuxWaitOptions::WAIT4_SUPPORTED.bits() != 0 {
            return Err(NativeFailure::Invalid);
        }
        let graph = self.runtime.graph.lock();
        let row = graph
            .owner
            .task(self.key)
            .map_err(|_| NativeFailure::Stale)?;
        let target = match pid.raw() {
            -1 => WaitTarget::Any,
            0 => WaitTarget::ProcessGroup(row.identity().process_group),
            p if p > 0 => WaitTarget::Exact(
                graph
                    .owner
                    .namespace_child_key(self.key, p as u32)
                    .map_err(|_| NativeFailure::Stale)?
                    .ok_or(NativeFailure::NoChild)?,
            ),
            p => WaitTarget::ProcessGroup(
                graph
                    .owner
                    .namespace_child_group(self.key, p.unsigned_abs())
                    .map_err(|_| NativeFailure::Stale)?
                    .ok_or(NativeFailure::NoChild)?,
            ),
        };
        Ok(WaitQuery {
            target,
            class: carrick_personality_linux::lifecycle::wait_child_class(options),
            job_control: WaitJobControl {
                stopped: options.contains(LinuxWaitOptions::WUNTRACED),
                continued: options.contains(LinuxWaitOptions::WCONTINUED),
            },
        })
    }
    fn waitid_query(
        &self,
        id: ProcessWaitId,
        options: LinuxWaitOptions,
    ) -> Result<WaitQuery, NativeFailure> {
        if !LinuxWaitOptions::WAITID_SUPPORTED.contains(options)
            || !options.intersects(LinuxWaitOptions::WAITID_STATE_MASK)
        {
            return Err(NativeFailure::Invalid);
        }
        // Native process stop/continue custody is a separate owner seam. Do
        // not answer it from the carrier or silently consume an exit receipt.
        if !options.contains(LinuxWaitOptions::WEXITED) {
            return Err(NativeFailure::Unsupported);
        }
        let graph = self.runtime.graph.lock();
        let row = graph
            .owner
            .task(self.key)
            .map_err(|_| NativeFailure::Stale)?;
        let target = match id {
            ProcessWaitId::All => WaitTarget::Any,
            ProcessWaitId::Pid(pid) if pid != 0 => WaitTarget::Exact(
                graph
                    .owner
                    .namespace_child_key(self.key, pid)
                    .map_err(|_| NativeFailure::Stale)?
                    .ok_or(NativeFailure::NoChild)?,
            ),
            ProcessWaitId::ProcessGroup(0) => {
                WaitTarget::ProcessGroup(row.identity().process_group)
            }
            ProcessWaitId::ProcessGroup(group) => WaitTarget::ProcessGroup(
                graph
                    .owner
                    .namespace_child_group(self.key, group)
                    .map_err(|_| NativeFailure::Stale)?
                    .ok_or(NativeFailure::NoChild)?,
            ),
            ProcessWaitId::Pid(_) => return Err(NativeFailure::NoChild),
            ProcessWaitId::PidFd(_) => return Err(NativeFailure::Unsupported),
            ProcessWaitId::Invalid => return Err(NativeFailure::Invalid),
        };
        Ok(WaitQuery {
            target,
            class: carrick_personality_linux::lifecycle::wait_child_class(options),
            job_control: WaitJobControl {
                stopped: options.contains(LinuxWaitOptions::WSTOPPED),
                continued: options.contains(LinuxWaitOptions::WCONTINUED),
            },
        })
    }
    fn wait_query(
        &mut self,
        query: WaitQuery,
        status: UserVa,
        nohang: bool,
        output: PendingWaitOutput,
    ) -> Result<LifecycleOutcome, NativeFailure> {
        let mut rescan = None;
        loop {
            let (selection, mm, channel) = {
                let mut graph = self.runtime.graph.lock();
                let row = graph
                    .owner
                    .task(self.key)
                    .map_err(|_| NativeFailure::Stale)?;
                let mm = row.native().resources().mm.clone();
                let channel = row
                    .native()
                    .resources()
                    .channel
                    .as_ref()
                    .ok_or(NativeFailure::Stale)?
                    .clone();
                // Sampled under the guard that observes any reservation: its
                // release and publication both follow this section.
                let observed = channel.generation.generation();
                let selected = match rescan.take() {
                    Some(selected) => Ok(selected),
                    None => native_process_entry::scan_wait(&graph.owner, self.key, query),
                };
                match selected {
                    Ok(selected) => (selected, mm, channel),
                    Err(error) if wait_reserved_by_sibling_birth(&error, self.key) => {
                        graph.birth_waiters.insert(self.key);
                        drop(graph);
                        match self
                            .park_contended_wait(query, status, nohang, output, channel, observed)?
                        {
                            ContendedWait::Rescan => continue,
                            ContendedWait::Done(outcome) => return Ok(outcome),
                        }
                    }
                    Err(error) => {
                        let contention = map_wait_owner_error(error)?;
                        drop(graph);
                        // A child's own birth or close holds it: nothing
                        // has been selected or consumed yet.
                        match self.retain_syscall(contention)? {
                            Some(outcome) => return Ok(outcome),
                            None => continue,
                        }
                    }
                }
            };
            match selection {
                WaitWork::Status(copy) => {
                    let copied = copy.copy_with(|zombie| {
                        if status.raw() == 0 {
                            Ok(())
                        } else {
                            match output {
                                PendingWaitOutput::Wait4 { .. } => {
                                    self.service.copy_status(&mm, status, zombie.status)
                                }
                                PendingWaitOutput::WaitId { .. } => {
                                    let wait = zombie.status.raw();
                                    let (code, child_status) = if zombie.status.is_signaled() {
                                        let code = if wait & 0x80 != 0 {
                                            carrick_syscall_abi::LINUX_CLD_DUMPED
                                        } else {
                                            carrick_syscall_abi::LINUX_CLD_KILLED
                                        };
                                        (code, wait & 0x7f)
                                    } else {
                                        (carrick_syscall_abi::LINUX_CLD_EXITED, (wait >> 8) & 0xff)
                                    };
                                    let info = carrick_syscall_abi::LinuxSiginfo::child_exit(
                                        carrick_signal_core::policy::Signal::CHLD.number(),
                                        zombie.namespace_pid as i32,
                                        zombie.ruid.raw(),
                                        code,
                                        child_status,
                                    );
                                    self.service.copy_siginfo(&mm, status, &info)
                                }
                            }
                        }
                    });
                    let copied = match copied.map_err(wait_copy_failure) {
                        Ok(copied) => copied,
                        Err(Err(WaitCopyRetention::Supply)) => {
                            return self.supply_wait_output(status, output);
                        }
                        Err(Err(WaitCopyRetention::Contention(contention))) => {
                            // No zombie has been consumed. Retain the exact
                            // member's syscall in the existing owner-service
                            // continuation, then rescan after its MM releases
                            // (OwnerWait) or the carrier settles (Busy).
                            match self.retain_syscall(contention)? {
                                Some(outcome) => return Ok(outcome),
                                None => continue,
                            }
                        }
                        Err(Ok(failure)) => return Err(failure),
                    };
                    if matches!(output, PendingWaitOutput::WaitId { nowait: true }) {
                        return Ok(returned(0));
                    }
                    let consumed = {
                        let mut graph = self.runtime.graph.lock();
                        let observed = channel.generation.generation();
                        match copied.consume(&mut graph.owner) {
                            Ok(consumed) => consumed,
                            Err(error) if wait_reserved_by_sibling_birth(&error, self.key) => {
                                graph.birth_waiters.insert(self.key);
                                drop(graph);
                                // The rerun copies the selected status again.
                                match self.park_contended_wait(
                                    query, status, nohang, output, channel, observed,
                                )? {
                                    ContendedWait::Rescan => continue,
                                    ContendedWait::Done(outcome) => return Ok(outcome),
                                }
                            }
                            Err(error) => {
                                let contention = map_wait_owner_error(error)?;
                                drop(graph);
                                // The child is not consumed; the rerun copies
                                // the selected status again.
                                match self.retain_syscall(contention)? {
                                    Some(outcome) => return Ok(outcome),
                                    None => continue,
                                }
                            }
                        }
                    };
                    let consumed = match consumed {
                        CopiedWaitOutcome::Consumed(consumed) => consumed,
                        CopiedWaitOutcome::Rescan(selection) => {
                            rescan = Some(selection);
                            continue;
                        }
                    };
                    let result = match (&consumed.selection, output) {
                        (WaitSelection::Exited(_), PendingWaitOutput::WaitId { .. }) => 0,
                        (WaitSelection::Exited(zombie), PendingWaitOutput::Wait4 { rusage }) => {
                            if rusage.raw() != 0 {
                                use carrick_abi::KernelAbi;
                                let usage = carrick_abi::LinuxRusage::from_accounting(
                                    u64::try_from(zombie.rusage.user_time.as_micros())
                                        .unwrap_or(u64::MAX),
                                    u64::try_from(zombie.rusage.system_time.as_micros())
                                        .unwrap_or(u64::MAX),
                                    0,
                                    0,
                                );
                                // Linux consumes the child before copying rusage.
                                // A bad rusage address reports EFAULT after reap,
                                // while a status-copy refusal above retains it.
                                // The child is already consumed. Retain its
                                // answer and output cursor in the existing
                                // copyout owner; a syscall retry would reap twice.
                                let result = self.finish_copyout(service::OwnedCopyout {
                                    data: service::CopyoutData::Bytes {
                                        address: rusage,
                                        bytes: usage.abi_bytes().to_vec(),
                                    },
                                    offset: 0,
                                    result: SyscallResult::new(i64::from(zombie.namespace_pid)),
                                    prefix_on_fault: false,
                                    effect: None,
                                });
                                drop(consumed);
                                return Ok(self.finish_output_outcome(result));
                            }
                            i64::from(zombie.namespace_pid)
                        }
                        _ => return Err(NativeFailure::NoChild),
                    };
                    drop(consumed);
                    return Ok(returned(result));
                }
                WaitWork::Other(other) => {
                    let precheck = match *other {
                        WaitSelection::NoChild => return Err(NativeFailure::NoChild),
                        WaitSelection::Event(_) | WaitSelection::Exited(_) => {
                            return Err(NativeFailure::Unsupported);
                        }
                        WaitSelection::StillRunning(precheck) => precheck,
                    };
                    if nohang {
                        if matches!(output, PendingWaitOutput::WaitId { .. }) && status.raw() != 0 {
                            let copied = self.service.copy_siginfo(
                                &mm,
                                status,
                                &carrick_syscall_abi::LinuxSiginfo::empty(),
                            );
                            match copied.map_err(wait_copy_failure) {
                                Ok(()) => {}
                                // WNOHANG consumed nothing: rerun the call.
                                Err(Err(WaitCopyRetention::Supply)) => {
                                    return self.supply_wait_output(status, output);
                                }
                                Err(Err(WaitCopyRetention::Contention(contention))) => {
                                    match self.retain_syscall(contention)? {
                                        Some(outcome) => return Ok(outcome),
                                        None => continue,
                                    }
                                }
                                Err(Ok(failure)) => return Err(failure),
                            }
                        }
                        return Ok(returned(0));
                    }
                    let ch = channel.clone();
                    match self.park_continuation(
                        &ch,
                        precheck.wake_generation(),
                        PendingChildContinuation::Wait(PendingWait {
                            caller: self.key,
                            owner: self.continuation_owner(),
                            query,
                            status,
                            output,
                            observed: Some(precheck.wake_generation()),
                            nohang: false,
                            channel,
                        }),
                    )? {
                        ContinuationPark::Rescan => continue,
                        ContinuationPark::Interrupted => {
                            return Ok(returned(carrick_syscall_abi::LINUX_EINTR.guest_retval()));
                        }
                        ContinuationPark::Parked => {}
                    }
                    return Ok(LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        result: SyscallResult::new(0),
                    });
                }
            }
        }
    }
    /// A sibling's in-flight birth holds this process's topology reservation
    /// (#2095). Keep the owned wait parked on the process channel that the
    /// birth owner publishes after its release, then rerun the scan. Linux
    /// would reap or sleep here, never fail: this is "not now".
    #[inline(never)]
    fn park_contended_wait(
        &mut self,
        query: WaitQuery,
        status: UserVa,
        nohang: bool,
        output: PendingWaitOutput,
        channel: Arc<WaitChannel>,
        observed: TaskWakeGeneration,
    ) -> Result<ContendedWait, NativeFailure> {
        let ch = channel.clone();
        let parked = self.park_continuation(
            &ch,
            observed,
            PendingChildContinuation::Wait(PendingWait {
                caller: self.key,
                owner: self.continuation_owner(),
                query,
                status,
                output,
                observed: Some(observed),
                nohang,
                channel,
            }),
        )?;
        Ok(match parked {
            ContinuationPark::Rescan => ContendedWait::Rescan,
            ContinuationPark::Interrupted => {
                ContendedWait::Done(returned(carrick_syscall_abi::LINUX_EINTR.guest_retval()))
            }
            ContinuationPark::Parked => ContendedWait::Done(LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                result: SyscallResult::new(0),
            }),
        })
    }
    /// A sibling's in-flight birth holds this process's topology reservation.
    /// Keep the clone owned: park on the process channel that the birth
    /// owner publishes after its release (`fork_owned`), then rerun the
    /// exact SVC. `None` means the release already published: rerun now.
    /// Linux serializes forks on its own locks and never fails one for
    /// this, so a signal does not interrupt the short park either.
    #[inline(never)]
    fn park_contended_fork(
        &mut self,
        observed: TaskWakeGeneration,
    ) -> Result<Option<LifecycleOutcome>, NativeFailure> {
        let channel = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .map_err(|_| NativeFailure::Stale)?
            .native()
            .resources()
            .channel
            .clone()
            .ok_or(NativeFailure::Stale)?;
        match self.park_continuation(&channel, observed, PendingChildContinuation::Fork)? {
            ContinuationPark::Rescan => Ok(None),
            ContinuationPark::Parked => Ok(Some(LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                result: SyscallResult::new(0),
            })),
            ContinuationPark::Interrupted => Err(NativeFailure::Stale),
        }
    }
    /// Suspend a vfork(2) parent after its child is published (clone(2):
    /// "the calling process is suspended until the child releases its
    /// virtual memory resources, i.e., until the child calls execve or
    /// _exit").
    fn vfork_suspend(&mut self, pid: u32) -> Result<LifecycleOutcome, NativeFailure> {
        let child = self.runtime.namespace_child_key(self.key, pid);
        let Some(child) = child else {
            // Only the child's own exit can unpublish it before this parent
            // runs again, and that exit removed its release row.
            return Ok(returned(i64::from(pid)));
        };
        self.vfork_wait_for(child, pid)
    }
    fn vfork_wait_for(
        &mut self,
        child: TaskKey,
        pid: u32,
    ) -> Result<LifecycleOutcome, NativeFailure> {
        loop {
            // Sample the channel generation before the release row: a child
            // release after this sample invalidates the park below.
            let (channel, observed) = {
                let graph = self.runtime.graph.lock();
                let channel = graph
                    .owner
                    .task(self.key)
                    .map_err(|_| NativeFailure::Stale)?
                    .native()
                    .resources()
                    .channel
                    .clone()
                    .ok_or(NativeFailure::Stale)?;
                let observed = channel.generation.generation();
                if !graph.vfork_loans.lent_by(child, self.key) {
                    return Ok(returned(i64::from(pid)));
                }
                (channel, observed)
            };
            // A host request refusing this park is contention: the parent
            // yields with its suspension retained (`park_continuation`).
            let parked = self.park_continuation(
                &channel,
                observed,
                PendingChildContinuation::Vfork(PendingVfork { child, pid }),
            )?;
            match parked {
                ContinuationPark::Rescan => continue,
                // Only a fatal signal ends the suspension early: the parent
                // takes it at its signal checkpoint before any user code
                // runs. A non-fatal one stays pending and the parent parks
                // (`park_continuation`).
                ContinuationPark::Interrupted => return Ok(returned(i64::from(pid))),
                ContinuationPark::Parked => {
                    return Ok(LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        result: SyscallResult::new(0),
                    });
                }
            }
        }
    }
    /// Release a suspended vfork parent when this child's execve commits
    /// (past its point of no return, the child no longer runs the parent's
    /// image; a staged exec can still fail and return to it). Exit releases
    /// it inside the exit notification.
    ///
    /// Only native-owned parents suspend (see `fork`), so this EL1 slot can
    /// place the parked parent like every other process-channel wake.
    pub(super) fn release_vfork_parent(&mut self) -> Result<(), NativeFailure> {
        let (verdict, channel) = {
            let mut graph = self.runtime.graph.lock();
            let Some(verdict) = graph
                .vfork_loans
                .end(self.key, vfork_loans::LoanEnd::ExecCommit)
            else {
                return Ok(());
            };
            let channel = graph
                .owner
                .task(verdict.loan().lender())
                .ok()
                .and_then(|row| row.native().resources().channel.clone());
            (verdict, channel)
        };
        let result = match channel {
            Some(channel) => publish_signal_channel(
                self.source.zone,
                self.source.slot,
                self.service,
                &channel,
                #[cfg(test)]
                self.publication_wait_probe,
            ),
            None => Ok(()),
        };
        if result.is_err() {
            // A refused publication leaves the lender parked: reopen its
            // loan so the child's exit still releases it. The child's slot
            // is single-entry, so it cannot have opened another loan since:
            // a refusal is a broken invariant, fatal.
            let restored = self.runtime.graph.lock().vfork_loans.restore(verdict);
            if restored.is_err() {
                super::dispatch::invalid_completion(
                    super::dispatch::NativeInvariant::PhysicalCustody(
                        super::dispatch::PhysicalCustodyInvariant::NativeRunFailure(
                            carrick_core_abi::NativeRunFailureReason::NativeInvalid,
                        ),
                    ),
                );
            }
        }
        result
    }
    /// Publish a synchronous fault payload through this exact process owner.
    #[inline(never)]
    pub fn force_sigsegv_info(
        &mut self,
        blocked: carrick_signal_core::policy::SigBlockMask,
        info: carrick_syscall_abi::LinuxSiginfo,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        self.force_fault_info(carrick_signal_core::policy::Signal::SEGV, blocked, info)
    }
    pub fn force_fault_info(
        &mut self,
        signal: carrick_signal_core::policy::Signal,
        blocked: carrick_signal_core::policy::SigBlockMask,
        mut info: carrick_syscall_abi::LinuxSiginfo,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        info.si_signo = signal.number();
        let graph = self.runtime.graph.lock();
        let row = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_syscall_abi::LINUX_ESRCH)?;
        let resources = row.native().resources();
        resources
            .signals()
            .force_fault(self.record, signal, blocked, Some(info));
        resources.sync_non_interrupting_signals();
        Ok(())
    }

    /// Copy a signal frame through the same exact-MM COW authority as wait status.
    pub(super) fn copy_syscall_output(
        &mut self,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        let mm = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .map_err(|_| NativeProcessError::Stale)?
            .native()
            .resources()
            .mm
            .clone();
        self.service.copy_syscall_output(&mm, address, bytes)
    }
    /// Copy a syscall's input from the caller's own MM: a continued socket
    /// send's next record (#2414).
    pub(super) fn copy_syscall_input(
        &mut self,
        address: UserVa,
        bytes: &mut [u8],
    ) -> Result<(), NativeProcessError> {
        let mm = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .map_err(|_| NativeProcessError::Stale)?
            .native()
            .resources()
            .mm
            .clone();
        self.service.copy_syscall_input(&mm, address, bytes)
    }
    fn give_up_fork_intent(&mut self, claim: carrick_sched_core::ForkIntentClaim) {
        crate::sched::object_wait::space_access(self.source.zone, self.source.slot)
            .give_up_fork_intent(claim);
        super::native_fork_refusal::record_fork_intent_give_up();
    }

    fn abandon_fork_intent(&mut self, claim: carrick_sched_core::ForkIntentClaim) {
        crate::sched::object_wait::space_access(self.source.zone, self.source.slot)
            .abandon_fork_intent(claim);
    }

    fn abandon_own_fork_intent(&mut self) {
        if let Some(claim) = self.runtime.graph.lock().take_fork_intent(&self.record) {
            self.abandon_fork_intent(claim);
        }
    }

    /// Everything this member retained for the rerun of its last call (a
    /// relative futex wait, a thread-stock answer, a fork intent claim) is
    /// void once anything other than that rerun runs: a signal frame, an exit,
    /// a run failure.
    pub(super) fn discard_rerun_answers(&mut self) {
        let _ = ProcessNative::take_relative_futex_wait(self);
        let _ = ProcessNative::take_accepted_epoll_wait(self);
        let _ = self.take_retained_thread_stock_reply();
        self.thread_stock_reply = None;
        self.abandon_own_fork_intent();
    }
    /// The calling process's MM, as its owner graph retains it.
    fn process_mm(&self) -> Result<M, NativeProcessError> {
        Ok(self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .map_err(|_| NativeProcessError::Stale)?
            .native()
            .resources()
            .mm
            .clone())
    }

    pub fn copy_signal_frame(
        &mut self,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        self.discard_rerun_answers();
        let mm = self.process_mm()?;
        // #2080: an owner wait is contention, so it parks the signal-frame
        // setup and retries instead of becoming a fault. #1883's diagnostic
        // records only the refusals that remain refusals.
        self.service
            .copy_signal_frame_bytes(&mm, address, bytes)
            .inspect_err(|error| {
                if !matches!(
                    error,
                    NativeProcessError::OwnerWait(_) | NativeProcessError::NeedsSupply
                ) {
                    super::native_diagnostic::emit(format_args!(
                        "signal-copy-refused record={:?} address={:#x}+{:#x} error={error:?}",
                        self.record,
                        address.raw(),
                        bytes.len(),
                    ));
                }
            })
    }

    /// Prepare a signal frame range a copy found unbacked, as Linux makes a
    /// valid (alternate) stack page resident when it writes the frame. The
    /// answer says how the retained delivery waits before its rerun: the
    /// fault service for the selected page, the owner's release, or carrier
    /// work. A range the owner refuses is the delivery's own fault.
    pub(crate) fn prepare_signal_frame(
        &mut self,
        request: carrick_core::user_copy::GuestCopyRequest,
    ) -> Result<SignalCopyDeferral, NativeProcessError> {
        // Clear any retained fork intent before preparing user stack memory
        // (Ordinary editor probe, #3633 own-record rule).
        self.discard_rerun_answers();
        // A selection names one page, so prepare a page at a time: the
        // frame may start on a resident page and end on an untouched one.
        let end = request
            .address
            .raw()
            .checked_add(request.len.raw())
            .ok_or(NativeProcessError::Fault)?;
        let mut next = request.address.raw();
        while next < end {
            let page_end = (next | 4095).saturating_add(1).min(end);
            let address = UserVa::new(next);
            match self.prepare_owner_output(carrick_core::mm::transaction::CopyoutRequest {
                address,
                len: carrick_guest_arch::GuestLen::new(page_end - next),
            }) {
                Ok(()) => next = page_end,
                Err(NativeProcessError::Busy) => return Ok(SignalCopyDeferral::Service),
                Err(NativeProcessError::OwnerWait(wait)) => {
                    return Ok(SignalCopyDeferral::Portal(wait));
                }
                Err(NativeProcessError::SupplySelected) => {
                    let (fault, sequence) = self
                        .service
                        .copyout_fault(address)
                        .ok_or(NativeProcessError::Stale)?;
                    return Ok(SignalCopyDeferral::Supply { fault, sequence });
                }
                Err(error) => return Err(error),
            }
        }
        // A sibling supplied the range since the copy: rerun at once.
        Ok(SignalCopyDeferral::Service)
    }
    #[inline(never)]
    fn suspend_adapter_operation(
        &mut self,
        operation: carrick_sched_core::object_wait::OperationToken,
        service: carrick_core_abi::service::ServiceOperation,
        sequence: Option<NonZeroU64>,
        reply: Option<Box<carrick_el1_abi::PortalGrantSlot>>,
    ) {
        let identity = operation.identity();
        carrick_core::wait::restore_object_operation(
            self.source.zone,
            self.source.slot,
            self.source.zone.record(self.record.id).identity(),
            operation,
        )
        .unwrap_or_else(|_| {
            crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
        });
        if self.adapter_ready.is_some() {
            crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
        }
        self.adapter_ready = Some(Box::new(service::AdapterPreparation {
            service,
            sequence,
            identity,
            reply,
        }));
    }
    fn prepare_owner_output(
        &mut self,
        request: carrick_core::mm::transaction::CopyoutRequest,
    ) -> Result<(), NativeProcessError> {
        if !carrick_guest_arch::lower_half_range(request.address.raw(), request.len.raw()) {
            return Err(NativeProcessError::Fault);
        }
        let mm = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .map_err(|_| NativeProcessError::Stale)?
            .native()
            .resources()
            .mm
            .clone();
        self.service.prepare_owned_write(&mm, request)
    }
    fn copy_owner_frame(
        &mut self,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        if !carrick_guest_arch::lower_half_range(address.raw(), bytes.len() as u64) {
            return Err(NativeProcessError::Fault);
        }
        let mm = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .map_err(|_| NativeProcessError::Stale)?
            .native()
            .resources()
            .mm
            .clone();
        self.service.copy_owned_bytes(&mm, address, bytes)
    }
    fn park_signal_wait(
        &mut self,
        kind: PendingSignalKind,
        channel: Arc<WaitChannel>,
        observed: carrick_sched_core::process::wait::TaskWakeGeneration,
        deadline: Option<carrick_guest_arch::Deadline>,
    ) -> Result<SignalPark, NativeFailure> {
        // A member parks one wait at a time, and a running member holds
        // none: its resume consumed it. A held wait is broken custody.
        if self.runtime.graph.lock().has_member_wait(&self.record) {
            return Err(NativeFailure::Quarantined);
        }
        // #2876: a signal wait is where the process's ITIMER_REAL comes due.
        // One already due raises SIGALRM now (publishing the channel), and
        // the decision reruns to see it; otherwise the park's timer lease
        // also covers the itimer's due point, and the woken member's rerun
        // raises it. The wait keeps its own deadline for its own answer.
        if self.fire_due_real_timer()? {
            return Ok(SignalPark::Rerun);
        }
        let lease_deadline = match (deadline, self.real_timer_due()?) {
            (Some(own), Some(due)) => Some(carrick_guest_arch::Deadline(
                carrick_guest_arch::CounterTick::new(own.0.raw().min(due)),
            )),
            (None, Some(due)) => Some(carrick_guest_arch::Deadline(
                carrick_guest_arch::CounterTick::new(due),
            )),
            (own, None) => own,
        };
        let zone = self.source.zone;
        let record = zone
            .slot(self.source.slot)
            .current()
            .or_else(|| zone.slot(self.source.slot).host_record())
            .ok_or(NativeFailure::Stale)?;
        let start = carrick_core::entry::prepare_handoff(self.binding, self.source, record)
            .ok_or(NativeFailure::Stale)?;
        let address = WaitChannel::address(&channel);
        let guard = zone.short_lock(
            ZoneTables::<C>::bucket_of_with_context(channel.mm, address),
            &NativeBucketWait {
                lifetime: core::marker::PhantomData,
                #[cfg(test)]
                probe: self.publication_wait_probe,
            },
        );
        // Checked under the channel's bucket guard, before the generation:
        // the closing owner publishes each member's exit request and then
        // this channel (`publish_member_wait_channels`), so a decision that
        // missed the request either sees it here or parks on a channel whose
        // publication will wake it into this check.
        if self.terminal_exit_requested() {
            return Ok(SignalPark::GroupExiting);
        }
        if channel.generation.generation() != observed {
            return Ok(SignalPark::Rerun);
        }
        let sequence = zone.next_seq(record);
        self.arm_park_timer(record, sequence, lease_deadline)?;
        zone.enqueue(&guard, record, sequence, channel.mm, address, u32::MAX, 0)
            .map_err(|_| {
                zone.cancel_timer_admission(self.record);
                NativeFailure::Exhausted
            })?;
        // SAFETY: this exact record is still authenticated OnCpu under its bucket guard.
        // Publish `OwnerContinuation(Syscall)` before parking (matching `park_child_wait`
        // and `park_ipc`) so `interrupt_parked_futex` never treats this wait as a futex
        // park and a host zone-wait resume rewinds to `SVC` so `rehome_entry` +
        // `resume_owned_continuation` consumes the retained `MemberWait::Signal`.
        unsafe {
            *zone.record(record).ctx_mut() = *self.words;
            zone.record(record)
                .publish_owner_continuation(OwnerEntry::Syscall);
        }
        self.runtime.graph.lock().insert_member_wait(
            self.record,
            MemberWait::Signal(PendingSignalWait {
                kind,
                channel,
                deadline,
            }),
        );
        let receipt = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = carrick_core::entry::publish_handoff_park(
                start,
                &guard,
                carrick_el1_abi::EntryRecordGeneration(sequence),
                &passes,
            );
            self.service.send_owed_passes(passes);
            owed
        };
        if receipt.is_none() {
            drop(guard);
            zone.cancel_timer_admission(self.record);
            if carrick_core::entry::host_requested_running(self.binding, self.source, record) {
                // A host request on this exact running record closed park
                // admission (#1467): contention, not a refusal. The wait and
                // its owner continuation stay retained, and the owner's next
                // entry reruns its decision with the same deadline (#2306).
                self.yield_retained_wait(record)?;
                return Ok(SignalPark::Parked);
            }
            // SAFETY: no handoff was published; this entry still owns the record.
            unsafe {
                zone.record(record).consume_owner_continuation();
            }
            self.runtime.graph.lock().remove_signal_wait(&self.record);
            return Err(NativeFailure::Stale);
        }
        drop(guard);
        zone.clear_current(self.source.slot);
        self.handoff = receipt;
        Ok(SignalPark::Parked)
    }
    fn resume_signal_wait(
        &mut self,
        pending: PendingSignalWait,
    ) -> Result<LifecycleOutcome, NativeFailure> {
        if let PendingSignalKind::Sleep { remaining } = pending.kind {
            // A sleep is its own complete decision. It never reaches the
            // rt_sigtimedwait result path below, whose deadline answer is
            // EAGAIN.
            let deadline = pending.deadline.ok_or(NativeFailure::Stale)?;
            return self.sleep_until(remaining, deadline, pending.channel);
        }
        loop {
            // A publication after this snapshot must invalidate enrollment.
            let observed = pending.channel.generation.generation();
            let graph = self.runtime.graph.lock();
            let row = graph
                .owner
                .task(self.key)
                .map_err(|_| NativeFailure::Stale)?;
            let resources = row.native().resources();
            let is_init = row.metadata().namespace_pid == 1;
            let signals = resources.signals().clone();
            let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
            );
            drop(graph);
            if let PendingSignalKind::Wait { set, info } = pending.kind
                && let Some((signal, payload)) = signals.take_timedwait(self.record, set)
            {
                if info.raw() != 0 {
                    let payload = payload.unwrap_or_else(|| {
                        carrick_syscall_abi::LinuxSiginfo::kill(
                            signal.number(),
                            carrick_syscall_abi::LINUX_SI_USER,
                            0,
                            0,
                        )
                    });
                    // The signal is already taken: retain its answer and
                    // siginfo in the copyout owner. A rerun would lose it.
                    let result = self.finish_copyout(service::OwnedCopyout {
                        data: service::CopyoutData::Bytes {
                            address: info,
                            bytes: zerocopy::IntoBytes::as_bytes(&payload).to_vec(),
                        },
                        offset: 0,
                        result: SyscallResult::new(i64::from(signal.number())),
                        prefix_on_fault: false,
                        effect: None,
                    });
                    return Ok(self.finish_output_outcome(result));
                }
                return Ok(returned(i64::from(signal.number())));
            }
            if signals.has_deliverable_with_init(self.record, blocked, is_init) {
                return Ok(returned(
                    carrick_personality_linux::abi::signal::LINUX_EINTR.guest_retval(),
                ));
            }
            if let Some(deadline) = pending.deadline
                && self.service.signal_now()?.raw() >= deadline.0.raw()
            {
                return Ok(returned(
                    carrick_personality_linux::abi::signal::LINUX_EAGAIN.guest_retval(),
                ));
            }
            match self.park_signal_wait(
                pending.kind,
                pending.channel.clone(),
                observed,
                pending.deadline,
            )? {
                SignalPark::Parked => {
                    return Ok(LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        result: SyscallResult::new(0),
                    });
                }
                SignalPark::Rerun => {}
                // The member never observes this answer: its checkpoint
                // retires it on the way to user mode.
                SignalPark::GroupExiting => {
                    return Ok(returned(
                        carrick_personality_linux::abi::signal::LINUX_EINTR.guest_retval(),
                    ));
                }
            }
        }
    }
    /// The counter tick this process's `ITIMER_REAL` next comes due, if armed.
    fn real_timer_due(&self) -> Result<Option<u64>, NativeFailure> {
        let graph = self.runtime.graph.lock();
        let row = graph
            .owner
            .task(self.key)
            .map_err(|_| NativeFailure::Stale)?;
        Ok(row.native().resources().real_timer.map(|timer| timer.due))
    }
    /// Raise SIGALRM for this process if its `ITIMER_REAL` is due (#2876).
    /// The expiry and its reload commit under the graph lock, so of two
    /// members that observe one due point only one raises it. The signal
    /// goes through the process-directed `kill` path: the process inbox,
    /// then a kick to each member that does not block it. `true` when it
    /// raised one.
    fn fire_due_real_timer(&mut self) -> Result<bool, NativeFailure> {
        // A process with no timer pays no clock read on its waits.
        if self.real_timer_due()?.is_none() {
            return Ok(false);
        }
        let now = self.service.signal_now()?.raw();
        let (pid, next_due) = {
            let mut graph = self.runtime.graph.lock();
            let row = graph
                .owner
                .task_mut(self.key)
                .map_err(|_| NativeFailure::Stale)?;
            let pid = row.metadata().namespace_pid;
            let resources = row.native_mut().resources_mut();
            let Some(timer) = resources.real_timer else {
                return Ok(false);
            };
            if now < timer.due {
                return Ok(false);
            }
            resources.real_timer = timer.after_expiry(now);
            let next_due = resources.real_timer.map(|next| next.due);
            if let Some(due) = next_due {
                self.source.zone.publish_process_alarm(due);
            }
            (pid, next_due)
        };
        if next_due.is_some() {
            arm_slot_hardware_timer(self.source.zone, self.source.slot, self.service, None)?;
        }
        let alarm = carrick_signal_core::policy::Signal::ALRM.number();
        let request = carrick_personality_linux::signal::SignalRequest::from_abi(alarm as u64)
            .map_err(|_| NativeFailure::Invalid)?;
        carrick_personality_linux::signal::ProcessSignals::kill(
            self,
            carrick_personality_linux::signal::SignalProcessSelector::from_abi(u64::from(pid)),
            request,
            carrick_personality_linux::signal::SignalInfo::Generated(Some(
                carrick_personality_linux::abi::signal::LinuxSiginfo::kernel(alarm),
            )),
        )
        .map_err(|_| NativeFailure::Stale)?;
        Ok(true)
    }
    /// Swap (`Some`) or read (`None`) this process's `ITIMER_REAL`. A due
    /// timer fires first, so the old value is never an overdue one. Arming
    /// publishes the process's signal channel: a member already parked in a
    /// signal wait re-decides and re-parks with a lease that covers the new
    /// due point.
    fn swap_real_timer(
        &mut self,
        new: Option<carrick_personality_linux::itimer::TimerValue>,
    ) -> Result<carrick_personality_linux::itimer::TimerValue, NativeFailure> {
        use carrick_personality_linux::itimer::TimerValue;
        self.fire_due_real_timer()?;
        let now = self.service.signal_now()?.raw();
        let frequency = self.service.signal_frequency()?.raw().get();
        let (old, channel, due) = {
            let mut graph = self.runtime.graph.lock();
            let resources = graph
                .owner
                .task_mut(self.key)
                .map_err(|_| NativeFailure::Stale)?
                .native_mut()
                .resources_mut();
            let old = resources
                .real_timer
                .map_or(TimerValue::DISARMED, |timer| TimerValue {
                    value_ns: ticks_to_nanos(timer.due.saturating_sub(now).max(1), frequency),
                    interval_ns: timer.interval_ns,
                });
            let Some(new) = new else {
                return Ok(old);
            };
            resources.real_timer = (new.value_ns != 0).then(|| RealTimer {
                due: now.saturating_add(nanos_to_ticks(new.value_ns, frequency)),
                interval_ticks: nanos_to_ticks(new.interval_ns, frequency),
                interval_ns: new.interval_ns,
            });
            let due = resources.real_timer.map(|timer| timer.due);
            (old, due.and(resources.channel.clone()), due)
        };
        if let Some(due) = due {
            // #3821: the due point is a real deadline. The zone word puts it
            // in every vCPU's next hardware arm; this vCPU merges it against
            // timed parks, earlier process alarms, any active preemption slice,
            // and slot.timer_cval() without raising an earlier armed deadline.
            self.source.zone.publish_process_alarm(due);
            arm_slot_hardware_timer(self.source.zone, self.source.slot, self.service, None)?;
        }
        if let Some(channel) = channel {
            self.publish_channel(&channel)?;
        }
        Ok(old)
    }
    /// One complete nanosleep/clock_nanosleep decision, shared by the entry
    /// and every resume of the same sleep. In order: a passed deadline returns
    /// 0 (a pending signal is then delivered at this same return); a
    /// deliverable signal returns `EINTR` with the relative `remaining`
    /// output; anything else parks on the same deadline. A publication after
    /// the observed channel generation refuses enrollment, and the decision
    /// runs again from the top. Every arm returns or parks: none falls
    /// through into another wait's result path.
    fn sleep_until(
        &mut self,
        remaining: Option<UserVa>,
        deadline: carrick_guest_arch::Deadline,
        channel: Arc<WaitChannel>,
    ) -> Result<LifecycleOutcome, NativeFailure> {
        loop {
            // A publication after this snapshot must invalidate enrollment.
            let observed = channel.generation.generation();
            let (signals, is_init) = {
                let graph = self.runtime.graph.lock();
                let row = graph
                    .owner
                    .task(self.key)
                    .map_err(|_| NativeFailure::Stale)?;
                (
                    row.native().resources().signals().clone(),
                    row.metadata().namespace_pid == 1,
                )
            };
            let now = self.service.signal_now()?;
            if now.raw() >= deadline.0.raw() {
                return Ok(returned(0));
            }
            let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
            );
            if signals.has_deliverable_with_init(self.record, blocked, is_init) {
                return Ok(self.sleep_interrupted(remaining, deadline, now));
            }
            #[cfg(test)]
            if let Some(hook) = self.runtime.signal_check_hook.lock().take() {
                hook();
            }
            match self.park_signal_wait(
                PendingSignalKind::Sleep { remaining },
                channel.clone(),
                observed,
                Some(deadline),
            )? {
                SignalPark::Parked => {
                    return Ok(LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        result: SyscallResult::new(0),
                    });
                }
                SignalPark::Rerun => {}
                // The member never observes this answer: its checkpoint
                // retires it on the way to user mode.
                SignalPark::GroupExiting => {
                    return Ok(returned(carrick_syscall_abi::LINUX_EINTR.guest_retval()));
                }
            }
        }
    }
    /// `EINTR` for a sleep. A relative sleep's unslept interval is a retained
    /// output: a Busy or owner-wait copy keeps it and the `EINTR` result in
    /// the service row and reruns the copy, a lazy page is prepared first,
    /// and only a real fault answers `EFAULT`.
    fn sleep_interrupted(
        &mut self,
        remaining: Option<UserVa>,
        deadline: carrick_guest_arch::Deadline,
        now: carrick_guest_arch::CounterTick,
    ) -> LifecycleOutcome {
        let interrupted = SyscallResult::from_errno(carrick_syscall_abi::LINUX_EINTR);
        let Some(address) = remaining else {
            return returned(interrupted.raw());
        };
        let frequency = match self.service.signal_frequency() {
            Ok(frequency) => frequency.raw().get(),
            Err(error) => return self.fail(error),
        };
        let ticks = deadline.0.raw().saturating_sub(now.raw());
        let nanos = u64::try_from(u128::from(ticks) * 1_000_000_000 / u128::from(frequency))
            .unwrap_or(u64::MAX);
        let result = self.finish_copyout(service::OwnedCopyout {
            data: service::CopyoutData::Bytes {
                address,
                bytes: carrick_personality_linux::sleep::timespec_bytes(nanos).to_vec(),
            },
            offset: 0,
            result: interrupted,
            prefix_on_fault: false,
            effect: None,
        });
        self.finish_output_outcome(result)
    }
    /// The execution lane calls this before returning a woken saved syscall to
    /// userspace. It consumes the retained wait operation instead of replaying it.
    pub fn resume_pending_wait(&mut self) -> Option<LifecycleOutcome> {
        let signal_wait = self.runtime.graph.lock().remove_signal_wait(&self.record);
        if let Some(pending) = signal_wait {
            return Some(match self.resume_signal_wait(pending) {
                Ok(outcome) => outcome,
                Err(error) => self.fail(error),
            });
        }
        let child_wait = self
            .runtime
            .graph
            .lock()
            .pending
            .remove_child_wait(&self.key, self.continuation_owner());
        if let Some(pending) = child_wait {
            return match pending {
                PendingChildContinuation::Wait(pending) => {
                    if pending.caller != self.key
                        || pending.observed == Some(pending.channel.generation.generation())
                    {
                        self.runtime.graph.lock().pending.insert_child_wait(
                            self.key,
                            pending.owner,
                            PendingChildContinuation::Wait(pending),
                        );
                        return Some(self.fail(NativeFailure::Stale));
                    }
                    Some(
                        match self.wait_query(
                            pending.query,
                            pending.status,
                            pending.nohang,
                            pending.output,
                        ) {
                            Ok(outcome) => outcome,
                            Err(error) => self.fail(error),
                        },
                    )
                }
                // A resumed vfork parent re-checks its exact child's release row.
                PendingChildContinuation::Vfork(pending) => {
                    Some(match self.vfork_wait_for(pending.child, pending.pid) {
                        Ok(outcome) => outcome,
                        Err(error) => self.fail(error),
                    })
                }
                // A contended fork or floor-contended raw exit owns its saved
                // syscall instruction: the execution lane re-enters it with
                // every original argument. The exiting member's retained
                // `raw_exit` keeps every signal gate on the way closed.
                PendingChildContinuation::Fork | PendingChildContinuation::ExitReservation => {
                    Some(LifecycleOutcome::Redispatch)
                }
            };
        }
        let pending = {
            let mut graph = self.runtime.graph.lock();
            // A sibling's entry never consumes another thread's parked operation.
            if !graph
                .pending
                .parked_ipc_by(&self.key, self.continuation_owner())
            {
                return None;
            }
            graph.pending.remove(&self.key, self.continuation_owner())?
        };
        match pending {
            PendingContinuation::Ipc(pending) => Some(self.resume_ipc(pending)),
        }
    }
    #[cfg(test)]
    pub(crate) fn register_born_before_requeue_for_test(
        &self,
        record: RecordRef,
    ) -> Result<bool, NativeProcessError> {
        let registry = self
            .runtime
            .registry
            .get()
            .ok_or(NativeProcessError::Stale)?;
        registry.register_native_birth(self.runtime, self.key, self.source, record)
    }
    // Keep parking scratch out of the status-copy branch of wait_query.
    #[inline(never)]
    fn park_continuation(
        &mut self,
        channel: &Arc<WaitChannel>,
        precheck_gen: TaskWakeGeneration,
        continuation: PendingChildContinuation,
    ) -> Result<ContinuationPark, NativeFailure> {
        let zone = self.source.zone;
        let record = zone
            .slot(self.source.slot)
            .current()
            .or_else(|| zone.slot(self.source.slot).host_record())
            .ok_or(NativeFailure::Stale)?;
        let start = carrick_core::entry::prepare_handoff(self.binding, self.source, record)
            .ok_or(NativeFailure::Stale)?;
        let address = WaitChannel::address(channel);
        let guard = zone.short_lock(
            ZoneTables::<C>::bucket_of_with_context(channel.mm, address),
            &NativeBucketWait {
                lifetime: core::marker::PhantomData,
                #[cfg(test)]
                probe: self.publication_wait_probe,
            },
        );
        if channel.generation.generation() != precheck_gen {
            drop(guard);
            return Ok(ContinuationPark::Rescan);
        }
        let owner = self.continuation_owner();
        {
            let graph = self.runtime.graph.lock();
            if graph.pending.has_child_wait(&self.key, owner) {
                return Err(NativeFailure::Stale);
            }
        }
        // vfork(2): the suspended parent's non-fatal signals stay pending
        // until its child releases it; only a fatal one ends the suspension
        // (the parent dies at its signal checkpoint, never running user code
        // on the child's MM). The clone already succeeded: it is never
        // restarted.
        if matches!(continuation, PendingChildContinuation::Vfork(_)) {
            if self.fatal_signal_interrupts_current() || self.terminal_user_return_owed() {
                return Ok(ContinuationPark::Interrupted);
            }
        } else if !matches!(continuation, PendingChildContinuation::Fork)
            && self.signal_interrupts_current()
        {
            let thread = NativeThreadIdentity::from_binding(self.binding)?;
            let mut graph = self.runtime.graph.lock();
            let resources = graph
                .owner
                .task_mut(self.key)
                .map_err(|_| NativeFailure::Stale)?
                .native_mut()
                .resources_mut();
            if !resources.members.iter().any(|member| {
                member.thread == thread
                    && member.record == self.record
                    && core::ptr::eq(member.control.control(), self.control)
            }) || !signal_record_exists(zone, self.record)
            {
                return Err(NativeFailure::Stale);
            }
            NATIVE_SIGNAL_CONTINUATIONS.fetch_add(1, Ordering::Release);
            resources.interrupted_child_waits.insert(
                self.record,
                InterruptedChildWait {
                    thread,
                    words: Some(Box::new(*self.words)),
                },
            );
            return Ok(ContinuationPark::Interrupted);
        }
        let sequence = zone.next_seq(record);
        zone.enqueue(&guard, record, sequence, channel.mm, address, u32::MAX, 0)
            .map_err(|_| NativeFailure::Exhausted)?;
        // SAFETY: the prepared handoff still owns this exact running record.
        unsafe {
            *zone.record(record).ctx_mut() = *self.words;
            zone.record(record)
                .publish_owner_continuation(OwnerEntry::Syscall);
        };
        self.runtime
            .graph
            .lock()
            .pending
            .insert_child_wait(self.key, owner, continuation);
        let receipt = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = carrick_core::entry::publish_handoff_park(
                start,
                &guard,
                carrick_el1_abi::EntryRecordGeneration(sequence),
                &passes,
            );
            self.service.send_owed_passes(passes);
            owed
        };
        if receipt.is_none() {
            drop(guard);
            if carrick_core::entry::host_requested_running(self.binding, self.source, record) {
                // A host request on this exact running record closed park
                // admission (#1467): contention, not a refusal. The wait and
                // its owner continuation stay retained, and no channel
                // publication will wake a wait that never enrolled: the
                // owner's next entry reruns it after the handback (#2095).
                self.runtime
                    .graph
                    .lock()
                    .pending
                    .rerun_child_wait(&self.key, owner);
                self.yield_retained_wait(record)?;
                return Ok(ContinuationPark::Parked);
            }
            self.runtime
                .graph
                .lock()
                .pending
                .remove_child_wait(&self.key, owner);
            // SAFETY: no handoff was published; this entry retains the record.
            unsafe {
                zone.record(record).consume_owner_continuation();
            }
            return Err(NativeFailure::Stale);
        }
        drop(guard);
        zone.clear_current(self.source.slot);
        self.handoff = receipt;
        Ok(ContinuationPark::Parked)
    }

    /// Leave a refused park through the owner checkpoint: the record, with
    /// its published owner continuation, goes to its slot's run queue, where
    /// the host requester takes it.
    pub(super) fn yield_retained_wait(
        &mut self,
        record: carrick_sched_core::RecordId,
    ) -> Result<(), NativeFailure> {
        let start = carrick_core::entry::prepare_handoff(self.binding, self.source, record)
            .ok_or(NativeFailure::Stale)?;
        let requeue = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = self
                .source
                .zone
                .requeue_preempted(self.source.slot, record, &passes);
            self.service.send_owed_passes(passes);
            owed
        };
        if !requeue.is_queued() {
            return Err(NativeFailure::Quarantined);
        }
        self.handoff = Some(
            carrick_core::entry::publish_handoff_yield(start, requeue)
                .ok_or(NativeFailure::Quarantined)?,
        );
        Ok(())
    }

    /// A signal whose default action terminates the process is deliverable
    /// to this member now: the one interruption a suspended vfork parent
    /// takes (vfork(2)).
    fn fatal_signal_interrupts_current(&self) -> bool {
        let graph = self.runtime.graph.lock();
        let Ok(row) = graph.owner.task(self.key) else {
            return false;
        };
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
        );
        row.native()
            .resources()
            .signals()
            .has_default_terminating_deliverable_with_init(
                self.record,
                blocked,
                row.metadata().namespace_pid == 1,
            )
    }

    fn signal_interrupts_current(&self) -> bool {
        let graph = self.runtime.graph.lock();
        let Ok(row) = graph.owner.task(self.key) else {
            return false;
        };
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
        );
        row.native()
            .resources()
            .signals()
            .has_deliverable_with_init(self.record, blocked, row.metadata().namespace_pid == 1)
    }

    /// The member's group is closing for an exit (`exit_group`, or a fatal
    /// signal's group exit), and that close has requested this member's
    /// exit: its published host-exit request or, for an unregistered host
    /// birth, the page's cancellation of that birth (#3081). An exec's close
    /// also requests its members' exits but retires them on its own path, so
    /// it does not end their waits here.
    fn terminal_exit_requested(&self) -> bool {
        let graph = self.runtime.graph.lock();
        self.group_exit_requested_in(&graph)
    }

    /// [`Self::terminal_exit_requested`] under a graph guard the caller holds.
    fn group_exit_requested_in(&self, graph: &Graph<'a, M, C>) -> bool {
        graph
            .pending
            .exit(&self.key)
            .is_some_and(|pending| pending.exec().is_none())
            && graph.owner.task(self.key).is_ok_and(|row| {
                self.control
                    .terminal_requested(row.native().resources().page)
            })
    }

    fn latch_default_terminating_exec_signal(&self) -> bool {
        let graph = self.runtime.graph.lock();
        let Ok(row) = graph.owner.task(self.key) else {
            return false;
        };
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
        );
        let fatal = row
            .native()
            .resources()
            .signals()
            .default_terminating_deliverable_with_init(
                self.record,
                blocked,
                row.metadata().namespace_pid == 1,
            );
        if let Some(signal) = fatal
            && let Some(pending) = graph.service_wait(&self.record)
        {
            let _ = pending.exec_fatal_signal.compare_exchange(
                0,
                signal.number() as u8,
                core::sync::atomic::Ordering::Release,
                core::sync::atomic::Ordering::Relaxed,
            );
        }
        fatal.is_some()
    }

    fn ipc_env(
        &self,
    ) -> Result<
        (
            carrick_personality_linux::identity::TaskCredentials,
            u32,
            Arc<SpinLock<IpcNamespace>>,
        ),
        i64,
    > {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_syscall_abi::LINUX_ESRCH.guest_retval())?;
        let creds = task
            .credentials_for(self.calling_tid)
            .cloned()
            .map_err(|_| carrick_syscall_abi::LINUX_ESRCH.guest_retval())?;
        let pid = task.metadata().namespace_pid;
        let ipc = graph.ipc.clone();
        Ok((creds, pid, ipc))
    }

    fn get_or_create_channel(&self, channel_id: u64) -> Arc<WaitChannel> {
        const IPC_WAIT_CHANNEL_MM: u64 = 0x19c0_0000;
        let mut channels = self.runtime.ipc_channels.lock();
        if let Some((_, ch)) = channels.iter().find(|(id, _)| *id == channel_id) {
            ch.clone()
        } else {
            let ch = Arc::new(WaitChannel {
                generation: ProcessWake::new(),
                mm: IPC_WAIT_CHANNEL_MM,
            });
            channels.push((channel_id, ch.clone()));
            ch
        }
    }

    fn prune_ipc_channel(&self, channel_id: u64) {
        let mut channels = self.runtime.ipc_channels.lock();
        channels.retain(|(id, _)| *id != channel_id);
    }

    fn wake_ipc_channel(&mut self, channel_id: u64) {
        if channel_id == 0 {
            return;
        }
        let channel = {
            let channels = self.runtime.ipc_channels.lock();
            channels
                .iter()
                .find(|(id, _)| *id == channel_id)
                .map(|(_, ch)| ch.clone())
        };
        if let Some(channel) = channel {
            let _ = self.publish_channel(&channel);
        }
    }

    /// Reserve one timed park using the signal wait's shared counter authority.
    fn arm_park_timer(
        &mut self,
        record: carrick_sched_core::RecordId,
        sequence: u32,
        deadline: Option<carrick_guest_arch::Deadline>,
    ) -> Result<(), NativeFailure> {
        let zone = self.source.zone;
        // Every record owns one timer lease, so a refused reservation is
        // missing capacity, never a holder to wait for.
        if deadline.is_some() && !zone.timer_admission_available(self.source.slot) {
            return Err(NativeFailure::Exhausted);
        }
        zone.set_deadline(record, deadline.map_or(0, |deadline| deadline.0.raw()));
        if let Some(deadline) = deadline {
            arm_slot_hardware_timer(zone, self.source.slot, self.service, Some(deadline.0.raw()))?;
            zone.arm_timer(self.source.slot, record, sequence)
                .map_err(|_| NativeFailure::Exhausted)?;
        }
        Ok(())
    }

    fn park_ipc(
        &mut self,
        channel: Arc<WaitChannel>,
        precheck_gen: TaskWakeGeneration,
        payload: PendingIpcPayload,
        deadline: Option<carrick_guest_arch::Deadline>,
    ) -> Result<bool, i64> {
        let ch = channel.clone();
        let zone = self.source.zone;
        let record = zone
            .slot(self.source.slot)
            .current()
            .or_else(|| zone.slot(self.source.slot).host_record())
            .ok_or(NativeFailure::Stale.errno())?;
        let start = carrick_core::entry::prepare_handoff(self.binding, self.source, record)
            .ok_or(NativeFailure::Stale.errno())?;
        let address = WaitChannel::address(&ch);
        let guard = zone.short_lock(
            ZoneTables::<C>::bucket_of_with_context(ch.mm, address),
            &NativeBucketWait {
                lifetime: core::marker::PhantomData,
                #[cfg(test)]
                probe: self.publication_wait_probe,
            },
        );
        if ch.generation.generation() != precheck_gen {
            drop(guard);
            return Ok(false);
        }
        // Signal publication and enrollment share graph custody. A sender either
        // observes this continuation or this check observes its pending signal.
        let mut graph = self.runtime.graph.lock();
        let row = graph
            .owner
            .task(self.key)
            .map_err(|_| NativeFailure::Stale.errno())?;
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
        );
        // A closing group's exit request ends the wait as a signal does: the
        // member's checkpoint retires it before the answer reaches user mode
        // (#3081).
        if row
            .native()
            .resources()
            .signals()
            .has_deliverable(self.record, blocked)
            || self.group_exit_requested_in(&graph)
        {
            return Err(carrick_syscall_abi::LINUX_EINTR.guest_retval());
        }
        // Each thread parks its own operation. A running thread holds none:
        // its resume consumed it before this syscall ran again.
        let owner = self.continuation_owner();
        if graph.pending.parked_ipc_by(&self.key, owner) {
            return Err(NativeFailure::Stale.errno());
        }
        let sequence = zone.next_seq(record);
        self.arm_park_timer(record, sequence, deadline)
            .map_err(NativeFailure::errno)?;
        zone.enqueue(&guard, record, sequence, ch.mm, address, u32::MAX, 0)
            .map_err(|_| {
                zone.cancel_timer_admission(self.record);
                NativeFailure::Exhausted.errno()
            })?;
        // SAFETY: the prepared handoff still owns this exact running record.
        unsafe {
            *zone.record(record).ctx_mut() = *self.words;
            zone.record(record)
                .publish_owner_continuation(OwnerEntry::Syscall);
        };
        graph.pending.insert(
            self.key,
            owner,
            PendingContinuation::Ipc(PendingIpc {
                caller: self.key,
                owner,
                channel,
                precheck_gen,
                payload,
            }),
        );
        drop(graph);
        let receipt = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = carrick_core::entry::publish_handoff_park(
                start,
                &guard,
                carrick_el1_abi::EntryRecordGeneration(sequence),
                &passes,
            );
            self.service.send_owed_passes(passes);
            owed
        };
        if receipt.is_none() {
            drop(guard);
            zone.cancel_timer_admission(self.record);
            if carrick_core::entry::host_requested_running(self.binding, self.source, record) {
                // A host request on this exact running record closed park
                // admission (#1467): contention, not a refusal. As for a
                // child wait, the operation and its owner continuation stay
                // retained and the owner's next entry reruns it (#2306).
                self.yield_retained_wait(record)
                    .map_err(NativeFailure::errno)?;
                return Ok(true);
            }
            self.runtime.graph.lock().pending.remove(&self.key, owner);
            // SAFETY: no handoff was published; this entry retains the record.
            unsafe {
                zone.record(record).consume_owner_continuation();
            }
            return Err(NativeFailure::Stale.errno());
        }
        drop(guard);
        zone.clear_current(self.source.slot);
        self.handoff = receipt;
        Ok(true)
    }

    fn resume_ipc(&mut self, pending: PendingIpc) -> LifecycleOutcome {
        let interrupted = self.signal_interrupts_current();
        let timeout_status = match &pending.payload {
            PendingIpcPayload::Semop {
                timeout_deadline: Some(dl),
                ..
            } => match self.service.signal_now() {
                Ok(now) => Ok(now.raw() >= dl.0.raw()),
                Err(error) => Err(error.errno()),
            },
            _ => Ok(false),
        };
        if interrupted || timeout_status != Ok(false) {
            if let PendingIpcPayload::Semop {
                semid,
                blocking_sem: Some((sem_num, is_zero)),
                ..
            } = &pending.payload
            {
                let _ = self.ipc_env().map(|(_, pid, ipc)| {
                    ipc.lock()
                        .semop_suspend_exit(pid, *semid, *sem_num, *is_zero)
                });
            }
            return returned(if interrupted {
                carrick_syscall_abi::LINUX_EINTR.guest_retval()
            } else {
                timeout_status
                    .err()
                    .unwrap_or_else(|| carrick_syscall_abi::LINUX_EAGAIN.guest_retval())
            });
        }

        let (_creds, pid, ipc) = match self.ipc_env() {
            Ok(env) => env,
            Err(e) => return returned(e),
        };

        match &pending.payload {
            PendingIpcPayload::Msgsnd { msqid, .. } | PendingIpcPayload::Msgrcv { msqid, .. } => {
                if !ipc.lock().is_valid_msg_queue(*msqid) {
                    return returned(carrick_syscall_abi::LINUX_EIDRM.guest_retval());
                }
            }
            PendingIpcPayload::Semop { semid, .. } => {
                if !ipc.lock().is_valid_sem_set(*semid) {
                    return returned(carrick_syscall_abi::LINUX_EIDRM.guest_retval());
                }
            }
        }

        match pending.payload {
            PendingIpcPayload::Msgsnd {
                msqid,
                mtype,
                data,
                msgflg,
            } => match self.msgsnd(msqid, mtype, &data, msgflg) {
                Ok(IpcOutcome::Returned(r)) => returned(r.raw()),
                Ok(IpcOutcome::Suspended) => LifecycleOutcome::Transferred {
                    progress: carrick_core::Served::Idle,
                    result: SyscallResult::new(0),
                },
                Err(e) => returned(e),
            },
            PendingIpcPayload::Msgrcv {
                msqid,
                msgp,
                msgsz,
                msgtyp,
                msgflg,
            } => match self.msgrcv(msqid, msgp, msgtyp, msgflg, msgsz) {
                Ok((IpcOutcome::Returned(r), Some((original_idx, mtype, data)))) => {
                    let text_va = u64::try_from(data.len())
                        .ok()
                        .and_then(|len| len.checked_add(8))
                        .and_then(|len| {
                            carrick_guest_arch::UserRange::checked(
                                msgp,
                                carrick_guest_arch::GuestLen::new(len),
                            )
                        })
                        .filter(|range| range.in_lower_half())
                        .and_then(|_| msgp.raw().checked_add(8))
                        .map(UserVa::new);
                    let (ok1, ok2) = if let Some(text_va) = text_va {
                        let mtype_bytes = mtype.to_ne_bytes();
                        let mtype_ok = unsafe {
                            crate::file::copy_to_user_guarded(
                                self.current,
                                msgp.raw() as *mut u8,
                                mtype_bytes.as_ptr(),
                                8,
                            )
                        };
                        let text_ok = mtype_ok
                            && (data.is_empty()
                                || unsafe {
                                    crate::file::copy_to_user_guarded(
                                        self.current,
                                        text_va.raw() as *mut u8,
                                        data.as_ptr(),
                                        data.len(),
                                    )
                                });
                        (mtype_ok, text_ok)
                    } else {
                        (false, false)
                    };
                    if !ok1 || !ok2 {
                        let _ = self.msgrcv_restore(msqid, original_idx, mtype, data);
                        returned(carrick_syscall_abi::LINUX_EFAULT.guest_retval())
                    } else {
                        returned(r.raw())
                    }
                }
                Ok((IpcOutcome::Returned(r), None)) => returned(r.raw()),
                Ok((IpcOutcome::Suspended, _)) => LifecycleOutcome::Transferred {
                    progress: carrick_core::Served::Idle,
                    result: SyscallResult::new(0),
                },
                Err(e) => returned(e),
            },
            PendingIpcPayload::Semop {
                semid,
                ops,
                timeout_deadline,
                blocking_sem,
            } => {
                if let Some((sem_num, is_zero)) = blocking_sem {
                    ipc.lock().semop_suspend_exit(pid, semid, sem_num, is_zero);
                }
                let raw_sops: Vec<carrick_personality_linux::ipc::LinuxSembuf> = ops
                    .iter()
                    .map(|&(sem_num, sem_op, sem_flg)| {
                        carrick_personality_linux::ipc::LinuxSembuf {
                            sem_num,
                            sem_op,
                            sem_flg,
                        }
                    })
                    .collect();
                match self.semop_until(semid, &raw_sops, timeout_deadline) {
                    Ok(IpcOutcome::Returned(r)) => returned(r.raw()),
                    Ok(IpcOutcome::Suspended) => LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        result: SyscallResult::new(0),
                    },
                    Err(e) => returned(e),
                }
            }
        }
    }
    /// Original context of an interrupted, unconsumed child-wait query.
    /// Only this owned operation may be restarted after a caught handler.
    /// Retain this member's interrupted syscall for the shared signal
    /// policy, which restarts it under `SA_RESTART` (or when no handler
    /// runs) from its own entry context on either ISA: a host-file call a
    /// signal interrupted before any effect (#2414). The same custody as an
    /// interrupted child wait, consumed by the member's next checkpoint.
    pub(super) fn retain_interrupted_syscall(&mut self) -> Result<(), NativeFailure> {
        let thread = NativeThreadIdentity::from_binding(self.binding)?;
        let mut graph = self.runtime.graph.lock();
        let resources = graph
            .owner
            .task_mut(self.key)
            .map_err(|_| NativeFailure::Stale)?
            .native_mut()
            .resources_mut();
        if !resources.members.iter().any(|member| {
            member.thread == thread
                && member.record == self.record
                && core::ptr::eq(member.control.control(), self.control)
        }) || !signal_record_exists(self.source.zone, self.record)
        {
            return Err(NativeFailure::Stale);
        }
        NATIVE_SIGNAL_CONTINUATIONS.fetch_add(1, Ordering::Release);
        resources.interrupted_child_waits.insert(
            self.record,
            InterruptedChildWait {
                thread,
                words: Some(Box::new(*self.words)),
            },
        );
        Ok(())
    }
    pub fn take_interrupted_child_wait(&mut self) -> Option<Box<C>> {
        let thread = NativeThreadIdentity::from_binding(self.binding).ok()?;
        let mut graph = self.runtime.graph.lock();
        let resources = graph
            .owner
            .task_mut(self.key)
            .ok()?
            .native_mut()
            .resources_mut();
        let mut interrupted = resources.interrupted_child_waits.remove(&self.record)?;
        if interrupted.thread == thread
            && signal_record_exists(self.source.zone, self.record)
            && resources.members.iter().any(|member| {
                member.thread == thread
                    && member.record == self.record
                    && core::ptr::eq(member.control.control(), self.control)
            })
        {
            interrupted.words.take()
        } else {
            None
        }
    }
    /// Wake every member parked on a signal channel of this group, which is
    /// closing for an exit:
    /// the task's own (sleeps, `rt_sigsuspend`, `rt_sigtimedwait`) and its
    /// in-zone IPC waits, as signal arrival does. Each member's exit request
    /// is already published, so each woken decision ends its wait
    /// ([`SignalPark::GroupExiting`]) instead of parking again (#3081).
    fn publish_member_wait_channels(&mut self) -> Result<(), NativeFailure> {
        let channels: Vec<_> = {
            let graph = self.runtime.graph.lock();
            let own = graph
                .owner
                .task(self.key)
                .map_err(|_| NativeFailure::Quarantined)?
                .native()
                .resources()
                .channel
                .clone();
            own.into_iter()
                .chain(graph.pending.ipc_channels(&self.key))
                .collect()
        };
        for channel in &channels {
            self.publish_channel(channel)?;
        }
        Ok(())
    }
    fn publish_channel(&mut self, channel: &Arc<WaitChannel>) -> Result<(), NativeFailure> {
        publish_signal_channel(
            self.source.zone,
            self.source.slot,
            self.service,
            channel,
            #[cfg(test)]
            self.publication_wait_probe,
        )
    }
    /// Resume owned lifecycle custody before the execution lane returns to EL0.
    /// Exit keeps its original status and cannot become a guest syscall return.
    #[inline(never)]
    pub fn resume_pending_lifecycle(&mut self) -> Option<LifecycleOutcome> {
        let (owner_exit, editor_wait) = {
            let mut graph = self.runtime.graph.lock();
            let pending = graph
                .pending
                .exit_mut(&self.key)
                .filter(|pending| core::ptr::eq(pending.caller.control(), self.control));
            match pending {
                Some(pending) => match pending.operation {
                    PendingCloseOperation::Exit { status, entry } => {
                        (Some((status, entry)), pending.editor_wait.take())
                    }
                    PendingCloseOperation::Exec(_) => (None, None),
                },
                None => (None, None),
            }
        };
        if let Some(expected) = editor_wait {
            match carrick_core::wait::take_object_operation(
                self.source.zone,
                self.source.slot,
                self.source.zone.record(self.record.id).identity(),
            ) {
                Ok(Some(token))
                    if token.index() == u64::from(expected.index())
                        && token.generation() == expected.generation() => {}
                _ => return Some(self.run_failed(NativeFailure::Stale.run_failure_reason())),
            }
        }
        let record = self.source.zone.record(self.record.id);
        let continuation = matches!(
            record.resume_disposition(),
            carrick_sched_core::object_wait::ResumeDisposition::OwnerContinuation(_)
        );
        // Process close requests every member's exit. A ring-born member
        // that was runnable (queued, not parked in a wait), or that the close
        // interrupted out of an in-ring object park, has no host thread to
        // honour that request: its next selection is the only point that can
        // retire it, so it must not return to EL0 or replay its wait.
        let member_exit = if owner_exit.is_none()
            && (continuation
                || (self.control.host_exit_requested()
                    && self.closing_adapter_owner().retires_at_owner_entry()))
        {
            self.pending_close_status()
        } else {
            None
        };
        // A cancelled service can leave both a terminal continuation and an
        // installed IPC operation. Release the operation and its endpoint
        // pin before either closing caller gives up this record.
        if (owner_exit.is_some() || member_exit.is_some())
            && let Err(error) = self.closing_proof().and_then(|proof| {
                self.settle_closing_slot(service::Closing::CancelInstalled, proof)
            })
        {
            return Some(self.run_failed(retention_failure(error).run_failure_reason()));
        }
        if continuation || owner_exit.is_some() {
            // SAFETY: this exact record is selected by the execution owner.
            unsafe {
                record.consume_owner_continuation();
            }
        }
        if let Some((status, entry)) = owner_exit {
            return Some(match self.exit_with_status(status, entry) {
                Ok(outcome) => outcome,
                Err(error) => self.run_failed(error.run_failure_reason()),
            });
        }
        if let Some(status) = member_exit {
            return Some(match self.retire_closing_member(status) {
                Ok(outcome) => outcome,
                Err(error) => self.run_failed(error.run_failure_reason()),
            });
        }
        // Wait/IPC handbacks re-enter the saved syscall instruction too.
        // Their owned operation, rather than a readiness scalar or a new
        // dispatch, decides completion below.
        self.resume_pending_wait()
    }

    /// Who settles this member's installed IPC adapter operation, if any,
    /// when its process closes.
    fn closing_adapter_owner(&self) -> ClosingAdapterOwner {
        if !self
            .source
            .zone
            .record(self.record.id)
            .has_adapter_operation()
        {
            ClosingAdapterOwner::None
        } else if self.runtime.graph.lock().has_member_wait(&self.record) {
            ClosingAdapterOwner::RetainedService
        } else {
            ClosingAdapterOwner::ObjectPark
        }
    }

    /// A running member reaches the same terminal owner at its interrupted
    /// user return as a queued member does at scheduler selection.
    pub(crate) fn resume_terminal_user_return(&mut self) -> Option<LifecycleOutcome> {
        self.terminal_user_return_owed()
            .then(|| self.resume_pending_lifecycle())
            .flatten()
    }

    /// This member's raw `exit` is in flight: the user-return gate it passes
    /// before its saved `exit` reruns delivers no signal.
    pub(crate) fn raw_exit_in_flight(&self) -> bool {
        self.runtime.graph.lock().exiting_raw(&self.record)
    }

    /// This member's closing group owes its terminal owner this user return.
    pub(crate) fn terminal_user_return_owed(&self) -> bool {
        self.control.host_exit_requested() && self.pending_close_status().is_some()
    }

    /// Settle `HostCustody` at an EL0 return checkpoint. A switched-in zone
    /// record yields to its exact host owner. A host-loaded member with no
    /// switched record is already its executor's: it returns to user, and
    /// the host retires it at that executor's next host-work boundary. It
    /// never claims its free home record for the ring.
    pub(crate) fn user_return_host_custody(&mut self) -> crate::signal_delivery::SignalReturnRoute {
        use crate::signal_delivery::{SignalReturnRefusal, SignalReturnRoute};
        let lane = self.source.zone.slot(self.source.slot);
        match lane.current() {
            Some(current) if current == self.record.id => {
                match self.yield_terminal_host_custody() {
                    Ok(()) => SignalReturnRoute::Suspended,
                    Err(refusal) => {
                        SignalReturnRoute::Refused(SignalReturnRefusal::HostCustodyYield(refusal))
                    }
                }
            }
            None if lane.host_record() == Some(self.record.id) => {
                self.current.linux.mark_pending_host_work();
                SignalReturnRoute::Served
            }
            Some(_) => SignalReturnRoute::Refused(SignalReturnRefusal::HostCustodyOtherRecord),
            None => SignalReturnRoute::Refused(SignalReturnRefusal::HostCustodyUnowned),
        }
    }

    pub(crate) fn yield_terminal_host_custody(
        &mut self,
    ) -> Result<(), carrick_core::entry::HostYieldRefusal> {
        let receipt = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = carrick_core::entry::yield_current_to_host(
                self.binding,
                self.source,
                self.record.id,
                &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
                &passes,
            );
            self.service.send_owed_passes(passes);
            owed
        }?;
        self.handoff = Some(receipt);
        self.current.linux.mark_pending_host_work();
        Ok(())
    }

    fn pending_close_status(&self) -> Option<carrick_sched_core::process::TerminationStatus> {
        self.runtime
            .graph
            .lock()
            .pending
            .exit(&self.key)
            .map(|pending| match pending.operation {
                PendingCloseOperation::Exit { status, .. } => status.to_termination_status(),
                PendingCloseOperation::Exec(_) => {
                    carrick_sched_core::process::TerminationStatus::signaled(9, false)
                }
            })
    }

    /// Retire a thread whose raw `SYS_exit` raced its group's terminal close
    /// after passing the entry continuation checkpoint (`#2932`). Keyed on
    /// `self.key` (`TaskKey`/generation) under the runtime graph lock, so a
    /// concurrent `begin_closing` has already published its `PendingExit`.
    #[inline(never)]
    fn retire_closing_raw_exit(&mut self) -> Option<LifecycleOutcome> {
        enum ClosingRawExitRole {
            Owner {
                status: LinuxWaitStatus,
                entry: OwnerEntry,
            },
            Member(carrick_sched_core::process::TerminationStatus),
        }
        let role = {
            let graph = self.runtime.graph.lock();
            let pending = graph.pending.exit(&self.key)?;
            if core::ptr::eq(pending.caller.control(), self.control) {
                match pending.operation {
                    PendingCloseOperation::Exit { status, entry } => {
                        ClosingRawExitRole::Owner { status, entry }
                    }
                    PendingCloseOperation::Exec(_) => return None,
                }
            } else {
                let status = match pending.operation {
                    PendingCloseOperation::Exit { status, .. } => status.to_termination_status(),
                    PendingCloseOperation::Exec(_) => {
                        carrick_sched_core::process::TerminationStatus::signaled(9, false)
                    }
                };
                ClosingRawExitRole::Member(status)
            }
        };
        if let Err(error) = self
            .closing_proof()
            .and_then(|proof| self.settle_closing_slot(service::Closing::CancelInstalled, proof))
        {
            return Some(self.run_failed(retention_failure(error).run_failure_reason()));
        }
        Some(match role {
            ClosingRawExitRole::Owner { status, entry } => {
                match self.exit_with_status(status, entry) {
                    Ok(outcome) => outcome,
                    Err(error) => self.run_failed(error.run_failure_reason()),
                }
            }
            ClosingRawExitRole::Member(status) => match self.retire_closing_member(status) {
                Ok(outcome) => outcome,
                Err(error) => self.run_failed(error.run_failure_reason()),
            },
        })
    }

    #[inline(never)]
    fn await_exit_reservation_inner(
        &mut self,
    ) -> Result<carrick_personality_linux::lifecycle::ExitReservationWait, NativeFailure> {
        use carrick_personality_linux::lifecycle::ExitReservationWait;
        let (page, channel) = {
            let graph = self.runtime.graph.lock();
            if graph.pending.has_exit(&self.key) {
                return Ok(ExitReservationWait::ProbeOnce);
            }
            let resources = graph
                .owner
                .task(self.key)
                .map_err(|_| NativeFailure::Stale)?
                .native()
                .resources();
            (
                resources.page,
                resources.channel.clone().ok_or(NativeFailure::Stale)?,
            )
        };
        if page.gate() != carrick_el1_abi::GateState::Open {
            return Ok(ExitReservationWait::ProbeOnce);
        }
        let zone = self.source.zone;
        let record = zone
            .slot(self.source.slot)
            .current()
            .or_else(|| zone.slot(self.source.slot).host_record())
            .ok_or(NativeFailure::Stale)?;
        let start = carrick_core::entry::prepare_handoff(self.binding, self.source, record)
            .ok_or(NativeFailure::Stale)?;
        let address = WaitChannel::exit_reservation_address(&channel);
        let guard = zone.short_lock(
            ZoneTables::<C>::bucket_of_with_context(channel.mm, address),
            &NativeBucketWait {
                lifetime: core::marker::PhantomData,
                #[cfg(test)]
                probe: self.publication_wait_probe,
            },
        );
        let owner = self.continuation_owner();
        {
            let graph = self.runtime.graph.lock();
            if graph.pending.has_exit(&self.key) {
                drop(guard);
                return Ok(ExitReservationWait::ProbeOnce);
            }
            if graph.pending.has_child_wait(&self.key, owner) {
                return Err(NativeFailure::Stale);
            }
        }
        if page.gate() != carrick_el1_abi::GateState::Open
            || !carrick_el1_abi::Lifecycle::arm_exit_reservation_waiter(page)
        {
            drop(guard);
            return Ok(ExitReservationWait::ProbeOnce);
        }
        let sequence = zone.next_seq(record);
        zone.enqueue(&guard, record, sequence, channel.mm, address, u32::MAX, 0)
            .map_err(|_| NativeFailure::Exhausted)?;
        // SAFETY: the prepared handoff still owns this exact running record.
        unsafe {
            *zone.record(record).ctx_mut() = *self.words;
            zone.record(record)
                .publish_owner_continuation(OwnerEntry::Syscall);
        }
        {
            let mut graph = self.runtime.graph.lock();
            graph.pending.insert_child_wait(
                self.key,
                owner,
                PendingChildContinuation::ExitReservation,
            );
            // From this park on the member is exiting: its resumed retry
            // passes user-return gates that must not deliver a signal.
            graph.member_wait_state(self.record).raw_exit = true;
        }
        let receipt = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = carrick_core::entry::publish_handoff_park(
                start,
                &guard,
                carrick_el1_abi::EntryRecordGeneration(sequence),
                &passes,
            );
            self.service.send_owed_passes(passes);
            owed
        };
        if receipt.is_none() {
            drop(guard);
            if carrick_core::entry::host_requested_running(self.binding, self.source, record) {
                self.yield_retained_wait(record)?;
                return Ok(ExitReservationWait::Parked(LifecycleOutcome::Transferred {
                    progress: carrick_core::Served::Idle,
                    result: SyscallResult::new(0),
                }));
            }
            self.runtime
                .graph
                .lock()
                .pending
                .remove_child_wait(&self.key, owner);
            // SAFETY: no handoff was published; this entry retains the record.
            unsafe {
                zone.record(record).consume_owner_continuation();
            }
            return Err(NativeFailure::Stale);
        }
        drop(guard);
        zone.clear_current(self.source.slot);
        self.handoff = receipt;
        Ok(ExitReservationWait::Parked(LifecycleOutcome::Transferred {
            progress: carrick_core::Served::Idle,
            result: SyscallResult::new(0),
        }))
    }

    #[inline(never)]
    fn retire_sole_surviving_raw_exit_inner(
        &mut self,
        status: u8,
    ) -> Result<Option<LifecycleOutcome>, NativeFailure> {
        {
            let graph = self.runtime.graph.lock();
            if graph.pending.has_exit(&self.key) {
                return Ok(None);
            }
            let resources = graph
                .owner
                .task(self.key)
                .map_err(|_| NativeFailure::Stale)?
                .native()
                .resources();
            let page = resources.page;
            if page.gate() != carrick_el1_abi::GateState::Open
                || !carrick_core::terminal::raw_exit_is_process(page)
            {
                return Ok(None);
            }
            for member in &resources.members {
                if core::ptr::eq(member.control.control(), self.control) {
                    continue;
                }
                if let Some(entry) = member.control.entry()
                    && carrick_el1_abi::Lifecycle::expected_exit_receipt(
                        page,
                        member.control.control(),
                        Some(entry),
                    ) != carrick_core::lifecycle::ExpectedExitReceipt::AlreadyExited
                {
                    return Ok(None);
                }
            }
            for index in 0..carrick_el1_abi::THREAD_POOL_ENTRIES {
                let Some(identity) = page.host_birth_identity(index) else {
                    continue;
                };
                if self.control.host_birth_identity() == Some(identity) {
                    continue;
                }
                if !page.host_birth_receipt_returned(index) {
                    return Ok(None);
                }
            }
        }
        self.exit_owned(status).map(Some)
    }

    /// A member that enters new native work after its process's terminal
    /// close has closed the gate never returns to EL0 and publishes no host
    /// work: it retires with the close status through the same transaction
    /// as a cancelled continuation (`retire_closing_member`). The handoff
    /// receipt stays with this entry for its settlement to consume.
    #[inline(never)]
    pub(super) fn retire_closing_entry(&mut self) -> Result<NativeResume, NativeProcessError> {
        let status = self
            .pending_close_status()
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::ClosingStatusMissing,
            ))?;
        let outcome = self.retire_closing_member(status)?;
        match outcome {
            LifecycleOutcome::HostCustody => {
                // An adopted host member retires on its exact host owner.
                if self.yield_terminal_host_custody().is_err() {
                    return Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::ClosingHostCustody,
                    ));
                }
                Ok(NativeResume::Left(None))
            }
            LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                ..
            } if self.handoff.is_some() => Ok(NativeResume::Left(self.take_root_exit())),
            _ => Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::ClosingLifecycleOutcome,
            )),
        }
    }

    /// Join the pending close as a member that is not its owner. The caller
    /// holds the graph lock, so the join is atomic with the close's member
    /// snapshot. A member whose exit is already terminal or in flight
    /// elsewhere falls back to its host owner.
    fn join_close_as_losing_member(
        &self,
        page: &'a ThreadLifecyclePage,
        member_status: carrick_sched_core::process::TerminationStatus,
    ) -> Result<LosingMemberJoin, NativeFailure> {
        let mut joined = LosingMemberJoin {
            notification: None,
            host_fallback: None,
        };
        let entry = self.control.entry();
        let identity = carrick_core::terminal::ThreadTerminalIdentity::from_exit(
            self.binding,
            entry,
            member_status,
        )
        .ok_or(NativeFailure::Quarantined)?;
        let custody = carrick_core::terminal::TerminalCustody::<
            carrick_core::terminal::Thread,
            carrick_core::terminal::Live,
        >::admitted(identity)
        .begin();
        match custody.reserve_member(page, self.control) {
            Err((
                _,
                carrick_core::lifecycle::MemberMembershipError::AlreadyTerminal
                | carrick_core::lifecycle::MemberMembershipError::InFlight,
            )) => {
                joined.host_fallback = Some(identity);
            }
            Err(_) => return Err(NativeFailure::Quarantined),
            Ok((custody, mut membership)) => {
                let host_receipt = member_host_identity(page, self.control)?;
                custody
                    .commit_zone_membership(self.control, &mut membership)
                    .ok_or(NativeFailure::Quarantined)?;
                if let Some(entry) = entry {
                    let _ = page.publish(entry);
                    carrick_core::lifecycle::retire_cancelled_pool_member(
                        page,
                        entry,
                        self.control,
                        membership,
                    )
                    .map_err(|_| NativeFailure::Quarantined)?;
                } else {
                    membership.publish();
                }
                page.publish_exact_host_retirement(self.control, host_receipt.retirement());
                if let carrick_core::terminal::RetirementVerdict::RetireThread {
                    notification,
                    ..
                } = custody.into_verdict(page)
                {
                    joined.notification = notification;
                }
            }
        }
        Ok(joined)
    }

    fn route_losing_member_to_host(
        &mut self,
        identity: carrick_core::terminal::ThreadTerminalIdentity,
    ) -> Result<(), NativeFailure> {
        let custody = carrick_core::terminal::TerminalCustody::<
            carrick_core::terminal::Thread,
            carrick_core::terminal::Live,
        >::admitted(identity)
        .begin();
        if ProcessNative::route_host_thread_exit(self, custody.route_to_host()) {
            Ok(())
        } else {
            Err(NativeFailure::Stale)
        }
    }

    /// Retire a non-owner through the same lifecycle-page transaction as a
    /// raw thread `exit`. A cancelled service continuation reaches this path
    /// without returning to EL0, so it must publish both scheduler and page
    /// retirement before the process-close owner can resume.
    #[inline(never)]
    fn retire_closing_member(
        &mut self,
        status: carrick_sched_core::process::TerminationStatus,
    ) -> Result<LifecycleOutcome, NativeFailure> {
        // Terminal-release: the lane retires its own record only after its
        // service, if any, was woken and consumed.
        #[cfg(test)]
        host_test_support::model_stop(
            carrick_model::service_park_view::ParkStop::Retired { adopt: false },
            self.runtime,
            self.record,
            None,
        );
        self.require_service_park_ended(NativeServiceQuarantine::TerminalServiceParked)
            .map_err(|_| {
                NativeFailure::ServiceQuarantined(NativeServiceQuarantine::TerminalServiceParked)
            })?;
        self.discard_rerun_answers();
        let page = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .map_err(|_| NativeFailure::Stale)?
            .native()
            .resources()
            .page;
        let entry = self.control.entry();
        let identity =
            carrick_core::terminal::ThreadTerminalIdentity::from_exit(self.binding, entry, status)
                .ok_or(NativeFailure::Stale)?;
        let custody = carrick_core::terminal::TerminalCustody::<
            carrick_core::terminal::Thread,
            carrick_core::terminal::Live,
        >::admitted(identity)
        .begin();
        if entry.is_none() && self.service.entryless_retirement(page) != EntrylessRetirement::Ring {
            if !ProcessNative::route_host_thread_exit(self, custody.route_to_host()) {
                return Err(NativeFailure::Stale);
            }
            self.runtime
                .graph
                .lock()
                .pending
                .remove_member_child_waits(&self.key, core::ptr::from_ref(self.control).addr());
            return Ok(LifecycleOutcome::HostCustody);
        }
        let (custody, mut membership) = match custody.reserve_member(page, self.control) {
            Ok(owned) => owned,
            Err((
                custody,
                carrick_core::lifecycle::MemberMembershipError::AlreadyTerminal
                | carrick_core::lifecycle::MemberMembershipError::InFlight,
            )) => {
                if !ProcessNative::route_host_thread_exit(self, custody.route_to_host()) {
                    return Err(NativeFailure::Stale);
                }
                self.runtime
                    .graph
                    .lock()
                    .pending
                    .remove_member_child_waits(&self.key, core::ptr::from_ref(self.control).addr());
                return Ok(LifecycleOutcome::HostCustody);
            }
            Err(_) => return Err(NativeFailure::Quarantined),
        };
        // Vacate this slot's predecessor address space and retire its zone
        // record BEFORE publishing membership completion (`membership.publish`)
        // and the exact host retirement receipt so a winning exec owner cannot
        // observe readiness and unregister the predecessor CR3/TTBR0 while this
        // vCPU still runs on it (#3435).
        self.service.vacate_terminal_space(self.source)?;
        let receipt = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = custody.retire_zone_current(
                self.control,
                &mut membership,
                self.binding,
                self.source,
                self.record.id,
                &passes,
            );
            self.service.send_owed_passes(passes);
            owed
        }
        .map_err(|_| NativeFailure::Quarantined)?;
        self.service.release_terminal_space(self.source);
        let host_receipt = member_host_identity(page, self.control)?;
        {
            let mut graph = self.runtime.graph.lock();
            if let Some(entry) = entry {
                carrick_core::lifecycle::retire_cancelled_pool_member(
                    page,
                    entry,
                    self.control,
                    membership,
                )
                .map_err(|_| NativeFailure::Quarantined)?;
            } else {
                membership.publish();
            }
            // Publish the exact retirement receipt under the graph lock
            // alongside `live_members` decrement so a winning exec thread
            // waking from `park_exec_closing` can fold this member before
            // validating sole membership (#3435).
            page.publish_exact_host_retirement(self.control, host_receipt.retirement());
            graph
                .pending
                .remove_member_child_waits(&self.key, core::ptr::from_ref(self.control).addr());
        }
        self.retire_thread_verdict(custody.into_verdict(page));
        self.current
            .linux
            .mark_native_terminal_work(self.source.slot);
        self.lifecycle_admission_settled()
            .map_err(|_| NativeFailure::Quarantined)?;
        self.handoff = Some(receipt);
        Ok(LifecycleOutcome::Transferred {
            progress: carrick_core::Served::Idle,
            result: SyscallResult::new(0),
        })
    }

    /// The ISA execution lane's single checkpoint after selecting a parked
    /// record. The owner consumes its continuation before any EL0 return.
    #[inline(never)]
    pub fn resume_checkpoint(
        &mut self,
        checkpoint: impl FnOnce(
            &mut Self,
        )
            -> Result<Option<NativeResume>, carrick_core_abi::NativeRunFailureCause>,
    ) -> Result<NativeResume, carrick_core_abi::NativeRunFailureCause> {
        let previous_venue = core::mem::replace(
            &mut self.exit_venue,
            service::EntryExitVenue::SchedulerResume,
        );
        let record = self.source.zone.record(self.record.id);
        let host_owned = !record.is_native_owned() && record.requires_native_entry();
        let result = self
            .resume_owned_checkpoint()
            .and_then(|resumed| self.finish_host_resume(resumed, host_owned, checkpoint));
        self.exit_venue = previous_venue;
        result
    }

    // Physical reply application has returned before final signal/service
    // publication descends. Keep those stage-local values off its stack.
    #[inline(never)]
    fn finish_host_resume(
        &mut self,
        resumed: NativeResume,
        host_owned: bool,
        checkpoint: impl FnOnce(
            &mut Self,
        )
            -> Result<Option<NativeResume>, carrick_core_abi::NativeRunFailureCause>,
    ) -> Result<NativeResume, carrick_core_abi::NativeRunFailureCause> {
        let record = self.source.zone.record(self.record.id);
        // A borrowed ring continuation must return its completed context to
        // the host executor. Returning it directly to EL0 would leave the next
        // host syscall on a hostless vCPU. Native births keep their ring lane.
        if host_owned
            && !record.requires_native_entry()
            && !record.holds_custody()
            && matches!(
                resumed,
                NativeResume::Returned(_)
                    | NativeResume::RetrySavedSyscall
                    | NativeResume::RetrySyscall
                    | NativeResume::NoPending
            )
        {
            match resumed {
                NativeResume::Returned(result) => {
                    self.words.set_syscall_return(result.raw() as u64)
                }
                // A saved retry already names its syscall instruction, as
                // both ISAs' ring resumes read it (#2851).
                NativeResume::RetrySyscall => self.words.restart_syscall(),
                _ => {}
            }
            if self.current.linux.has_pending_host_work() {
                // The completed syscall remains authoritative while real
                // carrier work drains. Its ACK re-enters this same member's
                // signal checkpoint; UserReturn would bypass that owner.
                return self
                    .begin_return_work()
                    .or_else(|error| self.resume_not_now(error));
            }
            // A host executor excludes this native SignalOwner from its own
            // delivery pass. Settle the exact member's return before publishing
            // UserReturn; signal parking/termination retains its own handoff.
            if let Some(outcome) = checkpoint(self)? {
                return Ok(outcome);
            }
            let signal_work_deferred = core::mem::take(&mut self.signal_work_deferred);
            if signal_work_deferred || self.current.linux.has_pending_host_work() {
                // A producer may publish real work while the signal owner
                // checks its return. Keep this exact completed context until
                // that work's ACK permits the native checkpoint again.
                return self
                    .begin_return_work()
                    .or_else(|error| self.resume_not_now(error));
            }
            // SAFETY: this admitted lane still owns this exact OnCpu record.
            // Publish the final words before handing its custody to the host.
            unsafe {
                *record.ctx_mut() = *self.words;
            }
            self.handoff = {
                let passes = carrick_sched_core::OwedPasses::new();
                let owed = carrick_core::entry::yield_current_to_host(
                    self.binding,
                    self.source,
                    self.record.id,
                    &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    },
                    &passes,
                );
                self.service.send_owed_passes(passes);
                owed
            }
            .ok();
            if self.take_handoff_receipt().is_none() {
                return Err(NativeFailure::Quarantined.run_failure_reason().at_caller());
            }
            self.current.linux.mark_pending_host_work();
            return Ok(NativeResume::Left(None));
        }
        Ok(resumed)
    }

    /// Contention met while resuming a retained continuation is "not now"
    /// (#2306): the continuation stays retained and leaves through the owner
    /// checkpoint, whose next entry reruns it, as a retained IPC refusal
    /// does. Only a refusal with an answer stops the run.
    /// A failure names the resume that met it (#2853).
    #[track_caller]
    fn resume_not_now(
        &mut self,
        error: NativeProcessError,
    ) -> Result<NativeResume, carrick_core_abi::NativeRunFailureCause> {
        let site = core::panic::Location::caller();
        match error.failure() {
            Ok(failure) => Err(failure.run_failure_reason().at(site)),
            Err(_) => self
                .yield_owner_checkpoint(OwnerEntry::Syscall)
                .map_err(|failure| failure.run_failure_reason().at(site)),
        }
    }

    /// The resumed child's pending CLONE_CHILD_SETTID store, kept off the
    /// owned checkpoint's frame: a drained copyout and a rerun wait descend
    /// beneath that frame (#3093). `Some`: the checkpoint ends here.
    #[inline(never)]
    fn resume_pending_child_tid(
        &mut self,
    ) -> Result<Option<NativeResume>, carrick_core_abi::NativeRunFailureCause> {
        // CLONE_CHILD_SETTID is an effect in the child's MM. The selected
        // record now owns that MM, and no EL0 instruction has resumed yet.
        let pending = {
            let graph = self.runtime.graph.lock();
            let resources = graph
                .owner
                .task(self.key)
                .map_err(|_| NativeFailure::Stale.run_failure_reason().at_caller())?
                .native()
                .resources();
            resources
                .pending_child_tid
                .map(|address| (resources.mm.clone(), address))
        };
        if let Some((mm, address)) = pending {
            // Linux ignores a fault while storing CLONE_CHILD_SETTID in the
            // child, and a stale admission never repeats the store. Contention
            // is "not now": the store stays pending and the child, which has
            // run no EL0 instruction, reruns this checkpoint (#2306).
            match self
                .service
                .copy_signal_bytes(&mm, address, &self.calling_tid.to_ne_bytes())
                .map_err(NativeProcessError::failure)
            {
                Ok(()) | Err(Ok(NativeFailure::Fault | NativeFailure::Stale)) => {}
                Err(Ok(failure)) => return Err(failure.run_failure_reason().at_caller()),
                Err(Err(contention)) => {
                    return self.resume_not_now(contention.into()).map(Some);
                }
            }
            self.runtime
                .graph
                .lock()
                .owner
                .task_mut(self.key)
                .map_err(|_| NativeFailure::Stale.run_failure_reason().at_caller())?
                .native_mut()
                .resources_mut()
                .pending_child_tid = None;
        }
        Ok(None)
    }

    #[inline(never)]
    fn resume_owned_checkpoint(
        &mut self,
    ) -> Result<NativeResume, carrick_core_abi::NativeRunFailureCause> {
        let syscall_retry = match self.words.saved_syscall_pc() {
            Some(carrick_sched_core::SavedSyscallPc::AtSyscall) => NativeResume::RetrySavedSyscall,
            Some(carrick_sched_core::SavedSyscallPc::AfterSyscall) => NativeResume::RetrySyscall,
            None => return Err(NativeFailure::Quarantined.run_failure_reason().at_caller()),
        };
        if let Some(result) = self.resume_exec_closing() {
            return result.or_else(|error| self.resume_not_now(error));
        }
        if let Some(result) = self.resume_service() {
            let result = match self.drain_copyout(result) {
                Ok(result) => result,
                Err(error) => return self.resume_not_now(error),
            };
            match result {
                NativeResume::NoPending => {}
                NativeResume::RetrySavedSyscall => return Ok(NativeResume::RetrySavedSyscall),
                NativeResume::RetrySyscall => return Ok(NativeResume::RetrySyscall),
                NativeResume::Left(status) => {
                    if self.take_handoff_receipt().is_none() {
                        return Ok(NativeResume::Invalid);
                    }
                    return Ok(NativeResume::Left(status));
                }
                resumed => return Ok(resumed),
            }
        }
        if let Some(resumed) = self.resume_pending_child_tid()? {
            return Ok(resumed);
        }
        let outcome = self.resume_pending_lifecycle();
        if let Some(reason) = self.take_run_failure() {
            return Err(reason);
        }
        match outcome {
            // The thread-stock park token has the adapter shape, so the stock
            // owner consumes its exact token before the generic IPC retry
            // below could leave it attached to the resumed clone caller.
            None => match self.resume_thread_stock_wait()? {
                // Adapter preparation and anonymous edits both retain a saved
                // syscall across a queue wake. Anonymous replay owns no IPC
                // adapter pin, so classify its operation independently.
                NativeResume::NoPending
                    if matches!(
                        self.source
                            .zone
                            .record(self.record.id)
                            .object_operation_kind(),
                        Some(
                            carrick_sched_core::object_wait::OperationKind::Adapter
                                | carrick_sched_core::object_wait::OperationKind::AnonymousEdit
                        )
                    ) =>
                {
                    Ok(syscall_retry)
                }
                resumed => Ok(resumed),
            },
            Some(LifecycleOutcome::Returned { result, .. }) => Ok(NativeResume::Returned(result)),
            // A contended fork reruns its saved clone SVC.
            Some(LifecycleOutcome::Redispatch) => Ok(syscall_retry),
            Some(LifecycleOutcome::HostCustody) => {
                // An adopted host member has no pool entry to retire in the
                // ring. Its cancelled fault has completed, but its exact host
                // terminal owner still owes Kernel thread retirement.
                self.handoff = {
                    let passes = carrick_sched_core::OwedPasses::new();
                    let owed = carrick_core::entry::yield_current_to_host(
                        self.binding,
                        self.source,
                        self.record.id,
                        &|owned| {
                            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                        },
                        &passes,
                    );
                    self.service.send_owed_passes(passes);
                    owed
                }
                .ok();
                if self.take_handoff_receipt().is_none() {
                    return Err(NativeFailure::Quarantined.run_failure_reason().at_caller());
                }
                self.current.linux.mark_pending_host_work();
                Ok(NativeResume::Left(None))
            }
            Some(LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                ..
            }) => {
                if self.take_handoff_receipt().is_none() {
                    return Ok(NativeResume::Invalid);
                }
                Ok(NativeResume::Left(self.take_root_exit()))
            }
            Some(_) => Ok(NativeResume::Invalid),
        }
    }

    // Keep record-park scratch out of the process-exit publication frame.
    #[inline(never)]
    fn park_pending_exit(
        &mut self,
        page: &ThreadLifecyclePage,
        channel: &Arc<WaitChannel>,
        entry: OwnerEntry,
    ) -> Result<Option<LifecycleOutcome>, NativeFailure> {
        let zone = self.source.zone;
        let record = zone
            .slot(self.source.slot)
            .current()
            .or_else(|| zone.slot(self.source.slot).host_record())
            .ok_or(NativeFailure::Quarantined)?;
        let start = carrick_core::entry::prepare_handoff(self.binding, self.source, record)
            .ok_or(NativeFailure::Quarantined)?;
        let address = WaitChannel::address(channel);
        let guard = zone.short_lock(
            ZoneTables::<C>::bucket_of_with_context(channel.mm, address),
            &NativeBucketWait {
                lifetime: core::marker::PhantomData,
                #[cfg(test)]
                probe: self.publication_wait_probe,
            },
        );
        // Settlement publishes under this same bucket. A claim which settled
        // before enrollment needs no wake; a later settlement owns our wake.
        let (is_owner, ready) = {
            let graph = self.runtime.graph.lock();
            let pending = graph.pending.exit(&self.key);
            let is_owner = pending
                .is_some_and(|pending| core::ptr::eq(pending.caller.control(), self.control));
            let ready = pending.is_some_and(|pending| pending.ready_or_record(page, is_owner));
            (is_owner, ready)
        };
        if !is_owner {
            drop(guard);
            // The host may still own this live member. Keep its installed
            // translation until the neutral owner licenses exact release;
            // then detach before the retirement receipt becomes visible.
            match {
                let passes = carrick_sched_core::OwedPasses::new();
                let owed = carrick_core::terminal::settle_losing_zone_current_before_release(
                    self.control,
                    self.binding,
                    self.source,
                    record,
                    || self.service.vacate_terminal_space(self.source),
                    &passes,
                );
                self.service.send_owed_passes(passes);
                owed
            }?
            .ok_or(NativeFailure::Quarantined)?
            {
                carrick_core::terminal::LosingMemberSettlement::HostCustody => {
                    // The host still owns a live record and may call this
                    // settlement again. Its slot remains reserved until the
                    // exact terminal publication permits Released below.
                    return Ok(Some(LifecycleOutcome::HostCustody));
                }
                carrick_core::terminal::LosingMemberSettlement::Released(receipt) => {
                    self.service.release_terminal_space(self.source);
                    self.current
                        .linux
                        .mark_native_terminal_work(self.source.slot);
                    self.retire_thread_identity(self.calling_tid);
                    // Wake a closing exec owner waiting for this entryless
                    // member to drain (`into_verdict` only notifies when
                    // `page.live() == 0`, while exec keeps its caller live,
                    // #3435).
                    self.lifecycle_admission_settled()
                        .map_err(|_| NativeFailure::Quarantined)?;
                    self.handoff = Some(receipt);
                    return Ok(Some(LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        result: SyscallResult::new(0),
                    }));
                }
            }
        }
        if ready {
            return Ok(None);
        }
        let sequence = zone.next_seq(record);
        zone.enqueue(&guard, record, sequence, channel.mm, address, u32::MAX, 0)
            .map_err(|_| NativeFailure::Quarantined)?;
        // SAFETY: the current record remains owned until its guarded park CAS.
        unsafe {
            *zone.record(record).ctx_mut() = *self.words;
            zone.record(record).publish_owner_continuation(entry);
        }
        let sequence = carrick_el1_abi::EntryRecordGeneration(sequence);
        let receipt = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = carrick_core::terminal::park_process_exit(start, &guard, sequence, &passes);
            self.service.send_owed_passes(passes);
            owed
        }
        .ok_or(NativeFailure::Quarantined)?;
        drop(guard);
        zone.clear_current(self.source.slot);
        self.handoff = Some(receipt);
        Ok(Some(LifecycleOutcome::Transferred {
            progress: carrick_core::Served::Idle,
            result: SyscallResult::new(0),
        }))
    }

    #[inline(never)]
    fn exit_owned(&mut self, status: u8) -> Result<LifecycleOutcome, NativeFailure> {
        self.exit_with_status(LinuxWaitStatus::exited(status), OwnerEntry::Syscall)
    }
    /// Host owner-wait cancellation is an irrevocable native fatal obligation,
    /// even if a sibling selected the process-directed SIGKILL first.
    pub fn cancel_owner_wait(&mut self) -> Result<LifecycleOutcome, NativeFailure> {
        self.exit_with_signal(carrick_signal_core::policy::Signal::KILL)
    }
    pub fn exit_with_signal(
        &mut self,
        signal: carrick_signal_core::policy::Signal,
    ) -> Result<LifecycleOutcome, NativeFailure> {
        let carrick_signal_core::policy::Delivery::Terminate { .. } =
            carrick_signal_core::policy::default_delivery(signal)
        else {
            return Err(NativeFailure::Invalid);
        };
        // Default delivery describes whether the signal is core-class, not
        // whether a core was published. This native owner writes no core file;
        // Linux WCOREDUMP/CLD_DUMPED must not claim one on either ISA.
        let wait_status = LinuxWaitStatus::signaled(signal.number() as u8, false);
        self.exit_with_status(wait_status, OwnerEntry::Exception)
    }
    #[inline(never)]
    fn begin_closing(
        &mut self,
        operation: PendingCloseOperation<'a>,
    ) -> Result<(&'a ThreadLifecyclePage, Arc<WaitChannel>), NativeFailure> {
        self.discard_rerun_answers();
        let incoming_exec = matches!(&operation, PendingCloseOperation::Exec(_));
        let member_status = match &operation {
            PendingCloseOperation::Exit { status, .. } => status.to_termination_status(),
            PendingCloseOperation::Exec(_) => {
                carrick_sched_core::process::TerminationStatus::signaled(9, false)
            }
        };
        let registry = self.runtime.registry.get();
        let address = self
            .runtime
            .task_binding(self.key)
            .ok_or(NativeFailure::Stale)?
            .address;
        // Adoption holds this lock through graph publication. Keep it while
        // closing the gate and taking the authoritative member snapshot.
        let registry_state = registry.map(|registry| registry.state.lock());
        #[cfg(test)]
        {
            let hook = self.runtime.closing_race_hook.lock().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let mut adopted = Vec::new();
        let mut member_notification = None;
        let mut member_host_fallback = None;
        let mut cancelled_exec = None;
        let mut refused_exec = None;
        let (page, channel, first_close) = {
            let mut graph = self.runtime.graph.lock();
            let upgraded = if matches!(&operation, PendingCloseOperation::Exit { .. })
                && graph.pending.exec(&self.key).is_some()
            {
                graph.pending.remove_exit(&self.key)
            } else {
                None
            };
            let upgraded_channel = upgraded.as_ref().map(|pending| pending.channel.clone());
            let upgraded_exec = upgraded_channel.is_some();
            if let Some(PendingExit {
                operation: PendingCloseOperation::Exec(exec),
                ..
            }) = upgraded
            {
                cancelled_exec = Some(exec);
            }
            let first_close = upgraded_exec || !graph.pending.has_exit(&self.key);
            let is_owner = first_close
                || graph
                    .pending
                    .exit(&self.key)
                    .is_some_and(|pending| core::ptr::eq(pending.caller.control(), self.control));
            let row = graph
                .owner
                .task_mut(self.key)
                .map_err(|_| NativeFailure::Stale)?;
            if is_owner {
                row.select_exit_thread(self.calling_tid)
                    .map_err(|_| NativeFailure::Stale)?;
            } else {
                row.credentials_for(self.calling_tid)
                    .map_err(|_| NativeFailure::Stale)?;
            }
            let page = row.native().resources().page;
            if first_close {
                let resources = row.native_mut().resources_mut();
                resources.interrupted_child_waits.clear();
                resources.pending_signal_deliveries.clear();
                resources.map_stash.clear();
                let admission = match &operation {
                    PendingCloseOperation::Exit { .. } => {
                        PendingCloseAdmission::Exit(carrick_core::terminal::TerminalCustody::<
                            carrick_core::terminal::Process,
                            carrick_core::terminal::Live,
                        >::close_admission(page))
                    }
                    PendingCloseOperation::Exec(_) => {
                        PendingCloseAdmission::Exec(carrick_core::terminal::TerminalCustody::<
                            carrick_core::terminal::Process,
                            carrick_core::terminal::Live,
                        >::close_exec_admission(
                            page
                        ))
                    }
                };
                thread_stock::drain_closed(resources)?;
                // Already admitted sibling retirement still needs its own
                // exact-record cancellation binding. Pre-live claims are
                // refused by thread_spawned after this terminal close.
                if page.live() == 0 {
                    return Err(NativeFailure::Quarantined);
                }
                let channel = upgraded_channel.unwrap_or_else(|| {
                    Arc::new(WaitChannel {
                        generation: ProcessWake::new(),
                        mm: self.binding.mm.raw(),
                    })
                });
                if let Some(state) = registry_state.as_deref() {
                    adopted = NativeProcessRegistry::adopted_members(
                        state,
                        self.runtime,
                        self.key,
                        self.binding,
                        page,
                    )?;
                }
                let mut outstanding = Vec::with_capacity(MEMBER_SET_CAPACITY);
                let mut pool = Vec::new();
                // The graph retains exact member controls across pool-entry
                // reap and restock. Snapshot them before the recyclable page
                // scan, including members that subsequently retire on host.
                let graph_controls: Vec<_> = graph
                    .owner
                    .task(self.key)
                    .map_err(|_| NativeFailure::Stale)?
                    .native()
                    .resources()
                    .members
                    .iter()
                    .map(|member| (member.control.control(), member.expected_host))
                    .collect();
                for (control, expected_host) in graph_controls {
                    let Some(entry) = control.entry() else {
                        continue;
                    };
                    if self.control.entry() == Some(entry)
                        || carrick_el1_abi::Lifecycle::expected_exit_receipt(
                            page,
                            control,
                            Some(entry),
                        ) == carrick_core::lifecycle::ExpectedExitReceipt::AlreadyExited
                    {
                        continue;
                    }
                    pool.push(entry);
                    outstanding.push(OutstandingExitReceipt::Pool {
                        entry,
                        control: retain_member_control(control)?,
                        expected_host,
                    });
                }
                for index in 0..carrick_el1_abi::Lifecycle::entry_count(page) {
                    if let Some((generation, _)) = page.state(index) {
                        let entry = carrick_el1_abi::EntryRef::new(index as u32, generation);
                        if page.pool_control_disposition(entry)
                            == carrick_core::lifecycle::PoolControlDisposition::Released
                            || self.control.entry() == Some(entry)
                            || pool.contains(&entry)
                        {
                            continue;
                        }
                        let expected_host = pool_host_identity(page, entry);
                        if page.pool_control_disposition(entry)
                            == carrick_core::lifecycle::PoolControlDisposition::Released
                        {
                            continue;
                        }
                        let expected_host = expected_host?;
                        let Some(address) =
                            page.control_address(entry).filter(|address| *address != 0)
                        else {
                            continue;
                        };
                        // SAFETY: an active exact entry pins its control
                        // allocation through Closing's member snapshot.
                        let control = unsafe { &*(address as *const ThreadControlSlot) };
                        #[cfg(test)]
                        {
                            let hook = self.runtime.pool_control_hook.lock().take();
                            if let Some(hook) = hook {
                                hook();
                            }
                        }
                        if page.pool_control_disposition(entry)
                            == carrick_core::lifecycle::PoolControlDisposition::Released
                            || control.entry() != Some(entry)
                            || carrick_el1_abi::Lifecycle::expected_exit_receipt(
                                page,
                                control,
                                Some(entry),
                            ) == carrick_core::lifecycle::ExpectedExitReceipt::AlreadyExited
                        {
                            continue;
                        }
                        let retained = match retain_member_control(control) {
                            Ok(retained) => retained,
                            Err(error) => {
                                // Retirement can win after the state/address
                                // read. A recycled incarnation is no longer
                                // part of this page snapshot.
                                if page.pool_control_disposition(entry)
                                    == carrick_core::lifecycle::PoolControlDisposition::Released
                                {
                                    continue;
                                }
                                return Err(error);
                            }
                        };
                        #[cfg(test)]
                        {
                            let hook = self.runtime.pool_retained_hook.lock().take();
                            if let Some(hook) = hook {
                                hook();
                            }
                        }
                        if page.pool_control_disposition(entry)
                            == carrick_core::lifecycle::PoolControlDisposition::Released
                            || control.entry() != Some(entry)
                            || carrick_el1_abi::Lifecycle::expected_exit_receipt(
                                page,
                                control,
                                Some(entry),
                            ) == carrick_core::lifecycle::ExpectedExitReceipt::AlreadyExited
                        {
                            continue;
                        }
                        pool.push(entry);
                        outstanding.push(OutstandingExitReceipt::Pool {
                            entry,
                            control: retained,
                            expected_host,
                        });
                    }
                }
                for (birth, control, _, retirement) in &adopted {
                    let control = retain_member_control(control)?;
                    if self.service.entryless_retirement(page) == EntrylessRetirement::Ring
                        && control.entry().is_none()
                    {
                        outstanding.push(OutstandingExitReceipt::RingEntryless {
                            birth: *birth,
                            control,
                            retirement: retirement.clone(),
                        });
                    } else {
                        outstanding.push(OutstandingExitReceipt::Adopted {
                            birth: *birth,
                            control,
                        });
                    }
                }
                for index in 0..carrick_el1_abi::THREAD_POOL_ENTRIES {
                    let Some(identity) = page.host_birth_identity(index) else {
                        continue;
                    };
                    if page.host_birth_receipt_returned(index) {
                        continue;
                    };
                    if self.control.host_birth_identity() == Some(identity) {
                        continue;
                    }
                    outstanding.push(OutstandingExitReceipt::HostBorn { identity, index });
                }
                // A fixture with no pool candidate uses the same one-shot
                // hook at the completed snapshot boundary.
                #[cfg(test)]
                {
                    let hook = self.runtime.pool_control_hook.lock().take();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                let bindings = outstanding
                    .iter()
                    .filter_map(|receipt| match receipt {
                        OutstandingExitReceipt::Pool { .. } => None,
                        OutstandingExitReceipt::Adopted { birth, .. } => Some(*birth),
                        OutstandingExitReceipt::RingEntryless { birth, .. } => Some(*birth),
                        OutstandingExitReceipt::HostBorn { identity, .. } => Some(*identity),
                    })
                    .collect();
                // Every fallible retain precedes consumption. A refusal
                // drops preparation with admission still closed and no begun
                // claim or caller live unit consumed.
                let caller = retain_member_control(self.control)?;
                let custody = match (&operation, admission) {
                    (
                        PendingCloseOperation::Exit { status, .. },
                        PendingCloseAdmission::Exit(admission),
                    ) => carrick_core::terminal::TerminalCustody::<
                        carrick_core::terminal::Process,
                        carrick_core::terminal::Live,
                    >::begin_exit(
                        admission, self.key, address, status.to_termination_status()
                    )
                    .map_err(|_| NativeFailure::Quarantined)?,
                    (PendingCloseOperation::Exec(_), PendingCloseAdmission::Exec(admission)) => {
                        carrick_core::terminal::TerminalCustody::<
                            carrick_core::terminal::Process,
                            carrick_core::terminal::Live,
                        >::begin_exec(admission, self.key, address)
                    }
                    _ => return Err(NativeFailure::Quarantined),
                };
                let carrick_core::terminal::RetirementVerdict::CancelMembers { members, .. } =
                    custody.cancel_members(pool, bindings)
                else {
                    unreachable!("process closing always cancels members")
                };
                for receipt in &outstanding {
                    match receipt {
                        OutstandingExitReceipt::Pool { control, .. }
                        | OutstandingExitReceipt::Adopted { control, .. }
                        | OutstandingExitReceipt::RingEntryless { control, .. } => {
                            control.commit_registration();
                            // A loaded host member can be computing with no
                            // live zone record. Publish every exact request
                            // before exit_wait makes the host wake batch visible.
                            control.control().request_host_exit();
                        }
                        OutstandingExitReceipt::HostBorn { index, .. } => {
                            page.request_host_birth_cancel(*index);
                        }
                    }
                }
                let wake = Some(ExitWakeCustody {
                    channel: channel.clone(),
                });
                graph.pending.insert_exit(
                    self.key,
                    PendingExit {
                        operation,
                        caller,
                        channel,
                        wake,
                        outstanding,
                        members,
                        custody: Some(custody),
                        editor_wait: None,
                    },
                );
            } else if incoming_exec {
                let PendingCloseOperation::Exec(exec) = operation else {
                    return Err(NativeFailure::Quarantined);
                };
                refused_exec = Some(Box::new(exec));
            } else if !is_owner {
                let joined = self.join_close_as_losing_member(page, member_status)?;
                member_notification = joined.notification;
                member_host_fallback = joined.host_fallback;
            }
            (
                page,
                graph
                    .pending
                    .exit(&self.key)
                    .ok_or(NativeFailure::Quarantined)?
                    .channel
                    .clone(),
                first_close,
            )
        };
        drop(registry_state);
        if let Some(identity) = member_host_fallback {
            self.route_losing_member_to_host(identity)?;
        }

        if let Some(exec) = cancelled_exec {
            let cancelled = self.service.cancel_exec_successor(exec.receipt);
            let released = self.release_service_claim(exec.pending.claim);
            cancelled?;
            released?;
        }
        if let Some(exec) = refused_exec {
            let cancelled = self.service.cancel_exec_successor(exec.receipt);
            let released = self.release_service_claim(exec.pending.claim);
            // The process-closing owner already retained this exact member.
            // It must enter that lifecycle continuation and never return the
            // losing exec to the predecessor image.
            unsafe {
                self.source
                    .zone
                    .record(self.record.id)
                    .publish_owner_continuation(OwnerEntry::Syscall);
            }
            cancelled?;
            released?;
        }
        #[cfg(test)]
        if first_close {
            let hook = self.runtime.closing_race_hook.lock().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        if first_close {
            #[cfg(test)]
            if let Some(hook) = self.runtime.service_cancel_hook.lock().take() {
                hook();
            }
            let service_records: Vec<_> = {
                let graph = self.runtime.graph.lock();
                graph
                    .owner
                    .task(self.key)
                    .map_err(|_| NativeFailure::Quarantined)?
                    .native()
                    .resources()
                    .members
                    .iter()
                    .map(|member| member.record)
                    .collect()
            };
            for record in service_records {
                // Abandon any retained fork intent for closing members before
                // cancelling or interrupting them so deferred editors unblock
                // immediately (#3633).
                self.runtime
                    .abandon_record_fork_intent(record, self.source.slot);
                // The terminal request is already published for each exact
                // member. Use the same owned interrupt as signal arrival:
                // cancel retained services, interrupt a plain futex park, or
                // kick the CPU holding a running record. No signal is queued.
                if record == self.record {
                    self.runtime
                        .cancel_service(record, self.source.slot, self.service)?;
                } else {
                    self.interrupt_member_record(record)?;
                }
            }
            // Both exit and exec destroy every other thread in the group.
            // In particular, a vfork lender can be parked on the process
            // channel while its sibling execs. Its host-exit request is not
            // enough by itself: publish that channel so it retires and the
            // exec owner can finish the sibling drain while the vfork child
            // keeps running on the old MM.
            self.publish_member_wait_channels()?;
            // Native exception owners must have their cancellation checkpoint
            // queued before the host can admit its one-shot terminal wake batch.
            page.publish_exit_wait(self.binding.mm, WaitChannel::address(&channel));
            if let Some(notification) =
                carrick_el1_abi::Lifecycle::exit_reservation_notification(page)
            {
                let effects = notification.publish(
                    self.source.zone,
                    self.source.slot,
                    &NativeBucketWait {
                        lifetime: core::marker::PhantomData,
                        #[cfg(test)]
                        probe: self.publication_wait_probe,
                    },
                );
                self.service.wake_effects(effects);
            }
            // Closing requests host retirement; it does not retire live zone
            // records. A deferred control wake is owned by that record's vCPU
            // or producer until its handback reaches the host continuation.
            // Force the boundary that dispatches the one-shot member wakes.
            self.current.linux.mark_pending_host_work();
        }
        if let Some(notification) = member_notification {
            publish_terminal_notification(
                &notification,
                self.source.zone,
                self.source.slot,
                &NativeBucketWait {
                    lifetime: core::marker::PhantomData,
                    #[cfg(test)]
                    probe: self.publication_wait_probe,
                },
            );
        }
        Ok((page, channel))
    }

    /// Clear and wake the exiting caller's CLONE_CHILD_CLEARTID word once.
    /// `Some` means contention left through the owner checkpoint.
    fn clear_exit_child_tid(
        &mut self,
        entry: OwnerEntry,
    ) -> Result<Option<LifecycleOutcome>, NativeFailure> {
        let clear_child_tid = self.control.clear_child_tid();
        if clear_child_tid != 0 {
            let mm = self
                .runtime
                .graph
                .lock()
                .owner
                .task(self.key)
                .map_err(|_| NativeFailure::Stale)?
                .native()
                .resources()
                .mm
                .clone();
            let cleared = match self
                .service
                .copy_signal_bytes(&mm, UserVa::new(clear_child_tid), &0_u32.to_ne_bytes())
                .map_err(NativeProcessError::failure)
            {
                Ok(()) => true,
                // Linux skips the wake when the store faults.
                Err(Ok(_)) => false,
                // "Not now" (#2306): the close custody and this tid stay
                // retained; the owner's next entry reruns the exit from the
                // top, which is idempotent for its owner, and stores again.
                Err(Err(_)) => {
                    self.yield_owner_checkpoint(entry)?;
                    return Ok(Some(LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        result: SyscallResult::new(0),
                    }));
                }
            };
            if cleared
                && let Some(key) = carrick_personality_linux::sched::MmFutexKey::shared_private(
                    UserVa::new(clear_child_tid),
                )
            {
                let zone = self.source.zone;
                let guard = zone.short_lock(
                    ZoneTables::<C>::bucket_of_with_context(
                        self.binding.mm.raw(),
                        key.scheduler_address(),
                    ),
                    &NativeBucketWait {
                        lifetime: core::marker::PhantomData,
                        #[cfg(test)]
                        probe: self.publication_wait_probe,
                    },
                );
                let mut effects = WakeEffects::default();
                zone.wake_placed(
                    guard,
                    self.binding.mm.raw(),
                    key.scheduler_address(),
                    carrick_personality_linux::thread::CHILD_TID_WAKE_MASK,
                    carrick_personality_linux::thread::CHILD_TID_WAKE_COUNT,
                    self.source.slot,
                    &mut effects,
                );
                self.service.wake_effects(effects);
            }
            if cleared {
                self.control.set_clear_child_tid(0);
            }
        }
        Ok(None)
    }

    /// Run the fork abort this exiting process owes (#3250). Every member
    /// has retired, so no fork of this process will run it. Contention is
    /// "not now", as for the child-tid store: the close custody stays
    /// retained, and the owner's next entry reruns the exit from the top.
    fn exit_owed_fork_abort(
        &mut self,
        entry: OwnerEntry,
    ) -> Result<Option<LifecycleOutcome>, NativeFailure> {
        if self.run_owed_fork_abort().is_ok() {
            return Ok(None);
        }
        self.yield_owner_checkpoint(entry)?;
        Ok(Some(LifecycleOutcome::Transferred {
            progress: carrick_core::Served::Idle,
            result: SyscallResult::new(0),
        }))
    }

    fn clear_exit_editor_wait(&self, key: carrick_sched_core::object_wait::ObjectWaitKey) {
        if let Some(pending) = self.runtime.graph.lock().pending.exit_mut(&self.key)
            && pending.editor_wait == Some(key)
        {
            pending.editor_wait = None;
        }
    }

    /// Quiesce any active `SpaceEditor` on a child MM this exiting process is
    /// about to retire (#4170 P0-1): observe `SpaceWaitCause::Editor`, and if
    /// an editor is still held, park this exit owner on
    /// `SpaceWaitCause::Editor` in `zone.object_wait` (releasing its execution
    /// slot; zero host polling). When the holder drops `SpaceEditor`, it
    /// publishes `SpaceWaitCause::Editor` and wakes this owner to rerun
    /// `exit_with_status`.
    ///
    /// The space gate stays open here (#4226). A closed space is never
    /// installed again ([`carrick_sched_core::VacatedSpace::Retiring`]), and
    /// the parked owner's CPU leaves the MM while it waits; the woken owner
    /// must install the MM again to finish its exit. Only `retire_mm` closes
    /// the gate, while this owner runs on the MM and with no park after it.
    /// An editor admitted before that close is "not now" for the
    /// retirement, as for any retirement: AArch64 op 5 answers
    /// `ChildRetireOutcome::QuarantinedDeferredPoolRelease`, the retired-space
    /// drain keeps the entry queued while `Reservations::retire_final`
    /// refuses `Busy` for a foreign editor on the closed space, and the x86
    /// CPL0 host release waits for `Unpublish`.
    #[inline(never)]
    fn quiesce_exit_mm_editor(
        &mut self,
        page: &ThreadLifecyclePage,
        entry: OwnerEntry,
    ) -> Result<Option<LifecycleOutcome>, NativeFailure> {
        use carrick_sched_core::object_wait::{
            ObjectStateSnapshot, ObjectWaitError, OperationToken,
        };
        use carrick_sched_core::spaces::notification::SpaceWaitCause;
        let Some(mm_nonzero) = core::num::NonZeroU64::new(self.binding.mm.raw()) else {
            return Ok(None);
        };
        let Some(mm_key) = carrick_el1_abi::ReservationMm::new(mm_nonzero.get()) else {
            return Ok(None);
        };
        let ready_to_retire = {
            let graph = self.runtime.graph.lock();
            let receipts_ready = graph
                .pending
                .exit(&self.key)
                .is_some_and(|pending| pending.completed_receipts(page).is_some());
            receipts_ready
                && graph
                    .vfork_loans
                    .exit_will_retire_mm(self.key, mm_key, false)
        };
        if !ready_to_retire {
            return Ok(None);
        }
        let zone = self.source.zone;
        let Some(index) = zone.spaces.find(mm_nonzero.get()) else {
            return Ok(None);
        };
        if zone.spaces.active_editor(index).is_none() {
            return Ok(None);
        }
        let Some(space_entry) = zone.space_entry(mm_nonzero) else {
            return if zone.spaces.active_editor(index).is_some() {
                Err(NativeFailure::Quarantined)
            } else {
                Ok(None)
            };
        };
        let Ok(source) = space_entry.live_notifications() else {
            // An active editor on a space without live notifications cannot
            // publish `SpaceWaitCause::Editor` to wake a parked waiter; never
            // yield an un-enrolled checkpoint (#4170 P0-1).
            return if zone.spaces.active_editor(index).is_some() {
                Err(NativeFailure::Quarantined)
            } else {
                Ok(None)
            };
        };
        loop {
            let observed = source.observe(SpaceWaitCause::Editor);
            if zone.spaces.active_editor(index).is_none() {
                return Ok(None);
            }
            let key = source.key(SpaceWaitCause::Editor);
            let Some(token) = OperationToken::new(u64::from(key.index()), key.generation()) else {
                return Err(NativeFailure::Quarantined);
            };
            // SAFETY: `observed` was sampled from `source` before probing
            // `active_editor(index)` above; `park_object_record_rechecked`
            // revalidates both the revision and `active_editor(index).is_some()`
            // under the queue guard.
            let snapshot = unsafe { ObjectStateSnapshot::before_object_probe(observed) };
            let request = carrick_core::wait::ObjectParkRequest::owner_from_locked_snapshot(
                key, snapshot, token, entry,
            );
            let record = self.record;
            let parked = carrick_core::wait::park_object_record_rechecked(
                zone,
                self.source.slot,
                request,
                &|owned| {
                    crate::sched::object_wait::deliver_completion(zone, self.source.slot, owned);
                },
                || {
                    let mut graph = self.runtime.graph.lock();
                    let pending = graph
                        .pending
                        .exit_mut(&self.key)
                        .ok_or(ObjectWaitError::Stale)?;
                    if pending.editor_wait.is_some() {
                        return Err(ObjectWaitError::Occupied);
                    }
                    pending.editor_wait = Some(key);
                    // SAFETY: this slot owns the admitted native record and saved context.
                    unsafe {
                        *zone.record(record.id).ctx_mut() = *self.words;
                    }
                    Ok((record.id, false))
                },
                || zone.spaces.active_editor(index).is_some(),
            );
            match parked {
                Ok(mut parked) => {
                    self.handoff = parked.take_receipt();
                    return Ok(Some(LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        result: SyscallResult::new(0),
                    }));
                }
                Err((ObjectWaitError::Changed, _)) => {
                    self.clear_exit_editor_wait(key);
                    continue;
                }
                Err((ObjectWaitError::Occupied, _)) if self.host_requested_current() => {
                    self.clear_exit_editor_wait(key);
                    self.yield_owner_checkpoint(entry)?;
                    return Ok(Some(LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        result: SyscallResult::new(0),
                    }));
                }
                Err(_) => {
                    self.clear_exit_editor_wait(key);
                    return Err(NativeFailure::Quarantined);
                }
            }
        }
    }

    #[inline(never)]
    fn exit_with_status(
        &mut self,
        wait_status: LinuxWaitStatus,
        entry: OwnerEntry,
    ) -> Result<LifecycleOutcome, NativeFailure> {
        #[cfg(test)]
        host_test_support::model_stop(
            carrick_model::service_park_view::ParkStop::Retired { adopt: false },
            self.runtime,
            self.record,
            None,
        );
        self.require_service_park_ended(NativeServiceQuarantine::TerminalServiceParked)
            .map_err(|_| {
                NativeFailure::ServiceQuarantined(NativeServiceQuarantine::TerminalServiceParked)
            })?;
        let child_pid = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .map_err(|_| NativeFailure::Stale)?
            .metadata()
            .namespace_pid;
        let root_exit = self.is_root_process();
        let (page, channel) = self.begin_closing(PendingCloseOperation::Exit {
            status: wait_status,
            entry,
        })?;
        let settled = loop {
            if let Some(outcome) = self.park_pending_exit(page, &channel, entry)? {
                return Ok(outcome);
            }
            #[cfg(test)]
            {
                let hook = self.runtime.settle_race_hook.lock().take();
                if let Some(hook) = hook {
                    hook();
                }
            }
            // Every member has retired. Clear the caller's child tid while
            // the close custody is still retained, so contention can leave
            // and rerun this owner instead of dropping the store.
            if let Some(outcome) = self.clear_exit_child_tid(entry)? {
                return Ok(outcome);
            }
            // #3250: an abort this process owes runs while its MM is still
            // live, before the exit publishes, so the loan returns to stock.
            if let Some(outcome) = self.exit_owed_fork_abort(entry)? {
                return Ok(outcome);
            }
            // #4170 P0-1: if this exit will retire a child MM, park on
            // `SpaceWaitCause::Editor` while any editor holds it (releasing
            // execution capacity; never host polling). The gate stays open
            // so the woken owner can install its MM again (#4226).
            if !root_exit && let Some(outcome) = self.quiesce_exit_mm_editor(page, entry)? {
                return Ok(outcome);
            }
            let attempt = {
                let mut graph = self.runtime.graph.lock();
                let pending = graph
                    .pending
                    .exit_mut(&self.key)
                    .ok_or(NativeFailure::Quarantined)?;
                let receipts = pending.completed_receipts(page);
                let custody = pending.custody.take().ok_or(NativeFailure::Quarantined)?;
                let result = match receipts {
                    Some(receipts) => custody.settle(page, receipts),
                    None => Err(custody),
                };
                match result {
                    Ok(settled) => Some(Box::new(settled)),
                    Err(closing) => {
                        pending.custody = Some(closing);
                        None
                    }
                }
            };
            if let Some(settled) = attempt {
                break settled;
            }
            // A host retirement can claim its birth slot after the ready
            // check. Re-enrol on the channel and recheck under its lock.
        };
        let transaction = self
            .runtime
            .graph
            .lock()
            .serials
            .allocate()
            .ok_or(NativeFailure::Exhausted)?;
        let pid = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .ok()
            .map(|t| t.metadata().namespace_pid);
        {
            let mut graph = self.runtime.graph.lock();
            graph.pending.remove_process_operations(&self.key);
            graph.pending.remove_process_child_waits(&self.key);
        }
        if let Some(pid) = pid {
            let ipc = self.runtime.graph.lock().ipc.clone();
            let channels = ipc.lock().exit_process(pid);
            for ch in channels {
                self.wake_ipc_channel(ch);
            }
        }
        let (page, file_table, resources, published, lent) = {
            let mut graph = self.runtime.graph.lock();
            let row = graph
                .owner
                .task_mut(self.key)
                .map_err(|_| NativeFailure::Stale)?;
            row.select_exit_thread(self.calling_tid)
                .map_err(|_| NativeFailure::Stale)?;
            let page = row.native().resources().page;
            let file_table = row.native().resources().file_table;
            // #3799 step 6: a borrower's exit returns its record; it never
            // retires the MM it ran on.
            let lent = row.native_mut().resources_mut().vfork_lifecycle.take();
            let (resources, published) = match native_process_entry::publish_exit(
                &mut graph.owner,
                self.key,
                None,
                transaction,
                wait_status,
                || {
                    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
                    carrick_el1::isa::aarch64::check_process_stack(self.source.slot);
                },
            ) {
                Ok(published) => published,
                Err(_) => return Err(NativeFailure::Quarantined),
            };
            graph.pending.remove_exit(&self.key);
            (page, file_table, resources, published, lent)
        };
        let record = self
            .source
            .zone
            .slot(self.source.slot)
            .current()
            .or_else(|| self.source.zone.slot(self.source.slot).host_record())
            .ok_or(NativeFailure::Quarantined)?;
        self.handoff = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = settled.retire_caller_zone_current(
                self.control,
                self.binding,
                self.source,
                record,
                &passes,
            );
            self.service.send_owed_passes(passes);
            owed
        };
        if self.handoff.is_none() {
            return Err(NativeFailure::Quarantined);
        }
        if let Some(entry) = self.control.entry() {
            page.retire_closing_caller(entry)
                .map_err(|_| NativeFailure::Quarantined)?;
        }
        page.clear_exit_wait();
        page.clear_exit_reservation_wait();
        let permit = published
            .effects
            .cancel_members(|member| {
                if member.zone.live(member.record).is_some() {
                    let _ = {
                        let passes = carrick_sched_core::OwedPasses::new();
                        let owed = member.zone.claim_for_host(
                            member.record,
                            None,
                            Handback::Cancelled,
                            &NativeBucketWait {
                                lifetime: core::marker::PhantomData,
                                #[cfg(test)]
                                probe: self.publication_wait_probe,
                            },
                            &|owned| {
                                crate::sched::object_wait::deliver_host_completion(
                                    owned.zone(),
                                    owned,
                                )
                            },
                            &passes,
                        );
                        self.service.send_owed_passes(passes);
                        owed
                    };
                }
            })
            .map_err(|_| NativeFailure::Quarantined)?;
        // Graph removal (`publish_exit`) and member cancellation are complete.
        // Unregister from `NativeProcessRegistry` and release all
        // `MemberControlCustody` references (graph resources, registry member,
        // and this entry) BEFORE `retire_mm` quarantines the child's fork stock
        // and publishes slot absence (`leave_space`). Once slot absence is
        // published, a concurrent `fork()` on another CPU can reclaim and zero
        // or re-loan this child's `ThreadControlSlot` storage
        // (`window.clear(lifecycle)`), so a later `MemberControlCustody::drop`
        // (`fetch_sub(GRAPH_REFERENCE)`) would dirty the zeroed stock window
        // or underflow the next child's control word into `RESETTING`.
        if let Some(registry) = self.runtime.registry.get() {
            registry.unregister_process(self.runtime, self.key);
        }
        drop(published.retiring);
        drop(self._control_custody.take());
        // Only fork-born processes own stock to retire. The root is known by
        // graph position, not by the pid it shows in its namespace (a child
        // in a new PID namespace may show pid 1); it uses the root-exit
        // crossing instead. The MM is retired (stock quarantined, slot
        // absence published) before the parent is signalled or its wait
        // woken, as Linux releases the mm in exit_mm before exit_notify:
        // a parent that forks again as soon as its wait returns must find
        // this child's stock reclaimable, not still charged to a live MM.
        //
        // #3799 step 8: this is also where the process gives up its hold on
        // the MM, after its members are cancelled above, so a holder that
        // leaves later and retires the MM finds nothing of this process on
        // it but this CPU's own departure.
        self.release_exit_mm(resources, lent, root_exit)?;
        self.service.retire_fd_table(file_table);
        // A parent may scan without waiting for our notification. Publish
        // status readiness only after the child stock and slot absence are
        // retired, so that scan cannot admit a fork against charged stock.
        #[cfg(test)]
        if let Some(probe) = self.exit_notification_probe {
            probe();
        }
        self.notify_exit_parent(
            &permit,
            published.adopter,
            published.retirement,
            wait_status,
            child_pid,
        )?;
        if root_exit {
            self.root_exit = Some(wait_status);
        }
        Ok(LifecycleOutcome::Transferred {
            progress: carrick_core::Served::Idle,
            result: SyscallResult::new(0),
        })
    }
    /// Parent notification, the last exit step, in its own frame: the
    /// `SIGCHLD` siginfo, the channel set and the autoreap receipt are live
    /// only here, so the frame `exit_with_status` retains across the
    /// owner's park, settlement and MM retirement does not carry them
    /// (`carrick-el1-image` pins that frame at 0x600, #4168).
    #[inline(never)]
    fn notify_exit_parent(
        &mut self,
        permit: &carrick_sched_core::process::exit::ExitParentPermit,
        adopter: Option<TaskKey>,
        retirement: crate::process_owner::ExitRetirementPublication,
        wait_status: LinuxWaitStatus,
        child_pid: u32,
    ) -> Result<(), NativeFailure> {
        let (channels, autoreaped_receipt, notified) = {
            let mut graph = self.runtime.graph.lock();
            // Keep readiness and current-parent selection in one graph
            // projection: an adopter parked on this pending receipt owns
            // the completion wake even if the original parent has exited.
            // Resolve the owned receipt at delivery, not before dropping custody.
            // Native signal locks are leaves in the graph -> signal lock order
            // (also used by fork admission and autoreap policy). Enqueue has no
            // graph or scheduler callback. Keep selection through enqueue and
            // channel capture atomic with respect to exact-generation reparenting;
            // only the scheduler wake runs after releasing graph custody.
            // Select the parent and capture channels before automatic removal
            // drops the receipt and parent edge; publish readiness before the
            // signal is enqueued.
            let parent = graph.owner.exit_notification_parent(permit);
            let target = graph.owner.select_exit_parent(permit);
            // A vfork child's exit releases its suspended parent (exit_mm
            // before exit_notify): remove the release row before publishing.
            let vfork_parent = graph
                .vfork_loans
                .end(self.key, vfork_loans::LoanEnd::Return)
                .map(|verdict| verdict.loan().lender());
            let mut channels = Vec::new();
            for key in [parent, adopter, vfork_parent].into_iter().flatten() {
                if let Some(channel) = graph
                    .owner
                    .task(key)
                    .ok()
                    .and_then(|row| row.native().resources().channel.clone())
                    && !channels.iter().any(|other| Arc::ptr_eq(other, &channel))
                {
                    channels.push(channel);
                }
            }
            let autoreaped_receipt = graph.owner.publish_exit_retirement(retirement);
            // Hold a delivery failure until the guard is released: automatic
            // removal custody is disposed outside graph custody on every path.
            let notified = target.map_or(Ok(()), |target| {
                let notification = target.prepare();
                let Some(signal) = notification.signal else {
                    return Ok(());
                };
                let signals = graph
                    .owner
                    .task(notification.parent)
                    .map_err(|_| NativeFailure::Stale)?
                    .native()
                    .resources()
                    .signals
                    .clone();
                let signal = carrick_signal_core::policy::Signal::from_number(signal.raw())
                    .ok_or(NativeFailure::Invalid)?;
                let (code, status) = if let Some(term) = wait_status.term_signal() {
                    (
                        if wait_status.raw() & 0x80 != 0 {
                            carrick_syscall_abi::LINUX_CLD_DUMPED
                        } else {
                            carrick_syscall_abi::LINUX_CLD_KILLED
                        },
                        i32::from(term),
                    )
                } else {
                    (
                        carrick_syscall_abi::LINUX_CLD_EXITED,
                        (wait_status.raw() >> 8) & 0xff,
                    )
                };
                let info = carrick_syscall_abi::LinuxSiginfo::child_exit(
                    signal.number(),
                    child_pid as i32,
                    0,
                    code,
                    status,
                );
                signals
                    .enqueue(notification.parent, signal, Some(info))
                    .map(|_| ())
                    .map_err(|_| NativeFailure::Stale)
            });
            (channels, autoreaped_receipt, notified)
        };
        notified?;
        for channel in channels {
            self.publish_channel(&channel)?;
        }
        drop(autoreaped_receipt);
        Ok(())
    }
    /// Fork in three frames (#705). `prepare_mm`'s chain (child tables,
    /// reservation copy) is the deepest a fork reaches, so the frame live
    /// across it holds only the boxed reservation and the prepared MM: the
    /// parent capture and the child's construction and publication each run
    /// in their own frame, before and after it.
    #[inline(never)]
    fn fork_owned(
        &mut self,
        child_tid: ProcessForkChildTid,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<u32, NativeProcessError> {
        let forked = self.fork_reserved(child_tid, fork_intent);
        // A fork contended by a sibling's birth reserved nothing, and its
        // enrolment must survive until that sibling's release publishes it.
        if super::native_fork_refusal::sibling_birth(&forked).is_some() {
            return forked;
        }
        // Every path through the birth has released or rolled back its
        // reservation by now.
        self.release_birth_waiters()?;
        forked
    }
    /// A sibling's wait that found this process's birth reservation held
    /// parked on the process channel (#2095): publish it so that wait reruns.
    /// Called once the reservation is released or rolled back.
    fn release_birth_waiters(&mut self) -> Result<(), NativeFailure> {
        let channel = {
            let mut graph = self.runtime.graph.lock();
            if !graph.birth_waiters.remove(&self.key) {
                return Ok(());
            }
            graph
                .owner
                .task(self.key)
                .ok()
                .and_then(|row| row.native().resources().channel.clone())
                .ok_or(NativeFailure::Quarantined)?
        };
        self.publish_channel(&channel)
    }
    /// The body of `fork_owned`, folded into its frame: the build's fork
    /// chains charge `fork_owned` across every fork callee, so this frame
    /// must not be emitted on its own.
    #[inline(always)]
    fn fork_reserved(
        &mut self,
        child_tid: ProcessForkChildTid,
        fork_intent: &mut carrick_sched_core::ForkIntentSlot,
    ) -> Result<u32, NativeProcessError> {
        // #3250: an abort this process owes runs before any new fork.
        self.run_owed_fork_abort()?;
        // #3799 step 5: a caller that suspends until its child execs or
        // exits lends its MM. No child MM is issued or prepared.
        let borrow = child_tid.parent == ProcessForkParent::SuspendedUntilExecOrExit;
        let reservation = self.fork_reserve(borrow)?;
        if borrow {
            return self.fork_borrowed(child_tid, reservation);
        }
        let prepared = match self.service.prepare_mm(
            &reservation.parent_mm,
            &self.words,
            reservation.child_mm,
            fork_intent,
        ) {
            Ok(p) => p,
            Err(PrepareMmError::Refused(error)) => {
                self.runtime
                    .graph
                    .lock()
                    .owner
                    .rollback_birth(&reservation.permit);
                return Err(at_busy_site(NativeForkStage::PrepareService, error));
            }
            Err(PrepareMmError::OwedAbort {
                contention,
                prepared,
            }) => {
                self.runtime
                    .graph
                    .lock()
                    .owner
                    .rollback_birth(&reservation.permit);
                self.store_owed_fork_abort(OwedForkAbort::owe(self.key, prepared));
                return Err(contention);
            }
        };
        self.fork_publish(child_tid, reservation, CowBirth(prepared))
    }
    /// An exiting process leaves the MM it ran on (#3799 steps 6 and 8).
    ///
    /// A borrower first returns its lifecycle record, while it still
    /// counts as a holder and this CPU still runs on the lender's MM (the
    /// carrier authenticates that context). Then the process gives up its
    /// hold and reads the table's verdict in one step under the graph lock
    /// ([`vfork_loans::VforkLoans::depart_on`]): of any holders leaving at
    /// once exactly one is last, and it retires the MM through the ordinary
    /// path. Every other holder only leaves the space.
    ///
    /// The root's MM is no fork stock: the root never retires it and never
    /// leaves it for a borrower to inherit (its exit crossing ends the
    /// run). The row's loan and the table's verdict must agree; a refused
    /// return or a disagreement is a broken invariant, fatal under the
    /// loan-mismatch code.
    #[inline(never)]
    fn release_exit_mm(
        &mut self,
        mm: Option<M>,
        lent: Option<Box<LentVforkLifecycle>>,
        root_exit: bool,
    ) -> Result<(), NativeFailure> {
        use vfork_loans::ExitMm;
        let borrowed = lent.is_some();
        if let Some(loan) = lent
            && self.service.return_vfork_lifecycle(*loan).is_err()
        {
            vfork_loan_mismatch();
        }
        let verdict = self.runtime.graph.lock().vfork_loans.depart_on(
            self.key,
            carrick_el1_abi::ReservationMm::new(self.caller_address.mm.raw().get())
                .ok_or(NativeFailure::Stale)?,
            root_exit,
        );
        match (borrowed, verdict, mm) {
            // The root leaves through its exit crossing, whatever its MM's
            // tenancy; a process without an MM has none to leave.
            (false, ExitMm::Retire | ExitMm::Orphan, _) if root_exit => {}
            (false, ExitMm::Retire, None) => {}
            (false, ExitMm::Retire, Some(mm)) => self.service.retire_mm(mm),
            // The last holder of an orphaned MM: its record went back
            // above, and the MM its owner left retires through the
            // ordinary path.
            (true, ExitMm::Inherit, Some(mm)) if !root_exit => self.service.retire_mm(mm),
            // The MM stays for its other holders: this CPU only leaves it.
            (false, ExitMm::Orphan, _) | (true, ExitMm::Return, _) if !root_exit => {
                self.service.vacate_terminal_space(self.source)?;
                self.service.release_terminal_space(self.source);
            }
            // A borrower past its exec commit holds no loan and no row
            // loan, and reads `Retire` above. Anything else disagrees.
            _ => vfork_loan_mismatch(),
        }
        Ok(())
    }
    /// The published child's MM. A borrowed child's row takes its lifecycle
    /// loan here, before the child is registered or runnable, so its exec
    /// or exit always finds it.
    #[inline(never)]
    fn settled_child_mm(
        &mut self,
        child_key: TaskKey,
        lent: Option<LentVforkLifecycle>,
    ) -> Result<M, NativeProcessError> {
        let mut graph = self.runtime.graph.lock();
        let row = graph.owner.task_mut(child_key).map_err(|_| {
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ChildGraphLookup)
        })?;
        row.native_mut().resources_mut().vfork_lifecycle = lent.map(Box::new);
        Ok(row.native().resources().mm.clone())
    }
    /// Publish a vfork child on its caller's MM (#3799 step 5): one
    /// lifecycle-only lend crossing, no `prepare_mm`, no fork stock.
    #[inline(never)]
    fn fork_borrowed(
        &mut self,
        child_tid: ProcessForkChildTid,
        reservation: Box<ForkReservation<'a, M>>,
    ) -> Result<u32, NativeProcessError> {
        let lent = carrick_el1_abi::VforkBorrower::of(reservation.child_key)
            .ok_or(NativeProcessError::Exhausted)
            .and_then(|borrower| {
                self.service
                    .lend_vfork_lifecycle(&reservation.parent_mm, borrower)
            });
        match lent {
            Ok((loan, lifecycle)) => {
                let birth = BorrowedBirth(Box::new(BorrowedBirthParts {
                    lender_mm: reservation.parent_mm.clone(),
                    address: reservation.parent_address,
                    loan,
                    lifecycle,
                }));
                self.fork_publish(child_tid, reservation, birth)
            }
            Err(error) => {
                self.runtime
                    .graph
                    .lock()
                    .owner
                    .rollback_birth(&reservation.permit);
                Err(at_busy_site(NativeForkStage::PrepareService, error))
            }
        }
    }
    /// A host-served root's cwd and root, read from its host task by one
    /// crossing, as the child's own values.
    #[inline(never)]
    fn root_fs_seed(
        &mut self,
    ) -> Result<Option<carrick_personality_linux::task_fs::TaskFs>, NativeProcessError> {
        let capability = self
            .runtime
            .exec_capability()
            .ok_or(NativeProcessError::Stale)?;
        Ok(match self.service.root_fork_seed(capability)? {
            RootFsSeed::Seeded(seed) => Some(seed),
            RootFsSeed::Refused => None,
        })
    }
    /// Record `prepared` as this process's single owed fork abort (#3250).
    /// A second owed abort, or a missing parent row, is a broken invariant.
    #[inline(never)]
    fn store_owed_fork_abort(&mut self, owed: OwedForkAbort) {
        let refused = {
            let mut graph = self.runtime.graph.lock();
            match graph.owner.task_mut(self.key) {
                Ok(row) => {
                    let slot = &mut row.native_mut().resources_mut().owed_fork_abort;
                    // A process owes at most one abort: a fork runs the owed
                    // abort before it prepares another child.
                    if slot.is_some() {
                        Some(owed)
                    } else {
                        *slot = Some(owed);
                        None
                    }
                }
                Err(_) => Some(owed),
            }
        };
        if let Some(owed) = refused {
            self.quarantine_owed(owed);
        }
    }
    /// Abort `prepared`, a child this fork could not publish (#3250).
    /// `None`: the abort ran, and the caller answers its own refusal.
    /// `Some(contention)`: the abort met contention ("not now"), and this
    /// process now owes it; the caller answers that contention, so the
    /// syscall parks on its release and reruns, and the rerun's
    /// [`Self::run_owed_fork_abort`] aborts first. Any other refusal is a
    /// broken invariant: the service quarantines the child (fatal).
    #[inline(never)]
    fn abort_unpublished(&mut self, prepared: S::PreparedMm) -> Option<NativeProcessError> {
        self.abort_unpublished_birth(CowBirth(prepared))
    }
    /// Abort an unpublished birth: a refused abort is quarantined, and a
    /// contended one is owed by this process and answered "not now" (#3250).
    fn abort_unpublished_birth<B: BirthMm<'a, C, S>>(
        &mut self,
        birth: B,
    ) -> Option<NativeProcessError> {
        let (error, birth) = birth.abort(self.service).err()?;
        if error.failure().is_ok() {
            birth.quarantine(self.service);
            return None;
        }
        self.store_owed_fork_abort(birth.owe(self.key));
        Some(error)
    }
    /// Run the abort this process owes, if any (#3250), exactly once, on
    /// whichever CPU this entry runs. Contention puts it back and answers
    /// "not now"; the rerun tries again.
    #[inline(never)]
    pub(super) fn run_owed_fork_abort(&mut self) -> Result<(), NativeProcessError> {
        let owed = {
            let mut graph = self.runtime.graph.lock();
            let Ok(row) = graph.owner.task_mut(self.key) else {
                return Ok(());
            };
            row.native_mut().resources_mut().owed_fork_abort.take()
        };
        let Some(owed) = owed else {
            return Ok(());
        };
        let prepared = match owed.take_as::<S::PreparedMm>(self.key) {
            Ok(prepared) => prepared,
            Err(owed) => self.quarantine_owed(owed),
        };
        match self.abort_unpublished(prepared) {
            None => Ok(()),
            Some(contention) => Err(contention),
        }
    }
    /// The MM of the child this process owes an abort for, if it owes one
    /// of this service's type (#3708). An owed abort's child-side contention
    /// names that child's own release, so its waiter authenticates the wait
    /// against this, never against the wait's own handle.
    pub(super) fn owed_fork_abort_child_mm(&self) -> Option<carrick_core_abi::ReservationMm> {
        let mut graph = self.runtime.graph.lock();
        let row = graph.owner.task_mut(self.key).ok()?;
        let prepared = row
            .native_mut()
            .resources_mut()
            .owed_fork_abort
            .as_ref()?
            .peek_as::<S::PreparedMm>(self.key)?;
        carrick_core_abi::ReservationMm::new(self.service.prepared_context(prepared).mm.raw().get())
    }
    /// An owed abort this entry can't run as its own: a foreign prepared
    /// type, another parent, or a second owed abort. A broken invariant.
    fn quarantine_owed(&mut self, owed: OwedForkAbort) -> ! {
        self.service.quarantine_owed_abort(owed);
        // Every service's quarantine is terminal; this one returned.
        super::dispatch::invalid_completion(super::dispatch::NativeInvariant::PhysicalCustody(
            super::dispatch::PhysicalCustodyInvariant::OwedForkAbortForeign,
        ))
    }
    /// Reserve the child's identity and capture everything it inherits.
    #[inline(never)]
    fn fork_reserve(
        &mut self,
        borrow: bool,
    ) -> Result<Box<ForkReservation<'a, M>>, NativeProcessError> {
        let boxed_reservation =
            FallibleBox::try_reserve().map_err(|_| NativeProcessError::Exhausted)?;
        // A host-served root's cwd and root live in its host task, not in
        // its ring row (the #1393(a) `RootOnly` row): `fork_publish` reads
        // them once the child's MM is prepared. Every other parent's row is
        // the authority and is copied below.
        let root_seed_owed = self.is_root_process();
        let (
            snapshot,
            permit,
            child_key,
            thread_serial,
            child_mm,
            visible,
            claim,
            thread_claim,
            parent_mm,
            parent_address,
            identity,
            group,
            session,
            signals,
            parent_creds,
            parent_rlimits,
            parent_umask,
            parent_fs,
            parent_personality,
            parent_dumpable,
            parent_no_new_privs,
            parent_comm,
            parent_affinity,
            parent_container,
        ) = {
            let mut graph = self.runtime.graph.lock();
            let row = graph
                .owner
                .task(self.key)
                .map_err(|_| NativeProcessError::Stale)?;
            let observed = row.native().resources().page.gate();
            match observed {
                // Exec's missing executable thread-birth capacity does not
                // conflict with a process fork: its child receives a distinct
                // lifecycle page. Keep the parent's binding state intact.
                carrick_el1_abi::GateState::Open
                | carrick_el1_abi::GateState::AwaitingExecBinding => {}
                // A sibling fork settling reopens the gate: "not now".
                carrick_el1_abi::GateState::ForkClosing => {
                    return Err(busy(NativeForkStage::ParentLifecycleGate { observed }));
                }
                carrick_el1_abi::GateState::Closed | carrick_el1_abi::GateState::HostOnly => {
                    return Err(super::native_fork_refusal::refused(
                        NativeForkStage::ParentLifecycleGate { observed },
                        super::native_fork_refusal::NativeForkCause::GateShut,
                    ));
                }
            }
            let parent_mm = row.native().resources().mm.clone();
            let parent_address = row.native().resources().address;
            let identity = row.identity();
            let group = row.metadata().namespace_process_group;
            let session = row.metadata().namespace_session;
            let signals = row.native().resources().signals.clone();
            let caller_tid = self.calling_tid;
            let parent_container = row.metadata().container;
            let parent_creds = row
                .credentials_for(caller_tid)
                .map_err(|_| NativeProcessError::Stale)?
                .clone();
            let parent_rlimits = row.rlimits;
            let parent_umask = row.umask;
            let parent_fs = if root_seed_owed {
                ForkParentFs::RootSeedOwed
            } else {
                ForkParentFs::Row(row.fs.clone())
            };
            let parent_personality = row.personality;
            let parent_dumpable = row.dumpable;
            let parent_no_new_privs = row.no_new_privs;
            let parent_comm = *row
                .comm_for(caller_tid)
                .map_err(|_| NativeProcessError::Stale)?;
            let parent_affinity = row
                .native()
                .resources()
                .affinity_control(caller_tid)
                .ok_or(NativeProcessError::Stale)?
                .affinity();
            let snapshot = graph
                .owner
                .capture_parent(self.key)
                .map_err(|_| NativeProcessError::Stale)?;
            let serial = self
                .runtime
                .zone
                .serial_issuer()
                .allocate()
                .ok_or(NativeProcessError::Exhausted)?;
            let thread_serial = self
                .runtime
                .zone
                .serial_issuer()
                .allocate()
                .ok_or(NativeProcessError::Exhausted)?;
            // #3799: a borrowing vfork child is issued no MM. It runs on
            // the one its caller runs on.
            let child_mm = if borrow {
                parent_address.mm
            } else {
                self.runtime
                    .zone
                    .mm_issuer()
                    .allocate()
                    .ok_or(NativeProcessError::Exhausted)?
            };
            let transaction = graph
                .serials
                .allocate()
                .ok_or(NativeProcessError::Exhausted)?;
            let namespace = graph.namespace;
            let visible_namespace = graph.visible_namespace;
            let (number, visible) =
                namespace.with_view(&carrick_sched_core::ShortLockSpin, |ns| {
                    let number = ns
                        .reserve_next(ClaimKind::Task)
                        .map_err(|_| NativeProcessError::Exhausted)?;
                    if ns.claim_related(number.get(), ClaimKind::Thread).is_err() {
                        ns.release(number, ClaimKind::Task);
                        return Err(NativeProcessError::Exhausted);
                    }
                    let visible = match ns.assign_visible(number, visible_namespace) {
                        Ok(visible) => visible,
                        Err(error) => {
                            ns.release(number, ClaimKind::Thread);
                            ns.release(number, ClaimKind::Task);
                            return Err(namespace_error(error));
                        }
                    };
                    Ok((number, visible))
                })?;
            let child_key = TaskKey {
                id: carrick_personality_linux::identity::task_id_from_linux_pid(number.get())
                    .map_err(|_| NativeProcessError::Invalid)?,
                serial: TaskSerial::from_raw_u64(serial.get())
                    .ok_or(NativeProcessError::Invalid)?,
            };
            let claim = NativeClaim {
                namespace,
                claims: vec![(number, ClaimKind::Task)],
            };
            let thread_claim = NativeClaim {
                namespace,
                claims: vec![(number, ClaimKind::Thread)],
            };
            let permit = match graph.owner.reserve_birth(snapshot, snapshot, transaction) {
                Ok(permit) => permit,
                Err(error) => {
                    let channel = graph
                        .owner
                        .task(self.key)
                        .ok()
                        .and_then(|row| row.native().resources().channel.clone());
                    return Err(match channel {
                        // A sibling's birth holds this process's reservation
                        // (#2095's contention, met by a second fork). Enrol
                        // on its release under the guard that observed it.
                        Some(channel) if birth_reserved_by_sibling(&error, self.key) => {
                            graph.birth_waiters.insert(self.key);
                            super::native_fork_refusal::contended(
                                NativeForkStage::BirthReservation,
                                channel.generation.generation(),
                            )
                        }
                        _ => busy(NativeForkStage::BirthReservation),
                    });
                }
            };
            (
                snapshot,
                permit,
                child_key,
                thread_serial,
                child_mm,
                visible,
                claim,
                thread_claim,
                parent_mm,
                parent_address,
                identity,
                group,
                session,
                signals,
                parent_creds,
                parent_rlimits,
                parent_umask,
                parent_fs,
                parent_personality,
                parent_dumpable,
                parent_no_new_privs,
                parent_comm,
                parent_affinity,
                parent_container,
            )
        };
        let signals = match signals.for_fork(child_key) {
            Some(signals) => signals,
            None => {
                self.runtime.graph.lock().owner.rollback_birth(&permit);
                return Err(NativeProcessError::Invalid);
            }
        };
        let (parent_identity, blocked, parent_page, parent_file_table) = {
            let mut graph = self.runtime.graph.lock();
            let resources = match graph.owner.task(self.key) {
                Ok(task) => task.native().resources(),
                Err(_) => {
                    graph.owner.rollback_birth(&permit);
                    return Err(NativeProcessError::Stale);
                }
            };
            // The caller's identity comes from a live record, never a
            // released index (#3958): the process's leader record while its
            // incarnation holds, else the surviving caller's own switched-in
            // record once a ring-owned leader retired as a zombie.
            let Some(caller) =
                fork_caller_identity(self.source, resources.record, self.key.id.raw() as u64)
            else {
                graph.owner.rollback_birth(&permit);
                return Err(NativeProcessError::Stale);
            };
            (
                caller,
                resources.control.blocked(),
                resources.page,
                resources.file_table,
            )
        };
        Ok(boxed_reservation.put(ForkReservation {
            snapshot,
            permit,
            child_key,
            thread_serial,
            child_mm,
            visible,
            claim,
            thread_claim,
            parent_mm,
            parent_address,
            identity,
            group,
            session,
            signals,
            parent_creds,
            parent_rlimits,
            parent_umask,
            parent_fs,
            parent_personality,
            parent_dumpable,
            parent_no_new_privs,
            parent_comm,
            parent_affinity,
            parent_container,
            parent_identity,
            blocked,
            parent_page,
            parent_file_table,
        }))
    }
    /// Build, admit and publish the child on its prepared MM. The
    /// reservation stays boxed until here: unboxed at the call, it would be
    /// copied into `fork_owned`'s frame, which is live across `prepare_mm`.
    #[allow(clippy::boxed_local)]
    #[inline(never)]
    fn fork_publish<B: BirthMm<'a, C, S>>(
        &mut self,
        child_tid: ProcessForkChildTid,
        reservation: Box<ForkReservation<'a, M>>,
        prepared: B,
    ) -> Result<u32, NativeProcessError> {
        let ForkReservation {
            snapshot,
            permit,
            child_key,
            thread_serial,
            child_mm,
            visible,
            claim,
            thread_claim,
            parent_mm: _,
            parent_address: _,
            identity,
            group,
            session,
            signals,
            parent_creds,
            parent_rlimits,
            parent_umask,
            parent_fs,
            parent_personality,
            parent_dumpable,
            parent_no_new_privs,
            parent_comm,
            parent_affinity,
            parent_container,
            parent_identity,
            blocked,
            parent_page,
            parent_file_table,
        } = *reservation;
        // The root's seed crossing runs only for a fork whose child MM is
        // prepared: a fork contended before here reruns without it (#3079).
        // The root is stopped in this clone, so its own thread cannot change
        // its cwd or root between the reservation and this read.
        let parent_fs = match parent_fs {
            ForkParentFs::Row(fs) => fs,
            ForkParentFs::RootSeedOwed => match self.root_fs_seed() {
                Ok(fs) => fs,
                Err(error) => {
                    self.runtime.graph.lock().owner.rollback_birth(&permit);
                    if let Some(not_now) = self.abort_unpublished_birth(prepared) {
                        return Err(not_now);
                    }
                    return Err(error);
                }
            },
        };
        let address = prepared.context(self.service);
        if address.mm != child_mm {
            self.runtime.graph.lock().owner.rollback_birth(&permit);
            if let Some(not_now) = self.abort_unpublished_birth(prepared) {
                return Err(not_now);
            }
            return Err(NativeProcessError::Stale);
        }
        let lifecycle = prepared.lifecycle(self.service);
        let page = lifecycle.page;
        let signals = signals.admit(page);
        let metadata = (|| {
            if core::ptr::eq(page, parent_page)
                || page.live() != 1
                || lifecycle.controls.len() < page.entry_count() + 1
                || (0..page.entry_count()).any(|index| {
                    !matches!(
                        page.state(index),
                        Some((_, carrick_el1_abi::EntryState::Vacant))
                    )
                })
            {
                return Err(NativeProcessError::Invalid);
            }
            if !page.publish_root_identity(
                carrick_core_abi::carrier_capabilities::RootIdentity::new(
                    NonZeroU32::new(visible.get()).ok_or(NativeProcessError::Invalid)?,
                ),
            ) {
                return Err(NativeProcessError::Invalid);
            }
            if !page.publish_visible_namespace(parent_container) {
                return Err(NativeProcessError::Invalid);
            }
            // SAFETY: this freshly allocated fork-child lifecycle page is
            // exclusively owned by the child's ring `NativeThreadStock` and is
            // never exposed to the host ledger; on abort the loan is discarded.
            let stock_owner = page
                .begin_ring_stock_admission(unsafe {
                    carrick_el1_abi::RingStockOwnerProof::new_for_installed_owner()
                })
                .map_err(|_| NativeProcessError::Invalid)?
                .ok_or(NativeProcessError::Busy)?
                .commit();
            let (lifecycle_entry, control) = (0..page.entry_count())
                .find_map(|index| {
                    let control = page.pool_control(lifecycle.controls, index)?;
                    let entry = page
                        .stock_ring_entry(
                            &stock_owner,
                            index,
                            EntryIdentity {
                                tid: child_key.id.raw() as u32,
                                visible_tid: visible.get(),
                                thread_serial: thread_serial.get(),
                                birth: carrick_core_abi::entry::BirthSerial::of_task(
                                    child_key.serial,
                                ),
                                uid_credit: 0,
                            },
                            carrick_guest_arch::KernelVa::new(control as *const _ as u64),
                        )
                        .ok()?;
                    Some((entry, control))
                })
                .ok_or(NativeProcessError::Exhausted)?;
            let claim = page
                .claim(lifecycle_entry)
                .map_err(|_| busy(NativeForkStage::ChildLifecycleClaim))?;
            if control
                .reset_for_birth(
                    blocked,
                    if child_tid.clear {
                        child_tid.address.raw()
                    } else {
                        0
                    },
                    lifecycle_entry,
                )
                .is_err()
            {
                page.unclaim(claim).map_err(|_| {
                    NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::BirthControlResetUnclaim,
                    )
                })?;
                return Err(busy(NativeForkStage::ChildControlReset));
            }
            if control.set_affinity(parent_affinity).is_err() {
                page.unclaim(claim).map_err(|_| {
                    NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::BirthAffinityUnclaim,
                    )
                })?;
                return Err(NativeProcessError::Invalid);
            }
            if !control.publish_visible_tid(visible.get()) {
                page.unclaim(claim).map_err(|_| {
                    NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::BirthVisibleTidUnclaim,
                    )
                })?;
                return Err(NativeProcessError::Invalid);
            }
            // The child row is seeded from this same capture below; no other
            // writer can reach its slot before the row exists.
            control.publish_credentials(|| zone_credentials(&parent_creds, parent_dumpable));
            let born = page
                .record_born(
                    claim,
                    carrick_el1_abi::BornRecord {
                        caller_task: parent_identity.task,
                        caller_serial: parent_identity.identity.serial,
                        clone_flags: child_tid.flags(),
                        clear_child_tid: if child_tid.clear {
                            child_tid.address.raw()
                        } else {
                            0
                        },
                        blocked,
                    },
                )
                .map_err(|refusal| {
                    let (_, claim) = refusal.into_parts();
                    match page.unclaim(claim) {
                        Ok(_) => NativeProcessError::Invalid,
                        Err(_) => NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::BirthRecordUnclaim,
                        ),
                    }
                })?;
            page.publish(born)
                .map_err(|_| NativeProcessError::Invalid)?;
            Ok((control, stock_owner))
        })();
        let (control, stock_owner) = match metadata {
            Ok(pair) => pair,
            Err(error) => {
                self.runtime.graph.lock().owner.rollback_birth(&permit);
                // A contended claim or control reset is "not now" (#3250):
                // nothing was published, so the child backs out through its
                // abort, which returns the loan's lifecycle page to be
                // cleared, and the fork reruns.
                if error.failure().is_err() {
                    if let Some(not_now) = self.abort_unpublished_birth(prepared) {
                        return Err(not_now);
                    }
                    return Err(error);
                }
                // Any other refusal leaves the exact prepared MM with
                // partially admitted metadata. It must never be published or
                // reused after refusal.
                prepared.quarantine(self.service);
                return Err(error);
            }
        };
        let retained = (|| {
            let leader = carrick_core::lifecycle::MemberControlCustody::retain(control)
                .map_err(|_| NativeProcessError::Stale)?;
            let member = retain_member_control(control)?;
            let pending = carrick_el1_abi::NativePendingCustody::try_admit(member.clone())
                .map_err(|_| NativeProcessError::Stale)?;
            let expected = carrick_core::terminal::ThreadBirthIdentity::from_parts(
                carrick_core_abi::EntryTaskKey::from_raw(child_key.id.raw() as u64),
                carrick_core_abi::entry::BirthSerial::of_task(child_key.serial),
                carrick_core_abi::EntryThreadGeneration::from_raw(thread_serial.get()),
            )
            .ok_or(NativeProcessError::Stale)?;
            Ok((leader, member, pending, expected))
        })();
        let (leader_custody, member_custody, pending, expected_host) = match retained {
            Ok(retained) => retained,
            Err(error) => {
                self.runtime.graph.lock().owner.rollback_birth(&permit);
                if let Some(not_now) = self.abort_unpublished_birth(prepared) {
                    return Err(not_now);
                }
                return Err(error);
            }
        };
        let child_file_table = self
            .service
            .child_file_table(parent_file_table, child_key.serial.raw());
        let thread = ThreadIdentity {
            tid: child_key.id.raw() as u64,
            serial: thread_serial.get(),
            mm: child_mm.raw().get(),
            file_table: child_file_table,
            // The child's first execution snapshot. Its birth serial travels
            // only in its pool identity, never in the snapshot word.
            generation: carrick_core_abi::SnapshotGeneration::INITIAL.raw(),
            affinity_source: control.affinity_source(),
            affinity: parent_identity.identity.affinity,
            lifecycle_page: page as *const _ as u64,
            control_slot: control as *const _ as u64,
        };
        let record = match self.source.zone.alloc_record(thread) {
            Ok(r) => r,
            Err(_) => {
                self.runtime.graph.lock().owner.rollback_birth(&permit);
                drop(pending);
                drop(member_custody);
                drop(leader_custody);
                if let Some(not_now) = self.abort_unpublished_birth(prepared) {
                    return Err(not_now);
                }
                return Err(NativeProcessError::Exhausted);
            }
        };
        if let Err(error) = self
            .service
            .fork_fd_table(parent_file_table, child_file_table)
        {
            self.source.zone.free_record(record);
            self.runtime.graph.lock().owner.rollback_birth(&permit);
            drop(pending);
            drop(member_custody);
            drop(leader_custody);
            if let Some(not_now) = self.abort_unpublished_birth(prepared) {
                return Err(not_now);
            }
            return Err(at_busy_site(NativeForkStage::ForkFileTable, error));
        }
        let mut child_words = prepared.child_context_boxed(self.service, &self.words);
        if let Some(stack) = child_tid.stack {
            child_words.set_user_stack(stack.raw());
        }
        // SAFETY: this exact newly allocated record remains Free and unpublished.
        unsafe { *self.source.zone.record(record).ctx_mut() = *child_words };
        let thread_stock = match thread_stock::NativeThreadStock::new_owned(
            page,
            lifecycle.controls,
            self.source.zone,
            self.source.zone.record_ref(record),
            stock_owner,
        ) {
            Ok(stock) => stock,
            Err(error) => {
                self.source.zone.free_record(record);
                self.runtime.graph.lock().owner.rollback_birth(&permit);
                drop(pending);
                drop(member_custody);
                drop(leader_custody);
                self.service.retire_fd_table(child_file_table);
                if let Some(not_now) = self.abort_unpublished_birth(prepared) {
                    return Err(not_now);
                }
                return Err(error);
            }
        };
        let member_registration = member_custody.clone();
        let resources = NativeResources {
            _control_custody: leader_custody,
            zone: self.source.zone,
            record: self.source.zone.record_ref(record),
            control,
            page,
            members: vec![NativeMember {
                thread: NativeThreadIdentity::ring_born(child_key.id),
                process: child_key,
                zone: self.source.zone,
                record: self.source.zone.record_ref(record),
                signal_projection: Some(
                    signals.project_member(self.source.zone.record_ref(record), pending),
                ),
                control: member_custody,
                expected_host,
                host_loaded: false,
            }],
            thread_stock: Some(thread_stock),
            mm: prepared.mm(self.service),
            address,
            interrupted_child_waits: SmallMap::new(),
            pending_signal_deliveries: SmallMap::new(),
            map_stash: SmallMap::new(),
            pending_child_tid: child_tid.set.then_some(child_tid.address),
            signals,
            _thread_claim: thread_claim,
            channel: None,
            usage: TaskRusage::default(),
            cpu: Box::default(),
            file_table: child_file_table,
            execution_generation: carrick_core_abi::SnapshotGeneration::INITIAL,
            owed_fork_abort: None,
            vfork_lifecycle: None,
            real_timer: None,
        };
        let mut child = GuestTask::new(
            GuestTaskMetadata {
                key: child_key,
                container: parent_container,
                namespace_pid: visible.get(),
                identity,
                namespace_process_group: group,
                namespace_session: session,
                receipt_uid: |uid| uid,
                exit_signal: ChildExitSignal::SIGCHLD,
                diagnostic_name: String::from("native-child"),
            },
            Some(self.key),
            child_words,
            custody(resources),
            claim,
        );
        child.init_leader(visible.get(), parent_creds, parent_comm);
        child.rlimits = parent_rlimits;
        child.umask = parent_umask;
        child.fs = parent_fs;
        child.personality = parent_personality;
        child.dumpable = parent_dumpable;
        child.no_new_privs = parent_no_new_privs;
        let prep = PreparedFork::from_reserved(
            snapshot,
            snapshot,
            child,
            prepared,
            BirthAttachment::Parent,
            permit,
        );
        let child_task = child_key.serial.nonzero();
        let child_entry_task = carrick_core_abi::EntryTaskKey::from_raw(child_key.id.raw() as u64);
        let child_execution =
            NonZeroU64::new(thread.generation).ok_or(NativeProcessError::Stale)?;
        let result = {
            let mut graph = self.runtime.graph.lock();
            prep.try_publish_with(&mut graph.owner, |prepared| {
                prepared.commit(self.service, child_task, child_execution, child_entry_task)
            })
        };
        let published = match result {
            Ok(p) => {
                member_registration.commit_registration();
                p
            }
            Err(failure) => {
                drop(member_registration);
                let (error, prep) = match failure {
                    ForkTryError::Admission(error, prep) => (
                        super::native_fork_refusal::refused(
                            NativeForkStage::BirthPublication,
                            super::native_fork_refusal::NativeForkCause::Birth((&error).into()),
                        ),
                        prep,
                    ),
                    ForkTryError::Commit(error, prep) => (
                        at_busy_site(NativeForkStage::CommitChildService, error),
                        prep,
                    ),
                };
                let returned = {
                    let mut graph = self.runtime.graph.lock();
                    prep.abort(&mut graph.owner)
                };
                match returned {
                    Ok((child, prepared)) => {
                        self.source.zone.free_record(record);
                        drop(child);
                        self.service.retire_fd_table(child_file_table);
                        if let Some(not_now) = self.abort_unpublished_birth(prepared) {
                            return Err(not_now);
                        }
                    }
                    Err(prepared) => {
                        B::quarantine_fork(*prepared, self.service);
                        return Err(NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::ForkPublicationAbort,
                        ));
                    }
                };
                return Err(error);
            }
        };
        if self
            .runtime
            .graph
            .lock()
            .owner
            .release_birth(&published.reservation)
            .is_err()
        {
            B::quarantine_born(published.born, self.service);
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::BirthReservationRelease,
            ));
        }
        let lent = match B::settle(published.born, self.service) {
            Ok(lent) => lent,
            Err((_, born)) => {
                B::quarantine_born(born, self.service);
                return Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::BirthMmSettle,
                ));
            }
        };
        let child_mm = self.settled_child_mm(child_key, lent)?;
        let handle = self.service.service_mm_handle(&child_mm)?;
        service::bind_member_service(
            self.source.zone,
            child_key,
            carrick_core_abi::service::ServiceOrigin::Descendant,
            self.source.zone.record_ref(record),
            carrick_core_abi::EntryThreadGeneration::from_raw(thread_serial.get()),
            control,
            handle,
        )?;
        // A vfork child may exec or exit as soon as it is registered and
        // runnable: its release row exists before either, and a refused
        // publication removes it again.
        let vfork = child_tid.parent == ProcessForkParent::SuspendedUntilExecOrExit;
        if vfork {
            // A fresh child already holding a loan is a broken invariant:
            // fatal, never an errno (the child is already bound).
            let lent = self.runtime.graph.lock().vfork_loans.lend_on(
                self.key,
                carrick_el1_abi::ReservationMm::new(self.caller_address.mm.raw().get())
                    .ok_or(NativeProcessError::Stale)?,
                child_key,
            );
            if lent.is_err() {
                super::dispatch::invalid_completion(
                    super::dispatch::NativeInvariant::PhysicalCustody(
                        super::dispatch::PhysicalCustodyInvariant::NativeRunFailure(
                            carrick_core_abi::NativeRunFailureReason::NativeInvalid,
                        ),
                    ),
                );
            }
        }
        let unrow = |runtime: &NativeProcessRuntime<'a, M, C>| {
            if vfork {
                // The unpublished clone never ran: its loan ends unreleased.
                let _ = runtime
                    .graph
                    .lock()
                    .vfork_loans
                    .end(child_key, vfork_loans::LoanEnd::Return);
            }
        };
        if let Some(registry) = self.runtime.registry.get()
            && registry
                .register_child(
                    self.runtime,
                    NativeChildRegistration {
                        parent_binding: self.binding,
                        parent_address: self.caller_address,
                        child: child_key,
                        thread_generation: thread_serial.get(),
                        address,
                        record: self.source.zone.record_ref(record),
                    },
                )
                .is_err()
        {
            unrow(self.runtime);
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::ChildRegistryRegistration,
            ));
        }
        if !self.source.zone.mark_native_owned(record) {
            unrow(self.runtime);
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::ChildNativeOwnership,
            ));
        }
        // The child's only owner is this queue entry: a refusal would leave
        // the published child on no run queue (#1100).
        if !{
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = self
                .source
                .zone
                .requeue_preempted(self.source.slot, record, &passes);
            self.service.send_owed_passes(passes);
            owed
        }
        .is_queued()
        {
            unrow(self.runtime);
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::ChildRequeue,
            ));
        }
        Ok(visible.get())
    }
}
impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    NativeProcessEntry<'_, 'a, M, C, S>
{
    /// The ring counter frequency and a sample, after publishing the
    /// frequency the zone CPU ledger converts with.
    #[inline(never)]
    fn cpu_clock(
        &mut self,
    ) -> Option<(
        carrick_guest_arch::CounterFrequency,
        carrick_guest_arch::CounterTick,
    )> {
        let frequency = self.service.signal_frequency().ok()?;
        let now = self.service.signal_now().ok()?;
        self.source.zone.publish_counter_frequency(frequency);
        Some((frequency, now))
    }
}

impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>> ProcessNative<'a, C>
    for NativeProcessEntry<'_, 'a, M, C, S>
{
    fn is_root_process(&self) -> bool {
        NativeProcessEntry::is_root_process(self)
    }

    fn owner_reaches_memory(&mut self) -> bool {
        self.process_mm()
            .is_ok_and(|mm| self.service.owner_reaches(&mm))
    }

    fn monotonic_counter(
        &mut self,
    ) -> Option<(
        carrick_guest_arch::CounterTick,
        carrick_guest_arch::CounterFrequency,
    )> {
        let frequency = self.service.signal_frequency().ok()?;
        let now = self.service.signal_now().ok()?;
        Some((now, frequency))
    }
    fn cpu_clock_nanos(
        &mut self,
        clock: carrick_syscall_abi::LinuxCpuClock,
    ) -> Option<Result<u64, carrick_syscall_abi::LinuxErrno>> {
        use carrick_syscall_abi::{LINUX_EINVAL, LinuxCpuClockOwner as Owner, LinuxCpuSample};
        let owner = clock.owner(core::num::NonZeroU32::new(self.calling_tid)?);
        let (frequency, now) = self.cpu_clock()?;
        let graph = self.runtime.graph.lock();
        let key = match owner {
            Owner::CallerProcess => self.key,
            // Another process is named by its pid (a thread-group leader,
            // live or a zombie not yet reaped); a non-leader tid is EINVAL.
            Owner::Process(pid) => match graph.owner.namespace_key(self.key, pid.get()).ok()? {
                Some(key) => key,
                None => return Some(Err(LINUX_EINVAL)),
            },
            Owner::CallerThread | Owner::Thread(_) => {
                let record = match owner {
                    Owner::Thread(tid) => {
                        // A live thread of the caller's own thread group; any
                        // other tid is EINVAL natively.
                        let caller = graph.owner.task(self.key).ok()?;
                        match caller.native().resources().live_signal_member(
                            self.key,
                            caller.metadata().namespace_pid,
                            self.source.zone,
                            tid.get(),
                        ) {
                            Some((_, Some(zone_record), _)) => zone_record,
                            Some((_, None, _)) | None => return Some(Err(LINUX_EINVAL)),
                        }
                    }
                    _ => self.record,
                };
                drop(graph);
                let zone = self.source.zone;
                let ticks = zone.sample_record_cpu_ticks(record, Some(now));
                return Some(Ok(match clock.sample {
                    LinuxCpuSample::Virt => ticks.user_nanos(frequency),
                    LinuxCpuSample::Prof | LinuxCpuSample::Sched => {
                        zone.ratchet_record_cpu_ns(record, ticks.total_nanos(frequency))
                    }
                }));
            }
        };
        let (user, system) = if let Some(task) = graph
            .owner
            .tasks()
            .get(&key.id)
            .filter(|task| task.key() == key)
        {
            let resources = task.native().resources();
            let (user, system) = resources.process_cpu_nanos(frequency, now);
            if clock.sample != LinuxCpuSample::Virt {
                let nanos = user.saturating_add(system);
                let nanos = resources
                    .cpu
                    .last_process_cpu_ns
                    .fetch_max(nanos, Ordering::AcqRel)
                    .max(nanos);
                return Some(Ok(nanos));
            }
            (user, system)
        } else if let Some(zombie) = graph
            .owner
            .zombies()
            .get(&key.id)
            .filter(|zombie| zombie.receipt.key == key)
        {
            let nanos =
                |time: core::time::Duration| u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
            (
                nanos(zombie.receipt.rusage.user_time),
                nanos(zombie.receipt.rusage.system_time),
            )
        } else {
            return Some(Err(LINUX_EINVAL));
        };
        Some(Ok(match clock.sample {
            LinuxCpuSample::Virt => user,
            LinuxCpuSample::Prof | LinuxCpuSample::Sched => user.saturating_add(system),
        }))
    }
    fn process_tms(&mut self) -> Option<carrick_syscall_abi::LinuxTms> {
        let (frequency, now) = self.cpu_clock()?;
        let graph = self.runtime.graph.lock();
        let task = graph.owner.task(self.key).ok()?;
        let (user, system) = task.native().resources().process_cpu_nanos(frequency, now);
        let children = task.children_rusage();
        let ticks = |nanos: u64| (nanos / 10_000_000) as i64;
        let child =
            |time: core::time::Duration| ticks(u64::try_from(time.as_nanos()).unwrap_or(u64::MAX));
        Some(carrick_syscall_abi::LinuxTms {
            tms_utime: ticks(user),
            tms_stime: ticks(system),
            tms_cutime: child(children.user_time),
            tms_cstime: child(children.system_time),
        })
    }
    fn realtime_counter(
        &mut self,
    ) -> Option<carrick_personality_linux::lifecycle::RealtimeCounter> {
        // The carrier publishes its calibration into the zone; a guest can
        // unmap or replace its vvar page, so the syscall clock never reads it.
        let offset_ns = self.source.zone.realtime_offset()?;
        Some(carrick_personality_linux::lifecycle::RealtimeCounter {
            tick: self.service.signal_now().ok()?,
            frequency: self.service.signal_frequency().ok()?,
            offset_ns,
        })
    }
    fn owns_descriptor_namespace(&self) -> bool {
        self.source.zone.record(self.record.id).is_native_owned()
    }
    fn shares_descriptor_namespace(&self) -> bool {
        // Ring threads always share their process's one table (a thread
        // clone requires CLONE_FILES), so a second live thread shares it.
        // The lifecycle page's live count is the membership (#2949 review
        // P0-1): a host-declined sibling counts before its first entry,
        // and a leader's raw exit leaves its credential row behind. The
        // neutral lifecycle owner answers.
        let graph = self.runtime.graph.lock();
        graph.owner.task(self.key).map_or(true, |row| {
            row.native().resources().page.has_other_live_member()
        })
    }
    fn interrupt_pending_wait(&mut self) -> bool {
        // A closing group's exit request (`exit_group` or a fatal signal's
        // group exit) queues no signal on sibling members; if the close sweep
        // ran before this member enrolled on its object queue, this post-
        // enrollment probe is the only path that cancels the park (#2990,
        // #3081).
        let pending = self.signal_interrupts_current() || self.terminal_exit_requested();
        if pending
            && matches!(
                self.source.zone.record(self.record.id).claim(),
                carrick_sched_core::Claim::Parked { .. }
            )
        {
            self.interrupt_signal_record(self.record);
        }
        pending
    }
    fn arm_wait_sigmask(&mut self, temporary: u64) -> bool {
        // The same slot protocol a forwarded temporary-mask wait uses: the
        // persistent mask is published before the temporary one is visible,
        // and the next signal checkpoint (`take_suspend_mask`) restores it
        // after any handler selected under the temporary mask.
        if !self.control.forwarded_wait_mask_armed() {
            let unmaskable = carrick_signal_core::policy::Signal::KILL.bit()
                | carrick_signal_core::policy::Signal::STOP.bit();
            self.control.arm_forwarded_wait_mask(
                carrick_personality_linux::abi::thread::BlockedMask(temporary & !unmaskable),
                self.control.blocked(),
            );
        }
        true
    }
    fn disarm_wait_sigmask(&mut self) {
        if let Some(saved) = self.control.take_forwarded_wait_mask() {
            self.control.init_blocked(saved);
        }
    }
    fn resume_owned_continuation(&mut self) -> Option<LifecycleOutcome> {
        (core::mem::take(&mut self.owner_continuation) || self.control.host_exit_requested())
            .then(|| self.resume_pending_lifecycle())
            .flatten()
    }
    fn take_run_failure(&mut self) -> Option<carrick_core_abi::NativeRunFailureCause> {
        self.run_failure.take()
    }
    fn take_relative_futex_wait(
        &mut self,
    ) -> Option<carrick_personality_linux::sched::RelativeFutexWait> {
        if !core::mem::take(&mut self.relative_futex_pending) {
            return None;
        }
        self.runtime
            .graph
            .lock()
            .take_relative_futex_wait(&self.record)
    }
    fn retain_relative_futex_wait(
        &mut self,
        operation: carrick_personality_linux::sched::RelativeFutexWait,
    ) {
        self.relative_futex_pending = true;
        self.runtime
            .graph
            .lock()
            .member_wait_state(self.record)
            .relative_futex_wait = Some(operation);
    }
    fn take_accepted_epoll_wait(&mut self) -> Option<carrick_core_abi::wait::AcceptedWait> {
        if !core::mem::take(&mut self.accepted_epoll_pending) {
            return None;
        }
        self.runtime
            .graph
            .lock()
            .take_accepted_epoll_wait(&self.record)
    }
    fn retain_accepted_epoll_wait(&mut self, wait: carrick_core_abi::wait::AcceptedWait) -> bool {
        self.accepted_epoll_pending = true;
        self.runtime
            .graph
            .lock()
            .member_wait_state(self.record)
            .accepted_epoll_wait = Some(wait);
        true
    }
    fn scope_rerun_answers_to_entry(&mut self) {
        self.thread_stock_reply = self.take_retained_thread_stock_reply();
    }
    fn wait_guest_copy(
        &mut self,
        request: carrick_core::user_copy::GuestCopyRequest,
    ) -> LifecycleOutcome {
        self.wait_guest_copy_observed(request, &mut |_| {})
    }
    fn wait_guest_copy_observed(
        &mut self,
        request: carrick_core::user_copy::GuestCopyRequest,
        observe: &mut dyn FnMut(carrick_personality_linux::lifecycle::InputPreparationRefusal),
    ) -> LifecycleOutcome {
        self.prepare_guest_input(request, observe)
            .unwrap_or_else(|error| self.run_failed(retention_failure(error).run_failure_reason()))
    }
    fn copy_out_owned(
        &mut self,
        dst: UserVa,
        bytes: &[u8],
    ) -> Option<Result<(), carrick_personality_linux::lifecycle::OwnedCopyError>> {
        use carrick_personality_linux::lifecycle::OwnedCopyError;
        Some(
            self.copy_owner_frame(dst, bytes)
                .map_err(|error| match error {
                    NativeProcessError::OwnerWait(wait) => OwnedCopyError::Wait(wait),
                    NativeProcessError::Fault => OwnedCopyError::Fault,
                    _ => OwnedCopyError::Unavailable,
                }),
        )
    }
    fn prepare_owned_copyout(
        &mut self,
        request: carrick_core::mm::transaction::CopyoutRequest,
        operation: carrick_sched_core::object_wait::OperationToken,
    ) -> carrick_core::mm::transaction::CopyoutPreparation {
        use carrick_core::mm::transaction::CopyoutPreparation;
        // Reserve the selected fault's reply before the copy can select
        // (#3398 P0-3): once a selection exists nothing on its way to the
        // request allocates, so kernel-heap exhaustion never needs a release
        // event a contended rerun could wait on. Exhaustion here is the
        // copy's own, answered as its preparation's is below.
        let Ok(reply) = FallibleBox::<carrick_el1_abi::PortalGrantSlot>::try_reserve() else {
            return CopyoutPreparation::Unrouted(operation);
        };
        match self.prepare_owner_output(request) {
            Ok(()) => return CopyoutPreparation::Ready(operation),
            Err(NativeProcessError::OwnerWait(wait)) => {
                return CopyoutPreparation::Wait { operation, wait };
            }
            Err(NativeProcessError::Fault) => return CopyoutPreparation::Fault(operation),
            Err(NativeProcessError::Busy) => return CopyoutPreparation::Busy(operation),
            Err(NativeProcessError::SupplySelected) => {}
            Err(_) => {
                // Invalid execution has no user-memory errno authority.
                // Busy is distinct: the caller keeps custody and yields.
                return CopyoutPreparation::Unrouted(operation);
            }
        }
        let Some((fault, sequence)) = self.service.copyout_fault(request.address) else {
            return CopyoutPreparation::Unrouted(operation);
        };
        self.suspend_adapter_operation(
            operation,
            carrick_core_abi::service::ServiceOperation::Fault(fault),
            Some(sequence),
            Some(reply.zeroed()),
        );
        CopyoutPreparation::Suspended
    }
    fn yield_owned_operation(
        &mut self,
        operation: carrick_sched_core::object_wait::OperationToken,
    ) -> carrick_core::mm::transaction::OwnedOperationYield {
        self.current.linux.mark_pending_host_work();
        self.suspend_adapter_operation(
            operation,
            carrick_core_abi::service::ServiceOperation::CarrierWork {
                entry: OwnerEntry::Syscall,
                demand: carrick_core_abi::service::CarrierDemand::Work,
            },
            None,
            None,
        );
        carrick_core::mm::transaction::OwnedOperationYield::Suspended
    }
    fn complete_constructor_output(
        &mut self,
        address: UserVa,
        bytes: Vec<u8>,
        effect: Box<dyn carrick_personality_linux::lifecycle::CopyoutEffect + 'a>,
    ) -> LifecycleOutcome {
        let result = self.finish_copyout(service::OwnedCopyout {
            data: service::CopyoutData::Bytes { address, bytes },
            offset: 0,
            result: SyscallResult::new(0),
            prefix_on_fault: false,
            effect: Some(effect),
        });
        self.finish_output_outcome(result)
    }
    fn complete_copyout(
        &mut self,
        address: UserVa,
        bytes: Vec<u8>,
        result: SyscallResult,
    ) -> LifecycleOutcome {
        let result = self.finish_copyout(service::OwnedCopyout {
            data: service::CopyoutData::Bytes { address, bytes },
            offset: 0,
            prefix_on_fault: false,
            result,
            effect: None,
        });
        self.finish_output_outcome(result)
    }
    fn complete_copyout_spans(
        &mut self,
        spans: Vec<(UserVa, Vec<u8>)>,
        result: SyscallResult,
    ) -> LifecycleOutcome {
        let result = self.finish_copyout(service::OwnedCopyout {
            data: service::CopyoutData::Spans(spans),
            offset: 0,
            prefix_on_fault: false,
            result,
            effect: None,
        });
        self.finish_output_outcome(result)
    }
    fn complete_poll_copyout(
        &mut self,
        fields: Vec<carrick_syscall_abi::PollReventsOutput>,
        result: SyscallResult,
    ) -> LifecycleOutcome {
        let result = self.finish_copyout(service::OwnedCopyout {
            data: service::CopyoutData::Poll(fields),
            offset: 0,
            prefix_on_fault: false,
            result,
            effect: None,
        });
        self.finish_output_outcome(result)
    }
    fn take_map_source(
        &mut self,
        key: carrick_personality_linux::native_host_file::NativeMapKey,
    ) -> carrick_personality_linux::lifecycle::MapSourceTake {
        let mut graph = self.runtime.graph.lock();
        let Ok(row) = graph.owner.task_mut(self.key) else {
            return Default::default();
        };
        let Some(stash) = row
            .native_mut()
            .resources_mut()
            .map_stash
            .remove(&self.record)
        else {
            return Default::default();
        };
        let mut take = carrick_personality_linux::lifecycle::MapSourceTake {
            matched: None,
            orphans: stash.orphans,
        };
        match stash.live {
            Some((retained, source)) if retained == key => take.matched = Some(source),
            Some((_, source)) => take.orphans.push(source),
            None => {}
        }
        take
    }
    fn native_futex(
        &mut self,
        call: carrick_personality_linux::sched::FutexCall,
        copy: &mut dyn carrick_core::user_copy::UserCopy,
    ) -> Option<LifecycleOutcome> {
        self.serve_native_futex(call, copy)
    }
    fn futex_shared_private(
        &mut self,
        address: UserVa,
        retained: Option<carrick_personality_linux::sched::RelativeFutexWait>,
    ) -> Result<bool, LifecycleOutcome> {
        self.authenticate_shared_futex(address, retained)
    }
    fn enqueue_thread(
        &mut self,
        record: RecordRef,
    ) -> carrick_personality_linux::lifecycle::BornEnqueue {
        use carrick_personality_linux::lifecycle::BornEnqueue;
        let retained = self.source.zone.record(record.id);
        if retained.incarnation() != record.incarnation
            || retained.claim() != carrick_sched_core::Claim::Free
        {
            return BornEnqueue::Refused;
        }
        if !retained.has_native_execution_owner() || retained.identity().mm != self.binding.mm.raw()
        {
            return BornEnqueue::Refused;
        }
        let Some(registry) = self.runtime.registry.get() else {
            return BornEnqueue::Refused;
        };
        match registry.register_native_birth(self.runtime, self.key, self.source, record) {
            Ok(closing) => {
                if closing {
                    self.current.linux.mark_pending_host_work();
                }
            }
            Err(_) => return BornEnqueue::Refused,
        }
        let queued = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = self
                .source
                .zone
                .requeue_preempted(self.source.slot, record.id, &passes);
            self.service.send_owed_passes(passes);
            owed
        };
        if queued.is_queued() {
            self.service.wake_effects(WakeEffects {
                queued_own: true,
                ..WakeEffects::default()
            });
        }
        queued.into()
    }
    fn native_yield(&mut self) -> Option<LifecycleOutcome> {
        let (zone, slot) = (self.source.zone, self.source.slot);
        if zone.yield_turn(slot) == carrick_sched_core::YieldTurn::Keep {
            return None;
        }
        let record = self.record.id;
        let start = carrick_core::entry::prepare_handoff(self.binding, self.source, record)?;
        // SAFETY: the prepared handoff owns this exact running record until
        // the requeue below publishes it with its completed yield.
        unsafe {
            *zone.record(record).ctx_mut() = self.words.with_syscall_return(0);
        }
        let requeue = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = zone.requeue_preempted(slot, record, &passes);
            self.service.send_owed_passes(passes);
            owed
        };
        let Some(receipt) = carrick_core::entry::publish_handoff_yield(start, requeue) else {
            return Some(self.run_failed(carrick_core_abi::NativeRunFailureReason::NativeStale));
        };
        self.handoff = Some(receipt);
        Some(LifecycleOutcome::Transferred {
            progress: carrick_core::Served::Idle,
            result: SyscallResult::new(0),
        })
    }
    fn wake_thread_join(&mut self, mm: carrick_core_abi::EntryMmKey, address: UserVa) -> bool {
        if mm != self.binding.mm {
            return false;
        }
        let Some(key) = carrick_personality_linux::sched::MmFutexKey::shared_private(address)
        else {
            // exit's best-effort futex wake cannot wake an aligned neighbour
            // when clear_child_tid itself is unaligned.
            return true;
        };
        let Some(mm) = carrick_core_abi::ReservationMm::new(mm.raw()) else {
            return false;
        };
        self.wake_native_futex(
            mm,
            key,
            carrick_personality_linux::thread::CHILD_TID_WAKE_MASK,
            carrick_personality_linux::thread::CHILD_TID_WAKE_COUNT,
        );
        true
    }
    fn retire_thread_current(
        &mut self,
        record: RecordRef,
        retirement: carrick_core::terminal::ZoneRetirement<'_, '_>,
    ) -> bool {
        if record != self.record || self.handoff.is_some() {
            return false;
        }
        if let Err(error) = self.service.vacate_terminal_space(self.source) {
            self.run_failure = Some(error.run_failure_reason().at_caller());
            return false;
        }
        self.handoff = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed = retirement.retire_current(self.binding, self.source, record.id, &passes);
            self.service.send_owed_passes(passes);
            owed
        }
        .ok();
        if self.handoff.is_some() {
            self.service.release_terminal_space(self.source);
        }
        self.handoff.is_some()
    }
    fn binding(&self) -> ExecutionBinding {
        self.binding
    }
    fn pid_exists(&self, pid: u32) -> Option<bool> {
        self.runtime
            .graph
            .lock()
            .owner
            .namespace_key(self.key, pid)
            .ok()
            .map(|key| key.is_some())
    }
    fn drain_owned_preparation(&mut self) {
        let Some(preparation) = self.adapter_ready.take() else {
            return;
        };
        let preparation = *preparation;
        match self.begin_adapter_service(
            preparation.service,
            preparation.sequence,
            preparation.identity,
            preparation.reply,
        ) {
            Ok(NativeResume::Left(None)) => {}
            Err(NativeProcessError::Busy)
                if !self.runtime.graph.lock().has_member_wait(&self.record) =>
            {
                // An adapter's admission is Busy only on this record's own
                // retained member wait: contention without it has no release.
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
            }
            Err(NativeProcessError::Busy | NativeProcessError::Exhausted) => {
                // Admission withdrew the selection and has not consumed the
                // installed operation; its sequence retires with this
                // preparation (#3398 P0-3: never `RetryOldSequence`, never
                // `RerunWithNoSelection`). The Busy is this record's own
                // retained member wait, and its release is this record's own
                // owner checkpoint: the resume consumes that wait
                // (`resume_owned_checkpoint`) before the retried syscall
                // re-dispatches the retained IPC operation, whose copy then
                // selects again on the CPU it resumes on.
                self.yield_service_checkpoint().unwrap_or_else(|_| {
                    crate::dispatch::invalid_completion(
                        crate::dispatch::NativeInvariant::EntryBinding,
                    )
                });
            }
            Ok(NativeResume::NoPending) => {
                if self.resume_pending_lifecycle().is_none() {
                    self.cancel_owner_wait().unwrap_or_else(|_| {
                        crate::dispatch::invalid_completion(
                            crate::dispatch::NativeInvariant::EntryBinding,
                        )
                    });
                }
            }
            _ => {
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
            }
        }
    }
    fn take_handoff_receipt(&mut self) -> Option<EntryHandoffReceipt<C>> {
        self.handoff.take()
    }
    fn store_handoff_receipt(&mut self, receipt: EntryHandoffReceipt<C>) {
        self.handoff = Some(receipt);
    }
    fn prepare_object_park(&mut self) {
        // SAFETY: this admitted lane exclusively owns `self.record.id` in `OnCpu`
        // before an object-wait park can publish it to a wait queue.
        unsafe {
            *self.source.zone.record(self.record.id).ctx_mut() = *self.words;
        }
    }
    fn fork(&mut self, child_tid: ProcessForkChildTid) -> LifecycleOutcome {
        // #3231: the one return that answers a fork errno, so the census
        // counts each answer exactly once, whichever step failed.
        match self.fork_answer(child_tid) {
            Ok(outcome) => outcome,
            Err(answer) => self.fail(super::native_fork_refusal::answered(answer)),
        }
    }
    fn wait4(
        &mut self,
        _pid: ProcessWaitPid,
        _status: UserVa,
        _options: LinuxWaitOptions,
        _rusage: UserVa,
    ) -> LifecycleOutcome {
        let query = match self.wait4_query(_pid, _options) {
            Ok(query) => query,
            Err(error) => return self.fail(error),
        };
        match self.wait_query(
            query,
            _status,
            _options.contains(LinuxWaitOptions::WNOHANG),
            PendingWaitOutput::Wait4 { rusage: _rusage },
        ) {
            Ok(outcome) => outcome,
            Err(error) => self.fail(error),
        }
    }
    fn waitid(
        &mut self,
        id: ProcessWaitId,
        info: UserVa,
        options: LinuxWaitOptions,
    ) -> LifecycleOutcome {
        let query = match self.waitid_query(id, options) {
            Ok(query) => query,
            Err(error) => return self.fail(error),
        };
        match self.wait_query(
            query,
            info,
            options.contains(LinuxWaitOptions::WNOHANG),
            PendingWaitOutput::WaitId {
                nowait: options.contains(LinuxWaitOptions::WNOWAIT),
            },
        ) {
            Ok(outcome) => outcome,
            Err(error) => self.fail(error),
        }
    }
    fn exit_group(&mut self, status: u8) -> LifecycleOutcome {
        match self.exit_owned(status) {
            Ok(outcome) => outcome,
            Err(error) => self.run_failed(error.run_failure_reason()),
        }
    }
    fn retire_closing_thread_exit(&mut self) -> Option<LifecycleOutcome> {
        self.retire_closing_raw_exit()
    }
    fn await_exit_reservation(
        &mut self,
    ) -> Option<carrick_personality_linux::lifecycle::ExitReservationWait> {
        match self.await_exit_reservation_inner() {
            Ok(wait) => Some(wait),
            Err(error) => Some(
                carrick_personality_linux::lifecycle::ExitReservationWait::Parked(
                    self.run_failed(error.run_failure_reason()),
                ),
            ),
        }
    }
    fn retire_sole_surviving_raw_exit(&mut self, status: u8) -> Option<LifecycleOutcome> {
        match self.retire_sole_surviving_raw_exit_inner(status) {
            Ok(outcome) => outcome,
            Err(error) => Some(self.run_failed(error.run_failure_reason())),
        }
    }
    fn publish_exit_reservation_notification(
        &mut self,
        notification: carrick_core::terminal::TerminalNotification,
    ) {
        let effects = notification.publish(
            self.source.zone,
            self.source.slot,
            &NativeBucketWait {
                lifetime: core::marker::PhantomData,
                #[cfg(test)]
                probe: self.publication_wait_probe,
            },
        );
        self.service.wake_effects(effects);
    }
    fn as_identity_venue(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::identity::ProcessIdentityVenue> {
        Some(self)
    }
    fn as_sysinfo_venue(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::sysinfo::ProcessSysinfoVenue> {
        Some(self)
    }
    fn as_ipc_venue(&mut self) -> Option<&mut dyn carrick_personality_linux::ipc::ProcessIpcVenue> {
        Some(self)
    }
    fn thread_spawned(
        &mut self,
        caller_tid: u32,
        child_tid: u32,
        publish: &mut dyn FnMut() -> Result<(), i64>,
    ) -> Result<(), i64> {
        let mut graph = self.runtime.graph.lock();
        if graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?
            .native()
            .resources()
            .thread_stock
            .is_some()
            && thread_stock::at_limit(&graph, self.key, caller_tid).map_err(|e| e.errno())?
        {
            return Err(-11);
        }
        let task = graph
            .owner
            .task_mut(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        if !task.native().resources().page.gate().serves_ring() {
            return Err(-11);
        }
        if task.has_thread(child_tid) {
            return Err(carrick_personality_linux::identity::EINVAL);
        }
        task.spawn_thread(caller_tid, child_tid)?;
        if let Err(error) = publish() {
            task.remove_thread(child_tid);
            return Err(error);
        }
        if let Err(error) = thread_stock::replenish(
            self.runtime,
            &mut graph,
            self.key,
            caller_tid,
            thread_stock::StockGrowth::Within,
        ) {
            // Born is already committed: report an invariant failure without
            // inviting the clone caller to roll back a published record.
            self.run_failure = Some(error.run_failure_reason().at_caller());
        }
        Ok(())
    }
    fn bind_thread_birth(
        &mut self,
        record: RecordRef,
        control: &ThreadControlSlot,
    ) -> Result<(), i64> {
        let identity = self.source.zone.record(record.id).identity();
        if self.source.zone.record(record.id).incarnation() != record.incarnation
            || identity.control_slot != control as *const _ as u64
        {
            return Err(NativeFailure::Stale.errno());
        }
        let mm = {
            let graph = self.runtime.graph.lock();
            let task = graph
                .owner
                .task(self.key)
                .map_err(|_| NativeFailure::Stale.errno())?;
            // The child inherits the caller's credentials; prefer its own row
            // once spawned. Publish under `graph.lock()`, which orders this
            // write against `capset`/`PR_SET_DUMPABLE` republication.
            let creds = control
                .visible_tid()
                .and_then(|tid| task.credentials_for(tid).ok())
                .map_or_else(|| task.credentials_for(self.calling_tid), Ok)
                .map_err(|_| NativeFailure::Stale.errno())?;
            control.publish_credentials(|| zone_credentials(creds, task.dumpable));
            task.native().resources().mm.clone()
        };
        let handle = self
            .service
            .service_mm_handle(&mm)
            .map_err(|error| error.errno())?;
        service::bind_member_service(
            self.source.zone,
            self.key,
            if self.is_root_process() {
                carrick_core_abi::service::ServiceOrigin::Initial
            } else {
                carrick_core_abi::service::ServiceOrigin::Descendant
            },
            record,
            carrick_core_abi::EntryThreadGeneration::from_raw(identity.serial),
            control,
            handle,
        )
        .map_err(|error| error.errno())
    }
    fn prepare_thread_birth(
        &mut self,
    ) -> carrick_personality_linux::lifecycle::ThreadBirthAdmission {
        match self.prepare_native_thread_birth() {
            Ok(admission) => admission,
            Err(error) => carrick_personality_linux::lifecycle::ThreadBirthAdmission::Owned(
                self.run_failed(error.run_failure_reason()),
            ),
        }
    }
    fn await_unmanaged_thread_stock(&mut self) -> Option<LifecycleOutcome> {
        self.await_unmanaged_thread_stock().unwrap_or_else(|error| {
            Some(self.run_failed(retention_failure(error).run_failure_reason()))
        })
    }
    fn retire_thread_verdict(&mut self, verdict: carrick_core::terminal::RetirementVerdict) {
        self.retire_thread_verdict(verdict);
    }
    fn leader_exit_venue(&self) -> carrick_personality_linux::lifecycle::LeaderExitVenue {
        match self.entryless_retirement() {
            EntrylessRetirement::Ring => {
                carrick_personality_linux::lifecycle::LeaderExitVenue::Ring
            }
            EntrylessRetirement::HostThread => {
                carrick_personality_linux::lifecycle::LeaderExitVenue::Host
            }
        }
    }
    fn route_host_thread_exit(
        &mut self,
        verdict: carrick_core::terminal::RetirementVerdict,
    ) -> bool {
        let carrick_core::terminal::RetirementVerdict::RetireThreadOnHost { identity } = verdict
        else {
            return false;
        };
        // A ring-owned process has no host thread to retire its leader: the
        // ring serves that exit itself (#3958), so this route never returns.
        if identity.entry().is_none() && self.entryless_retirement() == EntrylessRetirement::Ring {
            self.run_failure =
                Some(carrick_core_abi::NativeRunFailureReason::NativeStale.at_caller());
            return false;
        }
        if identity.binding() != self.binding || identity.entry() != self.control.entry() {
            self.run_failure =
                Some(carrick_core_abi::NativeRunFailureReason::NativeStale.at_caller());
            return false;
        }
        self.control.request_host_exit();
        true
    }
    fn lifecycle_admission_settled(&mut self) -> Result<(), i64> {
        let wake = {
            let mut graph = self.runtime.graph.lock();
            if graph.pending.has_exit(&self.key) {
                let resources = graph
                    .owner
                    .task_mut(self.key)
                    .map_err(|_| NativeFailure::Stale.errno())?
                    .native_mut()
                    .resources_mut();
                thread_stock::drain_closed(resources).map_err(|error| error.errno())?;
                let page = graph
                    .owner
                    .task(self.key)
                    .map_err(|_| NativeFailure::Quarantined)
                    .map(|row| row.native().resources().page);
                page.map(|page| {
                    let ready = graph
                        .pending
                        .exit(&self.key)
                        .is_some_and(|pending| pending.ready_or_record(page, false));
                    if ready {
                        graph
                            .pending
                            .exit_mut(&self.key)
                            .and_then(|pending| pending.wake.take())
                    } else {
                        None
                    }
                })
            } else {
                Ok(None)
            }
        };
        // Graph ownership is released before acquiring any scheduler bucket.
        let published = wake.and_then(|wake| {
            if let Some(wake) = wake {
                self.publish_channel(&wake.channel)?;
            }
            Ok(())
        });
        if let Err(error) = published {
            // The sole pending-exit wake cannot be retried or discarded. The
            // active clone lane reports typed run failure before guest return.
            self.run_failure =
                Some(carrick_core_abi::NativeRunFailureReason::BirthSettlement.at_caller());
            return Err(error.errno());
        }
        thread_stock::admission_settled(self.runtime, self.key);
        Ok(())
    }
    fn set_calling_tid(&mut self, tid: u32) {
        self.calling_tid = tid;
    }

    #[inline(never)]
    fn has_thread(&self, tid: u32) -> bool {
        let graph = self.runtime.graph.lock();
        if let Ok(task) = graph.owner.task(self.key) {
            task.has_thread(tid)
        } else {
            false
        }
    }
    #[inline(never)]
    fn get_affinity(
        &self,
        pid: u32,
    ) -> Result<carrick_core::affinity::CpuAffinity, carrick_syscall_abi::LinuxErrno> {
        let graph = self.runtime.graph.lock();
        let caller = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_syscall_abi::LINUX_ESRCH)?;
        let tid = if pid == 0 { self.calling_tid } else { pid };
        let target = if caller.has_thread(tid) {
            caller
        } else {
            graph
                .owner
                .find_task_by_thread(caller.metadata().container, tid)
                .ok_or(carrick_syscall_abi::LINUX_ESRCH)?
        };
        target
            .native()
            .resources()
            .affinity_control(tid)
            .map(ThreadControlSlot::affinity)
            .ok_or(carrick_syscall_abi::LINUX_ESRCH)
    }
    #[inline(never)]
    fn set_affinity(
        &mut self,
        pid: u32,
        mask: carrick_core::affinity::CpuAffinity,
    ) -> Result<carrick_core::affinity::CpuAffinity, carrick_syscall_abi::LinuxErrno> {
        let mut graph = self.runtime.graph.lock();
        let caller = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_syscall_abi::LINUX_ESRCH)?;
        let caller_tid = self.calling_tid;
        let caller_creds = caller
            .credentials_for(caller_tid)
            .map_err(|_| carrick_syscall_abi::LINUX_ESRCH)?;
        let caller_euid = caller_creds.euid.raw();
        let caller_has_sys_nice = caller_creds
            .cap_effective
            .contains(carrick_personality_linux::identity::LinuxCapabilitySet::CAP_SYS_NICE);
        let container = caller.metadata().container;

        let target_tid = if pid == 0 { caller_tid } else { pid };
        let target_key = if caller.has_thread(target_tid) {
            self.key
        } else {
            graph
                .owner
                .find_task_by_thread(container, target_tid)
                .ok_or(carrick_syscall_abi::LINUX_ESRCH)?
                .metadata()
                .key
        };
        let target = graph
            .owner
            .task_mut(target_key)
            .map_err(|_| carrick_syscall_abi::LINUX_ESRCH)?;
        let target_creds = target
            .credentials_for(target_tid)
            .map_err(|_| carrick_syscall_abi::LINUX_ESRCH)?;
        if !carrick_core::affinity::sched_cross_owner_ok(
            target_creds.ruid.raw(),
            target_creds.euid.raw(),
            caller_euid,
            caller_has_sys_nice,
        ) {
            return Err(carrick_syscall_abi::LINUX_EPERM);
        }
        let online = carrick_core::affinity::CpuAffinity::from_words(&[self
            .source
            .zone
            .carrier_affinity_mask()
            .unwrap_or_else(|| {
                crate::dispatch::invalid_completion(
                    crate::dispatch::NativeInvariant::PhysicalCustody(
                        crate::dispatch::PhysicalCustodyInvariant::AffinityTopologyMissing,
                    ),
                )
            })]);
        let effective = carrick_core::affinity::compute_effective_affinity(&mask, &online)
            .ok_or(carrick_syscall_abi::LINUX_EINVAL)?;
        let control = target
            .native()
            .resources()
            .affinity_control(target_tid)
            .ok_or(carrick_syscall_abi::LINUX_ESRCH)?;
        struct RingAffinityNotification(WakeEffects);
        impl carrick_core::affinity::AffinityNotifier for RingAffinityNotification {
            fn notify(&mut self, notification: carrick_core::affinity::AffinityNotification) {
                if let Some(slot) = notification.slot {
                    self.0.request_reschedule(slot);
                }
            }
        }
        let mut notification = RingAffinityNotification(WakeEffects::default());
        // Both venues publish and notify through this one shared operation.
        // Placement reads the exact retained authority when the record binds
        // it; a record born unbound (x86 CPL0) takes the mask into its own
        // word in the same shared step, so no venue places on a stale mask.
        control.change_affinity(effective, &mut notification);
        if let Some(record) = control.zone_record() {
            self.source.zone.affinity_change_effects(
                record,
                effective.words()[0],
                &mut notification.0,
            );
        }
        drop(graph);
        self.source.zone.probe_held(&mut notification.0);
        if notification.0.sgi_slots().next().is_some() {
            self.service.wake_effects(notification.0);
        }
        Ok(effective)
    }
    fn read_robust_list(
        &self,
        tid: u32,
        read_slot: &mut carrick_personality_linux::lifecycle::RobustSlotReader<'_>,
    ) -> Result<(u64, u32), i64> {
        let graph = self.runtime.graph.lock();
        let target = self.robust_target(&graph.owner, tid)?;
        let resources = target.native().resources();
        if tid == target.metadata().namespace_pid {
            return Ok(resources.control.robust_list());
        }
        if let Some(member) = resources
            .members
            .iter()
            .find(|member| member.control.visible_tid() == Some(tid))
        {
            return Ok(member.control.robust_list());
        }
        let entry = resources
            .page
            .entry_ref_for_visible_tid(tid)
            .ok_or(carrick_personality_linux::identity::ESRCH)?;
        read_slot(resources.page, entry).ok_or(carrick_personality_linux::identity::ESRCH)
    }
    fn signal_venue(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::signal::ProcessSignals> {
        Some(self)
    }
}

pub(super) fn publish_terminal_notification<C: carrick_el1_abi::EntryContext>(
    notification: &carrick_core::terminal::TerminalNotification,
    zone: &ZoneTables<C>,
    slot: carrick_el1_abi::SlotId,
    wait: &impl carrick_sched_core::ShortLockWait,
) {
    // The wake always finishes in the ring (#1941): a waiter no slot may
    // take now owes the host boundary its effects carry.
    let effects = notification.publish(zone, slot, wait);
    crate::sched::object_wait::deliver_wake_effects(zone, slot, effects);
}

impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    NativeProcessEntry<'_, 'a, M, C, S>
{
    /// [`NativeProcessService::entryless_retirement`] of this entry's process.
    fn entryless_retirement(&self) -> EntrylessRetirement {
        let graph = self.runtime.graph.lock();
        graph
            .owner
            .task(self.key)
            .map_or(EntrylessRetirement::HostThread, |row| {
                self.service
                    .entryless_retirement(row.native().resources().page)
            })
    }

    #[inline(never)]
    pub fn retire_thread_verdict(&mut self, verdict: carrick_core::terminal::RetirementVerdict) {
        #[cfg(test)]
        if let Some(hook) = self.runtime.raw_exit_after_commit_hook.lock().take() {
            hook();
        }
        let carrick_core::terminal::RetirementVerdict::RetireThread {
            identity,
            requires_slot_absence,
            notification,
        } = verdict
        else {
            self.run_failure =
                Some(carrick_core_abi::NativeRunFailureReason::NativeStale.at_caller());
            return;
        };
        if identity.binding() != self.binding
            || identity.entry() != self.control.entry()
            || requires_slot_absence != identity.entry().is_some()
            || (identity.entry().is_none()
                && self.entryless_retirement() != EntrylessRetirement::Ring)
        {
            self.run_failure =
                Some(carrick_core_abi::NativeRunFailureReason::NativeStale.at_caller());
            return;
        }
        let Some(tid) = self.control.visible_tid() else {
            self.run_failure =
                Some(carrick_core_abi::NativeRunFailureReason::NativeStale.at_caller());
            return;
        };
        // A pool exit owes its lifecycle-page wake. An entryless ring
        // leader instead owes the PendingExit wake below, which requires
        // the exact registry retirement receipt even at zero live members.
        if identity.entry().is_some()
            && let Some(notification) = notification
        {
            publish_terminal_notification(
                &notification,
                self.source.zone,
                self.source.slot,
                &NativeBucketWait {
                    lifetime: core::marker::PhantomData,
                    #[cfg(test)]
                    probe: self.publication_wait_probe,
                },
            );
        }
        // Reuse follows clear-child-tid publication and its wake. Replenishing
        // stock may drop the final namespace claim, so it belongs after both.
        self.retire_thread_identity(tid);
        if identity.entry().is_none() && self.lifecycle_admission_settled().is_err() {
            self.run_failure = Some(NativeFailure::Quarantined.run_failure_reason().at_caller());
        }
    }

    fn retire_thread_identity(&mut self, tid: u32) {
        self.discard_rerun_answers();
        let mut graph = self.runtime.graph.lock();
        let mut retired = Vec::new();
        if let Ok(task) = graph.owner.task_mut(self.key) {
            // `remove_thread` keeps the thread-group leader's visible TID
            // entry in `row.threads` while retiring its live execution member
            // from `resources.members` and the registry so a surviving
            // non-leader can adopt an exec successor (#3435).
            task.remove_thread(tid);
            task.native_mut()
                .resources_mut()
                ._thread_claim
                .release_thread(self.binding.task.raw() as i32);
            task.native_mut().resources_mut().members.retain(|member| {
                let matches_caller = tid == self.calling_tid
                    && (member.record == self.record
                        || core::ptr::eq(member.control.control(), self.control));
                if matches_caller {
                    retired.push(member.record);
                    false
                } else {
                    true
                }
            });
            for record in &retired {
                let resources = task.native_mut().resources_mut();
                let now = live_cpu_now(resources.zone);
                resources.retire_record_cpu(*record, now);
                let _ = resources.signals.discard_thread_pending(*record);
                resources.interrupted_child_waits.remove(record);
                resources.pending_signal_deliveries.remove(record);
            }
            if tid == self.calling_tid
                && let Some(tick) = live_cpu_now(task.native().resources().zone)
            {
                self.source.zone.cpu_leave_slot(self.source.slot, tick);
            }
        }
        if !retired.is_empty() {
            graph
                .pending
                .remove_member_child_waits(&self.key, core::ptr::from_ref(self.control).addr());
        }
        drop(graph);
        #[cfg(test)]
        if let Some(hook) = self.runtime.retire_before_unregister_hook.lock().take() {
            hook();
        }
        if let Some(registry) = self.runtime.registry.get() {
            if retired.is_empty() {
                // A sibling's fold already retired this member's graph and
                // registry rows (#4022): settle on that fold.
                registry.settle_folded(self.runtime, self.key, self.record);
            }
            for &record in &retired {
                if registry.unregister_member(self.runtime, self.key, record)
                    == MemberUnregister::Inconsistent
                {
                    self.run_failure =
                        Some(NativeFailure::Quarantined.run_failure_reason().at_caller());
                }
            }
        }
        self.clear_thread_stock_wait();
        drop(self._control_custody.take());
        let mut graph = self.runtime.graph.lock();
        // Re-offer remaining process-directed signals after `unregister_member`
        // removed this member from `state.members`, so no signal enqueued by a
        // single-target producer (`serve_process_alarms`, `admit_external_event`)
        // before unregistration can be stranded without waking an eligible
        // surviving sibling (#3981).
        let mut reoffer_wakes = PendingSignalWakes::default();
        if !retired.is_empty()
            && let Ok(task) = graph.owner.task(self.key)
        {
            let signals = task.native().resources().signals().clone();
            // Reclaim any external signal reserved on this member if a
            // concurrent `admit_external_event` checked `signal_record_exists`
            // before release and enqueued after the first graph drop (#3981),
            // and discard any racing thread-private signal before re-offering.
            for &record in &retired {
                let _ = signals.discard_thread_pending(record);
            }
            let remaining = signals.process_pending_set();
            if !remaining.is_empty() {
                if !retired.contains(&self.record) {
                    retired.push(self.record);
                }
                collect_signal_member_wakes(
                    &graph,
                    self.key,
                    &signals,
                    self.source.zone,
                    SignalWakeScope::ProcessPending(remaining),
                    &retired,
                    &mut reoffer_wakes,
                );
            }
        }
        let leader = graph
            .owner
            .task(self.key)
            .ok()
            .map(|task| task.metadata().namespace_pid);
        if let Some(leader) = leader
            && let Err(error) = thread_stock::replenish(
                self.runtime,
                &mut graph,
                self.key,
                leader,
                thread_stock::StockGrowth::Within,
            )
        {
            self.run_failure = Some(error.run_failure_reason().at_caller());
        }
        drop(graph);
        if !reoffer_wakes.is_empty()
            && let Err(error) = self.publish_signal_wakes(reoffer_wakes)
        {
            self.run_failure = Some(error.run_failure_reason().at_caller());
        }
    }

    fn robust_target<'g>(
        &self,
        owner: &'g Owner<'a, M, C>,
        tid: u32,
    ) -> Result<&'g NativeIdentityTask<'a, M, C>, i64> {
        use carrick_personality_linux::identity::{EPERM, ESRCH, LinuxCapabilitySet};
        let caller = owner.task(self.key).map_err(|_| ESRCH)?;
        let credentials = caller.credentials_for(self.calling_tid)?;
        let target = owner
            .find_task_by_thread(caller.metadata().container, tid)
            .filter(|row| row.native().resources().control.visible_tid().is_some())
            .ok_or(ESRCH)?;
        if target.key() == self.key {
            return Ok(target);
        }
        if credentials
            .cap_effective
            .contains(LinuxCapabilitySet::CAP_SYS_PTRACE)
        {
            return Ok(target);
        }
        let peer = target.credentials_for(tid)?;
        let uid_matches = peer.ruid == credentials.fsuid
            && peer.euid == credentials.fsuid
            && peer.suid == credentials.fsuid;
        let gid_matches = peer.rgid == credentials.fsgid
            && peer.egid == credentials.fsgid
            && peer.sgid == credentials.fsgid;
        if uid_matches
            && gid_matches
            && target.dumpable == 1
            && credentials.cap_permitted.contains(peer.cap_permitted)
        {
            Ok(target)
        } else {
            Err(EPERM)
        }
    }

    #[inline(never)]
    fn update_calling_creds(
        &mut self,
        f: &mut dyn FnMut(
            &mut carrick_personality_linux::identity::TaskCredentials,
        ) -> Result<(), i64>,
    ) -> Result<(), i64> {
        let mut graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task_mut(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        let dumpable = task.dumpable;
        let creds = task.credentials_for_mut(self.calling_tid)?;
        f(creds)?;
        // Publish inside `graph.lock()` so concurrent updates cannot overwrite
        // a newer snapshot with an older one.
        self.control
            .publish_credentials(|| zone_credentials(creds, dumpable));
        Ok(())
    }
}

#[inline(never)]
fn zone_credentials(
    creds: &carrick_personality_linux::identity::TaskCredentials,
    dumpable: u32,
) -> carrick_sched_core::ZoneCredentials {
    use carrick_personality_linux::identity::LinuxCapabilitySet;
    let mut cap_flags = 0u32;
    if creds
        .cap_effective
        .contains(LinuxCapabilitySet::CAP_SYS_PTRACE)
    {
        cap_flags |= carrick_sched_core::ZONE_CRED_CAP_SYS_PTRACE;
    }
    if creds
        .cap_effective
        .contains(LinuxCapabilitySet::CAP_DAC_OVERRIDE)
    {
        cap_flags |= carrick_sched_core::ZONE_CRED_CAP_DAC_OVERRIDE;
    }
    if creds
        .cap_effective
        .contains(LinuxCapabilitySet::CAP_DAC_READ_SEARCH)
    {
        cap_flags |= carrick_sched_core::ZONE_CRED_CAP_DAC_READ_SEARCH;
    }
    carrick_sched_core::ZoneCredentials {
        ruid: creds.ruid.raw(),
        euid: creds.euid.raw(),
        suid: creds.suid.raw(),
        fsuid: creds.fsuid.raw(),
        rgid: creds.rgid.raw(),
        egid: creds.egid.raw(),
        sgid: creds.sgid.raw(),
        fsgid: creds.fsgid.raw(),
        dumpable,
        cap_flags,
    }
}

impl<'r, 'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    carrick_personality_linux::identity::ProcessIdentityVenue
    for NativeProcessEntry<'r, 'a, M, C, S>
{
    fn get_uids(
        &self,
    ) -> Result<(u32, u32, u32, u32), carrick_personality_linux::identity::IdentityReadError> {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?;
        let creds = task
            .credentials_for(self.calling_tid)
            .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?;
        Ok((
            creds.ruid.raw(),
            creds.euid.raw(),
            creds.suid.raw(),
            creds.fsuid.raw(),
        ))
    }
    fn get_gids(
        &self,
    ) -> Result<(u32, u32, u32, u32), carrick_personality_linux::identity::IdentityReadError> {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?;
        let creds = task
            .credentials_for(self.calling_tid)
            .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?;
        Ok((
            creds.rgid.raw(),
            creds.egid.raw(),
            creds.sgid.raw(),
            creds.fsgid.raw(),
        ))
    }

    fn set_resuid(&mut self, r: Option<u32>, e: Option<u32>, s: Option<u32>) -> Result<(), i64> {
        self.update_calling_creds(&mut |creds| creds.set_resuid(r, e, s))
    }

    fn set_resgid(&mut self, r: Option<u32>, e: Option<u32>, s: Option<u32>) -> Result<(), i64> {
        self.update_calling_creds(&mut |creds| creds.set_resgid(r, e, s))
    }

    fn set_reuid(&mut self, r: Option<u32>, e: Option<u32>) -> Result<(), i64> {
        self.update_calling_creds(&mut |creds| creds.set_reuid(r, e))
    }

    fn set_regid(&mut self, r: Option<u32>, e: Option<u32>) -> Result<(), i64> {
        self.update_calling_creds(&mut |creds| creds.set_regid(r, e))
    }

    fn set_uid(&mut self, uid: u32) -> Result<(), i64> {
        self.update_calling_creds(&mut |creds| creds.set_uid(uid))
    }

    fn set_gid(&mut self, gid: u32) -> Result<(), i64> {
        self.update_calling_creds(&mut |creds| creds.set_gid(gid))
    }

    fn set_fsuid(
        &mut self,
        fsuid: u32,
    ) -> Result<u32, carrick_personality_linux::identity::IdentityReadError> {
        let mut prev = None;
        self.update_calling_creds(&mut |creds| {
            prev = Some(creds.set_fsuid(fsuid));
            Ok(())
        })
        .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?;
        prev.ok_or(carrick_personality_linux::identity::IdentityReadError::MissingThread)
    }

    fn set_fsgid(
        &mut self,
        fsgid: u32,
    ) -> Result<u32, carrick_personality_linux::identity::IdentityReadError> {
        let mut prev = None;
        self.update_calling_creds(&mut |creds| {
            prev = Some(creds.set_fsgid(fsgid));
            Ok(())
        })
        .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?;
        prev.ok_or(carrick_personality_linux::identity::IdentityReadError::MissingThread)
    }

    fn can_set_groups(&self) -> Result<(), i64> {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        let creds = task
            .credentials_for(self.calling_tid)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        if !creds.is_gid_privileged() {
            return Err(carrick_personality_linux::identity::EPERM);
        }
        Ok(())
    }

    fn get_groups_count(
        &self,
    ) -> Result<usize, carrick_personality_linux::identity::IdentityReadError> {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?;
        Ok(task
            .credentials_for(self.calling_tid)
            .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?
            .groups
            .len())
    }
    fn get_groups(
        &self,
        out: &mut alloc::vec::Vec<u32>,
    ) -> Result<(), carrick_personality_linux::identity::IdentityReadError> {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?;
        let creds = task
            .credentials_for(self.calling_tid)
            .map_err(|_| carrick_personality_linux::identity::IdentityReadError::MissingThread)?;
        out.clear();
        out.extend(creds.groups.iter().map(|g| g.raw()));
        Ok(())
    }

    fn set_groups(&mut self, groups: &[u32]) -> Result<(), i64> {
        if groups.len() > carrick_personality_linux::identity::LINUX_NGROUPS_MAX {
            return Err(carrick_personality_linux::identity::EINVAL);
        }
        let mut parsed = Some(
            groups
                .iter()
                .copied()
                .map(carrick_personality_linux::identity::TaskGid::new)
                .collect::<alloc::vec::Vec<_>>(),
        );
        self.update_calling_creds(&mut |creds| {
            if !creds.is_gid_privileged() {
                return Err(carrick_personality_linux::identity::EPERM);
            }
            if let Some(p) = parsed.take() {
                creds.groups = p;
                creds.groups_installed = true;
            }
            Ok(())
        })
    }

    fn capget(
        &self,
        pid: i32,
    ) -> Result<carrick_personality_linux::identity::TaskCapabilities, i64> {
        let graph = self.runtime.graph.lock();
        let caller = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        if pid == 0 {
            let creds = caller.credentials_for(self.calling_tid)?;
            return Ok(carrick_personality_linux::identity::TaskCapabilities {
                effective: creds.cap_effective,
                permitted: creds.cap_permitted,
                inheritable: creds.cap_inheritable,
            });
        }
        let target_tid = pid as u32;
        if target_tid == caller.metadata().namespace_pid || caller.has_thread(target_tid) {
            let creds = caller.credentials_for(target_tid)?;
            return Ok(carrick_personality_linux::identity::TaskCapabilities {
                effective: creds.cap_effective,
                permitted: creds.cap_permitted,
                inheritable: creds.cap_inheritable,
            });
        }
        let target = graph
            .owner
            .namespace_key(self.key, target_tid)
            .ok()
            .flatten()
            .and_then(|key| graph.owner.task(key).ok())
            .filter(|row| row.native().resources().control.visible_tid().is_some())
            .ok_or(carrick_personality_linux::identity::ESRCH)?;
        let creds = target.credentials_for(target_tid)?;
        Ok(carrick_personality_linux::identity::TaskCapabilities {
            effective: creds.cap_effective,
            permitted: creds.cap_permitted,
            inheritable: creds.cap_inheritable,
        })
    }

    fn capset(
        &mut self,
        pid: i32,
        caps: carrick_personality_linux::identity::TaskCapabilities,
    ) -> Result<(), i64> {
        let mut graph = self.runtime.graph.lock();
        let caller_tid = self.calling_tid;
        let task = graph
            .owner
            .task_mut(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        if pid < 0 || (pid != 0 && pid as u32 != caller_tid) {
            return Err(carrick_personality_linux::identity::EPERM);
        }
        let caller_creds = task.credentials_for(caller_tid)?;
        if !caller_creds.cap_permitted.contains(caps.permitted) {
            return Err(carrick_personality_linux::identity::EPERM);
        }
        let has_setpcap = caller_creds
            .cap_effective
            .contains(carrick_personality_linux::identity::LinuxCapabilitySet::CAP_SETPCAP);
        if !has_setpcap {
            let allowed_inh = caller_creds
                .cap_inheritable
                .union(caller_creds.cap_permitted);
            if !allowed_inh.contains(caps.inheritable) {
                return Err(carrick_personality_linux::identity::EPERM);
            }
        }
        let dumpable = task.dumpable;
        let target_creds = task.credentials_for_mut(caller_tid)?;
        target_creds.cap_effective = caps.effective;
        target_creds.cap_permitted = caps.permitted;
        target_creds.cap_inheritable = caps.inheritable;
        self.control
            .publish_credentials(|| zone_credentials(target_creds, dumpable));
        Ok(())
    }

    fn get_ppid(&self) -> u32 {
        let graph = self.runtime.graph.lock();
        let Ok(task) = graph.owner.task(self.key) else {
            return 0;
        };
        if task.metadata().namespace_pid == 1 {
            return 0;
        }
        let Some(parent_key) = task.parent() else {
            return 0;
        };
        let Ok(parent) = graph.owner.task(parent_key) else {
            return 0;
        };
        if parent.metadata().container != task.metadata().container {
            return 0;
        }
        parent.metadata().namespace_pid
    }

    fn get_pgid(&self, pid: i32) -> Result<u32, i64> {
        let graph = self.runtime.graph.lock();
        let caller = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        if pid == 0 || pid as u32 == caller.metadata().namespace_pid {
            Ok(caller.metadata().namespace_process_group)
        } else if let Some(target) = graph
            .owner
            .namespace_key(self.key, pid as u32)
            .ok()
            .flatten()
            .and_then(|key| graph.owner.task(key).ok())
            .filter(|row| row.native().resources().control.visible_tid().is_some())
        {
            Ok(target.metadata().namespace_process_group)
        } else {
            Err(carrick_personality_linux::identity::ESRCH)
        }
    }

    fn set_pgid(&mut self, pid: i32, pgid: i32) -> Result<(), i64> {
        if pgid < 0 {
            return Err(carrick_personality_linux::identity::EINVAL);
        }
        let mut graph = self.runtime.graph.lock();
        let caller = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        let caller_pid = caller.metadata().namespace_pid;
        let caller_session = caller.metadata().namespace_session;
        let caller_key = self.key;
        let target_pid = if pid == 0 { caller_pid } else { pid as u32 };
        let new_pgid = if pgid == 0 { target_pid } else { pgid as u32 };

        if target_pid != caller_pid {
            let target = graph
                .owner
                .namespace_key(self.key, target_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task(key).ok())
                .filter(|row| row.native().resources().control.visible_tid().is_some())
                .ok_or(carrick_personality_linux::identity::ESRCH)?;
            if target.parent() != Some(caller_key) {
                return Err(carrick_personality_linux::identity::ESRCH);
            }
            if target.has_execed {
                return Err(carrick_personality_linux::identity::EACCES);
            }
        }

        let (target_session, is_session_leader) = {
            let target = if target_pid == caller_pid {
                caller
            } else {
                graph
                    .owner
                    .namespace_key(self.key, target_pid)
                    .ok()
                    .flatten()
                    .and_then(|key| graph.owner.task(key).ok())
                    .filter(|row| row.native().resources().control.visible_tid().is_some())
                    .ok_or(carrick_personality_linux::identity::ESRCH)?
            };
            (
                target.metadata().namespace_session,
                target.metadata().namespace_session == target.metadata().namespace_pid,
            )
        };

        if target_session != caller_session {
            return Err(carrick_personality_linux::identity::EPERM);
        }
        if is_session_leader {
            return Err(carrick_personality_linux::identity::EPERM);
        }
        let target_key = if target_pid == caller_pid {
            self.key
        } else {
            graph
                .owner
                .namespace_key(self.key, target_pid)
                .ok()
                .flatten()
                .ok_or(carrick_personality_linux::identity::ESRCH)?
        };
        let change = if new_pgid == target_pid {
            crate::process_owner::ProcessGroupChange::Lead
        } else {
            crate::process_owner::ProcessGroupChange::Join {
                namespace_group: new_pgid,
            }
        };
        graph
            .owner
            .change_process_group(target_key, change)
            .map_err(process_group_change_errno)
    }

    fn get_sid(&self, pid: i32) -> Result<u32, i64> {
        let graph = self.runtime.graph.lock();
        let caller = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        if pid == 0 || pid as u32 == caller.metadata().namespace_pid {
            Ok(caller.metadata().namespace_session)
        } else if let Some(target) = graph
            .owner
            .namespace_key(self.key, pid as u32)
            .ok()
            .flatten()
            .and_then(|key| graph.owner.task(key).ok())
            .filter(|row| row.native().resources().control.visible_tid().is_some())
        {
            Ok(target.metadata().namespace_session)
        } else {
            Err(carrick_personality_linux::identity::ESRCH)
        }
    }

    fn set_sid(&mut self) -> Result<u32, i64> {
        let mut graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        let pid = task.metadata().namespace_pid;
        if pid == task.metadata().namespace_process_group {
            return Err(carrick_personality_linux::identity::EPERM);
        }
        graph
            .owner
            .change_process_group(
                self.key,
                crate::process_owner::ProcessGroupChange::NewSession,
            )
            .map_err(process_group_change_errno)?;
        Ok(pid)
    }

    fn personality(&mut self, persona: u64) -> u64 {
        let mut graph = self.runtime.graph.lock();
        let Ok(task) = graph.owner.task_mut(self.key) else {
            return 0;
        };
        if persona == 0xffff_ffff {
            task.personality
        } else {
            let old = task.personality;
            task.personality = persona;
            old
        }
    }

    fn prctl_get_name(
        &self,
        buf: &mut [u8; 16],
    ) -> Result<(), carrick_personality_linux::identity::IdentityReadError> {
        use carrick_personality_linux::identity::IdentityReadError;
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| IdentityReadError::MissingThread)?;
        let comm = task
            .comm_for(self.calling_tid)
            .map_err(|_| IdentityReadError::MissingThread)?;
        *buf = *comm;
        Ok(())
    }

    fn prctl_set_name(&mut self, name: &[u8; 16]) {
        let mut bounded = *name;
        bounded[15] = 0;
        let mut graph = self.runtime.graph.lock();
        if let Ok(task) = graph.owner.task_mut(self.key) {
            let caller_tid = self.calling_tid;
            let is_leader = caller_tid == task.metadata().namespace_pid;
            if let Ok(comm) = task.comm_for_mut(caller_tid) {
                *comm = bounded;
            }
            if is_leader {
                let len = bounded.iter().position(|&b| b == 0).unwrap_or(15);
                if let Ok(s) = core::str::from_utf8(&bounded[..len]) {
                    task.metadata_mut().diagnostic_name = alloc::string::String::from(s);
                }
            }
        }
    }

    fn prctl_get_pdeathsig(&self) -> u8 {
        let graph = self.runtime.graph.lock();
        graph.owner.task(self.key).map(|t| t.pdeathsig).unwrap_or(0)
    }

    fn prctl_set_pdeathsig(&mut self, sig: u8) -> Result<(), i64> {
        let mut graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task_mut(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        task.pdeathsig = sig;
        Ok(())
    }

    fn prctl_get_dumpable(&self) -> u32 {
        let graph = self.runtime.graph.lock();
        graph.owner.task(self.key).map(|t| t.dumpable).unwrap_or(1)
    }

    fn prctl_set_dumpable(&mut self, dumpable: u32) -> Result<(), i64> {
        let mut graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task_mut(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        if dumpable > 2 {
            return Err(carrick_personality_linux::identity::EINVAL);
        }
        task.dumpable = dumpable;
        // `dumpable` is process-wide: republish every live member slot while
        // `graph.lock()` protects slot lifetime and orders concurrent updates.
        if let Ok(creds) = task.credentials_for(self.calling_tid) {
            self.control
                .publish_credentials(|| zone_credentials(creds, dumpable));
        }
        let resources = task.native().resources();
        for member in &resources.members {
            if let Some(visible_tid) = member.control.visible_tid()
                && let Ok(creds) = task.credentials_for(visible_tid)
            {
                member
                    .control
                    .control()
                    .publish_credentials(|| zone_credentials(creds, dumpable));
            }
        }
        for index in 0..resources.page.entry_count() {
            let Some(entry) = resources.live_pool_entry(index) else {
                continue;
            };
            let Some(identity) = resources.page.identity(entry) else {
                continue;
            };
            let Some(address) = resources.page.control_address(entry) else {
                continue;
            };
            let Some(control) = owned_control(resources.page, resources.control, address) else {
                continue;
            };
            if let Ok(creds) = task.credentials_for(identity.visible_tid) {
                control.publish_credentials(|| zone_credentials(creds, dumpable));
            }
        }
        Ok(())
    }

    fn prctl_get_no_new_privs(&self) -> bool {
        let graph = self.runtime.graph.lock();
        graph
            .owner
            .task(self.key)
            .map(|t| t.no_new_privs)
            .unwrap_or(false)
    }

    fn prctl_set_no_new_privs(&mut self, no_new_privs: bool) -> Result<(), i64> {
        let mut graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task_mut(self.key)
            .map_err(|_| carrick_personality_linux::identity::ESRCH)?;
        if task.no_new_privs && !no_new_privs {
            return Err(carrick_personality_linux::identity::EPERM);
        }
        task.no_new_privs = no_new_privs;
        Ok(())
    }

    fn prctl_get_child_subreaper(&self) -> bool {
        let graph = self.runtime.graph.lock();
        graph
            .owner
            .task(self.key)
            .map(|t| t.child_subreaper)
            .unwrap_or(false)
    }

    fn prctl_set_child_subreaper(&mut self, subreaper: bool) {
        let mut graph = self.runtime.graph.lock();
        if let Ok(task) = graph.owner.task_mut(self.key) {
            task.child_subreaper = subreaper;
        }
    }
}

impl<'r, 'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    carrick_personality_linux::sysinfo::ProcessSysinfoVenue
    for NativeProcessEntry<'r, 'a, M, C, S>
{
    fn get_uts(&self) -> carrick_personality_linux::sysinfo::LinuxUtsname {
        self.runtime.graph.lock().uts
    }

    fn can_set_hostname(&self) -> Result<(), i64> {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::sysinfo::ESRCH)?;
        let creds = task
            .credentials_for(self.calling_tid)
            .map_err(|_| carrick_personality_linux::sysinfo::ESRCH)?;
        if !creds.is_admin_privileged() {
            return Err(carrick_personality_linux::sysinfo::EPERM);
        }
        Ok(())
    }

    fn set_hostname(&mut self, name: &[u8]) -> Result<(), i64> {
        self.can_set_hostname()?;
        self.runtime.graph.lock().uts.set_nodename(name);
        Ok(())
    }

    fn can_set_domainname(&self) -> Result<(), i64> {
        self.can_set_hostname()
    }

    fn set_domainname(&mut self, name: &[u8]) -> Result<(), i64> {
        self.can_set_hostname()?;
        self.runtime.graph.lock().uts.set_domainname(name);
        Ok(())
    }

    fn get_rlimit(
        &self,
        resource: usize,
    ) -> Result<carrick_personality_linux::sysinfo::LinuxRlimit, i64> {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::sysinfo::ESRCH)?;
        task.rlimits
            .get(resource)
            .ok_or(carrick_personality_linux::sysinfo::EINVAL)
    }

    fn set_rlimit(
        &mut self,
        resource: usize,
        limit: carrick_personality_linux::sysinfo::LinuxRlimit,
    ) -> Result<(), i64> {
        self.prlimit64(0, resource, Some(limit)).map(|_| ())
    }

    #[inline(never)]
    fn prlimit64(
        &mut self,
        pid: i32,
        resource: usize,
        new_limit: Option<carrick_personality_linux::sysinfo::LinuxRlimit>,
    ) -> Result<carrick_personality_linux::sysinfo::LinuxRlimit, i64> {
        if new_limit.is_some_and(|limit| limit.rlim_cur > limit.rlim_max) {
            return Err(carrick_personality_linux::sysinfo::EINVAL);
        }
        let mut graph = self.runtime.graph.lock();
        let caller = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::sysinfo::ESRCH)?;
        let caller_pid = caller.metadata().namespace_pid;
        let caller_creds = caller
            .credentials_for(self.calling_tid)
            .map_err(|_| carrick_personality_linux::sysinfo::ESRCH)?;
        let caller_privileged = caller_creds.is_resource_privileged();
        let caller_ruid = caller_creds.ruid;
        let caller_rgid = caller_creds.rgid;

        let target_pid = if pid == 0 { caller_pid } else { pid as u32 };
        let is_self_process = target_pid == caller_pid || caller.has_thread(target_pid);
        if !is_self_process && !caller_privileged {
            let target = graph
                .owner
                .namespace_key(self.key, target_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task(key).ok())
                .filter(|row| row.native().resources().control.visible_tid().is_some())
                .ok_or(carrick_personality_linux::sysinfo::ESRCH)?;
            let target_creds = target
                .credentials_for(target.metadata().namespace_pid)
                .map_err(|_| carrick_personality_linux::sysinfo::ESRCH)?;
            if !target_creds.allows_prlimit_from(caller_ruid, caller_rgid) {
                return Err(carrick_personality_linux::sysinfo::EPERM);
            }
        }

        let target = if is_self_process {
            graph
                .owner
                .task_mut(self.key)
                .map_err(|_| carrick_personality_linux::sysinfo::ESRCH)?
        } else {
            graph
                .owner
                .namespace_key(self.key, target_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task_mut(key).ok())
                .filter(|row| row.native().resources().control.visible_tid().is_some())
                .ok_or(carrick_personality_linux::sysinfo::ESRCH)?
        };
        let old = target
            .rlimits
            .get(resource)
            .ok_or(carrick_personality_linux::sysinfo::EINVAL)?;
        if let Some(limit) = new_limit {
            if limit.rlim_cur > limit.rlim_max {
                return Err(carrick_personality_linux::sysinfo::EINVAL);
            }
            if limit.rlim_max > old.rlim_max && !caller_privileged {
                return Err(carrick_personality_linux::sysinfo::EPERM);
            }
            target.rlimits.set(resource, limit);
        }
        Ok(old)
    }

    fn getcwd(&self) -> Option<Result<alloc::vec::Vec<u8>, i64>> {
        let graph = self.runtime.graph.lock();
        // The host-served root's cwd is its host task's (a #1393(a)
        // `RootOnly` row): its getcwd keeps the host route.
        if self.key == graph.root_key {
            return None;
        }
        let task = graph.owner.task(self.key).ok()?;
        task.fs
            .as_ref()?
            .getcwd()
            .map(|visible| visible.map_err(|errno| errno.guest_retval()))
    }

    fn umask(&mut self, mask: u32) -> u32 {
        let mut graph = self.runtime.graph.lock();
        let Ok(task) = graph.owner.task_mut(self.key) else {
            return 0o022;
        };
        let old = task.umask;
        task.umask = mask & 0o777;
        old
    }

    fn sysinfo(&self) -> carrick_personality_linux::sysinfo::LinuxSysinfo {
        carrick_personality_linux::sysinfo::LinuxSysinfo::default_info()
    }

    fn getrusage(&self, who: i32) -> Result<carrick_personality_linux::sysinfo::LinuxRusage, i64> {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| carrick_personality_linux::sysinfo::ESRCH)?;
        let usage = match who {
            0 => task.native().own_rusage(),
            1 => task.native().resources().member_rusage(self.record),
            -1 => task.children_rusage(),
            _ => return Err(carrick_personality_linux::sysinfo::EINVAL),
        };
        let mut ru = carrick_personality_linux::sysinfo::LinuxRusage::zeroed();
        ru.ru_utime.tv_sec = usage.user_time.as_secs() as i64;
        ru.ru_utime.tv_usec = usage.user_time.subsec_micros() as i64;
        ru.ru_stime.tv_sec = usage.system_time.as_secs() as i64;
        ru.ru_stime.tv_usec = usage.system_time.subsec_micros() as i64;
        Ok(ru)
    }
}

impl<'r, 'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    carrick_personality_linux::ipc::ProcessIpcVenue for NativeProcessEntry<'r, 'a, M, C, S>
{
    fn msgget(&mut self, key: i32, msgflg: i32) -> Result<i32, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        ipc.lock()
            .msgget(&creds, key, msgflg)
            .map_err(|e| e.guest_retval())
    }

    fn msgctl(&mut self, msqid: i32, cmd: i32, buf: Option<&mut LinuxMsqidDs>) -> Result<i64, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        match cmd {
            carrick_personality_linux::ipc::IPC_RMID => {
                let ch_id = ipc
                    .lock()
                    .msgctl_rmid(&creds, msqid)
                    .map_err(|e| e.guest_retval())?;
                self.wake_ipc_channel(ch_id);
                self.prune_ipc_channel(ch_id);
                Ok(0)
            }
            carrick_personality_linux::ipc::IPC_STAT | carrick_personality_linux::ipc::MSG_STAT => {
                let ds = buf.ok_or(carrick_syscall_abi::LINUX_EFAULT.guest_retval())?;
                ipc.lock()
                    .msgctl_stat(&creds, msqid, cmd, ds)
                    .map_err(|e| e.guest_retval())
            }
            carrick_personality_linux::ipc::IPC_SET => {
                let ds = buf.ok_or(carrick_syscall_abi::LINUX_EFAULT.guest_retval())?;
                let (raised, channel) = ipc
                    .lock()
                    .msgctl_set(&creds, msqid, ds)
                    .map_err(|e| e.guest_retval())?;
                if raised {
                    self.wake_ipc_channel(channel);
                }
                Ok(0)
            }
            _ => Err(carrick_syscall_abi::LINUX_EINVAL.guest_retval()),
        }
    }

    fn msgctl_info(&mut self, _cmd: i32, buf: &mut LinuxMsginfo) -> Result<i64, i64> {
        let (_, _, ipc) = self.ipc_env()?;
        ipc.lock().msgctl_info(buf).map_err(|e| e.guest_retval())
    }

    fn msgsnd(
        &mut self,
        msqid: i32,
        mtype: i64,
        mtext: &[u8],
        msgflg: i32,
    ) -> Result<IpcOutcome, i64> {
        let (creds, pid, ipc) = self.ipc_env()?;
        let mut has_suspended = false;
        loop {
            let ch_id = {
                let ipc_guard = ipc.lock();
                let queue = ipc_guard.msg_queue(msqid).map_err(|e| {
                    if has_suspended && matches!(e, IpcError::InvalidArgument) {
                        carrick_syscall_abi::LINUX_EIDRM.guest_retval()
                    } else {
                        e.guest_retval()
                    }
                })?;
                queue.wait_channel
            };
            let channel = self.get_or_create_channel(ch_id);
            let precheck_gen = channel.generation.generation();
            let (outcome, ch_to_wake) = {
                let mut ipc_guard = ipc.lock();
                ipc_guard
                    .msgsnd(&creds, pid, msqid, mtype, mtext, msgflg)
                    .map_err(|e| {
                        if has_suspended && matches!(e, IpcError::InvalidArgument) {
                            carrick_syscall_abi::LINUX_EIDRM.guest_retval()
                        } else {
                            e.guest_retval()
                        }
                    })?
            };
            match outcome {
                MsgsndOutcome::Complete => {
                    self.wake_ipc_channel(ch_to_wake);
                    return Ok(IpcOutcome::Returned(SyscallResult::new(0)));
                }
                MsgsndOutcome::Suspend => {
                    has_suspended = true;
                    let payload = PendingIpcPayload::Msgsnd {
                        msqid,
                        mtype,
                        data: mtext.to_vec(),
                        msgflg,
                    };
                    if !self.park_ipc(channel, precheck_gen, payload, None)? {
                        continue;
                    }
                    return Ok(IpcOutcome::Suspended);
                }
            }
        }
    }

    fn msgrcv(
        &mut self,
        msqid: i32,
        msgp: UserVa,
        msgtyp: i64,
        msgflg: i32,
        msgsz: usize,
    ) -> MsgrcvResult {
        let (creds, pid, ipc) = self.ipc_env()?;
        let mut has_suspended = false;
        loop {
            let ch_id = {
                let ipc_guard = ipc.lock();
                let queue = ipc_guard.msg_queue(msqid).map_err(|e| {
                    if has_suspended && matches!(e, IpcError::InvalidArgument) {
                        carrick_syscall_abi::LINUX_EIDRM.guest_retval()
                    } else {
                        e.guest_retval()
                    }
                })?;
                queue.wait_channel
            };
            let channel = self.get_or_create_channel(ch_id);
            let precheck_gen = channel.generation.generation();
            let (outcome, ch_to_wake) = {
                let mut ipc_guard = ipc.lock();
                ipc_guard
                    .msgrcv(&creds, pid, msqid, msgsz, msgtyp, msgflg)
                    .map_err(|e| {
                        if has_suspended && matches!(e, IpcError::InvalidArgument) {
                            carrick_syscall_abi::LINUX_EIDRM.guest_retval()
                        } else {
                            e.guest_retval()
                        }
                    })?
            };
            match outcome {
                MsgrcvOutcome::Complete { msg, original_idx } => {
                    self.wake_ipc_channel(ch_to_wake);
                    let len = msg.data.len();
                    return Ok((
                        IpcOutcome::Returned(SyscallResult::new(len as i64)),
                        Some((original_idx, msg.mtype, msg.data)),
                    ));
                }
                MsgrcvOutcome::Suspend => {
                    has_suspended = true;
                    let payload = PendingIpcPayload::Msgrcv {
                        msqid,
                        msgp,
                        msgsz,
                        msgtyp,
                        msgflg,
                    };
                    if !self.park_ipc(channel, precheck_gen, payload, None)? {
                        continue;
                    }
                    return Ok((IpcOutcome::Suspended, None));
                }
            }
        }
    }

    fn msgrcv_restore(
        &mut self,
        msqid: i32,
        original_idx: usize,
        mtype: i64,
        data: Vec<u8>,
    ) -> Result<(), i64> {
        let (_, _, ipc) = self.ipc_env()?;
        let ch = ipc
            .lock()
            .msgrcv_restore(msqid, original_idx, mtype, data)
            .map_err(|e| e.guest_retval())?;
        self.wake_ipc_channel(ch);
        Ok(())
    }

    fn semget(&mut self, key: i32, nsems: i32, semflg: i32) -> Result<i32, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        ipc.lock()
            .semget(&creds, key, nsems, semflg)
            .map_err(|e| e.guest_retval())
    }

    fn sem_nsems(&mut self, semid: i32) -> Result<usize, i64> {
        let (_, _, ipc) = self.ipc_env()?;
        let ipc = ipc.lock();
        let set = ipc.sem_set(semid).map_err(|e| e.guest_retval())?;
        Ok(set.sems.len())
    }

    fn semctl_rmid(&mut self, semid: i32) -> Result<i64, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        let ch = ipc
            .lock()
            .semctl_rmid(&creds, semid)
            .map_err(|e| e.guest_retval())?;
        self.wake_ipc_channel(ch);
        self.prune_ipc_channel(ch);
        Ok(0)
    }

    fn semctl_stat(
        &mut self,
        semid: i32,
        _semnum: i32,
        cmd: i32,
        ds: &mut LinuxSemidDs,
    ) -> Result<i64, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        ipc.lock()
            .semctl_stat(&creds, semid, cmd, ds)
            .map_err(|e| e.guest_retval())
    }

    fn semctl_set(&mut self, semid: i32, ds: &LinuxSemidDs) -> Result<i64, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        ipc.lock()
            .semctl_set(&creds, semid, ds)
            .map_err(|e| e.guest_retval())
    }

    fn semctl_info(&mut self, _cmd: i32, info: &mut LinuxSeminfo) -> Result<i64, i64> {
        let (_, _, ipc) = self.ipc_env()?;
        ipc.lock().semctl_info(info).map_err(|e| e.guest_retval())
    }

    fn semctl_getval(&mut self, semid: i32, semnum: i32) -> Result<i64, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        ipc.lock()
            .semctl_getval(&creds, semid, semnum)
            .map_err(|e| e.guest_retval())
    }

    fn semctl_setval(&mut self, semid: i32, semnum: i32, val: u64) -> Result<i64, i64> {
        let (creds, pid, ipc) = self.ipc_env()?;
        let ch = ipc
            .lock()
            .semctl_setval(&creds, pid, semid, semnum, val)
            .map_err(|e| e.guest_retval())?;
        self.wake_ipc_channel(ch);
        Ok(0)
    }

    fn semctl_getpid(&mut self, semid: i32, semnum: i32) -> Result<i64, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        ipc.lock()
            .semctl_getpid(&creds, semid, semnum)
            .map_err(|e| e.guest_retval())
    }

    fn semctl_getncnt(&mut self, semid: i32, semnum: i32) -> Result<i64, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        ipc.lock()
            .semctl_getncnt(&creds, semid, semnum)
            .map_err(|e| e.guest_retval())
    }

    fn semctl_getzcnt(&mut self, semid: i32, semnum: i32) -> Result<i64, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        ipc.lock()
            .semctl_getzcnt(&creds, semid, semnum)
            .map_err(|e| e.guest_retval())
    }

    fn semctl_getall(&mut self, semid: i32, out: &mut [u16]) -> Result<i64, i64> {
        let (creds, _, ipc) = self.ipc_env()?;
        ipc.lock()
            .semctl_getall(&creds, semid, out)
            .map_err(|e| e.guest_retval())
    }

    fn semctl_setall(&mut self, semid: i32, vals: &[u16]) -> Result<i64, i64> {
        let (creds, pid, ipc) = self.ipc_env()?;
        let ch = ipc
            .lock()
            .semctl_setall(&creds, pid, semid, vals)
            .map_err(|e| e.guest_retval())?;
        self.wake_ipc_channel(ch);
        Ok(0)
    }

    fn semop(
        &mut self,
        semid: i32,
        sops: &[LinuxSembuf],
        timeout: Option<Duration>,
    ) -> Result<IpcOutcome, i64> {
        let deadline = timeout
            .map(|duration| {
                self.service
                    .signal_deadline(u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX))
                    .map_err(|error| error.errno())
            })
            .transpose()?;
        self.semop_until(semid, sops, deadline)
    }
}

impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    NativeProcessEntry<'_, 'a, M, C, S>
{
    fn semop_until(
        &mut self,
        semid: i32,
        sops: &[LinuxSembuf],
        deadline: Option<carrick_guest_arch::Deadline>,
    ) -> Result<IpcOutcome, i64> {
        let (creds, pid, ipc) = self.ipc_env()?;
        let raw_sops: Vec<(u16, i16, i16)> = sops
            .iter()
            .map(|s| (s.sem_num, s.sem_op, s.sem_flg))
            .collect();
        let mut prev_blocking: Option<(u16, bool)> = None;
        let mut has_suspended = false;
        loop {
            let ch_id = {
                let mut ipc_guard = ipc.lock();
                if let Some((num, is_zero)) = prev_blocking.take() {
                    ipc_guard.semop_suspend_exit(pid, semid, num, is_zero);
                }
                let set = ipc_guard.sem_set(semid).map_err(|e| {
                    if has_suspended && matches!(e, IpcError::InvalidArgument) {
                        carrick_syscall_abi::LINUX_EIDRM.guest_retval()
                    } else {
                        e.guest_retval()
                    }
                })?;
                set.wait_channel
            };
            let channel = self.get_or_create_channel(ch_id);
            let precheck_gen = channel.generation.generation();
            let (outcome, ch_to_wake) = {
                let mut ipc_guard = ipc.lock();
                let (outcome, ch_to_wake) = ipc_guard
                    .semop(&creds, pid, semid, &raw_sops)
                    .map_err(|e| {
                        if has_suspended && matches!(e, IpcError::InvalidArgument) {
                            carrick_syscall_abi::LINUX_EIDRM.guest_retval()
                        } else {
                            e.guest_retval()
                        }
                    })?;
                if let SemopOutcome::Suspend { sem_num, is_zero } = outcome {
                    ipc_guard.semop_suspend_enter(pid, semid, sem_num, is_zero);
                }
                (outcome, ch_to_wake)
            };
            match outcome {
                SemopOutcome::Complete => {
                    self.wake_ipc_channel(ch_to_wake);
                    return Ok(IpcOutcome::Returned(SyscallResult::new(0)));
                }
                SemopOutcome::Suspend { sem_num, is_zero } => {
                    has_suspended = true;
                    if let Some(dl) = deadline {
                        let now = match self.service.signal_now() {
                            Ok(now) => now,
                            Err(error) => {
                                ipc.lock().semop_suspend_exit(pid, semid, sem_num, is_zero);
                                return Err(error.errno());
                            }
                        };
                        if now.raw() >= dl.0.raw() {
                            ipc.lock().semop_suspend_exit(pid, semid, sem_num, is_zero);
                            return Err(carrick_syscall_abi::LINUX_EAGAIN.guest_retval());
                        }
                    }
                    prev_blocking = Some((sem_num, is_zero));
                    let payload = PendingIpcPayload::Semop {
                        semid,
                        ops: raw_sops.clone(),
                        timeout_deadline: deadline,
                        blocking_sem: Some((sem_num, is_zero)),
                    };
                    match self.park_ipc(channel, precheck_gen, payload, deadline) {
                        Ok(true) => return Ok(IpcOutcome::Suspended),
                        Ok(false) => continue,
                        Err(e) => {
                            ipc.lock().semop_suspend_exit(pid, semid, sem_num, is_zero);
                            return Err(e);
                        }
                    }
                }
            }
        }
    }
}

impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    carrick_personality_linux::signal::ProcessSignals for NativeProcessEntry<'_, 'a, M, C, S>
{
    fn delivers_caught_signals(&mut self) -> bool {
        self.process_mm()
            .is_ok_and(|mm| self.service.signal_frames_reach(&mm))
    }

    fn force_sigsegv(
        &mut self,
        blocked: carrick_signal_core::policy::SigBlockMask,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        self.force_sigsegv_info(
            blocked,
            carrick_syscall_abi::LinuxSiginfo::kernel(
                carrick_signal_core::policy::Signal::SEGV.number(),
            ),
        )
    }
    #[inline(never)]
    fn raise_sigpipe(&mut self) {
        let Some(signal) =
            carrick_signal_core::policy::Signal::from_number(carrick_syscall_abi::LINUX_SIGPIPE)
        else {
            return;
        };
        let graph = self.runtime.graph.lock();
        let Ok(row) = graph.owner.task(self.key) else {
            return;
        };
        let _ = row
            .native()
            .resources()
            .signals()
            .enqueue_thread_unless_ignored(
                self.record,
                signal,
                Some(carrick_syscall_abi::LinuxSiginfo::kernel(signal.number())),
            );
    }
    fn rt_sigaction(
        &mut self,
        signal: carrick_signal_core::policy::Signal,
        act: Option<carrick_signal_core::policy::Action>,
    ) -> Result<carrick_signal_core::policy::Action, carrick_syscall_abi::LinuxErrno> {
        let einval = carrick_personality_linux::abi::signal::LINUX_EINVAL;
        let esrch = carrick_personality_linux::abi::signal::LINUX_ESRCH;
        let graph = self.runtime.graph.lock();
        let row = graph.owner.task(self.key).map_err(|_| esrch)?;
        let resources = row.native().resources();
        let signals = resources.signals();
        if let Some(new_action) = act {
            let old = signals
                .install_action(self.key, signal, new_action)
                .map_err(|_| einval)?;
            resources.sync_non_interrupting_signals();
            Ok(old)
        } else {
            Ok(signals.action(signal))
        }
    }

    fn rt_sigpending(&self, blocked: carrick_signal_core::policy::SigBlockMask) -> u64 {
        let graph = self.runtime.graph.lock();
        let Ok(row) = graph.owner.task(self.key) else {
            return 0;
        };
        let pending = row.native().resources().signals().pending_set(self.record);
        let blocked_pending = pending.intersect(blocked.signals());
        blocked_pending.bits()
    }

    fn kill(
        &mut self,
        pid: carrick_personality_linux::signal::SignalProcessSelector,
        request: carrick_personality_linux::signal::SignalRequest,
        info: carrick_personality_linux::signal::SignalInfo,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        let esrch = carrick_personality_linux::abi::signal::LINUX_ESRCH;
        let pid = pid.abi_number();
        let sig = request.number();
        let signal = request.signal();

        let graph = self.runtime.graph.lock();
        let caller_row = graph.owner.task(self.key).map_err(|_| esrch)?;
        let caller_pgid = caller_row.metadata().namespace_process_group;
        let caller_pid = caller_row.metadata().namespace_pid;

        let mut targets = alloc::vec::Vec::new();
        let mut preferred_member = None;
        if pid > 0 {
            let target_pid = pid as u32;
            for (&_id, task) in graph.owner.tasks() {
                if task.metadata().namespace_pid == target_pid {
                    targets.push((
                        task.key(),
                        task.native().resources().signals().clone(),
                        task.parent(),
                    ));
                    break;
                }
            }
            if targets.is_empty() {
                // Keep leader lookup independent of member population.
                // Logical membership licenses a nonleader even while a host
                // member has no live zone context.
                for task in graph.owner.tasks().values() {
                    if task.has_thread(target_pid) {
                        let resources = task.native().resources();
                        preferred_member = resources
                            .live_signal_member(
                                task.key(),
                                task.metadata().namespace_pid,
                                self.source.zone,
                                target_pid,
                            )
                            .and_then(|(_, zone_record, _)| zone_record);
                        targets.push((task.key(), resources.signals().clone(), task.parent()));
                        break;
                    }
                }
            }
            if targets.is_empty() {
                if let Some(zombie) = graph
                    .owner
                    .zombies()
                    .values()
                    .find(|z| z.receipt.namespace_pid == target_pid)
                {
                    use carrick_personality_linux::signal::SignalTargetScope;
                    info.check_target(if zombie.receipt.key == self.key {
                        SignalTargetScope::CallingProcess
                    } else {
                        SignalTargetScope::OtherProcess
                    })?;
                    return Ok(());
                }
                return Err(esrch);
            }
        } else if pid == 0 {
            for (&_id, task) in graph.owner.tasks() {
                if task.metadata().namespace_process_group == caller_pgid {
                    targets.push((
                        task.key(),
                        task.native().resources().signals().clone(),
                        task.parent(),
                    ));
                }
            }
            if targets.is_empty() {
                return Err(esrch);
            }
        } else if pid == -1 {
            for (&_id, task) in graph.owner.tasks() {
                if task.metadata().namespace_pid != 1 && task.key() != self.key {
                    targets.push((
                        task.key(),
                        task.native().resources().signals().clone(),
                        task.parent(),
                    ));
                }
            }
            if targets.is_empty() {
                return Err(esrch);
            }
        } else {
            let target_pgid = pid.checked_abs().ok_or(esrch)? as u32;
            for (&_id, task) in graph.owner.tasks() {
                if task.metadata().namespace_process_group == target_pgid {
                    targets.push((
                        task.key(),
                        task.native().resources().signals().clone(),
                        task.parent(),
                    ));
                }
            }
            if targets.is_empty() {
                return Err(esrch);
            }
        }

        use carrick_personality_linux::signal::SignalTargetScope;
        for (key, _, _) in &targets {
            info.check_target(if *key == self.key {
                SignalTargetScope::CallingProcess
            } else {
                SignalTargetScope::OtherProcess
            })?;
        }
        if sig == 0 {
            return Ok(());
        }

        let Some(signal) = signal else {
            return Ok(());
        };
        let info = info.payload(signal).unwrap_or_else(|| {
            carrick_personality_linux::abi::signal::LinuxSiginfo::kill(
                sig,
                carrick_personality_linux::abi::signal::LINUX_SI_USER,
                caller_pid as i32,
                0,
            )
        });

        let mut wakes = PendingSignalWakes {
            fatal_signal_work: signal == carrick_signal_core::policy::Signal::KILL,
            ..PendingSignalWakes::default()
        };
        let preferred_signal = preferred_member.is_some().then_some(signal);
        for (target_key, target_signals, _) in targets {
            // kill() is process-directed: the signal sits in the process inbox
            // and every member that could take it is kicked, whichever tid
            // was named. If one stops being eligible before its checkpoint
            // (blocks the signal, exits), another kicked member still takes it.
            let _ = target_signals.enqueue(target_key, signal, Some(info));
            collect_signal_member_wakes(
                &graph,
                target_key,
                &target_signals,
                self.source.zone,
                SignalWakeScope::Enqueued(preferred_signal),
                &[],
                &mut wakes,
            );
        }
        drop(graph);
        self.publish_signal_wakes(wakes)
            .map_err(|error| carrick_syscall_abi::LinuxErrno::new(-error.errno() as i32))?;
        Ok(())
    }

    fn tkill(
        &mut self,
        tid: carrick_personality_linux::signal::SignalThreadSelector,
        request: carrick_personality_linux::signal::SignalRequest,
        info: carrick_personality_linux::signal::SignalInfo,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        self.send_thread_signal(None, tid, request, info)
    }

    fn tgkill(
        &mut self,
        tgid: carrick_personality_linux::signal::SignalThreadSelector,
        tid: carrick_personality_linux::signal::SignalThreadSelector,
        request: carrick_personality_linux::signal::SignalRequest,
        info: carrick_personality_linux::signal::SignalInfo,
    ) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        let group = tgid.positive().ok_or(carrick_syscall_abi::LINUX_EINVAL)?;
        self.send_thread_signal(Some(group), tid, request, info)
    }

    fn rt_sigtimedwait(
        &mut self,
        set: carrick_signal_core::SignalSet,
        timeout_ns: Option<u64>,
        info: UserVa,
    ) -> Result<carrick_personality_linux::signal::SignalWaitOutcome, carrick_syscall_abi::LinuxErrno>
    {
        use carrick_personality_linux::signal::SignalWaitOutcome;
        use carrick_signal_core::policy::Signal;
        let set = set.without(Signal::KILL).without(Signal::STOP);
        let mut deadline = None;
        loop {
            let graph = self.runtime.graph.lock();
            let row = graph
                .owner
                .task(self.key)
                .map_err(|_| carrick_personality_linux::abi::signal::LINUX_ESRCH)?;
            let resources = row.native().resources();
            let signals = resources.signals();
            let channel = resources
                .channel
                .clone()
                .ok_or(carrick_personality_linux::abi::signal::LINUX_ESRCH)?;
            let generation = channel.generation.generation();
            if let Some((signal, payload)) = signals.take_timedwait(self.record, set) {
                return Ok(SignalWaitOutcome::Ready(signal, payload));
            }
            if timeout_ns == Some(0) {
                return Err(carrick_personality_linux::abi::signal::LINUX_EAGAIN);
            }
            let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
            );
            if signals.has_deliverable_with_init(
                self.record,
                blocked,
                row.metadata().namespace_pid == 1,
            ) {
                return Err(carrick_personality_linux::abi::signal::LINUX_EINTR);
            }
            #[cfg(test)]
            if let Some(hook) = self.runtime.signal_check_hook.lock().take() {
                hook();
            }
            drop(graph);
            if deadline.is_none() {
                deadline = timeout_ns
                    .map(|nanos| self.service.signal_deadline(nanos))
                    .transpose()
                    .map_err(|error| carrick_syscall_abi::LinuxErrno::new(-error.errno() as i32))?;
            }
            if let Some(deadline) = deadline
                && self
                    .service
                    .signal_now()
                    .map_err(|error| carrick_syscall_abi::LinuxErrno::new(-error.errno() as i32))?
                    .raw()
                    >= deadline.0.raw()
            {
                return Err(carrick_personality_linux::abi::signal::LINUX_EAGAIN);
            }
            match self
                .park_signal_wait(
                    PendingSignalKind::Wait { set, info },
                    channel,
                    generation,
                    deadline,
                )
                .map_err(|error| carrick_syscall_abi::LinuxErrno::new(-error.errno() as i32))?
            {
                SignalPark::Parked => return Ok(SignalWaitOutcome::Pending),
                SignalPark::Rerun => {}
                SignalPark::GroupExiting => {
                    return Err(carrick_personality_linux::abi::signal::LINUX_EINTR);
                }
            }
        }
    }
    fn real_timer(
        &mut self,
        new: Option<carrick_personality_linux::itimer::TimerValue>,
    ) -> Option<
        Result<carrick_personality_linux::itimer::TimerValue, carrick_syscall_abi::LinuxErrno>,
    > {
        Some(
            self.swap_real_timer(new)
                .map_err(|failure| carrick_syscall_abi::LinuxErrno::new(-failure.errno() as i32)),
        )
    }
    fn sleeps_in_ring(&self) -> bool {
        // A single-threaded host-loaded run root keeps its host continuation
        // (which also honours a controlled ClockDomain): while it is the sole
        // member on an unpublished `Claim::Free` record, `AdmissionHome`
        // discards the record on `Forward` and the host serves the sleep.
        // Every other caller — any non-root process, any thread running
        // in-zone (`Claim::OnCpu` / `Claim::OnCpuRequested`), and any sibling
        // or multi-threaded root member (even freshly host-loaded `Claim::Free`
        // after a host exit) — sleeps in ring through the shared zone timer /
        // `DeadlineDriver` path.
        let rec = self.source.zone.record(self.record.id);
        if matches!(
            rec.claim(),
            carrick_sched_core::Claim::OnCpu { .. }
                | carrick_sched_core::Claim::OnCpuRequested { .. }
        ) {
            return true;
        }
        let graph = self.runtime.graph.lock();
        if graph.root_key != self.key {
            return true;
        }
        graph.owner.task(self.key).is_ok_and(|row| {
            let resources = row.native().resources();
            !core::ptr::eq(resources.control, self.control) || resources.members.len() > 1
        })
    }
    fn realtime_offset(&self) -> Option<u64> {
        self.source.zone.realtime_offset()
    }
    fn clock_sleep(
        &mut self,
        request: carrick_personality_linux::sleep::SleepRequest,
    ) -> Result<carrick_personality_linux::signal::SignalOutcome, carrick_syscall_abi::LinuxErrno>
    {
        use carrick_personality_linux::sleep::SleepDeadline;
        let errno =
            |failure: NativeFailure| carrick_syscall_abi::LinuxErrno::new(-failure.errno() as i32);
        // Convert once: every re-park of this sleep keeps this deadline.
        let deadline = match request.deadline {
            SleepDeadline::Relative(nanos) => self.service.signal_deadline(nanos).map_err(errno)?,
            SleepDeadline::Absolute(deadline) => {
                let frequency = self.service.signal_frequency().map_err(errno)?.raw().get();
                // `sleep::invoke` builds only monotonic absolute sleeps, which
                // always convert; a realtime one has no epoch without the
                // zone's offset.
                carrick_guest_arch::Deadline(
                    deadline
                        .counter_tick(frequency, self.source.zone.realtime_offset())
                        .ok_or(carrick_syscall_abi::LINUX_EINVAL)?,
                )
            }
        };
        let channel = self
            .runtime
            .graph
            .lock()
            .owner
            .task(self.key)
            .ok()
            .and_then(|row| row.native().resources().channel.clone())
            .ok_or(carrick_personality_linux::abi::signal::LINUX_ESRCH)?;
        let outcome = self
            .sleep_until(request.remaining, deadline, channel)
            .unwrap_or_else(|error| self.fail(error));
        Ok(crate::lifecycle::signal_copy_outcome(outcome))
    }
    fn rt_sigsuspend(
        &mut self,
        mask: carrick_signal_core::policy::SigBlockMask,
        original: carrick_signal_core::policy::SigBlockMask,
    ) -> Result<bool, carrick_syscall_abi::LinuxErrno> {
        if self
            .runtime
            .graph
            .lock()
            .insert_suspend_mask(self.record, original)
            .is_none()
        {
            NATIVE_SIGNAL_CONTINUATIONS.fetch_add(1, Ordering::Release);
        }
        loop {
            let graph = self.runtime.graph.lock();
            let row = graph
                .owner
                .task(self.key)
                .map_err(|_| carrick_personality_linux::abi::signal::LINUX_ESRCH)?;
            let signals = row.native().resources().signals();
            let channel = row
                .native()
                .resources()
                .channel
                .clone()
                .ok_or(carrick_personality_linux::abi::signal::LINUX_ESRCH)?;
            let generation = channel.generation.generation();
            let available = signals.has_deliverable_with_init(
                self.record,
                mask,
                row.metadata().namespace_pid == 1,
            );
            #[cfg(test)]
            if let Some(hook) = self.runtime.signal_check_hook.lock().take() {
                hook();
            }
            drop(graph);
            if available {
                return Ok(false);
            }
            match self.park_signal_wait(PendingSignalKind::Suspend, channel, generation, None) {
                Ok(SignalPark::Parked) => return Ok(true),
                Ok(SignalPark::Rerun) => continue,
                // As for an available signal: the suspend ends, and the
                // checkpoint that restores its mask retires the member.
                Ok(SignalPark::GroupExiting) => return Ok(false),
                Err(error) => {
                    if self
                        .runtime
                        .graph
                        .lock()
                        .remove_suspend_mask(&self.record)
                        .is_some()
                    {
                        NATIVE_SIGNAL_CONTINUATIONS.fetch_sub(1, Ordering::Release);
                    }
                    return Err(carrick_syscall_abi::LinuxErrno::new(-error.errno() as i32));
                }
            }
        }
    }
    fn take_suspend_mask(&mut self) -> Option<carrick_signal_core::policy::SigBlockMask> {
        let old = self.runtime.graph.lock().remove_suspend_mask(&self.record);
        if old.is_some() {
            NATIVE_SIGNAL_CONTINUATIONS.fetch_sub(1, Ordering::Release);
        }
        old.or_else(|| {
            self.control.take_forwarded_wait_mask().map(|saved| {
                carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                    carrick_signal_core::SignalSet::from_bits(saved.0),
                )
            })
        })
    }

    fn take_deliverable(
        &mut self,
        blocked: carrick_signal_core::policy::SigBlockMask,
    ) -> Option<(
        carrick_signal_core::policy::Signal,
        Option<carrick_personality_linux::abi::signal::LinuxSiginfo>,
        carrick_signal_core::policy::Action,
    )> {
        self.last_forced_fault = false;
        let graph = self.runtime.graph.lock();
        // An exiting member is never chosen for delivery; a process-directed
        // signal stays pending for a live sibling.
        if graph.exiting_raw(&self.record) {
            return None;
        }
        let row = graph.owner.task(self.key).ok()?;
        let is_namespace_init = row.metadata().namespace_pid == 1;
        let (signal, info, action, forced) = row
            .native()
            .resources()
            .signals()
            .take_deliverable_with_forced(self.record, blocked, is_namespace_init)?;
        self.last_forced_fault = forced;
        Some((signal, info, action))
    }
}

#[cfg(any(test, feature = "host-test"))]
pub mod host_test_support;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::drop_non_drop
)]
mod tests {
    #[test]
    fn native_signal_entry_keeps_absent_restart_context_off_stack() {
        type Entry = NativeProcessEntry<
            'static,
            'static,
            AddressContext<RootGpa>,
            ParkedContextWords,
            Physical<'static>,
        >;
        assert!(
            core::mem::size_of::<Entry>() <= core::mem::size_of::<ParkedContextWords>() + 384,
            "an absent interrupted wait must not duplicate a full native register/XSAVE context"
        );
    }

    #[test]
    fn cpl0_clear_tid_dependency_names_the_arm_reference() {
        let design = include_str!("../../../docs/design/arm-ring-first-flip.md");
        assert!(design.contains("shared-cpl0-thread-exit-clear-tid"));
        assert!(
            design.contains("exit_of_a_born_thread_clears_cleartid_wakes_the_joiner_and_runs_it")
        );
    }
    /// What the host does when it allocates a leader's control slot: record
    /// its birth identity. Fixtures choose the process serial equal to the
    /// task's first snapshot generation; production does not depend on that.
    fn publish_test_birth(control: &ThreadControlSlot, task: &CurrentTask) {
        control.publish_host_birth_identity(
            carrick_core::terminal::ThreadBirthIdentity::from_parts(
                carrick_core_abi::EntryTaskKey::from_raw(
                    task.execution.task.load(Ordering::Acquire),
                ),
                carrick_core_abi::entry::BirthSerial::of_task(
                    TaskSerial::from_raw_u64(
                        task.execution.generation.load(Ordering::Acquire).raw(),
                    )
                    .unwrap(),
                ),
                carrick_core_abi::EntryThreadGeneration::from_raw(
                    task.mm.thread_generation.load(Ordering::Acquire),
                ),
            )
            .unwrap(),
        );
    }
    use super::host_test_support::{Physical, words};
    use super::*;
    use carrick_guest_arch::{ContextGeneration, FrameGpa};
    use carrick_sched_core::ParkedContextWords;
    #[test]
    fn serial_host_empty_signal_checkpoint_takes_no_registry_or_graph_lock() {
        // An ingress fixture must release its pending owner before the next
        // empty checkpoint, independently of the test harness's run order.
        blocked_ipc_signal_contract(0, false, true);
        super::host_test_support::empty_signal_checkpoint_lock_witness();
        // The checkpoint fixture itself leaves a blocked signal pending;
        // its teardown must release that owner before another empty check.
        super::host_test_support::empty_signal_checkpoint_lock_witness();
    }
    #[test]
    fn compact_native_wait_bucket_uses_the_shared_hash_for_its_context_abi() {
        for (mm, address) in [(1, 0), (104, 0xffff_ffff_a800_0000), (u64::MAX, u64::MAX)] {
            assert_eq!(
                ZoneTables::<ParkedContextWords>::bucket_of_with_context(mm, address),
                ZoneTables::<carrick_sched_core::ThreadCtx>::bucket_of(mm, address)
            );
        }
    }
    #[test]
    fn process_clone_child_tid_lives_in_child_mm_and_clears_on_exit() {
        for child_copy_error in [
            None,
            Some(NativeProcessError::Fault),
            Some(NativeProcessError::Busy),
            Some(NativeProcessError::Stale),
        ] {
            // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
            let zone = unsafe {
                carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
            };
            let page = ThreadLifecyclePage::new();
            let control = ThreadControlSlot::new();
            let child_page = ThreadLifecyclePage::new();
            let child_controls = core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new());
            let task = CurrentTask::new();
            task.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(41),
                carrick_el1_abi::SnapshotGeneration::from_raw(11),
                5,
            );
            task.mm.key.store(1, Ordering::Release);
            task.mm.thread_generation.store(101, Ordering::Release);
            task.publish_visible_pid(41);
            task.publish_lifecycle(&page as *const _ as u64, &control as *const _ as u64);
            publish_test_birth(&control, &task);
            let address = AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
                mm: MmGeneration::new(NonZeroU64::MIN),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            };
            let slot = carrick_sched_core::SlotId::new(0);
            let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
            zone.spaces.open(space);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
            zone.enter_guest(slot);
            zone.install_space(slot, 1).unwrap();
            zone.current_or_new(
                slot,
                ThreadIdentity {
                    tid: 41,
                    serial: 101,
                    mm: 1,
                    file_table: 5,
                    generation: 11,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &page as *const _ as u64,
                    control_slot: &control as *const _ as u64,
                },
            )
            .unwrap();
            let source = BornInZoneSource { zone: &zone, slot };
            let runtime = NativeProcessRuntime::admit_fixture_root::<
                carrick_mmu_core::x86::owner_mmu::X86Mmu,
            >(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
            let tid_va = UserVa::new(0x7000);
            let mut service = Physical {
                zone: &zone,
                page: &child_page,
                controls: &child_controls,
                copies: Vec::new(),
                tid_words: BTreeMap::from([((1, tid_va.raw()), 0xaaaa)]),
                tid_wakes: 0,
                tid_writes: Vec::new(),
                refuse_copy: false,
                child_copy_error,
                prepare_copy_error: None,
                child_copy_error_at: None,
                on_copy_complete: None,
                native_ipc: None,
                waker_slot: carrick_sched_core::SlotId::new(0),
                on_signal_clock: None,
            };
            let mut parent = runtime
                .enter(source, &task, words(address), &mut service)
                .unwrap();
            let LifecycleOutcome::Returned { result, .. } = parent.fork(ProcessForkChildTid {
                address: tid_va,
                set: true,
                clear: true,
                ..ProcessForkChildTid::NONE
            }) else {
                panic!("clone process fork must return to parent");
            };
            assert_eq!(result.raw(), 42);
            let root_key = runtime.graph.lock().root_key;
            let child_key = runtime.namespace_child_key(root_key, 42).unwrap();
            let child = runtime.task_binding(child_key).unwrap();
            let child_mm = child.address.mm.raw().get();
            assert_ne!(child_mm, 1);
            assert_eq!(parent.service.tid_words[&(1, tid_va.raw())], 0xaaaa);
            assert_eq!(parent.service.tid_words[&(child_mm, tid_va.raw())], 0xaaaa);
            assert_eq!(child.words.syscall_return(), 0);
            let parent_record = zone
                .slot(slot)
                .current()
                .or_else(|| zone.slot(slot).host_record())
                .unwrap();
            drop(parent);
            assert!(
                zone.requeue_preempted(slot, parent_record, &carrick_sched_core::OwedPasses::new())
                    .is_queued()
            );
            activate(&runtime, source, &task, child_key);
            let child_words = runtime.task_binding(child_key).unwrap().words;
            let contended = child_copy_error == Some(NativeProcessError::Busy);
            let mut child = runtime
                .enter(source, &task, child_words, &mut service)
                .unwrap();
            if contended {
                // Busy once is "not now" (#2306): the child, which has run no
                // EL0 instruction, keeps its pending store and leaves through
                // its owner checkpoint instead of dropping CLONE_CHILD_SETTID.
                assert!(matches!(
                    child.resume_checkpoint(|_| Ok(None)),
                    Ok(NativeResume::Left(None))
                ));
                assert_eq!(child.service.tid_words[&(child_mm, tid_va.raw())], 0xaaaa);
                assert!(child.service.tid_writes.is_empty());
                child.service.child_copy_error = None;
                drop(child);
                // The parent was queued first; run it, then reselect the child.
                assert_eq!(
                    zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                        .unwrap(),
                    parent_record
                );
                assert!(
                    zone.requeue_preempted(
                        slot,
                        parent_record,
                        &carrick_sched_core::OwedPasses::new()
                    )
                    .is_queued()
                );
                activate(&runtime, source, &task, child_key);
                let child_record = runtime.task_binding(child_key).unwrap().record;
                // SAFETY: the child's record was selected just above.
                let child_words = unsafe { runtime.record_binding(child_record) }
                    .unwrap()
                    .words;
                child = runtime
                    .enter(source, &task, child_words, &mut service)
                    .unwrap();
            }
            assert!(matches!(
                child.resume_checkpoint(|_| Ok(None)),
                Ok(NativeResume::NoPending)
            ));
            let stored = child_copy_error.is_none() || contended;
            assert_eq!(child.service.tid_words[&(1, tid_va.raw())], 0xaaaa);
            assert_eq!(
                child.service.tid_words[&(child_mm, tid_va.raw())],
                if stored { 42 } else { 0xaaaa }
            );
            assert_eq!(child.service.tid_writes.len(), usize::from(stored));
            child.service.child_copy_error = None;
            assert_eq!(child.control.clear_child_tid(), tid_va.raw());
            // The exit's shared wake releases a shared-private join waiter.
            // Its MM deliberately differs from the parent's identical VA.
            let join_key = carrick_personality_linux::sched::MmFutexKey::shared_private(tid_va)
                .unwrap()
                .scheduler_address();
            let waiter = zone
                .alloc_record(ThreadIdentity {
                    tid: 43,
                    serial: 103,
                    mm: child_mm,
                    file_table: 5,
                    generation: 12,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &child_page as *const _ as u64,
                    control_slot: &child_controls[1] as *const _ as u64,
                })
                .unwrap();
            let guard = zone.short_lock(
                ZoneTables::<ParkedContextWords>::bucket_of_with_context(child_mm, join_key),
                &NativeBucketWait {
                    lifetime: core::marker::PhantomData,
                    probe: None,
                },
            );
            let sequence = zone.next_seq(waiter);
            zone.enqueue(&guard, waiter, sequence, child_mm, join_key, u32::MAX, 0)
                .unwrap();
            zone.publish_park(waiter, sequence);
            drop(guard);
            assert!(matches!(
                zone.record(waiter).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ));
            if contended {
                // The exit's CLONE_CHILD_CLEARTID store meets Busy once too.
                // "Not now" (#2306): the close custody and the pending tid
                // stay retained, nothing is woken, and the exit reruns from
                // its owner checkpoint instead of dropping the store.
                child.service.child_copy_error = Some(NativeProcessError::Busy);
                child.service.child_copy_error_at = Some(tid_va.raw());
                assert!(matches!(
                    child.exit_group(0),
                    LifecycleOutcome::Transferred { .. }
                ));
                assert!(child.take_run_failure().is_none());
                assert_eq!(child.service.tid_words[&(child_mm, tid_va.raw())], 42);
                assert_eq!(child.service.tid_wakes, 0);
                assert_eq!(child.control.clear_child_tid(), tid_va.raw());
                assert!(runtime.graph.lock().pending.has_exit(&child_key));
                assert!(matches!(
                    zone.record(waiter).claim(),
                    carrick_sched_core::Claim::Parked { .. }
                ));
                child.service.child_copy_error = None;
                child.service.child_copy_error_at = None;
                drop(child);
                let child_record = runtime.task_binding(child_key).unwrap().record;
                loop {
                    let selected = zone
                        .switch_in(slot, &carrick_sched_core::OwedPasses::new())
                        .unwrap();
                    if selected == child_record.id {
                        break;
                    }
                    assert!(
                        zone.requeue_preempted(
                            slot,
                            selected,
                            &carrick_sched_core::OwedPasses::new()
                        )
                        .is_queued()
                    );
                }
                // SAFETY: the child's record was selected just above.
                let child_words = unsafe { runtime.record_binding(child_record) }
                    .unwrap()
                    .words;
                child = runtime
                    .enter(source, &task, child_words, &mut service)
                    .unwrap();
                assert!(matches!(
                    child.resume_checkpoint(|_| Ok(None)),
                    Ok(NativeResume::Left(None))
                ));
            } else {
                assert!(matches!(
                    child.exit_group(0),
                    LifecycleOutcome::Transferred { .. }
                ));
            }
            assert_eq!(child.service.tid_words[&(child_mm, tid_va.raw())], 0);
            assert_eq!(
                child.service.tid_writes.last(),
                Some(&(child_mm, tid_va.raw(), 0))
            );
            assert_eq!(child.service.tid_words[&(1, tid_va.raw())], 0xaaaa);
            assert_eq!(child.service.tid_wakes, 1);
            assert!(matches!(
                zone.record(waiter).claim(),
                carrick_sched_core::Claim::Queued { .. }
            ));
        }
    }
    #[test]
    fn two_roots_in_one_carrier_have_independent_fork_and_wait_authority() {
        two_roots_fork_gate_contract(None);
    }
    #[test]
    fn native_fork_awaiting_exec_binding_with_fork_closing_peer() {
        two_roots_fork_gate_contract(Some(carrick_el1_abi::GateState::ForkClosing));
    }
    #[test]
    fn native_fork_awaiting_exec_binding_with_closed_peer() {
        two_roots_fork_gate_contract(Some(carrick_el1_abi::GateState::Closed));
    }
    #[test]
    fn native_fork_awaiting_exec_binding_with_host_only_peer() {
        two_roots_fork_gate_contract(Some(carrick_el1_abi::GateState::HostOnly));
    }
    fn two_roots_fork_gate_contract(peer_gate: Option<carrick_el1_abi::GateState>) {
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let registry = Box::leak(Box::new(NativeProcessRegistry::<
            AddressContext<RootGpa>,
            ParkedContextWords,
        >::new()));
        let pages = [ThreadLifecyclePage::new(), ThreadLifecyclePage::new()];
        let controls = [ThreadControlSlot::new(), ThreadControlSlot::new()];
        let child_pages = [ThreadLifecyclePage::new(), ThreadLifecyclePage::new()];
        let child_controls = [
            core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new()),
            core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new()),
        ];
        let tasks = [CurrentTask::new(), CurrentTask::new()];
        let births = [
            carrick_core_abi::entry::BirthSerial::of_task(TaskSerial::from_raw_u64(5).unwrap()),
            carrick_core_abi::entry::BirthSerial::of_task(TaskSerial::from_raw_u64(6).unwrap()),
        ];
        let mut runtimes = Vec::new();
        let mut addresses = Vec::new();
        for index in 0..2 {
            let tid = 41 + index as u64 * 10;
            let mm = 1 + index as u64 * 10;
            let root = 0x1000 + index as u64 * 0x2000;
            let slot = carrick_sched_core::SlotId::new(index as u8);
            let task = &tasks[index];
            task.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(tid as i32),
                carrick_el1_abi::SnapshotGeneration::from_raw(11 + index as u64),
                5,
            );
            task.mm.key.store(mm, Ordering::Release);
            task.mm
                .thread_generation
                .store(101 + index as u64, Ordering::Release);
            task.publish_visible_pid(tid as u32);
            task.publish_lifecycle(
                &pages[index] as *const _ as u64,
                &controls[index] as *const _ as u64,
            );
            controls[index].publish_host_birth_identity(
                carrick_core::terminal::ThreadBirthIdentity::from_parts(
                    carrick_core_abi::EntryTaskKey::from_raw(tid),
                    births[index],
                    carrick_core_abi::EntryThreadGeneration::from_raw(101 + index as u64),
                )
                .unwrap(),
            );
            let address = AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(root)).unwrap(),
                mm: MmGeneration::new(NonZeroU64::new(mm).unwrap()),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            };
            let space = zone.spaces.publish_closed(mm, root, 0).unwrap();
            zone.spaces.open(space);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(
                slot,
                1,
                Some(index as u32),
                1,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.enter_guest(slot);
            zone.install_space(slot, mm).unwrap();
            zone.current_or_new(
                slot,
                ThreadIdentity {
                    tid,
                    serial: 101 + index as u64,
                    mm,
                    file_table: 5,
                    generation: 11 + index as u64,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &pages[index] as *const _ as u64,
                    control_slot: &controls[index] as *const _ as u64,
                },
            )
            .unwrap();
            let source = BornInZoneSource { zone: &zone, slot };
            let runtime =
                Arc::new(
                    NativeProcessRuntime::admit_fixture_root::<
                        carrick_mmu_core::x86::owner_mmu::X86Mmu,
                    >(
                        source,
                        task,
                        &pages[index],
                        &controls[index],
                        address,
                        address,
                        words(address),
                    )
                    .unwrap(),
                );
            registry
                .register_root(runtime.clone(), source, task, address)
                .unwrap();
            runtimes.push(runtime);
            addresses.push(address);
        }
        if let Some(peer_gate) = peer_gate {
            use super::super::native_fork_refusal::{NativeForkCause, NativeForkRefusal};
            use carrick_el1_abi::{ForkRefusalOutcome, GateState};
            // #3231: the production fork counts its refusal by stage and
            // outcome in this thread's counters page.
            let census: &'static carrick_el1_abi::Counters =
                Box::leak(Box::new(carrick_el1_abi::Counters::new()));
            super::super::native_diagnostic::count_into(census);

            // Both exact parents are live in the same carrier before either
            // gate changes. Use the production post-exec transition rather
            // than storing a fabricated gate word.
            pages[0].close_for_fork().unwrap();
            pages[0].await_exec_binding().unwrap();
            match peer_gate {
                GateState::ForkClosing => pages[1].close_for_fork().unwrap(),
                GateState::Closed => pages[1].close(),
                GateState::HostOnly => pages[1].decline_to_host(),
                _ => panic!("fixture requires a refusing peer gate"),
            }
            for index in [1, 0] {
                let source = BornInZoneSource {
                    zone: &zone,
                    slot: carrick_sched_core::SlotId::new(index as u8),
                };
                let mut service = Physical {
                    zone: &zone,
                    page: &child_pages[index],
                    controls: &child_controls[index],
                    copies: Vec::new(),
                    tid_words: BTreeMap::new(),
                    tid_wakes: 0,
                    tid_writes: Vec::new(),
                    refuse_copy: false,
                    child_copy_error: None,
                    prepare_copy_error: None,
                    child_copy_error_at: None,
                    on_copy_complete: None,
                    native_ipc: None,
                    waker_slot: carrick_sched_core::SlotId::new(0),
                    on_signal_clock: None,
                };
                let mut entry = runtimes[index]
                    .enter(source, &tasks[index], words(addresses[index]), &mut service)
                    .unwrap();
                let result = entry.fork_owned(
                    ProcessForkChildTid::NONE,
                    &mut carrick_sched_core::ForkIntentSlot::none(),
                );
                if index == 1 {
                    let error = result.unwrap_err();
                    let settling = peer_gate == GateState::ForkClosing;
                    assert_eq!(
                        error,
                        NativeProcessError::ForkRefused(NativeForkRefusal {
                            stage: NativeForkStage::ParentLifecycleGate {
                                observed: peer_gate,
                            },
                            cause: if settling {
                                NativeForkCause::Busy
                            } else {
                                NativeForkCause::GateShut
                            },
                        })
                    );
                    // A settling fork gate is "not now" (#2306); a closed or
                    // host-only gate is a refusal no release reopens.
                    assert_eq!(
                        error.failure(),
                        if settling {
                            Err(NativeContention::BUSY)
                        } else {
                            Ok(NativeFailure::Exhausted)
                        }
                    );
                    let stage = NativeForkStage::ParentLifecycleGate {
                        observed: peer_gate,
                    };
                    let forks = &census.capacity.fork_refusals;
                    let counted =
                        ForkRefusalOutcome::ALL.map(|outcome| forks.count(stage, outcome));
                    let mut sample = [0; carrick_el1_abi::FORK_REFUSAL_SAMPLE_BYTES];
                    if settling {
                        assert_eq!(counted, [1, 0, 0, 0], "{peer_gate:?}");
                        assert_eq!(forks.sample(0, &mut sample), None);
                    } else {
                        assert_eq!(counted, [0, 1, 0, 0], "{peer_gate:?}");
                        let text = std::str::from_utf8(forks.sample(0, &mut sample).unwrap())
                            .unwrap()
                            .to_owned();
                        assert!(
                            text.contains("ParentLifecycleGate") && text.contains("GateShut"),
                            "{text}"
                        );
                    }
                    assert_eq!(zone.slot(source.slot).queued(), 0);
                    assert!(runtimes[1].namespace_child_key(entry.key, 52).is_none());
                } else {
                    assert_eq!(result.expect("AwaitingExecBinding parent must fork"), 42);
                    let child = runtimes[0].namespace_child_key(entry.key, 42).unwrap();
                    let graph = runtimes[0].graph.lock();
                    let child = graph.owner.task(child).unwrap();
                    assert_eq!(child.parent(), Some(entry.key));
                    let resources = child.native().resources();
                    assert_eq!(resources.page.live(), 1);
                    assert_eq!(resources.members.len(), 1);
                    assert!(!core::ptr::eq(resources.page, &pages[0]));
                    assert_eq!(zone.slot(source.slot).queued(), 1);
                }
                assert_eq!(pages[0].gate(), GateState::AwaitingExecBinding);
                assert_eq!(pages[1].gate(), peer_gate);
                assert_eq!(pages[0].live(), 1);
                assert_eq!(pages[1].live(), 1);
            }
            return;
        }
        // An ingress record authenticates the exact live native member, not
        // just a tid shared by two roots or a recycled record slot.
        let first_binding = crate::common_entry::execution_binding(&tasks[0]);
        assert_ne!(first_binding.generation.raw(), births[0].raw());
        let first_record = registry
            .state
            .lock()
            .members
            .iter()
            .find(|(key, _)| key.task.id().raw() == 41)
            .unwrap()
            .1
            .record;
        let second_record = registry
            .state
            .lock()
            .members
            .iter()
            .find(|(key, _)| key.task.id().raw() == 51)
            .unwrap()
            .1
            .record;
        let event = carrick_el1_abi::ExternalSignalRecord::new(
            carrick_core_abi::EntryEventIdentity::from_binding(first_binding),
            first_binding,
            first_record,
            carrick_el1_abi::SignalEventGeneration::new(NonZeroU64::MIN),
            carrick_signal_core::policy::Signal::from_number(2).unwrap(),
            carrick_el1_abi::ExternalSignalSource::Terminal,
        );
        assert!(
            !registry.signal_checkpoint_needed(&zone, first_record),
            "empty native inbox skips the FP/SIMD save"
        );
        let owner = registry
            .for_external_event(&zone, event)
            .expect("live ingress owner");
        assert!(Arc::ptr_eq(&owner, &runtimes[0]));
        let stale = carrick_el1_abi::ExternalSignalRecord::new(
            event.identity(),
            ExecutionBinding {
                generation: carrick_core_abi::SnapshotGeneration::from_raw(
                    first_binding.generation.raw() + 1,
                ),
                ..first_binding
            },
            first_record,
            event.event_generation(),
            event.signal(),
            event.source(),
        );
        assert!(registry.for_external_event(&zone, stale).is_none());
        let recycled = carrick_el1_abi::ExternalSignalRecord::new(
            event.identity(),
            first_binding,
            RecordRef {
                incarnation: first_record.incarnation + 1,
                ..first_record
            },
            event.event_generation(),
            event.signal(),
            event.source(),
        );
        assert!(registry.for_external_event(&zone, recycled).is_none());
        let mut services = [
            Physical {
                zone: &zone,
                page: &child_pages[0],
                controls: &child_controls[0],
                copies: Vec::new(),
                tid_words: BTreeMap::new(),
                tid_wakes: 0,
                tid_writes: Vec::new(),
                refuse_copy: false,
                child_copy_error: None,
                prepare_copy_error: None,
                child_copy_error_at: None,
                on_copy_complete: None,
                native_ipc: None,
                waker_slot: carrick_sched_core::SlotId::new(0),
                on_signal_clock: None,
            },
            Physical {
                zone: &zone,
                page: &child_pages[1],
                controls: &child_controls[1],
                copies: Vec::new(),
                tid_words: BTreeMap::new(),
                tid_wakes: 0,
                tid_writes: Vec::new(),
                refuse_copy: false,
                child_copy_error: None,
                prepare_copy_error: None,
                child_copy_error_at: None,
                on_copy_complete: None,
                native_ipc: None,
                waker_slot: carrick_sched_core::SlotId::new(0),
                on_signal_clock: None,
            },
        ];
        assert!(
            registry
                .admit_external_event(
                    &zone,
                    event,
                    carrick_sched_core::SlotId::new(0),
                    &mut services[0],
                )
                .unwrap()
        );
        let signals = runtimes[0].current_signals(&tasks[0]).unwrap();
        let second_signals = runtimes[1].current_signals(&tasks[1]).unwrap();
        assert!(signals.pending_set(first_record).contains(event.signal()));
        assert!(registry.signal_checkpoint_needed(&zone, first_record));
        let _ = signals.take_deliverable(
            first_record,
            carrick_signal_core::policy::SigBlockMask::NONE,
        );
        assert!(!registry.signal_checkpoint_needed(&zone, first_record));
        let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
        queue.admit(stale).unwrap();
        assert_eq!(
            registry
                .drain_external_ingress(
                    &zone,
                    &queue,
                    carrick_sched_core::SlotId::new(0),
                    &mut services[0],
                )
                .unwrap(),
            0
        );
        assert!(!signals.pending_set(first_record).contains(event.signal()));
        let queued = carrick_el1_abi::ExternalSignalRecord::new(
            event.identity(),
            event.binding(),
            event.record(),
            carrick_el1_abi::SignalEventGeneration::new(NonZeroU64::new(2).unwrap()),
            event.signal(),
            event.source(),
        );
        queue.admit(queued).unwrap();
        assert_eq!(
            registry
                .drain_external_ingress(
                    &zone,
                    &queue,
                    carrick_sched_core::SlotId::new(0),
                    &mut services[0],
                )
                .unwrap(),
            1
        );
        assert!(signals.pending_set(first_record).contains(event.signal()));
        let _ = signals.take_deliverable(
            first_record,
            carrick_signal_core::policy::SigBlockMask::NONE,
        );
        // A queued process event may retain the pre-exec record while the
        // process task serial remains live. Admission must select that task
        // through the durable process key, not the obsolete record.
        let process_event = carrick_el1_abi::ExternalSignalRecord::new(
            event.identity(),
            event.binding(),
            RecordRef {
                incarnation: first_record.incarnation + 1,
                ..first_record
            },
            carrick_el1_abi::SignalEventGeneration::new(NonZeroU64::new(3).unwrap()),
            event.signal(),
            event.source(),
        )
        .for_process(first_binding.task, births[0]);
        assert!(registry.for_external_event(&zone, process_event).is_some());
        let wrong_process_live =
            event.for_process(carrick_core_abi::EntryTaskKey::from_raw(51), births[1]);
        assert!(
            registry
                .for_external_event(&zone, wrong_process_live)
                .is_none()
        );
        queue.admit(wrong_process_live).unwrap();
        assert_eq!(
            registry
                .drain_external_ingress(
                    &zone,
                    &queue,
                    carrick_sched_core::SlotId::new(0),
                    &mut services[0],
                )
                .unwrap(),
            0
        );
        assert!(!signals.pending_set(first_record).contains(event.signal()));
        assert!(
            !second_signals
                .pending_set(second_record)
                .contains(event.signal())
        );
        assert!(
            registry
                .for_external_event(&zone, event.for_process(first_binding.task, births[1]))
                .is_none()
        );
        assert!(
            registry
                .for_external_event(
                    &zone,
                    process_event.for_process(first_binding.task, births[1]),
                )
                .is_none()
        );
        assert!(
            registry
                .for_external_event(
                    &zone,
                    process_event
                        .for_process(carrick_core_abi::EntryTaskKey::from_raw(51), births[1],),
                )
                .is_none()
        );
        assert!(
            registry
                .for_external_event(&zone, stale.for_process(first_binding.task, births[0]))
                .is_none()
        );
        let foreign_zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        assert!(
            registry
                .for_external_event(&foreign_zone, process_event)
                .is_none()
        );
        queue.admit(process_event).unwrap();
        assert_eq!(
            registry
                .drain_external_ingress(
                    &zone,
                    &queue,
                    carrick_sched_core::SlotId::new(0),
                    &mut services[0],
                )
                .unwrap(),
            1
        );
        assert!(signals.pending_set(first_record).contains(event.signal()));
        let _ = signals.take_deliverable(
            first_record,
            carrick_signal_core::policy::SigBlockMask::NONE,
        );
        let mut children = Vec::new();
        let mut child_births = Vec::new();
        for index in 0..2 {
            let task = &tasks[index];
            let source = BornInZoneSource {
                zone: &zone,
                slot: carrick_sched_core::SlotId::new(index as u8),
            };
            let runtime = registry
                .for_entry(source, task, addresses[index])
                .expect("admitted root lookup succeeds");
            assert!(Arc::ptr_eq(&runtime, &runtimes[index]));
            let mut entry = runtime
                .enter_registered(
                    registry,
                    source,
                    task,
                    addresses[index],
                    &words(addresses[index]),
                    &mut services[index],
                )
                .unwrap();
            let LifecycleOutcome::Returned { result, .. } = entry.fork(ProcessForkChildTid::NONE)
            else {
                panic!("fork return");
            };
            assert_eq!(result.raw(), 42 + index as i64 * 10);
            children.push(42 + index as u32 * 10);
            let root_key = runtime.graph.lock().root_key;
            child_births.push(
                runtime
                    .namespace_child_key(root_key, 42 + index as u32 * 10)
                    .unwrap()
                    .serial,
            );
        }
        assert_ne!(
            child_births[0], child_births[1],
            "two native graphs share carrier birth issuance"
        );
        for index in 0..2 {
            let task = &tasks[index];
            let source = BornInZoneSource {
                zone: &zone,
                slot: carrick_sched_core::SlotId::new(index as u8),
            };
            let runtime = registry.for_entry(source, task, addresses[index]).unwrap();
            let mut entry = runtime
                .enter_registered(
                    registry,
                    source,
                    task,
                    addresses[index],
                    &words(addresses[index]),
                    &mut services[index],
                )
                .unwrap();
            let own_child = children[index];
            let foreign_child = children[1 - index];
            let LifecycleOutcome::Returned { result, .. } = entry.wait4(
                ProcessWaitPid::from_syscall_argument(foreign_child as u64),
                UserVa::new(0),
                LinuxWaitOptions::WNOHANG,
                UserVa::new(0),
            ) else {
                panic!("foreign wait return");
            };
            assert_eq!(result.raw(), NativeFailure::NoChild.errno());
            let LifecycleOutcome::Returned { result, .. } = entry.wait4(
                ProcessWaitPid::from_syscall_argument(own_child as u64),
                UserVa::new(0),
                LinuxWaitOptions::WNOHANG,
                UserVa::new(0),
            ) else {
                panic!("own wait return");
            };
            assert_eq!(result.raw(), 0);
        }
        let foreign = CurrentTask::new();
        foreign.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(99),
            carrick_el1_abi::SnapshotGeneration::from_raw(99),
            5,
        );
        foreign.mm.key.store(1, Ordering::Release);
        foreign.mm.thread_generation.store(101, Ordering::Release);
        assert!(matches!(
            registry.for_entry(
                BornInZoneSource {
                    zone: &zone,
                    slot: carrick_sched_core::SlotId::new(0)
                },
                &foreign,
                addresses[0]
            ),
            Err(NativeProcessError::Stale)
        ));
    }
    #[test]
    fn two_live_roots_concurrently_publish_native_mms_before_host_supply() {
        // Root identities come from the actual host registry, bound before
        // births to the same retained zone used by both native graphs.
        let zone: Arc<ZoneTables<ParkedContextWords>> = Arc::from(unsafe {
            let layout = std::alloc::Layout::new::<ZoneTables<ParkedContextWords>>();
            let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables<ParkedContextWords>>();
            assert!(!ptr.is_null());
            Box::from_raw(ptr)
        });
        let host_source =
            Arc::new(carrick_hal::birth_serial::test_support::OwnedBirthZone::new(zone.clone()));
        let host_ids = carrick_kernel::kernel::ObjectIdRegistry::with_birth_source(host_source);
        let pages = [ThreadLifecyclePage::new(), ThreadLifecyclePage::new()];
        let controls = [ThreadControlSlot::new(), ThreadControlSlot::new()];
        let child_pages = [ThreadLifecyclePage::new(), ThreadLifecyclePage::new()];
        let child_controls = [
            core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new()),
            core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new()),
        ];
        let tasks = [CurrentTask::new(), CurrentTask::new()];
        let mut runtimes = Vec::new();
        let mut addresses = Vec::new();
        for index in 0..2 {
            let tid = 41 + index as u64 * 10;
            let birth = host_ids.task_serial().unwrap();
            let thread = host_ids.thread_serial().unwrap();
            let mm = MmGeneration::new(host_ids.mm_id().unwrap().nonzero());
            let file = host_ids.file_table_id().unwrap();
            let root = 0x1000 + index as u64 * 0x2000;
            let slot = carrick_sched_core::SlotId::new(index as u8);
            let task = &tasks[index];
            task.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(tid as i32),
                carrick_el1_abi::SnapshotGeneration::INITIAL,
                file.raw(),
            );
            task.mm.key.store(mm.raw().get(), Ordering::Release);
            task.mm
                .thread_generation
                .store(thread.raw(), Ordering::Release);
            task.publish_visible_pid(tid as u32);
            task.publish_lifecycle(
                &pages[index] as *const _ as u64,
                &controls[index] as *const _ as u64,
            );
            controls[index].publish_host_birth_identity(
                carrick_core::terminal::ThreadBirthIdentity::from_parts(
                    carrick_core_abi::EntryTaskKey::from_raw(tid),
                    carrick_core_abi::entry::BirthSerial::of_task(birth),
                    carrick_core_abi::EntryThreadGeneration::from_raw(thread.raw()),
                )
                .unwrap(),
            );
            let address = AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(root)).unwrap(),
                mm,
                generation: ContextGeneration::new(NonZeroU64::MIN),
            };
            let space = zone.spaces.publish_closed(mm.raw().get(), root, 0).unwrap();
            zone.spaces.open(space);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(
                slot,
                1,
                Some(index as u32),
                1,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.enter_guest(slot);
            zone.install_space(slot, mm.raw().get()).unwrap();
            zone.current_or_new(
                slot,
                ThreadIdentity {
                    tid,
                    serial: thread.raw(),
                    mm: mm.raw().get(),
                    file_table: file.raw(),
                    generation: carrick_el1_abi::SnapshotGeneration::INITIAL.raw(),
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &pages[index] as *const _ as u64,
                    control_slot: &controls[index] as *const _ as u64,
                },
            )
            .unwrap();
            let source = BornInZoneSource { zone: &zone, slot };
            seed_fixture_namespace(source.zone, task, &pages[index]);
            runtimes.push(
                NativeProcessRuntime::admit_fresh_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                    source,
                    task,
                    &pages[index],
                    &controls[index],
                    address,
                    address,
                    words(address),
                )
                .unwrap(),
            );
            addresses.push(address);
        }
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let children = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            let mut starts = Vec::new();
            for index in 0..2 {
                let zone = &zone;
                let tasks = &tasks;
                let runtimes = &runtimes;
                let addresses = &addresses;
                let child_pages = &child_pages;
                let child_controls = &child_controls;
                let ready_tx = ready_tx.clone();
                let (start_tx, start_rx) = std::sync::mpsc::channel();
                starts.push(start_tx);
                handles.push(scope.spawn(move || {
                    let source = BornInZoneSource {
                        zone,
                        slot: carrick_sched_core::SlotId::new(index as u8),
                    };
                    let runtime = &runtimes[index];
                    let mut service = Physical {
                        zone,
                        page: &child_pages[index],
                        controls: &child_controls[index],
                        copies: Vec::new(),
                        tid_words: BTreeMap::new(),
                        tid_wakes: 0,
                        tid_writes: Vec::new(),
                        refuse_copy: false,
                        child_copy_error: None,
                        prepare_copy_error: None,
                        child_copy_error_at: None,
                        on_copy_complete: None,
                        native_ipc: None,
                        waker_slot: carrick_sched_core::SlotId::new(0),
                        on_signal_clock: None,
                    };
                    let mut entry = runtime
                        .enter(source, &tasks[index], words(addresses[index]), &mut service)
                        .unwrap();
                    ready_tx.send(()).unwrap();
                    start_rx
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                    let LifecycleOutcome::Returned { result, .. } =
                        entry.fork(ProcessForkChildTid::NONE)
                    else {
                        panic!("fork return")
                    };
                    assert!(result.raw() > 0);
                    let root_key = runtime.graph.lock().root_key;
                    let key = runtime
                        .namespace_child_key(root_key, result.raw() as u32)
                        .unwrap();
                    runtime.task_binding(key).unwrap().address.mm
                }));
            }
            for _ in 0..2 {
                ready_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }
            for start in starts {
                start.send(()).unwrap();
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_ne!(children[0], children[1]);
        for child in &children {
            assert!(!addresses.iter().any(|root| root.mm == *child));
        }
        for _ in 0..2 {
            let later = MmGeneration::new(host_ids.mm_id().unwrap().nonzero());
            assert!(!children.contains(&later));
            assert!(!addresses.iter().any(|root| root.mm == later));
        }
        // An allocated but unpublished fork burns its MM ticket on rollback.
        let source = BornInZoneSource {
            zone: &zone,
            slot: carrick_sched_core::SlotId::new(0),
        };
        let runtime = &runtimes[0];
        let mut service = Physical {
            zone: &zone,
            page: &child_pages[0],
            controls: &child_controls[0],
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut entry = runtime
            .enter(source, &tasks[0], words(addresses[0]), &mut service)
            .unwrap();
        let reservation = entry.fork_reserve(false).unwrap();
        let burned = reservation.child_mm;
        runtime
            .graph
            .lock()
            .owner
            .rollback_birth(&reservation.permit);
        drop(reservation);
        let host_after_rollback = MmGeneration::new(host_ids.mm_id().unwrap().nonzero());
        assert!(host_after_rollback.raw() > burned.raw());
        let population = runtime.graph.lock().owner.tasks().len();
        zone.mm_issuer()
            .observe_existing(MmGeneration::new(NonZeroU64::new(u64::MAX - 1).unwrap()));
        let last = entry.fork_reserve(false).unwrap();
        assert_eq!(last.child_mm.raw(), NonZeroU64::MAX);
        runtime.graph.lock().owner.rollback_birth(&last.permit);
        drop(last);
        assert!(matches!(
            entry.fork_reserve(false),
            Err(NativeProcessError::Exhausted)
        ));
        assert_eq!(runtime.graph.lock().owner.tasks().len(), population);
        assert!(host_ids.mm_id().is_err());
    }

    #[test]
    fn two_live_roots_keep_native_and_later_host_mm_keys_distinct() {
        // Root identities come from the actual host registry, bound before
        // births to the same retained zone used by both native graphs.
        let zone: Arc<ZoneTables<ParkedContextWords>> = Arc::from(unsafe {
            let layout = std::alloc::Layout::new::<ZoneTables<ParkedContextWords>>();
            let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables<ParkedContextWords>>();
            assert!(!ptr.is_null());
            Box::from_raw(ptr)
        });
        let host_source =
            Arc::new(carrick_hal::birth_serial::test_support::OwnedBirthZone::new(zone.clone()));
        let host_ids = carrick_kernel::kernel::ObjectIdRegistry::with_birth_source(host_source);
        let pages = [ThreadLifecyclePage::new(), ThreadLifecyclePage::new()];
        let controls = [ThreadControlSlot::new(), ThreadControlSlot::new()];
        let child_pages = [ThreadLifecyclePage::new(), ThreadLifecyclePage::new()];
        let child_controls = [
            core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new()),
            core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new()),
        ];
        let tasks = [CurrentTask::new(), CurrentTask::new()];
        let mut runtimes = Vec::new();
        let mut addresses = Vec::new();
        for index in 0..2 {
            let tid = 41 + index as u64 * 10;
            let birth = host_ids.task_serial().unwrap();
            let thread = host_ids.thread_serial().unwrap();
            let mm = MmGeneration::new(host_ids.mm_id().unwrap().nonzero());
            let file = host_ids.file_table_id().unwrap();
            let root = 0x1000 + index as u64 * 0x2000;
            let slot = carrick_sched_core::SlotId::new(index as u8);
            let task = &tasks[index];
            task.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(tid as i32),
                carrick_el1_abi::SnapshotGeneration::INITIAL,
                file.raw(),
            );
            task.mm.key.store(mm.raw().get(), Ordering::Release);
            task.mm
                .thread_generation
                .store(thread.raw(), Ordering::Release);
            task.publish_visible_pid(tid as u32);
            task.publish_lifecycle(
                &pages[index] as *const _ as u64,
                &controls[index] as *const _ as u64,
            );
            controls[index].publish_host_birth_identity(
                carrick_core::terminal::ThreadBirthIdentity::from_parts(
                    carrick_core_abi::EntryTaskKey::from_raw(tid),
                    carrick_core_abi::entry::BirthSerial::of_task(birth),
                    carrick_core_abi::EntryThreadGeneration::from_raw(thread.raw()),
                )
                .unwrap(),
            );
            let address = AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(root)).unwrap(),
                mm,
                generation: ContextGeneration::new(NonZeroU64::MIN),
            };
            let space = zone.spaces.publish_closed(mm.raw().get(), root, 0).unwrap();
            zone.spaces.open(space);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(
                slot,
                1,
                Some(index as u32),
                1,
                &carrick_sched_core::OwedPasses::new(),
            );
            zone.enter_guest(slot);
            zone.install_space(slot, mm.raw().get()).unwrap();
            zone.current_or_new(
                slot,
                ThreadIdentity {
                    tid,
                    serial: thread.raw(),
                    mm: mm.raw().get(),
                    file_table: file.raw(),
                    generation: carrick_el1_abi::SnapshotGeneration::INITIAL.raw(),
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &pages[index] as *const _ as u64,
                    control_slot: &controls[index] as *const _ as u64,
                },
            )
            .unwrap();
            let source = BornInZoneSource { zone: &zone, slot };
            seed_fixture_namespace(source.zone, task, &pages[index]);
            runtimes.push(
                NativeProcessRuntime::admit_fresh_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                    source,
                    task,
                    &pages[index],
                    &controls[index],
                    address,
                    address,
                    words(address),
                )
                .unwrap(),
            );
            addresses.push(address);
        }
        let mut active_mms: Vec<_> = addresses.iter().map(|a| a.mm).collect();
        let mut later_host_mms = Vec::new();
        let mut child_births = Vec::new();
        for index in 0..2 {
            // Real host supply interleaves with native fork publication. These
            // births must affect the shared birth word, not either MM cursor.
            let reserved_host_thread = host_ids.thread_serial().unwrap();
            let source = BornInZoneSource {
                zone: &zone,
                slot: carrick_sched_core::SlotId::new(index as u8),
            };
            let runtime = &runtimes[index];
            let mut service = Physical {
                zone: &zone,
                page: &child_pages[index],
                controls: &child_controls[index],
                copies: Vec::new(),
                tid_words: BTreeMap::new(),
                tid_wakes: 0,
                tid_writes: Vec::new(),
                refuse_copy: false,
                child_copy_error: None,
                prepare_copy_error: None,
                child_copy_error_at: None,
                on_copy_complete: None,
                native_ipc: None,
                waker_slot: carrick_sched_core::SlotId::new(0),
                on_signal_clock: None,
            };
            let mut entry = runtime
                .enter(source, &tasks[index], words(addresses[index]), &mut service)
                .unwrap();
            let LifecycleOutcome::Returned { result, .. } = entry.fork(ProcessForkChildTid::NONE)
            else {
                panic!("native fork must return");
            };
            assert!(result.raw() > 0, "native fork failed: {:?}", result);
            let root_key = runtime.graph.lock().root_key;
            let child_key = runtime
                .namespace_child_key(root_key, result.raw() as u32)
                .unwrap();
            let child = runtime.task_binding(child_key).unwrap();
            assert!(child_key.serial.raw() > reserved_host_thread.raw());
            assert!(zone.spaces.find(child.address.mm.raw().get()).is_some());
            active_mms.push(child.address.mm);
            child_births.push(child_key.serial);
            let subsequent_host_thread = host_ids.thread_serial().unwrap();
            assert!(subsequent_host_thread.raw() > child_key.serial.raw());
            later_host_mms.push(MmGeneration::new(host_ids.mm_id().unwrap().nonzero()));
        }
        assert_ne!(child_births[0], child_births[1]);
        for (index, mm) in active_mms.iter().enumerate() {
            assert!(
                !active_mms[..index].contains(mm),
                "two live roots/native children alias MM keys: {active_mms:?}"
            );
        }
        for mm in &later_host_mms {
            assert!(
                !active_mms.contains(mm),
                "later host MM {mm:?} aliases a live root/native child; active={active_mms:?}, later_host={later_host_mms:?}"
            );
        }
    }

    #[test]
    fn process_receiver_survives_internal_task_id_reuse() {
        receiver_reuse_case(false);
    }

    #[test]
    fn process_receiver_reserved_before_admission_and_native_unpublished_before_host_supply() {
        receiver_reuse_case(true);
    }

    fn receiver_reuse_case(reserved_before_admission: bool) {
        let layout = std::alloc::Layout::new::<ZoneTables<ParkedContextWords>>();
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone: Arc<ZoneTables<ParkedContextWords>> = unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables<ParkedContextWords>>();
            assert!(!ptr.is_null());
            Arc::from(Box::from_raw(ptr))
        };
        let registry = Box::leak(Box::new(NativeProcessRegistry::<
            AddressContext<RootGpa>,
            ParkedContextWords,
        >::new()));
        let page = ThreadLifecyclePage::new();
        let leader_control = ThreadControlSlot::new();
        let thread_control = ThreadControlSlot::new();
        let child_page = ThreadLifecyclePage::new();
        let child_controls = core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new());
        let leader = CurrentTask::new();
        leader.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        leader.mm.key.store(1, Ordering::Release);
        leader.mm.thread_generation.store(101, Ordering::Release);
        leader.publish_visible_pid(41);
        leader.publish_lifecycle(&page as *const _ as u64, &leader_control as *const _ as u64);
        publish_test_birth(&leader_control, &leader);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &page as *const _ as u64,
                control_slot: &leader_control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let thread = CurrentTask::new();
        // Import the already-established fixture root; subsequent host births
        // are issued by the production registry bound to this exact retained zone.
        zone.serial_issuer().advance_past(
            NonZeroU64::new(leader.mm.thread_generation.load(Ordering::Acquire)).unwrap(),
        );
        let host_source =
            Arc::new(carrick_hal::birth_serial::test_support::OwnedBirthZone::new(zone.clone()));
        let host_ids = carrick_kernel::kernel::ObjectIdRegistry::with_birth_source(host_source);
        let reserve_observer = || {
            let _reserved_before_observer = host_ids.thread_serial().unwrap();
            let observer_serial = host_ids.thread_serial().unwrap().raw();
            let entry = page
                .stock(
                    0,
                    carrick_el1_abi::EntryIdentity {
                        tid: 42,
                        visible_tid: 42,
                        thread_serial: observer_serial,
                        birth: carrick_core_abi::entry::BirthSerial::of_task(
                            carrick_sched_core::process::TaskSerial::from_raw_u64(12).unwrap(),
                        ),
                        uid_credit: 0,
                    },
                )
                .unwrap();
            page.bind_control_address(entry, &thread_control as *const _ as u64)
                .unwrap();
            thread_control
                .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
                .unwrap();
            assert!(thread_control.publish_visible_tid(42));
            (observer_serial, entry)
        };
        let reserved = reserved_before_admission.then(reserve_observer);
        let runtime = Arc::new(
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &leader,
                &page,
                &leader_control,
                address,
                address,
                words(address),
            )
            .unwrap(),
        );
        registry
            .register_root(runtime.clone(), source, &leader, address)
            .unwrap();

        // Model the allocator custody held by the thread birth owner. Use
        // the real namespace claim/release path, not just a visible TID.
        let namespace = runtime.graph.lock().namespace;
        let number = namespace
            .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
                if ns.is_reserved_number(42) {
                    ns.claim_related(42, ClaimKind::Thread)
                } else {
                    ns.reserve_exact(42, ClaimKind::Thread)
                }
            })
            .unwrap();
        let observer_claim = NativeClaim {
            namespace,
            claims: vec![(number, ClaimKind::Thread)],
        };
        let domain = runtime.graph.lock().visible_namespace;
        namespace.with_view(&carrick_sched_core::ShortLockSpin, |ns| {
            ns.advance_visible_past(
                domain,
                VisibleIdentity::from_existing_member(NonZeroU32::new(42).unwrap()),
            )
            .unwrap();
        });
        let (observer_serial, entry) = reserved.unwrap_or_else(reserve_observer);
        let claim = page.claim(entry).unwrap();
        page.record_born(
            claim,
            carrick_el1_abi::BornRecord {
                caller_task: 41,
                caller_serial: 101,
                clone_flags: 0x0001_0000,
                clear_child_tid: 0,
                blocked: carrick_el1_abi::BlockedMask(0),
            },
        )
        .unwrap();
        page.thread_born().unwrap();
        page.publish(entry).unwrap();
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 42,
                serial: observer_serial,
                mm: 1,
                file_table: 5,
                generation: carrick_core_abi::SnapshotGeneration::INITIAL.raw(),
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &page as *const _ as u64,
                control_slot: &thread_control as *const _ as u64,
            })
            .unwrap();
        thread_control.bind_zone_record(zone.record_ref(record));
        assert!(
            zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
                .is_queued()
        );
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            record
        );
        thread.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(42),
            carrick_el1_abi::SnapshotGeneration::INITIAL,
            5,
        );
        thread.mm.key.store(1, Ordering::Release);
        thread
            .mm
            .thread_generation
            .store(observer_serial, Ordering::Release);
        thread.publish_visible_pid(41);
        thread.publish_lifecycle(&page as *const _ as u64, &thread_control as *const _ as u64);
        publish_test_birth(&thread_control, &thread);
        assert!(matches!(
            registry.for_entry(source, &thread, address),
            Err(NativeProcessError::Stale)
        ));
        assert!(matches!(
            registry.register_thread(source, &thread, address, &page, &leader_control),
            Err(NativeProcessError::Stale)
        ));
        registry
            .register_thread(source, &thread, address, &page, &thread_control)
            .unwrap();
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let observed = crate::common_entry::execution_binding(&thread);
        let process_key = runtime.graph.lock().root_key;
        let observer_record = zone.record_ref(record);
        let event = carrick_el1_abi::ExternalSignalRecord::new(
            carrick_core_abi::EntryEventIdentity::from_binding(observed),
            observed,
            observer_record,
            carrick_el1_abi::SignalEventGeneration::new(NonZeroU64::MIN),
            carrick_signal_core::policy::Signal::from_number(2).unwrap(),
            carrick_el1_abi::ExternalSignalSource::Terminal,
        )
        .for_process(
            carrick_core_abi::EntryTaskKey::from_raw(process_key.id.raw() as u64),
            carrick_core_abi::BirthSerial::of_task(process_key.serial),
        );
        assert!(registry.for_external_event(&zone, event).is_some());
        let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
        queue.admit(event).unwrap();
        let mut process = runtime
            .enter_registered(
                registry,
                source,
                &thread,
                address,
                &words(address),
                &mut service,
            )
            .unwrap();
        // Retire the registered observer, retaining the leader and its process.
        process.retire_thread_identity(42);
        assert!(registry.for_external_event(&zone, event).is_some());
        let retired = carrick_core::entry::retire_current(
            observed,
            source,
            record,
            &carrick_sched_core::OwedPasses::new(),
        )
        .unwrap();
        let _ = retired;
        drop(observer_claim);
        drop(process);
        let leader_record = runtime.task_binding(process_key).unwrap().record;
        assert!(
            zone.requeue_preempted(
                slot,
                leader_record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
        );
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            leader_record.id
        );
        let mut leader_entry = runtime
            .enter_registered(
                registry,
                source,
                &leader,
                address,
                &words(address),
                &mut service,
            )
            .unwrap();
        if reserved_before_admission {
            let reservation = leader_entry.fork_reserve(false).unwrap();
            // The native ticket has escaped the graph lock but is unpublished.
            // Later host pool supply must already observe its burned identities.
            let host_after_native = host_ids.thread_serial().unwrap();
            assert!(host_after_native.raw() > reservation.child_key.serial.raw());
            assert!(host_after_native.raw() > reservation.thread_serial.get());
            let prepared = leader_entry
                .service
                .prepare_mm(
                    &reservation.parent_mm,
                    &leader_entry.words,
                    reservation.child_mm,
                    &mut carrick_sched_core::ForkIntentSlot::none(),
                )
                .unwrap();
            assert_eq!(
                leader_entry
                    .fork_publish(ProcessForkChildTid::NONE, reservation, CowBirth(prepared))
                    .unwrap(),
                43
            );
        } else {
            let LifecycleOutcome::Returned { result, .. } =
                leader_entry.fork(ProcessForkChildTid::NONE)
            else {
                panic!("surviving leader fork refused");
            };
            assert_eq!(result.raw(), 43);
        }
        let child = runtime.namespace_child_key(process_key, 43).unwrap();
        let state = registry.state.lock();
        let reused_key = state
            .by_process
            .get(&(core::ptr::from_ref(&*zone).addr(), child))
            .unwrap()
            .1[0];
        let reused_member = state.members.get(&reused_key).unwrap();
        assert_eq!(
            reused_key.binding().task,
            observed.task,
            "internal TaskId must be reused"
        );
        assert_eq!(reused_key.binding().generation, observed.generation);
        assert_ne!(
            reused_key.binding().thread_generation,
            observed.thread_generation
        );
        assert_ne!(child.serial, process_key.serial);
        assert_ne!(reused_member.record, observer_record);
        assert!(
            !state.records.contains_key(&NativeProcessRegistry::<
                AddressContext<RootGpa>,
                ParkedContextWords,
            >::record_key(&zone, observer_record)),
            "old record must not trigger the separate record-owner rejection"
        );
        let reused_record_identity = zone.record(reused_member.record.id).identity();
        assert_eq!(reused_record_identity.tid, observed.task.raw());
        assert_eq!(reused_record_identity.serial, reused_key.thread_generation);
        drop(state);
        assert!(
            registry.for_external_event(&zone, event).is_some(),
            "valid P1 event must survive observer TaskId reuse by P2"
        );
        assert_eq!(
            registry
                .drain_external_ingress(&zone, &queue, slot, leader_entry.service)
                .unwrap(),
            1
        );
        let signals = runtime.current_signals(&leader).unwrap();
        assert!(signals.pending_set(leader_record).contains(event.signal()));
        let delivered = signals
            .take_deliverable(
                leader_record,
                carrick_signal_core::policy::SigBlockMask::NONE,
            )
            .unwrap();
        assert_eq!(delivered.0, event.signal());
        assert_eq!(signals.pending_count(), 0);
        if reserved_before_admission {
            let population = runtime.graph.lock().owner.tasks().len();
            let aborted = leader_entry.fork_reserve(false).unwrap();
            let aborted_key = aborted.child_key;
            let aborted_thread = aborted.thread_serial;
            runtime.graph.lock().owner.rollback_birth(&aborted.permit);
            drop(aborted);
            let host_after_rollback = host_ids.thread_serial().unwrap();
            assert!(host_after_rollback.raw() > aborted_thread.get());
            let successor = leader_entry.fork_reserve(false).unwrap();
            assert!(runtime.graph.lock().owner.task(aborted_key).is_err());
            assert!(successor.child_key.serial.raw() > aborted_key.serial.raw());
            assert!(successor.thread_serial.get() > host_after_rollback.raw());
            runtime.graph.lock().owner.rollback_birth(&successor.permit);
            drop(successor);
            assert_eq!(runtime.graph.lock().owner.tasks().len(), population);
            zone.serial_issuer()
                .advance_past(NonZeroU64::new(u64::MAX - 1).unwrap());
            // Task MAX is burned, then thread allocation refuses. No child,
            // namespace claim or prepared MM may escape partial allocation.
            assert!(matches!(
                leader_entry.fork_reserve(false),
                Err(NativeProcessError::Exhausted)
            ));
            assert_eq!(runtime.graph.lock().owner.tasks().len(), population);
            assert_eq!(
                host_ids.thread_serial(),
                Err(carrick_kernel::kernel::ObjectIdError::Exhausted)
            );
        }
    }
    #[test]
    fn nonleader_thread_forks_through_its_authenticated_process_owner() {
        nonleader_thread_fork(false);
    }

    /// #3958: once a ring-owned leader retired as a zombie, its record index
    /// is released and may be reused. A surviving worker's production fork
    /// must name itself, its own live record, as the child's caller, never
    /// the reused index's new owner (serial 777 here).
    #[test]
    fn nonleader_fork_after_leader_record_reuse_names_the_live_caller() {
        nonleader_thread_fork(true);
    }

    fn nonleader_thread_fork(reuse_leader_record: bool) {
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let registry = Box::leak(Box::new(NativeProcessRegistry::<
            AddressContext<RootGpa>,
            ParkedContextWords,
        >::new()));
        let page = ThreadLifecyclePage::new();
        let leader_control = ThreadControlSlot::new();
        let thread_control = ThreadControlSlot::new();
        let child_page = ThreadLifecyclePage::new();
        let child_controls = core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new());
        let leader = CurrentTask::new();
        leader.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        leader.mm.key.store(1, Ordering::Release);
        leader.mm.thread_generation.store(101, Ordering::Release);
        leader.publish_visible_pid(41);
        leader.publish_lifecycle(&page as *const _ as u64, &leader_control as *const _ as u64);
        publish_test_birth(&leader_control, &leader);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        let leader_record = zone
            .current_or_new(
                slot,
                ThreadIdentity {
                    tid: 41,
                    serial: 101,
                    mm: 1,
                    file_table: 5,
                    generation: 11,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &page as *const _ as u64,
                    control_slot: &leader_control as *const _ as u64,
                },
            )
            .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let thread = CurrentTask::new();
        let runtime = Arc::new(
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &leader,
                &page,
                &leader_control,
                address,
                address,
                words(address),
            )
            .unwrap(),
        );
        registry
            .register_root(runtime.clone(), source, &leader, address)
            .unwrap();

        let entry = page
            .stock(
                0,
                carrick_el1_abi::EntryIdentity {
                    tid: 43,
                    visible_tid: 43,
                    thread_serial: 103,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(12).unwrap(),
                    ),
                    uid_credit: 0,
                },
            )
            .unwrap();
        page.bind_control_address(entry, &thread_control as *const _ as u64)
            .unwrap();
        thread_control
            .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
            .unwrap();
        assert!(thread_control.publish_visible_tid(43));
        let claim = page.claim(entry).unwrap();
        page.record_born(
            claim,
            carrick_el1_abi::BornRecord {
                caller_task: 41,
                caller_serial: 101,
                clone_flags: 0x0001_0000,
                clear_child_tid: 0,
                blocked: carrick_el1_abi::BlockedMask(0),
            },
        )
        .unwrap();
        page.thread_born().unwrap();
        page.publish(entry).unwrap();
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 43,
                serial: 103,
                mm: 1,
                file_table: 5,
                generation: 13,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &page as *const _ as u64,
                control_slot: &thread_control as *const _ as u64,
            })
            .unwrap();
        thread_control.bind_zone_record(zone.record_ref(record));
        assert!(
            zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
                .is_queued()
        );
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            record
        );
        thread.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(43),
            carrick_el1_abi::SnapshotGeneration::from_raw(13),
            5,
        );
        thread.mm.key.store(1, Ordering::Release);
        thread.mm.thread_generation.store(103, Ordering::Release);
        thread.publish_visible_pid(41);
        thread.publish_lifecycle(&page as *const _ as u64, &thread_control as *const _ as u64);
        publish_test_birth(&thread_control, &thread);
        assert!(matches!(
            registry.for_entry(source, &thread, address),
            Err(NativeProcessError::Stale)
        ));
        assert!(matches!(
            registry.register_thread(source, &thread, address, &page, &leader_control),
            Err(NativeProcessError::Stale)
        ));
        zone.namespace()
            .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
                ns.reserve_exact(43, ClaimKind::Thread).unwrap();
            });
        registry
            .register_thread(source, &thread, address, &page, &thread_control)
            .unwrap();
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut process = runtime
            .enter_registered(
                registry,
                source,
                &thread,
                address,
                &words(address),
                &mut service,
            )
            .unwrap();
        if reuse_leader_record {
            // The leader's release (as the ring retirement does) frees its
            // index; the next allocation reuses it for another thread.
            zone.free_record(leader_record);
            let reused = zone
                .alloc_record(ThreadIdentity {
                    tid: 44,
                    serial: 777,
                    mm: 1,
                    file_table: 5,
                    generation: 14,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &page as *const _ as u64,
                    control_slot: &leader_control as *const _ as u64,
                })
                .unwrap();
            assert_eq!(reused, leader_record, "the leader's index is reused");
        }
        let LifecycleOutcome::Returned { result, .. } = process.fork(ProcessForkChildTid::NONE)
        else {
            panic!("thread fork return");
        };
        assert_eq!(result.raw(), 42);
        let child_entry = child_page
            .entry_ref_for_visible_tid(42)
            .expect("the child's first thread");
        let born = child_page.born_record(child_entry).expect("born record");
        if reuse_leader_record {
            assert_eq!(
                (born.caller_task, born.caller_serial),
                (43, 103),
                "the caller is the forking worker's live record"
            );
        } else {
            assert_eq!(
                (born.caller_task, born.caller_serial),
                (41, 101),
                "a live leader record still names the process's caller"
            );
        }
        let leader_key = TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        };
        assert!(runtime.namespace_child_key(leader_key, 42).is_some());
        let exit = process.exit_group(9);
        if let LifecycleOutcome::Returned { result, .. } = &exit {
            panic!("nonleader exit_group refused with {}", result.raw());
        }
        assert!(matches!(
            exit,
            LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                ..
            }
        ));
    }
    #[test]
    fn actual_shared_root_admission_accepts_arm_asid_and_rejects_stale_binding() {
        for (arm, register, saved_generation, accepted) in [
            (true, 0xabcd_0000_0000_1000, 1, true),
            (true, 0xabcd_0000_0000_2000, 1, false),
            (true, 0xabcd_0000_0000_1000, 2, false),
            (false, 0x1000, 1, true),
            (false, 0x2000, 1, false),
            (false, 0x1000, 2, false),
            (false, 0xabcd_0000_0000_1000, 1, false),
            (false, 0x1001, 1, false),
        ] {
            // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
            let zone = unsafe {
                carrick_zeroed_pages::ZeroedBox::<
                    ZoneTables<carrick_sched_core::Aarch64ParkedContext>,
                >::new_zeroed()
            };
            let page = Box::new(ThreadLifecyclePage::new());
            let control = Box::new(ThreadControlSlot::new());
            let task = CurrentTask::new();
            task.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(41),
                carrick_el1_abi::SnapshotGeneration::from_raw(11),
                5,
            );
            task.mm.key.store(1, Ordering::Release);
            task.mm.thread_generation.store(101, Ordering::Release);
            task.publish_visible_pid(41);
            task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
            publish_test_birth(&control, &task);
            let address = AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
                mm: MmGeneration::new(NonZeroU64::MIN),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            };
            let slot = carrick_sched_core::SlotId::new(0);
            let space = zone.spaces.publish_closed(1, register, 0).unwrap();
            zone.spaces.open(space);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
            zone.enter_guest(slot);
            zone.install_space(slot, 1).unwrap();
            zone.current_or_new(
                slot,
                ThreadIdentity {
                    tid: 41,
                    serial: 101,
                    mm: 1,
                    file_table: 5,
                    generation: 11,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &*page as *const _ as u64,
                    control_slot: &*control as *const _ as u64,
                },
            )
            .unwrap();
            let mut native = carrick_sched_core::ThreadCtx::ZERO;
            native.x[0] = 99;
            native.tpidr_el0 = 0x4567;
            native.v[3] = u128::MAX;
            let saved = carrick_sched_core::Aarch64ParkedContext::from_register(
                native,
                0x1000,
                1,
                saved_generation,
            );
            let source = BornInZoneSource { zone: &zone, slot };
            let admitted = if arm {
                NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::owner_mmu::Aarch64Mmu>(
                    source, &task, &page, &control, address, address, saved,
                )
            } else {
                NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                    source, &task, &page, &control, address, address, saved,
                )
            };
            if accepted {
                let runtime = admitted.expect("the ARM ASID is not part of the root GPA");
                let graph = runtime.graph.lock();
                let retained = graph.owner.task(graph.root_key).unwrap().context();
                assert_eq!(retained.native, native);
            } else {
                assert!(matches!(admitted, Err(NativeProcessError::Stale)));
            }
        }
    }
    #[test]
    fn signal_wait_owns_context_and_shared_deadline() {
        signal_wait_contract(false, false);
    }
    #[test]
    fn pending_default_stop_does_not_interrupt_sigtimedwait_or_sigsuspend() {
        signal_wait_contract(true, false);
    }
    #[test]
    fn pending_default_stop_does_not_interrupt_sigsuspend() {
        signal_wait_contract(true, true);
    }
    fn signal_wait_contract(default_stop: bool, suspend_only: bool) {
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
        assert!(matches!(
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            ),
            Err(NativeProcessError::Invalid)
        ));
        assert_eq!(page.live(), 2, "admission must not remove a live member");
        page.release_live(1).unwrap(); // fixture settles its bootstrap census
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        assert_eq!(page.live(), 1);
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        use carrick_personality_linux::signal::{ProcessSignals, SignalWaitOutcome};
        let set = carrick_signal_core::SignalSet::EMPTY
            .with(carrick_signal_core::policy::Signal::from_number(10).unwrap());
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        let selector = carrick_personality_linux::signal::SignalThreadSelector::from_abi(41);
        assert_eq!(
            entry.tgkill(
                selector,
                selector,
                carrick_personality_linux::signal::SignalRequest::Probe,
                carrick_personality_linux::signal::SignalInfo::Generated(None)
            ),
            Ok(())
        );
        // kill(2): INT_MIN selects no representable process group.
        assert_eq!(
            entry.kill(
                carrick_personality_linux::signal::SignalProcessSelector::from_abi(
                    (i32::MIN) as u64
                ),
                carrick_personality_linux::signal::SignalRequest::from_abi(0).unwrap(),
                carrick_personality_linux::signal::SignalInfo::Generated(None)
            ),
            Err(carrick_syscall_abi::LinuxErrno::new(3))
        );
        assert_eq!(
            entry.kill(
                carrick_personality_linux::signal::SignalProcessSelector::from_abi((-1_i32) as u64),
                carrick_personality_linux::signal::SignalRequest::from_abi(0).unwrap(),
                carrick_personality_linux::signal::SignalInfo::Generated(None)
            ),
            Err(carrick_syscall_abi::LinuxErrno::new(3)),
            "kill(-1) excludes caller"
        );
        let ignored = carrick_signal_core::policy::Action {
            disposition: carrick_signal_core::policy::Disposition::Ignore,
            ..Default::default()
        };
        entry
            .rt_sigaction(
                carrick_signal_core::policy::Signal::from_number(10).unwrap(),
                Some(ignored),
            )
            .unwrap();
        let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(set);
        control.init_blocked(carrick_el1_abi::BlockedMask(set.bits()));
        entry
            .kill(
                carrick_personality_linux::signal::SignalProcessSelector::from_abi(41),
                carrick_personality_linux::signal::SignalRequest::from_abi(10).unwrap(),
                carrick_personality_linux::signal::SignalInfo::Generated(None),
            )
            .unwrap();
        assert_eq!(
            entry.rt_sigpending(blocked),
            set.bits(),
            "blocked ignored signal remains queued"
        );
        entry
            .rt_sigaction(
                carrick_signal_core::policy::Signal::from_number(10).unwrap(),
                Some(ignored),
            )
            .unwrap();
        assert_eq!(entry.rt_sigpending(blocked), 0);
        control.init_blocked(carrick_el1_abi::BlockedMask(0));
        if default_stop {
            entry
                .kill(
                    carrick_personality_linux::signal::SignalProcessSelector::from_abi(41),
                    carrick_personality_linux::signal::SignalRequest::Deliver(
                        carrick_signal_core::policy::Signal::STOP,
                    ),
                    carrick_personality_linux::signal::SignalInfo::Generated(None),
                )
                .unwrap();
        }
        if suspend_only {
            assert!(
                matches!(
                    entry.rt_sigsuspend(
                        carrick_signal_core::policy::SigBlockMask::NONE,
                        carrick_signal_core::policy::SigBlockMask::NONE,
                    ),
                    Ok(true)
                ),
                "default stop must park sigsuspend, not return EINTR"
            );
            assert!(entry.take_handoff_receipt().is_some());
            drop(entry);
            assert!(zone.slot(slot).current().is_none());
            return;
        }
        assert!(matches!(
            entry.rt_sigtimedwait(set, Some(1000), UserVa::new(0)),
            Ok(SignalWaitOutcome::Pending)
        ));
        assert!(entry.take_handoff_receipt().is_some());
        drop(entry);
        assert!(zone.slot(slot).current().is_none());
        let timer = zone.timer_owner(slot).unwrap();
        assert_eq!(zone.timer_deadline(slot), Some(2000));
        assert!(matches!(
            zone.live(timer.record).unwrap().claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        assert_eq!(
            zone.expire_timer(
                slot,
                1999,
                (-11i64) as u64,
                &|owned| {
                    crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                },
                &carrick_sched_core::OwedPasses::new(),
                &mut carrick_sched_core::WakeEffects::default()
            ),
            Ok(false)
        );
        assert_eq!(
            zone.expire_timer(
                slot,
                2000,
                (-11i64) as u64,
                &|owned| {
                    crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                },
                &carrick_sched_core::OwedPasses::new(),
                &mut carrick_sched_core::WakeEffects::default()
            ),
            Ok(true)
        );
        let selected = zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        assert_eq!(zone.record_ref(selected), timer.record);
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        assert!(
            matches!(entry.resume_pending_wait(), Some(LifecycleOutcome::Returned { result, .. }) if result.raw() == -11)
        );
        assert!(runtime.graph.lock().pending.member(&entry.record).is_none());
        assert!(zone.timer_owner(slot).is_none());
        if default_stop {
            assert!(
                matches!(
                    entry.rt_sigsuspend(
                        carrick_signal_core::policy::SigBlockMask::NONE,
                        carrick_signal_core::policy::SigBlockMask::NONE,
                    ),
                    Ok(true)
                ),
                "default stop must park sigsuspend, not return EINTR"
            );
            assert!(entry.take_handoff_receipt().is_some());
            drop(entry);
            assert!(zone.slot(slot).current().is_none());
            return;
        }
        drop(entry);

        // Inject precisely after the pending check and before park enrollment.
        // The wake must invalidate the pre-check generation, not be adopted as
        // the generation against which this new park is admitted.
        zone.counters.el1_timeouts.store(0, Ordering::Release);
        control.init_blocked(carrick_el1_abi::BlockedMask(set.bits()));
        let (signals, channel, key) = {
            let graph = runtime.graph.lock();
            let row = graph.owner.task(graph.root_key).unwrap();
            (
                row.native().resources().signals().clone(),
                row.native().resources().channel.clone().unwrap(),
                row.key(),
            )
        };
        let wake_channel = channel.clone();
        service.on_signal_clock = Some(Box::new(move || {
            signals
                .enqueue(
                    key,
                    carrick_signal_core::policy::Signal::from_number(
                        carrick_syscall_abi::LINUX_SIGUSR1,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap();
            wake_channel.generation.publish().unwrap();
        }));
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        let result = entry
            .resume_signal_wait(PendingSignalWait {
                kind: PendingSignalKind::Wait {
                    set,
                    info: UserVa::new(0),
                },
                channel,
                deadline: Some(carrick_guest_arch::Deadline(
                    carrick_guest_arch::CounterTick::new(2000),
                )),
            })
            .unwrap();
        assert!(
            matches!(result, LifecycleOutcome::Returned { result, .. } if result.raw() == 10),
            "a signal published after the queue check must prevent re-parking"
        );
        drop(entry);
        let (signals, channel, key) = {
            let graph = runtime.graph.lock();
            let row = graph.owner.task(graph.root_key).unwrap();
            (
                row.native().resources().signals().clone(),
                row.native().resources().channel.clone().unwrap(),
                row.key(),
            )
        };
        *runtime.signal_check_hook.lock() = Some(Box::new(move || {
            signals
                .enqueue(
                    key,
                    carrick_signal_core::policy::Signal::from_number(10).unwrap(),
                    None,
                )
                .unwrap();
            channel.generation.publish().unwrap();
        }));
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        assert!(
            matches!(entry.rt_sigtimedwait(set, Some(1000), UserVa::new(0)),
            Ok(SignalWaitOutcome::Ready(signal, _)) if signal.number() == 10),
            "publication after the initial pending check must not become the park generation"
        );
        drop(entry);
        let (signals, channel, key) = {
            let graph = runtime.graph.lock();
            let row = graph.owner.task(graph.root_key).unwrap();
            (
                row.native().resources().signals().clone(),
                row.native().resources().channel.clone().unwrap(),
                row.key(),
            )
        };
        let usr1 = carrick_signal_core::policy::Signal::from_number(10).unwrap();
        signals
            .install_action(
                key,
                usr1,
                carrick_signal_core::policy::Action {
                    disposition: carrick_signal_core::policy::Disposition::Handler(
                        carrick_signal_core::policy::HandlerAddress(0x4000),
                    ),
                    ..Default::default()
                },
            )
            .unwrap();
        *runtime.signal_check_hook.lock() = Some(Box::new(move || {
            signals.enqueue(key, usr1, None).unwrap();
            channel.generation.publish().unwrap();
        }));
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        assert_eq!(
            entry.rt_sigsuspend(
                carrick_signal_core::policy::SigBlockMask::NONE,
                carrick_signal_core::policy::SigBlockMask::NONE
            ),
            Ok(false),
            "suspend must also retry a publication after its initial pending check"
        );
    }

    #[test]
    fn actual_compact_root_can_exit_before_its_first_park() {
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
        assert!(matches!(
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            ),
            Err(NativeProcessError::Invalid)
        ));
        assert_eq!(page.live(), 2, "admission must not remove a live member");
        page.release_live(1).unwrap(); // fixture settles its bootstrap census
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        assert_eq!(page.live(), 1);
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        assert!(zone.slot(slot).current().is_none());
        let home = zone.slot(slot).host_record().unwrap();
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        assert!(matches!(
            entry.exit_with_signal(carrick_signal_core::policy::Signal::from_number(15).unwrap()),
            Ok(LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                ..
            })
        ));
        assert_eq!(
            entry.take_root_exit(),
            Some(LinuxWaitStatus::signaled(15, false))
        );
        assert!(entry.take_handoff_receipt().is_some());
        assert_eq!(page.live(), 0);
        assert!(zone.slot(slot).host_record().is_none());
        assert!(zone.slot(slot).current().is_none());
        assert_eq!(zone.record(home).claim(), carrick_sched_core::Claim::Free);
    }

    #[test]
    fn exit_failure_preserves_stale_cause() {
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
        assert!(matches!(
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            ),
            Err(NativeProcessError::Invalid)
        ));
        assert_eq!(page.live(), 2, "admission must not remove a live member");
        page.release_live(1).unwrap(); // fixture settles its bootstrap census
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        assert_eq!(page.live(), 1);
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        assert!(zone.slot(slot).current().is_none());
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        entry.set_calling_tid(9999);
        assert!(matches!(
            entry.exit_group(9),
            LifecycleOutcome::Transferred { .. }
        ));
        let cause = entry.take_run_failure();
        assert_eq!(
            cause.map(|cause| cause.reason),
            Some(carrick_core_abi::NativeRunFailureReason::NativeStale),
            "stale caller retains its true cause"
        );
        // The cause names the kernel site that raised it, not the terminal
        // crossing that carries it (#2853).
        let site = std::string::ToString::to_string(&cause.unwrap().site());
        assert!(
            site.starts_with("ative_process_runtime.rs:") && !site.ends_with(":0:0"),
            "{site}"
        );
    }
    // A fixture actor holds the enrollment bucket until main's committed
    // publisher reports contention. The completion flag releases it on the red
    // implementation's refusal, without sleeps or retrying the guest operation.
    fn release_bucket_when_publisher_waits<T>(
        guard: impl Send,
        waiting: &core::sync::atomic::AtomicBool,
        publish: impl FnOnce() -> T,
    ) -> T {
        let attempted = core::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let attempted = &attempted;
            let release = scope.spawn(move || {
                while !waiting.load(Ordering::Acquire) && !attempted.load(Ordering::Acquire) {
                    core::hint::spin_loop();
                }
                drop(guard);
            });
            struct Finished<'a>(&'a core::sync::atomic::AtomicBool);
            impl Drop for Finished<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let finished = Finished(attempted);
            let result = publish();
            drop(finished);
            release.join().unwrap();
            result
        })
    }
    #[test]
    fn exit_group_holds_terminal_custody_until_pre_live_claim_settles() {
        for (claim_live, wake_contention, resume_stale, signal_exit) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
        ] {
            // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
            let zone = unsafe {
                carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
            };
            let page = Box::new(ThreadLifecyclePage::new());
            let control = Box::new(ThreadControlSlot::new());
            let child_page = Box::new(ThreadLifecyclePage::new());
            let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
                ThreadControlSlot::new()
            }));
            let task = CurrentTask::new();
            task.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(41),
                carrick_el1_abi::SnapshotGeneration::from_raw(11),
                5,
            );
            task.mm.key.store(1, Ordering::Release);
            task.mm.thread_generation.store(101, Ordering::Release);
            task.publish_visible_pid(41);
            task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
            publish_test_birth(&control, &task);
            let address = AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
                mm: MmGeneration::new(NonZeroU64::MIN),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            };
            let slot = carrick_sched_core::SlotId::new(0);
            let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
            zone.spaces.open(space);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
            zone.enter_guest(slot);
            zone.install_space(slot, 1).unwrap();
            zone.current_or_new(
                slot,
                ThreadIdentity {
                    tid: 41,
                    serial: 101,
                    mm: 1,
                    file_table: 5,
                    generation: 11,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &*page as *const _ as u64,
                    control_slot: &*control as *const _ as u64,
                },
            )
            .unwrap();
            let source = BornInZoneSource { zone: &zone, slot };
            assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
            assert!(matches!(
                NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                    source,
                    &task,
                    &page,
                    &control,
                    address,
                    address,
                    words(address),
                ),
                Err(NativeProcessError::Invalid)
            ));
            assert_eq!(page.live(), 2, "admission must not remove a live member");
            page.release_live(1).unwrap(); // fixture settles its bootstrap census
            let runtime = NativeProcessRuntime::admit_fixture_root::<
                carrick_mmu_core::x86::owner_mmu::X86Mmu,
            >(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
            assert_eq!(page.live(), 1);
            let mut service = Physical {
                zone: &zone,
                page: &child_page,
                controls: &*child_controls,
                copies: Vec::new(),
                tid_words: BTreeMap::new(),
                tid_wakes: 0,
                tid_writes: Vec::new(),
                refuse_copy: false,
                child_copy_error: None,
                prepare_copy_error: None,
                child_copy_error_at: None,
                on_copy_complete: None,
                native_ipc: None,
                waker_slot: carrick_sched_core::SlotId::new(0),
                on_signal_clock: None,
            };
            assert!(zone.slot(slot).current().is_none());
            let home = zone.slot(slot).host_record().unwrap();
            let reached = std::sync::Barrier::new(2);
            let released = std::sync::Barrier::new(2);
            let probe = |attempt| {
                if attempt == LOCK_SPINS {
                    reached.wait();
                    released.wait();
                }
            };
            let mut entry = runtime
                .enter(source, &task, words(address), &mut service)
                .unwrap();
            page.stock(
                0,
                EntryIdentity {
                    tid: 42,
                    visible_tid: 42,
                    thread_serial: 102,
                    birth: carrick_core_abi::entry::BirthSerial::of_task(
                        carrick_sched_core::process::TaskSerial::from_raw_u64(12).unwrap(),
                    ),
                    uid_credit: 0,
                },
            )
            .unwrap();
            let claim = page.claim_any().unwrap();
            if claim_live {
                assert_eq!(page.thread_born(), Some(2));
                entry.thread_spawned(41, 42, &mut || Ok(())).unwrap();
            }
            let expected_status = if signal_exit {
                LinuxWaitStatus::signaled(15, false)
            } else {
                LinuxWaitStatus::from_wait_encoding(9 << 8)
            };
            let outcome = if signal_exit {
                entry
                    .exit_with_signal(carrick_signal_core::policy::Signal::from_number(15).unwrap())
                    .unwrap()
            } else {
                entry.exit_group(9)
            };
            assert!(
                matches!(outcome, LifecycleOutcome::Transferred { .. }),
                "exit must suspend, never return guest EAGAIN"
            );
            assert_eq!(page.gate(), carrick_el1_abi::GateState::Closed);
            assert_eq!(page.live(), if claim_live { 1 } else { 0 });
            assert!(entry.take_run_failure().is_none());
            assert!(entry.take_root_exit().is_none());
            assert!(entry.take_handoff_receipt().is_some());
            assert_eq!(
                zone.record(home).resume_disposition(),
                carrick_sched_core::object_wait::ResumeDisposition::OwnerContinuation(
                    if signal_exit {
                        OwnerEntry::Exception
                    } else {
                        OwnerEntry::Syscall
                    }
                )
            );
            assert_eq!(zone.slot(slot).queued(), 0);
            assert_eq!(
                entry.thread_spawned(41, 42, &mut || panic!("terminal close admitted Born")),
                Err(-11)
            );
            page.unclaim(claim).unwrap();
            let channel = runtime
                .graph
                .lock()
                .pending
                .exit(&entry.key)
                .unwrap()
                .channel
                .clone();
            assert_eq!(channel.generation.generation().raw(), 0);
            if claim_live {
                let identity = carrick_core::terminal::ThreadTerminalIdentity::from_exit(
                    carrick_core_abi::ExecutionBinding {
                        task: carrick_core_abi::entry::EntryTaskKey::from_raw(41),
                        generation: carrick_core_abi::entry::SnapshotGeneration::from_raw(11),
                        mm: carrick_core_abi::entry::EntryMmKey::from_raw(1),
                        thread_generation: carrick_core_abi::entry::EntryThreadGeneration::from_raw(
                            102,
                        ),
                    },
                    None,
                    carrick_sched_core::process::TerminationStatus::exited(0),
                )
                .unwrap();
                let (_terminal, membership) = carrick_core::terminal::TerminalCustody::<
                    carrick_core::terminal::Thread,
                    carrick_core::terminal::Live,
                >::admitted(identity)
                .begin()
                .reserve_nonfinal_for_test(&*page)
                .unwrap_or_else(|_| panic!("last sibling must retire during close"));
                membership.publish();
                entry.retire_thread_identity(42);
                entry.lifecycle_admission_settled().unwrap();
                assert_eq!(channel.generation.generation().raw(), 1);
                assert_eq!(entry.take_run_failure(), None);
            }
            // Claim owners deliver their settlement only after rollback is complete.
            // Direct hook invocation models that production lifecycle notification.
            if wake_contention {
                let channel = runtime
                    .graph
                    .lock()
                    .pending
                    .exit(&entry.key)
                    .unwrap()
                    .channel
                    .clone();
                let guard = zone
                    .lock(
                        ZoneTables::<ParkedContextWords>::bucket_of_with_context(
                            channel.mm,
                            WaitChannel::address(&channel),
                        ),
                        &BoundedSpin(LOCK_SPINS),
                    )
                    .unwrap();
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        let guard = guard;
                        reached.wait();
                        drop(guard);
                        released.wait();
                    });
                    entry.publication_wait_probe = Some(&probe);
                    entry.lifecycle_admission_settled().unwrap();
                    entry.publication_wait_probe = None;
                });
                assert_eq!(entry.take_run_failure(), None);
            }
            entry.lifecycle_admission_settled().unwrap();
            assert_eq!(zone.slot(slot).queued(), 1);
            let published = channel.generation.generation();
            entry.lifecycle_admission_settled().unwrap();
            assert_eq!(
                channel.generation.generation(),
                published,
                "wake custody has one publisher"
            );
            assert_eq!(published.raw(), 1, "terminal readiness publishes one wake");
            assert_eq!(zone.slot(slot).queued(), 1);
            assert!(matches!(
                page.claim_any(),
                Err(carrick_el1_abi::TransitionError::GateClosed(_))
            ));
            assert!(
                matches!(entry.fork(ProcessForkChildTid::NONE), LifecycleOutcome::Returned { result, .. } if result.raw() == -11)
            );
            drop(entry);
            let selected = zone
                .switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .unwrap();
            assert_eq!(selected, home);
            let mut entry = runtime
                .enter(source, &task, words(address), &mut service)
                .unwrap();
            if resume_stale {
                entry.set_calling_tid(9999);
            }
            assert!(matches!(
                entry.resume_pending_lifecycle(),
                Some(LifecycleOutcome::Transferred { .. })
            ));
            if resume_stale {
                assert_eq!(
                    entry.take_run_failure().map(|cause| cause.reason),
                    Some(carrick_core_abi::NativeRunFailureReason::NativeStale)
                );
                assert!(entry.take_root_exit().is_none());
                assert_eq!(page.live(), 0);
                continue;
            }
            assert_eq!(entry.take_root_exit(), Some(expected_status));
            assert!(entry.take_handoff_receipt().is_some());
            assert_eq!(page.live(), 0);
            assert_eq!(zone.slot(slot).queued(), 0);
            assert_eq!(zone.record(home).claim(), carrick_sched_core::Claim::Free);
        }
    }
    #[test]
    fn clone_live_membership_blocks_exit_between_graph_unlock_and_enqueue() {
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
        assert!(matches!(
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            ),
            Err(NativeProcessError::Invalid)
        ));
        assert_eq!(page.live(), 2, "admission must not remove a live member");
        page.release_live(1).unwrap(); // fixture settles its bootstrap census
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        assert_eq!(page.live(), 1);
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        assert!(zone.slot(slot).current().is_none());
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        // An admitted clone claim must also block the terminal transaction
        // before it has incremented the live count.
        page.stock(
            0,
            carrick_el1_abi::EntryIdentity {
                tid: 42,
                visible_tid: 42,
                thread_serial: 102,
                birth: carrick_core_abi::entry::BirthSerial::of_task(
                    carrick_sched_core::process::TaskSerial::from_raw_u64(12).unwrap(),
                ),
                uid_credit: 0,
            },
        )
        .unwrap();
        let claim = page.claim_any().unwrap();
        assert_eq!(page.thread_born(), Some(2));
        let child = zone
            .alloc_record(ThreadIdentity {
                tid: 42,
                serial: 102,
                mm: 1,
                file_table: 5,
                generation: 0,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &child_controls[1] as *const _ as u64,
            })
            .unwrap();
        let child_ref = zone.record_ref(child);
        let mut claim = Some(claim);
        entry
            .thread_spawned(41, 42, &mut || {
                page.record_born(
                    claim.take().unwrap(),
                    carrick_el1_abi::BornRecord {
                        caller_task: 41,
                        caller_serial: 101,
                        clone_flags: 0,
                        clear_child_tid: 0,
                        blocked: carrick_el1_abi::BlockedMask(0),
                    },
                )
                .unwrap();
                Ok(())
            })
            .unwrap();
        // The child owns Born membership but has not been enqueued yet.
        // Closing retains the admitted Born member and parks the leader until
        // cancellation returns its exact retirement receipt.
        assert_eq!(zone.slot(slot).queued(), 0);
        assert!(matches!(
            entry.exit_owned(9),
            Ok(LifecycleOutcome::Transferred { .. })
        ));
        assert_eq!(entry.take_run_failure(), None);
        assert!(entry.take_handoff_receipt().is_some());
        assert!(entry.take_root_exit().is_none());
        assert!(entry.has_thread(42));
        assert_eq!(page.live(), 1);
        assert_eq!(zone.record(child).claim(), carrick_sched_core::Claim::Free);
        assert!(runtime.graph.lock().owner.task(entry.key).is_ok());
        assert_eq!(zone.record_ref(child), child_ref);
        assert_eq!(zone.record(child).identity().tid, 42);
        assert_eq!(page.state(0).unwrap().1, carrick_el1_abi::EntryState::Born);
    }
    #[test]
    fn actual_compact_root_forks_a_shared_owner_child_with_distinct_visible_identity() {
        compact_root_fork_wait_contract(false, false, false, false, None, false);
    }
    #[test]
    fn caught_signal_interrupts_an_already_parked_owned_child_wait() {
        compact_root_fork_wait_contract(true, false, false, false, None, false);
    }
    #[test]
    fn reapable_child_wins_over_its_caught_sigchld() {
        compact_root_fork_wait_contract(false, true, false, false, None, false);
    }
    #[test]
    fn pending_default_stop_does_not_interrupt_wait4() {
        compact_root_fork_wait_contract(false, false, true, false, None, false);
    }
    #[test]
    fn child_signal_exit_preserves_status_across_birth_claim_settlement() {
        compact_root_fork_wait_contract(false, true, false, true, None, false);
    }
    #[test]
    fn child_exit_retains_wake_custody_across_parent_bucket_contention() {
        compact_root_fork_wait_contract(
            false,
            true,
            false,
            false,
            Some(LinuxWaitStatus::exited(7)),
            false,
        );
    }
    #[test]
    fn child_signal_exit_retains_wake_custody_across_parent_bucket_contention() {
        compact_root_fork_wait_contract(
            false,
            true,
            false,
            false,
            Some(LinuxWaitStatus::signaled(15, false)),
            false,
        );
    }
    #[test]
    fn interrupted_child_wait_custody_is_cleared_when_process_closes() {
        compact_root_fork_wait_contract(true, false, false, false, None, true);
    }
    fn compact_root_fork_wait_contract(
        interrupt_wait: bool,
        catch_child_exit: bool,
        default_stop: bool,
        signal_exit_continuation: bool,
        exit_wake_contended: Option<LinuxWaitStatus>,
        cleanup_on_exit: bool,
    ) {
        compact_root_fork_wait_with_outputs(
            (
                interrupt_wait,
                catch_child_exit,
                default_stop,
                signal_exit_continuation,
                exit_wake_contended,
                cleanup_on_exit,
            ),
            (LinuxWaitOptions::empty(), UserVa::new(0)),
        );
    }
    mod wait4;
    fn compact_root_fork_wait_with_outputs(
        configuration: (bool, bool, bool, bool, Option<LinuxWaitStatus>, bool),
        wait: (LinuxWaitOptions, UserVa),
    ) {
        let (
            interrupt_wait,
            catch_child_exit,
            default_stop,
            signal_exit_continuation,
            exit_wake_contended,
            cleanup_on_exit,
        ) = configuration;
        let _ = host_test_support::take_signal_copies();
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        zone.publish_carrier_cpu_count(1);
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
        page.release_live(1).unwrap(); // fixture settles its bootstrap census
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        assert_eq!(page.live(), 1);
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let parent = TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        };
        let child;
        {
            let mut entry = runtime
                .enter(source, &task, words(address), &mut service)
                .unwrap();
            if interrupt_wait || catch_child_exit {
                use carrick_personality_linux::signal::ProcessSignals;
                use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, Signal};
                entry
                    .rt_sigaction(
                        Signal::from_number(if catch_child_exit { 17 } else { 10 }).unwrap(),
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x4000)),
                            ..Action::default()
                        }),
                    )
                    .unwrap();
            }
            let LifecycleOutcome::Returned { result, .. } = entry.fork(ProcessForkChildTid::NONE)
            else {
                panic!("fork return")
            };
            assert_eq!(result.raw(), 42);
            let parent = TaskKey {
                id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
                serial: TaskSerial::from_raw_u64(11).unwrap(),
            };
            child = runtime.namespace_child_key(parent, 42).unwrap();
            assert_ne!(child, parent);
            assert_eq!(
                runtime.graph.lock().owner.task(child).unwrap().parent(),
                Some(parent)
            );
            if !wait.0.is_empty() || wait.1.raw() != 0 {
                let LifecycleOutcome::Returned { result, .. } = entry.wait4(
                    ProcessWaitPid::from_syscall_argument(u64::MAX),
                    UserVa::new(1),
                    wait.0 | LinuxWaitOptions::WNOHANG,
                    UserVa::new(1),
                ) else {
                    panic!("nonblocking wait must return without parking")
                };
                assert_eq!(result.raw(), 0, "WNOHANG must not touch either output");
                assert!(host_test_support::take_signal_copies().is_empty());
            }
            if default_stop {
                use carrick_personality_linux::signal::ProcessSignals;
                entry
                    .kill(
                        carrick_personality_linux::signal::SignalProcessSelector::from_abi(41),
                        carrick_personality_linux::signal::SignalRequest::Deliver(
                            carrick_signal_core::policy::Signal::STOP,
                        ),
                        carrick_personality_linux::signal::SignalInfo::Generated(None),
                    )
                    .unwrap();
            }
            let waiting = core::sync::atomic::AtomicBool::new(false);
            let probe = |attempt| {
                if attempt == LOCK_SPINS {
                    waiting.store(true, Ordering::Release);
                }
            };
            let guards = default_stop.then(|| {
                (0..carrick_sched_core::ZONE_BUCKETS)
                    .map(|bucket| zone.lock(bucket, &BoundedSpin(0)).unwrap())
                    .collect::<Vec<_>>()
            });
            entry.publication_wait_probe = Some(&probe);
            let outcome = release_bucket_when_publisher_waits(guards, &waiting, || {
                entry.wait4(
                    ProcessWaitPid::from_syscall_argument(u64::MAX),
                    UserVa::new(0x8000),
                    wait.0,
                    wait.1,
                )
            });
            entry.publication_wait_probe = None;
            if default_stop {
                assert!(
                    waiting.load(Ordering::Acquire),
                    "wait4 must reach the held bucket"
                );
            }
            if let LifecycleOutcome::Returned { result, .. } = outcome {
                panic!("wait4 contention returned {}", result.raw());
            }
            assert!(
                matches!(
                    outcome,
                    LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        ..
                    }
                ),
                "wait4 contention must not return errno"
            );
            assert!(entry.take_handoff_receipt().is_some());
        }
        let (child_address, child_words, child_record) = {
            let mut graph = runtime.graph.lock();
            let row = graph.owner.task_mut(child).unwrap();
            if wait.1.raw() != 0 {
                row.native_mut().resources_mut().usage = TaskRusage {
                    user_time: Duration::from_micros(1_250_000),
                    system_time: Duration::from_micros(2_500_000),
                };
            }
            (
                row.native().resources().address,
                *row.context(),
                row.native().resources().record,
            )
        };
        let child_exec_capability = runtime.exec_capability().unwrap();
        assert_eq!(
            child_exec_capability.raw().get(),
            11,
            "fork inherits the root task's retained file/loader capability"
        );
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            child_record.id
        );
        zone.install_space(slot, child_address.mm.raw().get())
            .unwrap();
        let child_identity = zone.record(child_record.id).identity();
        // SAFETY: the fork's retained lifecycle loan owns this live page.
        let child_page = unsafe {
            &*(child_identity.lifecycle_page as *const carrick_el1_abi::ThreadLifecyclePage)
        };
        assert_eq!(
            child_page
                .root_identity()
                .map(|identity| identity.pid().get()),
            Some(42),
        );
        assert_ne!(
            child_identity.file_table, 5,
            "plain fork owns its descriptor table"
        );
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(child.id.raw()),
            carrick_el1_abi::SnapshotGeneration::from_raw(child_identity.generation),
            child_identity.file_table,
        );
        task.mm
            .key
            .store(child_address.mm.raw().get(), Ordering::Release);
        task.mm
            .thread_generation
            .store(child_identity.serial, Ordering::Release);
        task.publish_visible_pid(42);
        task.publish_lifecycle(child_identity.lifecycle_page, child_identity.control_slot);
        {
            let waiting = core::sync::atomic::AtomicBool::new(false);
            let probe = |attempt| {
                if attempt == LOCK_SPINS {
                    waiting.store(true, Ordering::Release);
                }
            };
            let mut child_entry = runtime
                .enter(source, &task, child_words, &mut service)
                .unwrap();
            use carrick_personality_linux::signal::{ProcessSignals, SignalInfo};
            let forged = carrick_syscall_abi::LinuxSiginfo::kill(
                10,
                carrick_syscall_abi::LINUX_SI_USER,
                42,
                0,
            );
            assert_eq!(
                child_entry.kill(
                    carrick_personality_linux::signal::SignalProcessSelector::from_abi(41),
                    carrick_personality_linux::signal::SignalRequest::from_abi(0).unwrap(),
                    SignalInfo::Queued(forged)
                ),
                Err(carrick_syscall_abi::LinuxErrno::new(1))
            );
            let queued = carrick_syscall_abi::LinuxSiginfo::kill(
                10,
                carrick_syscall_abi::LINUX_SI_QUEUE,
                42,
                0,
            );
            assert_eq!(
                child_entry.kill(
                    carrick_personality_linux::signal::SignalProcessSelector::from_abi(41),
                    carrick_personality_linux::signal::SignalRequest::from_abi(0).unwrap(),
                    SignalInfo::Queued(queued)
                ),
                Ok(())
            );
            assert_eq!(
                child_entry.kill(
                    carrick_personality_linux::signal::SignalProcessSelector::from_abi(42),
                    carrick_personality_linux::signal::SignalRequest::from_abi(0).unwrap(),
                    SignalInfo::Queued(forged)
                ),
                Ok(())
            );
            let selector = carrick_personality_linux::signal::SignalThreadSelector::from_abi(41);
            let forged_thread = carrick_syscall_abi::LinuxSiginfo::kill(
                10,
                carrick_syscall_abi::LINUX_SI_TKILL,
                42,
                0,
            );
            assert_eq!(
                child_entry.tgkill(
                    selector,
                    selector,
                    carrick_personality_linux::signal::SignalRequest::Probe,
                    SignalInfo::Queued(forged_thread)
                ),
                Err(carrick_syscall_abi::LinuxErrno::new(1))
            );
            if interrupt_wait {
                use carrick_personality_linux::signal::{SignalProcessSelector, SignalRequest};
                child_entry
                    .kill(
                        SignalProcessSelector::from_abi(41),
                        SignalRequest::from_abi(10).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
                assert!(matches!(
                    child_entry.rt_sigsuspend(
                        carrick_signal_core::policy::SigBlockMask::NONE,
                        carrick_signal_core::policy::SigBlockMask::NONE
                    ),
                    Ok(true)
                ));
                assert!(child_entry.take_handoff_receipt().is_some());
                drop(child_entry);
                activate(&runtime, source, &task, parent);
                let mut parent_entry = runtime
                    .enter(source, &task, words(address), &mut service)
                    .unwrap();
                let Some(LifecycleOutcome::Returned { result, .. }) =
                    parent_entry.resume_pending_wait()
                else {
                    panic!("caught signal must resume the parked child wait");
                };
                assert_eq!(
                    result.raw(),
                    carrick_syscall_abi::LINUX_EINTR.guest_retval()
                );
                if cleanup_on_exit {
                    assert!(
                        runtime
                            .graph
                            .lock()
                            .owner
                            .task(parent)
                            .unwrap()
                            .native()
                            .resources()
                            .interrupted_child_waits
                            .contains_key(&parent_entry.record)
                    );
                    parent_entry
                        .begin_closing(PendingCloseOperation::Exit {
                            status: LinuxWaitStatus::exited(7),
                            entry: OwnerEntry::Syscall,
                        })
                        .unwrap();
                    assert!(
                        runtime
                            .graph
                            .lock()
                            .owner
                            .task(parent)
                            .unwrap()
                            .native()
                            .resources()
                            .interrupted_child_waits
                            .is_empty(),
                        "process cancellation must drop unconsumed interrupted waits"
                    );
                    assert!(parent_entry.take_interrupted_child_wait().is_none());
                    return;
                }
                assert_eq!(
                    parent_entry
                        .take_interrupted_child_wait()
                        .as_deref()
                        .copied(),
                    Some(words(address))
                );
                assert!(
                    runtime.namespace_child_key(parent, 42).is_some(),
                    "interruption cannot reap the live child"
                );
                return;
            }
            let parent_bucket = exit_wake_contended.map(|_| {
                (0..carrick_sched_core::ZONE_BUCKETS)
                    .map(|bucket| zone.lock(bucket, &BoundedSpin(0)).unwrap())
                    .collect::<Vec<_>>()
            });
            if signal_exit_continuation {
                // Prime through the real first-clone admission, then hold an
                // identity issued by this native process owner.
                assert!(matches!(
                    child_entry.prepare_thread_birth(),
                    carrick_personality_linux::lifecycle::ThreadBirthAdmission::Ready
                ));
                let claim = child_page.claim_any().unwrap();
                assert!(matches!(
                    child_entry
                        .exit_with_signal(
                            carrick_signal_core::policy::Signal::from_number(15).unwrap(),
                        )
                        .unwrap(),
                    LifecycleOutcome::Transferred { .. }
                ));
                assert!(child_entry.take_handoff_receipt().is_some());
                assert!(child_entry.take_root_exit().is_none());
                assert_eq!(child_page.live(), 0);
                child_page.unclaim(claim).unwrap();
                child_entry.lifecycle_admission_settled().unwrap();
                drop(child_entry);
                activate(&runtime, source, &task, child);
                let mut resumed = runtime
                    .enter(source, &task, child_words, &mut service)
                    .unwrap();
                assert!(matches!(
                    resumed.resume_pending_lifecycle(),
                    Some(LifecycleOutcome::Transferred { .. })
                ));
                assert!(resumed.take_root_exit().is_none());
                assert!(resumed.take_handoff_receipt().is_some());
            } else {
                let outcome = if let Some(parent_bucket) = parent_bucket {
                    let status = exit_wake_contended.unwrap();
                    child_entry.publication_wait_probe = Some(&probe);
                    let result =
                        release_bucket_when_publisher_waits(parent_bucket, &waiting, || {
                            if let Some(signal) = status.term_signal() {
                                child_entry.exit_with_signal(
                                    carrick_signal_core::policy::Signal::from_number(i32::from(
                                        signal,
                                    ))
                                    .unwrap(),
                                )
                            } else {
                                Ok(child_entry.exit_group(7))
                            }
                        });
                    child_entry.publication_wait_probe = None;
                    assert!(
                        waiting.load(Ordering::Acquire),
                        "exit must reach a held bucket"
                    );
                    result.unwrap()
                } else {
                    child_entry.exit_group(7)
                };
                assert!(matches!(
                    outcome,
                    LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        ..
                    }
                ));
                assert_eq!(
                    child_entry.take_run_failure(),
                    None,
                    "normal parent enrollment contention must retain exit wake custody"
                );
                assert!(child_entry.take_handoff_receipt().is_some());
            }
        }
        assert_eq!(child_page.live(), 0);
        assert_eq!(page.live(), 1);
        let parent_record = runtime
            .graph
            .lock()
            .owner
            .task(parent)
            .unwrap()
            .native()
            .resources()
            .record;
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            parent_record.id
        );
        zone.install_space(slot, address.mm.raw().get()).unwrap();
        let parent_identity = zone.record(parent_record.id).identity();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            parent_identity.file_table,
        );
        task.mm.key.store(address.mm.raw().get(), Ordering::Release);
        task.mm
            .thread_generation
            .store(parent_identity.serial, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(parent_identity.lifecycle_page, parent_identity.control_slot);
        let retry_status = wait.1.raw() == 0;
        service.refuse_copy = retry_status;
        {
            let mut parent_entry = runtime
                .enter(source, &task, words(address), &mut service)
                .unwrap();
            use carrick_personality_linux::signal::ProcessSignals;
            if signal_exit_continuation || exit_wake_contended.is_some() {
                let (signal, info, _) = parent_entry
                    .take_deliverable(carrick_signal_core::policy::SigBlockMask::NONE)
                    .expect("child termination must notify its parent");
                assert_eq!(signal.number(), 17);
                let info = info.unwrap();
                let code = info.si_code;
                let signaled = signal_exit_continuation
                    || exit_wake_contended.is_some_and(|status| status.term_signal().is_some());
                assert_eq!(
                    code,
                    if signaled {
                        carrick_syscall_abi::LINUX_CLD_KILLED
                    } else {
                        carrick_syscall_abi::LINUX_CLD_EXITED
                    }
                );
                assert_eq!(info.si_addr as u32, 42);
                assert_eq!(
                    i32::from_le_bytes(info._pad[..4].try_into().unwrap()),
                    if signaled { 15 } else { 7 }
                );
            }
            assert_eq!(
                parent_entry.kill(
                    carrick_personality_linux::signal::SignalProcessSelector::from_abi(42),
                    carrick_personality_linux::signal::SignalRequest::from_abi(15).unwrap(),
                    carrick_personality_linux::signal::SignalInfo::Generated(None)
                ),
                Ok(()),
                "zombie target exists"
            );
            let Some(LifecycleOutcome::Returned { result, .. }) =
                parent_entry.resume_pending_wait()
            else {
                panic!("resumed wait return")
            };
            assert_eq!(
                result.raw(),
                if retry_status || wait.1.raw() == 1 {
                    -14
                } else {
                    42
                }
            );
            assert_eq!(
                runtime.namespace_child_key(parent, 42).is_some(),
                retry_status
            );
        }
        service.refuse_copy = false;
        let mut parent_entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        if retry_status {
            let LifecycleOutcome::Returned { result, .. } = parent_entry.wait4(
                ProcessWaitPid::from_syscall_argument(42),
                UserVa::new(0x8000),
                wait.0,
                wait.1,
            ) else {
                panic!("reap return")
            };
            assert_eq!(result.raw(), 42);
        }
        if wait.1.raw() != 0 {
            assert_eq!(
                parent_entry.service.copies.last(),
                Some(&LinuxWaitStatus::exited(7))
            );
        }
        if wait.1.raw() > 1 {
            let copies = host_test_support::take_signal_copies();
            let usage = copies
                .iter()
                .find(|(address, _)| *address == wait.1)
                .unwrap();
            assert_eq!(usage.1.len(), carrick_syscall_abi::LINUX_RUSAGE_BYTES);
            let expected: Vec<u8> = [1_i64, 250_000, 2, 500_000]
                .into_iter()
                .flat_map(i64::to_ne_bytes)
                .collect();
            assert_eq!(&usage.1[..32], &expected);
            assert!(usage.1[32..].iter().all(|byte| *byte == 0));
        }
        if signal_exit_continuation || exit_wake_contended.is_some() {
            let copied = parent_entry.service.copies.last().unwrap();
            assert_eq!(
                *copied,
                exit_wake_contended.unwrap_or(LinuxWaitStatus::signaled(15, false))
            );
        }
        assert!(runtime.namespace_child_key(parent, 42).is_none());
        assert!(parent_entry.take_root_exit().is_none());
        assert!(matches!(
            parent_entry.exit_group(9),
            LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                ..
            }
        ));
        assert_eq!(
            parent_entry.take_root_exit(),
            Some(LinuxWaitStatus::from_wait_encoding(9 << 8))
        );
        assert!(parent_entry.take_root_exit().is_none());
        assert!(parent_entry.take_handoff_receipt().is_some());
        assert_eq!(page.live(), 0);
    }
    fn activate<'a>(
        runtime: &NativeProcessRuntime<'a, AddressContext<RootGpa>, ParkedContextWords>,
        source: BornInZoneSource<'a, ParkedContextWords>,
        task: &CurrentTask,
        key: TaskKey,
    ) {
        let graph = runtime.graph.lock();
        let row = graph.owner.task(key).unwrap();
        let resources = row.native().resources();
        let zone = source.zone;
        assert_eq!(
            zone.switch_in(source.slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            resources.record.id
        );
        zone.install_space(source.slot, resources.address.mm.raw().get())
            .unwrap();
        let identity = zone.record(resources.record.id).identity();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(key.id.raw()),
            carrick_el1_abi::SnapshotGeneration::from_raw(identity.generation),
            identity.file_table,
        );
        task.mm
            .key
            .store(resources.address.mm.raw().get(), Ordering::Release);
        task.mm
            .thread_generation
            .store(identity.serial, Ordering::Release);
        task.publish_visible_pid(row.metadata().namespace_pid);
        task.publish_lifecycle(identity.lifecycle_page, identity.control_slot);
    }
    #[test]
    fn delayed_child_exit_notifies_adopter_when_selected_parent_exits_on_peer() {
        reparented_exit_notification_contract(true, true);
    }
    #[test]
    fn delayed_child_exit_uses_adopter_interest_when_old_parent_ignored_default() {
        reparented_exit_notification_contract(false, true);
    }
    #[test]
    fn delayed_child_exit_does_not_inherit_departed_parents_signal_interest() {
        reparented_exit_notification_contract(true, false);
    }
    fn reparented_exit_notification_contract(parent_caught: bool, adopter_caught: bool) {
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 3, // fixture owns both CPU slots before either fork
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
        page.release_live(1).unwrap(); // fixture settles its bootstrap census
        let grandchild_page = Box::new(ThreadLifecyclePage::new());
        let grandchild_controls = core::array::from_fn::<_, 9, _>(|_| ThreadControlSlot::new());
        let peer_task = CurrentTask::new();
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        assert_eq!(page.live(), 1);
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        use carrick_personality_linux::signal::ProcessSignals;
        use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, Signal};
        let root = runtime.graph.lock().root_key;
        let root_signals = runtime
            .graph
            .lock()
            .owner
            .task(root)
            .unwrap()
            .native()
            .resources()
            .signals
            .clone();
        let root_channel = runtime
            .graph
            .lock()
            .owner
            .task(root)
            .unwrap()
            .native()
            .resources()
            .channel
            .clone()
            .unwrap();
        let mut root_entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        root_entry
            .rt_sigaction(
                Signal::CHLD,
                Some(Action {
                    disposition: Disposition::Handler(HandlerAddress(0x4000)),
                    ..Action::default()
                }),
            )
            .unwrap();
        let LifecycleOutcome::Returned { result, .. } = root_entry.fork(ProcessForkChildTid::NONE)
        else {
            panic!("parent fork")
        };
        let parent = runtime
            .namespace_child_key(root, result.raw() as u32)
            .unwrap();
        if !adopter_caught {
            root_entry
                .rt_sigaction(Signal::CHLD, Some(Action::default()))
                .unwrap();
        }
        assert!(matches!(
            root_entry.wait4(
                ProcessWaitPid::from_syscall_argument(u64::MAX),
                UserVa::new(0x8000),
                LinuxWaitOptions::empty(),
                UserVa::new(0)
            ),
            LifecycleOutcome::Transferred { .. }
        ));
        drop(root_entry);
        activate(&runtime, source, &task, parent);
        let parent_address = runtime
            .graph
            .lock()
            .owner
            .task(parent)
            .unwrap()
            .native()
            .resources()
            .address;
        let parent_signals = runtime
            .graph
            .lock()
            .owner
            .task(parent)
            .unwrap()
            .native()
            .resources()
            .signals
            .clone();
        let parent_channel = runtime
            .graph
            .lock()
            .owner
            .task(parent)
            .unwrap()
            .native()
            .resources()
            .channel
            .clone()
            .unwrap();
        // The grandchild owns a distinct lifecycle page and runs on CPU 1.
        let mut parent_service = Physical {
            zone: &zone,
            page: &grandchild_page,
            controls: &grandchild_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut parent_entry = runtime
            .enter(source, &task, words(parent_address), &mut parent_service)
            .unwrap();
        if !parent_caught {
            parent_entry
                .rt_sigaction(Signal::CHLD, Some(Action::default()))
                .unwrap();
        }
        let LifecycleOutcome::Returned { result, .. } =
            parent_entry.fork(ProcessForkChildTid::NONE)
        else {
            panic!("child fork")
        };
        let child = runtime
            .namespace_child_key(parent, result.raw() as u32)
            .unwrap();
        drop(parent_entry);
        let child_record = runtime
            .graph
            .lock()
            .owner
            .task(child)
            .unwrap()
            .native()
            .resources()
            .record;
        let child_address = runtime
            .graph
            .lock()
            .owner
            .task(child)
            .unwrap()
            .native()
            .resources()
            .address;
        let peer_slot = carrick_sched_core::SlotId::new(1);
        zone.drive(peer_slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(
            peer_slot,
            1,
            Some(1),
            1,
            &carrick_sched_core::OwedPasses::new(),
        );
        zone.enter_guest(peer_slot);
        assert_eq!(
            zone.claim_for_host(
                child_record,
                None,
                Handback::Resumed,
                &BoundedSpin(0),
                &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
                &carrick_sched_core::OwedPasses::new()
            ),
            carrick_sched_core::HostClaim::Claimed
        );
        assert!(
            zone.requeue_on(
                peer_slot,
                child_record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_some()
        );
        let peer_source = BornInZoneSource {
            zone: &zone,
            slot: peer_slot,
        };
        activate(&runtime, peer_source, &peer_task, child);
        let before = root_channel.generation.generation();
        // The parent's own exit (inside the probe) may publish its channel,
        // ending its members' signal-channel waits (#3081). The claim here is
        // that the reparented child's exit publishes it no further, so the
        // generation is measured once the parent has exited.
        let parent_after_exit = std::sync::OnceLock::new();
        let probe_calls = core::sync::atomic::AtomicU32::new(0);
        let probe = || {
            assert_eq!(probe_calls.fetch_add(1, Ordering::AcqRel), 0);
            assert_eq!(
                runtime
                    .graph
                    .lock()
                    .owner
                    .zombies()
                    .get(&child.id)
                    .unwrap()
                    .receipt
                    .parent,
                Some(parent)
            );
            std::thread::scope(|scope| {
                let (done, completed) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    if completed
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .is_err()
                    {
                        // A scope panic still joins a wedged peer. Terminate the
                        // test process so a lock-order regression cannot hang CI.
                        std::process::abort();
                    }
                });
                let peer = scope.spawn(|| {
                    let mut service = Physical {
                        zone: &zone,
                        page: &grandchild_page,
                        controls: &grandchild_controls,
                        copies: Vec::new(),
                        tid_words: BTreeMap::new(),
                        tid_wakes: 0,
                        tid_writes: Vec::new(),
                        refuse_copy: false,
                        child_copy_error: None,
                        prepare_copy_error: None,
                        child_copy_error_at: None,
                        on_copy_complete: None,
                        native_ipc: None,
                        waker_slot: carrick_sched_core::SlotId::new(0),
                        on_signal_clock: None,
                    };
                    let mut entry = runtime
                        .enter(source, &task, words(parent_address), &mut service)
                        .unwrap();
                    assert!(matches!(
                        entry.exit_group(9),
                        LifecycleOutcome::Transferred { .. }
                    ));
                    assert_eq!(entry.take_run_failure(), None, "peer parent exit");
                });
                let result = peer.join();
                done.send(()).unwrap();
                result.unwrap();
            });
            assert!(
                parent_after_exit
                    .set(parent_channel.generation.generation())
                    .is_ok()
            );
            if adopter_caught {
                let (_, info) = root_signals
                    .take_timedwait(
                        child_record,
                        carrick_signal_core::SignalSet::EMPTY.with(Signal::CHLD),
                    )
                    .unwrap();
                let info = info.unwrap();
                assert_eq!(info.si_addr as u32, parent.id.raw() as u32);
            } else {
                assert_eq!(root_signals.pending_count(), 0);
            }
            let graph = runtime.graph.lock();
            assert!(
                graph.owner.task(parent).is_err(),
                "exact parent generation retired"
            );
            assert_eq!(
                graph.owner.zombies().get(&child.id).unwrap().receipt.parent,
                Some(root)
            );
        };
        let mut child_service = Physical {
            zone: &zone,
            page: &grandchild_page,
            controls: &grandchild_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut entry = runtime
            .enter(
                peer_source,
                &peer_task,
                words(child_address),
                &mut child_service,
            )
            .unwrap();
        entry.exit_notification_probe = Some(&probe);
        assert!(matches!(
            entry.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert_eq!(
            entry.take_run_failure(),
            None,
            "reparented child exit must not fail the carrier"
        );
        assert!(entry.take_handoff_receipt().is_some());
        drop(entry);
        assert_eq!(
            probe_calls.load(Ordering::Acquire),
            1,
            "one final publication, no retry"
        );
        assert_eq!(
            parent_signals.pending_count(),
            0,
            "no delivery to departed parent"
        );
        assert_eq!(
            Some(&parent_channel.generation.generation()),
            parent_after_exit.get(),
            "no stale channel publication"
        );
        // Parent and child each publish once to the adopter. Standard SIGCHLD
        // coalesces; consume the parent's signal inside the probe to inspect C.
        assert_eq!(root_channel.generation.generation().raw(), before.raw() + 2);
        assert_eq!(
            zone.counters.el1_wakes.load(Ordering::Acquire),
            1,
            "one enrolled root waiter"
        );
        if adopter_caught {
            let (_, info) = root_signals
                .take_timedwait(
                    child_record,
                    carrick_signal_core::SignalSet::EMPTY.with(Signal::CHLD),
                )
                .unwrap();
            let info = info.unwrap();
            assert_eq!(info.si_addr as u32, child.id.raw() as u32);
            let code = info.si_code;
            assert_eq!(code, carrick_syscall_abi::LINUX_CLD_EXITED);
            assert_eq!(i32::from_le_bytes(info._pad[0..4].try_into().unwrap()), 7);
        } else {
            assert_eq!(
                root_signals.pending_count(),
                0,
                "current adopter policy suppresses SIGCHLD"
            );
        }
        activate(&runtime, source, &task, root);
        let mut root_entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        let Some(LifecycleOutcome::Returned { result, .. }) = root_entry.resume_pending_wait()
        else {
            panic!("root wait resumes")
        };
        assert_eq!(result.raw(), parent.id.raw() as i64);
        let LifecycleOutcome::Returned { result, .. } = root_entry.wait4(
            ProcessWaitPid::from_syscall_argument(child.id.raw() as u64),
            UserVa::new(0x8000),
            LinuxWaitOptions::empty(),
            UserVa::new(0),
        ) else {
            panic!("adopter reaps child")
        };
        assert_eq!(result.raw(), child.id.raw() as i64);
        drop(root_entry);
        assert_eq!(
            service.copies,
            [LinuxWaitStatus::exited(9), LinuxWaitStatus::exited(7)]
        );
        let graph = runtime.graph.lock();
        assert_eq!(graph.owner.tasks().len(), 1, "only init remains live");
        assert!(graph.owner.task(root).is_ok());
        assert!(graph.owner.task(parent).is_err());
        assert!(graph.owner.task(child).is_err());
        assert!(
            graph.owner.zombies().is_empty(),
            "the adopter consumed both terminal receipts exactly once"
        );
    }
    #[test]
    fn child_exit_group_waits_for_parent_bucket_and_delivers_status() {
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
        page.release_live(1).unwrap(); // fixture settles its bootstrap census
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        assert_eq!(page.live(), 1);
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let parent = TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        };
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        let LifecycleOutcome::Returned { result, .. } = entry.fork(ProcessForkChildTid::NONE)
        else {
            panic!("fork")
        };
        let child_pid = result.raw();
        let child = runtime
            .namespace_child_key(parent, child_pid as u32)
            .unwrap();
        assert!(matches!(
            entry.wait4(
                ProcessWaitPid::from_syscall_argument(child_pid as u64),
                UserVa::new(0x8000),
                LinuxWaitOptions::empty(),
                UserVa::new(0)
            ),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(entry.take_handoff_receipt().is_some());
        drop(entry);
        let channel = runtime
            .graph
            .lock()
            .owner
            .task(parent)
            .unwrap()
            .native()
            .resources()
            .channel
            .clone()
            .unwrap();
        let before = channel.generation.generation();
        activate(&runtime, source, &task, child);
        let child_address = runtime
            .graph
            .lock()
            .owner
            .task(child)
            .unwrap()
            .native()
            .resources()
            .address;
        let guard = zone
            .lock(
                ZoneTables::<ParkedContextWords>::bucket_of_with_context(
                    channel.mm,
                    WaitChannel::address(&channel),
                ),
                &BoundedSpin(LOCK_SPINS),
            )
            .unwrap();
        let reached = std::sync::Barrier::new(2);
        let released = std::sync::Barrier::new(2);
        let probe = |attempt| {
            if attempt == LOCK_SPINS {
                reached.wait();
                released.wait();
            }
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let guard = guard;
                reached.wait();
                assert_eq!(channel.generation.generation(), before);
                drop(guard);
                released.wait();
            });
            let mut entry = runtime
                .enter(source, &task, words(child_address), &mut service)
                .unwrap();
            entry.publication_wait_probe = Some(&probe);
            assert!(matches!(
                entry.exit_group(19),
                LifecycleOutcome::Transferred { .. }
            ));
            assert_eq!(
                entry.take_run_failure(),
                None,
                "bucket contention cannot terminate the run"
            );
            assert!(entry.take_handoff_receipt().is_some());
        });
        assert_eq!(channel.generation.generation().raw(), before.raw() + 1);
        assert_eq!(child_page.live(), 0);
        activate(&runtime, source, &task, parent);
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        let Some(LifecycleOutcome::Returned { result, .. }) = entry.resume_pending_wait() else {
            panic!("parent resume")
        };
        assert_eq!(result.raw(), child_pid);
        assert_eq!(
            service.copies.last(),
            Some(&LinuxWaitStatus::from_wait_encoding(19 << 8))
        );
    }

    /// vfork(2): the clone is served (never forwarded) and the child runs on
    /// clone's stack in its own copy-on-write MM. A native-owned parent
    /// stays parked until the child releases it, by exec commit or by
    /// exit; only then does its clone return the pid, and wait4 still reaps
    /// the child's exact status. A host-loaded parent, which the child's
    /// release could not place, returns the pid at once instead of parking.
    #[test]
    fn vfork_parent_stays_suspended_until_child_execs_or_exits() {
        const CHILD_STACK: u64 = 0x7ffe_f000;
        use carrick_signal_core::policy::Signal;
        let usr1 = Signal::from_number(10).unwrap();
        // The fourth case signals the suspended parent: a handled SIGUSR1
        // stays pending and the parent stays parked; a SIGKILL ends the
        // suspension (vfork(2), #3799 ruling 5).
        // The last case nests: the borrowing child vforks again on the same
        // MM, and is then killed while suspended on its own borrower.
        for (exec_first, host_loaded, signal, nested) in [
            (false, false, None, false),
            (true, false, None, false),
            (false, true, None, false),
            (false, false, Some(usr1), false),
            (false, false, Some(Signal::KILL), false),
            (false, false, None, true),
        ] {
            // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
            let zone = unsafe {
                carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
            };
            let page = Box::new(ThreadLifecyclePage::new());
            let control = Box::new(ThreadControlSlot::new());
            let child_page = Box::new(ThreadLifecyclePage::new());
            let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
                ThreadControlSlot::new()
            }));
            // The native-owned vfork parent (a fork child) gets its own page.
            let parent_page = Box::new(ThreadLifecyclePage::new());
            let parent_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
                ThreadControlSlot::new()
            }));
            // The nested borrower (the vfork child's own vfork child).
            let nested_page = Box::new(ThreadLifecyclePage::new());
            let nested_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
                ThreadControlSlot::new()
            }));
            let task = CurrentTask::new();
            task.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(41),
                carrick_el1_abi::SnapshotGeneration::from_raw(11),
                5,
            );
            task.mm.key.store(1, Ordering::Release);
            task.mm.thread_generation.store(101, Ordering::Release);
            task.publish_visible_pid(41);
            task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
            publish_test_birth(&control, &task);
            let address = AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
                mm: MmGeneration::new(NonZeroU64::MIN),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            };
            let slot = carrick_sched_core::SlotId::new(0);
            let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
            zone.spaces.open(space);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
            zone.enter_guest(slot);
            zone.install_space(slot, 1).unwrap();
            zone.current_or_new(
                slot,
                ThreadIdentity {
                    tid: 41,
                    serial: 101,
                    mm: 1,
                    file_table: 5,
                    generation: 11,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &*page as *const _ as u64,
                    control_slot: &*control as *const _ as u64,
                },
            )
            .unwrap();
            let source = BornInZoneSource { zone: &zone, slot };
            assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
            page.release_live(1).unwrap(); // fixture settles its bootstrap census
            let runtime = NativeProcessRuntime::admit_fixture_root::<
                carrick_mmu_core::x86::owner_mmu::X86Mmu,
            >(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
            let mut service = Physical {
                zone: &zone,
                page: &child_page,
                controls: &*child_controls,
                copies: Vec::new(),
                tid_words: BTreeMap::new(),
                tid_wakes: 0,
                tid_writes: Vec::new(),
                refuse_copy: false,
                child_copy_error: None,
                prepare_copy_error: None,
                child_copy_error_at: None,
                on_copy_complete: None,
                native_ipc: None,
                waker_slot: carrick_sched_core::SlotId::new(0),
                on_signal_clock: None,
            };
            let root = TaskKey {
                id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
                serial: TaskSerial::from_raw_u64(11).unwrap(),
            };
            let resources = |key: TaskKey| {
                let graph = runtime.graph.lock();
                let r = graph.owner.task(key).unwrap().native().resources();
                (r.address, r.record, r.channel.clone().unwrap())
            };
            if host_loaded {
                // The fixture root is the host-loaded record of its executor,
                // never native-owned: no EL1 waker on the child's slot can
                // place it, so its vfork returns the pid at once.
                assert!(!zone.record(resources(root).1.id).is_native_owned());
                let mut entry = runtime
                    .enter(source, &task, words(address), &mut service)
                    .unwrap();
                assert!(
                    !entry.owns_descriptor_namespace(),
                    "borrowed host record keeps host mutation custody"
                );
                let LifecycleOutcome::Returned { result, .. } =
                    entry.fork(ProcessForkChildTid::vfork(UserVa::new(CHILD_STACK)))
                else {
                    panic!("a host-loaded vfork parent must not park on an unplaceable release")
                };
                assert!(result.raw() > 0);
                assert_eq!(entry.take_run_failure(), None);
                drop(entry);
                let graph = runtime.graph.lock();
                assert!(graph.vfork_loans.is_empty());
                assert!(!graph.pending.contains_key(&root));
                let child = graph
                    .owner
                    .namespace_child_key(root, result.raw() as u32)
                    .unwrap()
                    .unwrap();
                let record = graph.owner.task(child).unwrap().native().resources().record;
                // SAFETY: the queued child record is only read here.
                let ctx = unsafe { *zone.record(record.id).ctx_mut() };
                assert_eq!(ctx.frame[18], CHILD_STACK, "child runs on clone's stack");
                continue;
            }
            // The root forks the native-owned process that will vfork, then
            // waits for it.
            let mut entry = runtime
                .enter(source, &task, words(address), &mut service)
                .unwrap();
            let LifecycleOutcome::Returned { result, .. } = entry.fork(ProcessForkChildTid::NONE)
            else {
                panic!("fork")
            };
            let parent_pid = result.raw();
            let parent = runtime
                .namespace_child_key(root, result.raw() as u32)
                .unwrap();
            assert!(matches!(
                entry.wait4(
                    ProcessWaitPid::from_syscall_argument(u64::MAX),
                    UserVa::new(0x8000),
                    LinuxWaitOptions::empty(),
                    UserVa::new(0)
                ),
                LifecycleOutcome::Transferred { .. }
            ));
            assert!(entry.take_handoff_receipt().is_some());
            drop(entry);
            activate(&runtime, source, &task, parent);
            service.page = &parent_page;
            service.controls = &*parent_controls;
            let (parent_address, parent_record, channel) = resources(parent);
            assert!(zone.record(parent_record.id).is_native_owned());
            let mut entry = runtime
                .enter(source, &task, words(parent_address), &mut service)
                .unwrap();
            assert!(
                entry.owns_descriptor_namespace(),
                "native child owns its descriptor namespace"
            );
            if signal == Some(usr1) {
                use carrick_personality_linux::signal::ProcessSignals;
                use carrick_signal_core::policy::{Action, Disposition, HandlerAddress};
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x4000)),
                            ..Action::default()
                        }),
                    )
                    .unwrap();
            }
            // The parent parks instead of returning the child's pid.
            let _ = host_test_support::take_vfork_venue();
            let outcome = entry.fork(ProcessForkChildTid::vfork(UserVa::new(CHILD_STACK)));
            assert!(
                matches!(
                    outcome,
                    LifecycleOutcome::Transferred {
                        progress: carrick_core::Served::Idle,
                        ..
                    }
                ),
                "a vfork parent must not return before its child execs or exits"
            );
            assert_eq!(entry.take_run_failure(), None);
            assert!(entry.take_handoff_receipt().is_some());
            drop(entry);
            let (child, child_pid) = {
                let graph = runtime.graph.lock();
                let (child, loan) = graph.vfork_loans.only().expect("one live loan");
                let owner = loan.lender();
                assert_eq!(owner, parent);
                assert_eq!(graph.vfork_loans.len(), 1);
                let row = graph.owner.task(child).unwrap();
                let r = row.native().resources();
                assert_eq!(
                    r.address, parent_address,
                    "the vfork child runs on its lender's MM (#3799)"
                );
                assert!(
                    r.vfork_lifecycle.is_some(),
                    "the borrowing child's row holds its lifecycle loan"
                );
                // #3799 step 9, the count contract: a vfork prepares no
                // child MM (no fork-stock reservation, no copy-on-write
                // child) and crosses once, for the borrower's record.
                let venue = host_test_support::take_vfork_venue();
                assert_eq!(venue.prepares, 0, "a vfork reserves no fork stock");
                assert_eq!(
                    venue.lends,
                    [carrick_el1_abi::VforkBorrower::of(child).unwrap()],
                    "one lifecycle lend, naming the exact borrower"
                );
                // SAFETY: the queued child record is only read here.
                let ctx = unsafe { *zone.record(r.record.id).ctx_mut() };
                assert_eq!(ctx.frame[18], CHILD_STACK, "child runs on clone's stack");
                assert_eq!(ctx.frame[10], 0, "the child's clone returns zero");
                (child, row.metadata().namespace_pid)
            };
            if nested {
                use carrick_personality_linux::signal::ProcessSignals;
                // The borrowing child vforks again: the nested borrower
                // borrows the same MM, `parent`'s, and holds it too.
                activate(&runtime, source, &task, child);
                let (child_address, _, _) = resources(child);
                service.page = &nested_page;
                service.controls = &*nested_controls;
                let mut entry = runtime
                    .enter(source, &task, words(child_address), &mut service)
                    .unwrap();
                assert!(
                    matches!(
                        entry.fork(ProcessForkChildTid::vfork(UserVa::new(
                            CHILD_STACK - 0x1000
                        ))),
                        LifecycleOutcome::Transferred { .. }
                    ),
                    "the borrowing child suspends in its own vfork"
                );
                assert_eq!(entry.take_run_failure(), None);
                assert!(entry.take_handoff_receipt().is_some());
                drop(entry);
                let two = NonZeroU32::new(2).unwrap();
                let nested_child = {
                    let graph = runtime.graph.lock();
                    let nested_child = graph
                        .vfork_loans
                        .borrower_lent_by(child)
                        .expect("the nested loan");
                    assert!(graph.vfork_loans.lent_by(child, parent));
                    assert!(graph.vfork_loans.lent_by(nested_child, child));
                    // Both borrowers hold `parent`'s MM; the borrowing child
                    // owns no MM of its own.
                    assert_eq!(
                        graph.vfork_loans.tenancy_on(
                            parent,
                            carrick_el1_abi::ReservationMm::new(parent_address.mm.raw().get())
                                .unwrap()
                        ),
                        vfork_loans::MmTenancy::Lent { holders: two },
                        "a nested vfork holds its lender's MM owner's MM"
                    );
                    assert_eq!(
                        graph.vfork_loans.tenancy(child),
                        vfork_loans::MmTenancy::Owned
                    );
                    nested_child
                };
                // The nested borrower SIGKILLs the suspended borrowing
                // child, which dies at its signal checkpoint.
                activate(&runtime, source, &task, nested_child);
                let (nested_address, _, _) = resources(nested_child);
                let mut entry = runtime
                    .enter(source, &task, words(nested_address), &mut service)
                    .unwrap();
                entry
                    .kill(
                        carrick_personality_linux::signal::SignalProcessSelector::from_abi(
                            child_pid as u64,
                        ),
                        carrick_personality_linux::signal::SignalRequest::Deliver(Signal::KILL),
                        carrick_personality_linux::signal::SignalInfo::Generated(None),
                    )
                    .unwrap();
                drop(entry);
                let nested_record = zone.slot(slot).current().unwrap();
                assert!(
                    zone.requeue_preempted(
                        slot,
                        nested_record,
                        &carrick_sched_core::OwedPasses::new()
                    )
                    .is_queued()
                );
                activate(&runtime, source, &task, child);
                let mut entry = runtime
                    .enter(source, &task, words(child_address), &mut service)
                    .unwrap();
                assert!(
                    matches!(
                        entry.resume_pending_wait(),
                        Some(LifecycleOutcome::Returned { .. })
                    ),
                    "a fatal signal ends the borrowing child's own suspension"
                );
                assert!(matches!(
                    entry.exit_with_signal(Signal::KILL),
                    Ok(LifecycleOutcome::Transferred { .. })
                ));
                assert_eq!(entry.take_run_failure(), None);
                drop(entry);
                {
                    // The killed borrower's loan ended, but the nested
                    // borrower still runs on `parent`'s MM: one holder left.
                    let graph = runtime.graph.lock();
                    assert!(!graph.vfork_loans.lent_by(child, parent));
                    assert!(graph.vfork_loans.lent_by(nested_child, child));
                    assert_eq!(
                        graph.vfork_loans.tenancy_on(
                            parent,
                            carrick_el1_abi::ReservationMm::new(parent_address.mm.raw().get())
                                .unwrap()
                        ),
                        vfork_loans::MmTenancy::Lent {
                            holders: NonZeroU32::MIN
                        },
                        "the killed borrower's end must not leave its lender's MM Owned \
                         under a live nested borrower"
                    );
                }
                // The nested borrower's exit ends the last loan.
                activate(&runtime, source, &task, nested_child);
                let mut entry = runtime
                    .enter(source, &task, words(nested_address), &mut service)
                    .unwrap();
                assert!(matches!(
                    entry.exit_group(29),
                    LifecycleOutcome::Transferred { .. }
                ));
                assert_eq!(entry.take_run_failure(), None);
                drop(entry);
                let graph = runtime.graph.lock();
                assert_eq!(
                    graph.vfork_loans.tenancy_on(
                        parent,
                        carrick_el1_abi::ReservationMm::new(parent_address.mm.raw().get()).unwrap()
                    ),
                    vfork_loans::MmTenancy::Owned
                );
                assert!(graph.vfork_loans.is_empty());
                // Each borrower returned its own record, the killed one
                // first, and neither retired the MM it ran on.
                let venue = host_test_support::take_vfork_venue();
                assert_eq!(venue.prepares, 0);
                assert_eq!(
                    venue.lends,
                    [carrick_el1_abi::VforkBorrower::of(nested_child).unwrap()]
                );
                assert_eq!(
                    venue.returns,
                    [
                        carrick_el1_abi::VforkBorrower::of(child).unwrap(),
                        carrick_el1_abi::VforkBorrower::of(nested_child).unwrap()
                    ]
                );
                assert_eq!(venue.retires, [0u64; 0], "a borrower retires no MM");
                continue;
            }
            if let Some(signal) = signal {
                use carrick_personality_linux::signal::ProcessSignals;
                // The child signals its suspended parent, which the signal
                // wakes: its resumed clone re-checks the loan.
                activate(&runtime, source, &task, child);
                let (child_address, _, _) = resources(child);
                let mut entry = runtime
                    .enter(source, &task, words(child_address), &mut service)
                    .unwrap();
                entry
                    .kill(
                        carrick_personality_linux::signal::SignalProcessSelector::from_abi(
                            parent_pid as u64,
                        ),
                        carrick_personality_linux::signal::SignalRequest::Deliver(signal),
                        carrick_personality_linux::signal::SignalInfo::Generated(None),
                    )
                    .unwrap();
                drop(entry);
                // The child is preempted behind its woken parent.
                let child_record = zone.slot(slot).current().unwrap();
                assert!(
                    zone.requeue_preempted(
                        slot,
                        child_record,
                        &carrick_sched_core::OwedPasses::new()
                    )
                    .is_queued()
                );
                activate(&runtime, source, &task, parent);
                let mut entry = runtime
                    .enter(source, &task, words(parent_address), &mut service)
                    .unwrap();
                let resumed = entry.resume_pending_wait();
                assert_eq!(entry.take_run_failure(), None);
                assert!(runtime.graph.lock().vfork_loans.lent_by(child, parent));
                if signal == Signal::KILL {
                    // A fatal signal ends the suspension: the parent dies at
                    // its signal checkpoint before any user code runs.
                    let Some(LifecycleOutcome::Returned { result, .. }) = resumed else {
                        panic!("a fatal signal ends the vfork suspension")
                    };
                    assert_eq!(result.raw(), i64::from(child_pid));
                    // #3799 step 8, the terminal lender: the killed parent
                    // exits while its borrower still runs on its MM. The MM
                    // is orphaned, not retired.
                    let _ = host_test_support::take_vfork_venue();
                    assert!(matches!(
                        entry.exit_with_signal(Signal::KILL),
                        Ok(LifecycleOutcome::Transferred { .. })
                    ));
                    assert_eq!(entry.take_run_failure(), None);
                    drop(entry);
                    let venue = host_test_support::take_vfork_venue();
                    assert_eq!(
                        venue.retires, [0u64; 0],
                        "a lender's exit must not retire the MM its borrower runs on"
                    );
                    {
                        let graph = runtime.graph.lock();
                        assert!(
                            graph.vfork_loans.is_orphaned_on(
                                parent,
                                carrick_el1_abi::ReservationMm::new(parent_address.mm.raw().get())
                                    .unwrap()
                            )
                        );
                        assert!(graph.vfork_loans.lent_by(child, parent));
                        assert!(graph.owner.task(child).is_ok());
                    }
                    // The borrower, now the MM's last holder, exits: it
                    // returns its record and inherits the MM's retirement.
                    activate(&runtime, source, &task, child);
                    let mut entry = runtime
                        .enter(source, &task, words(child_address), &mut service)
                        .unwrap();
                    assert!(matches!(
                        entry.exit_group(24),
                        LifecycleOutcome::Transferred { .. }
                    ));
                    assert_eq!(entry.take_run_failure(), None);
                    drop(entry);
                    let venue = host_test_support::take_vfork_venue();
                    assert_eq!(
                        venue.returns,
                        [carrick_el1_abi::VforkBorrower::of(child).unwrap()]
                    );
                    assert_eq!(
                        venue.retires,
                        [parent_address.mm.raw().get()],
                        "the last holder retires the orphaned MM exactly once"
                    );
                    let graph = runtime.graph.lock();
                    assert!(graph.vfork_loans.is_empty());
                    assert!(!graph.vfork_loans.is_orphaned_on(
                        parent,
                        carrick_el1_abi::ReservationMm::new(parent_address.mm.raw().get()).unwrap()
                    ));
                    continue;
                }
                assert!(
                    matches!(resumed, Some(LifecycleOutcome::Transferred { .. })),
                    "a non-fatal signal must not release a suspended vfork parent"
                );
                drop(entry);
            }
            let before = channel.generation.generation();
            activate(&runtime, source, &task, child);
            let (child_address, _, _) = resources(child);
            // #3860 review P0-3 (3): by the time the exit notifies anyone,
            // the borrower has given up its hold on the MM, though its loan
            // is still in the table for its end to wake the lender. A
            // lender exiting in this window owns its MM outright.
            let departed_probes = core::sync::atomic::AtomicUsize::new(0);
            let departed_probe = || {
                let graph = runtime.graph.lock();
                assert!(graph.vfork_loans.lent_by(child, parent));
                assert_eq!(
                    graph.vfork_loans.tenancy_on(
                        parent,
                        carrick_el1_abi::ReservationMm::new(parent_address.mm.raw().get()).unwrap()
                    ),
                    vfork_loans::MmTenancy::Owned,
                    "a departed borrower still counted as a holder of its lender's MM"
                );
                departed_probes.fetch_add(1, Ordering::AcqRel);
            };
            let mut entry = runtime
                .enter(source, &task, words(child_address), &mut service)
                .unwrap();
            entry.exit_notification_probe = Some(&departed_probe);
            if exec_first {
                // Exec admission releases the parent while the child runs on.
                entry.release_vfork_parent().unwrap();
                assert_eq!(channel.generation.generation().raw(), before.raw() + 1);
                assert!(runtime.graph.lock().vfork_loans.is_empty());
                assert!(runtime.graph.lock().owner.task(child).is_ok());
                // This arm ends the loan without an exec commit, which
                // production never does: the commit first moves the row's
                // record to the successor MM. That child's exit is
                // witnessed where a real commit ran
                // (`vfork_parent_is_released_by_the_exec_commit_*`, and the
                // KVM exec rows).
                continue;
            }
            assert!(matches!(
                entry.exit_group(23),
                LifecycleOutcome::Transferred { .. }
            ));
            assert_eq!(entry.take_run_failure(), None);
            assert!(entry.take_handoff_receipt().is_some());
            drop(entry);
            assert_eq!(departed_probes.load(Ordering::Acquire), 1);
            assert!(runtime.graph.lock().vfork_loans.is_empty());
            // #3799 step 6: the borrower's exit returned its record and
            // retired nothing: the MM it ran on is its lender's.
            let venue = host_test_support::take_vfork_venue();
            assert_eq!(
                venue.returns,
                [carrick_el1_abi::VforkBorrower::of(child).unwrap()],
                "the borrower's exit returns exactly its own loan"
            );
            assert_eq!(venue.retires, [0u64; 0], "a borrower retires no MM");
            assert_eq!(venue.prepares, 0);
            assert!(channel.generation.generation().raw() > before.raw());
            activate(&runtime, source, &task, parent);
            let mut entry = runtime
                .enter(source, &task, words(parent_address), &mut service)
                .unwrap();
            let Some(LifecycleOutcome::Returned { result, .. }) = entry.resume_pending_wait()
            else {
                panic!("released vfork parent must return from clone")
            };
            assert_eq!(result.raw(), i64::from(child_pid));
            let LifecycleOutcome::Returned { result, .. } = entry.wait4(
                ProcessWaitPid::from_syscall_argument(u64::from(child_pid)),
                UserVa::new(0x8000),
                LinuxWaitOptions::empty(),
                UserVa::new(0),
            ) else {
                panic!("the exited vfork child is reapable")
            };
            assert_eq!(result.raw(), i64::from(child_pid));
            assert_eq!(
                service.copies.last(),
                Some(&LinuxWaitStatus::from_wait_encoding(23 << 8))
            );
        }
    }

    #[test]
    fn blocked_adopter_wait_resumes_with_an_inherited_zombie() {
        for depth_count in [2, 3] {
            // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
            let zone = unsafe {
                carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
            };
            zone.publish_carrier_cpu_count(1);
            let page = Box::new(ThreadLifecyclePage::new());
            let control = Box::new(ThreadControlSlot::new());
            let child_page = Box::new(ThreadLifecyclePage::new());
            let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
                ThreadControlSlot::new()
            }));
            let task = CurrentTask::new();
            task.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(41),
                carrick_el1_abi::SnapshotGeneration::from_raw(11),
                5,
            );
            task.mm.key.store(1, Ordering::Release);
            task.mm.thread_generation.store(101, Ordering::Release);
            task.publish_visible_pid(41);
            task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
            publish_test_birth(&control, &task);
            let address = AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
                mm: MmGeneration::new(NonZeroU64::MIN),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            };
            let slot = carrick_sched_core::SlotId::new(0);
            let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
            zone.spaces.open(space);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
            zone.enter_guest(slot);
            zone.install_space(slot, 1).unwrap();
            zone.current_or_new(
                slot,
                ThreadIdentity {
                    tid: 41,
                    serial: 101,
                    mm: 1,
                    file_table: 5,
                    generation: 11,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &*page as *const _ as u64,
                    control_slot: &*control as *const _ as u64,
                },
            )
            .unwrap();
            let source = BornInZoneSource { zone: &zone, slot };
            assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
            page.release_live(1).unwrap(); // fixture settles its bootstrap census
            let descendant_pages = [ThreadLifecyclePage::new(), ThreadLifecyclePage::new()];
            let descendant_controls: [[ThreadControlSlot; 9]; 2] =
                core::array::from_fn(|_| core::array::from_fn(|_| ThreadControlSlot::new()));
            let runtime = NativeProcessRuntime::admit_fixture_root::<
                carrick_mmu_core::x86::owner_mmu::X86Mmu,
            >(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
            assert_eq!(page.live(), 1);
            let mut service = Physical {
                zone: &zone,
                page: &child_page,
                controls: &*child_controls,
                copies: Vec::new(),
                tid_words: BTreeMap::new(),
                tid_wakes: 0,
                tid_writes: Vec::new(),
                refuse_copy: false,
                child_copy_error: None,
                prepare_copy_error: None,
                child_copy_error_at: None,
                on_copy_complete: None,
                native_ipc: None,
                waker_slot: carrick_sched_core::SlotId::new(0),
                on_signal_clock: None,
            };
            let parent = TaskKey {
                id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
                serial: TaskSerial::from_raw_u64(11).unwrap(),
            };
            let mut actors = vec![parent];
            for depth in 0..depth_count {
                let current = *actors.last().unwrap();
                let row_address = runtime
                    .graph
                    .lock()
                    .owner
                    .task(current)
                    .unwrap()
                    .native()
                    .resources()
                    .address;
                let mut entry = runtime
                    .enter(source, &task, words(row_address), &mut service)
                    .unwrap();
                let LifecycleOutcome::Returned { result, .. } =
                    entry.fork(ProcessForkChildTid::NONE)
                else {
                    panic!("fork")
                };
                let next = runtime
                    .namespace_child_key(current, result.raw() as u32)
                    .unwrap();
                assert!(matches!(
                    entry.wait4(
                        ProcessWaitPid::from_syscall_argument(u64::MAX),
                        UserVa::new(0x8000),
                        LinuxWaitOptions::empty(),
                        UserVa::new(0)
                    ),
                    LifecycleOutcome::Transferred { .. }
                ));
                assert!(entry.take_handoff_receipt().is_some());
                assert_eq!(result.raw(), 42 + depth as i64);
                actors.push(next);
                activate(&runtime, source, &task, next);
                if depth + 1 < depth_count {
                    service.page = &descendant_pages[depth];
                    service.controls = &descendant_controls[depth];
                }
            }
            let zombie = actors[depth_count];
            let exiting = actors[depth_count - 1];
            let direct_parent = actors[1];
            let root_channel = runtime
                .graph
                .lock()
                .owner
                .task(parent)
                .unwrap()
                .native()
                .resources()
                .channel
                .clone()
                .unwrap();
            let before = root_channel.generation.generation();
            {
                let address = runtime
                    .graph
                    .lock()
                    .owner
                    .task(zombie)
                    .unwrap()
                    .native()
                    .resources()
                    .address;
                let mut entry = runtime
                    .enter(source, &task, words(address), &mut service)
                    .unwrap();
                assert!(matches!(
                    entry.exit_group(7),
                    LifecycleOutcome::Transferred { .. }
                ));
                assert!(entry.take_handoff_receipt().is_some());
            }
            activate(&runtime, source, &task, exiting);
            {
                let address = runtime
                    .graph
                    .lock()
                    .owner
                    .task(exiting)
                    .unwrap()
                    .native()
                    .resources()
                    .address;
                let mut entry = runtime
                    .enter(source, &task, words(address), &mut service)
                    .unwrap();
                assert!(matches!(
                    entry.exit_group(8),
                    LifecycleOutcome::Transferred { .. }
                ));
                assert!(entry.take_handoff_receipt().is_some());
            }
            assert_eq!(
                root_channel.generation.generation().raw(),
                before.raw() + 1,
                "inherited zombie must wake the already blocked adopter exactly once"
            );
            if depth_count == 3 {
                // Hold the other woken parent at the host boundary so this assertion
                // resumes the adopter before any additional exit can wake it.
                let direct_record = runtime
                    .graph
                    .lock()
                    .owner
                    .task(direct_parent)
                    .unwrap()
                    .native()
                    .resources()
                    .record;
                assert!(matches!(
                    zone.claim_for_host(
                        direct_record,
                        None,
                        Handback::Cancelled,
                        &BoundedSpin(LOCK_SPINS),
                        &|owned| crate::sched::object_wait::deliver_host_completion(
                            owned.zone(),
                            owned
                        ),
                        &carrick_sched_core::OwedPasses::new()
                    ),
                    carrick_sched_core::HostClaim::Claimed
                ));
            }
            activate(&runtime, source, &task, parent);
            let mut entry = runtime
                .enter(source, &task, words(address), &mut service)
                .unwrap();
            let Some(LifecycleOutcome::Returned { result, .. }) = entry.resume_pending_wait()
            else {
                panic!("adopter resume")
            };
            if depth_count == 2 {
                // The original child has the lower PID and remains eligible.
                assert_eq!(result.raw(), 42);
                let LifecycleOutcome::Returned { result, .. } = entry.wait4(
                    ProcessWaitPid::from_syscall_argument(u64::MAX),
                    UserVa::new(0x8000),
                    LinuxWaitOptions::empty(),
                    UserVa::new(0),
                ) else {
                    panic!("inherited zombie return")
                };
                assert_eq!(result.raw(), 43);
            } else {
                assert_eq!(result.raw(), 44);
            }
            assert_eq!(
                service.copies.last(),
                Some(&LinuxWaitStatus::from_wait_encoding(7 << 8))
            );
        }
    }

    #[test]
    fn two_threads_keep_credentials_comm_and_affinity_independent() {
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        zone.publish_carrier_cpu_count(2);
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let sibling_controls = [ThreadControlSlot::new(), ThreadControlSlot::new()];
        let publish_birth = |index: usize,
                             tid: u32,
                             mask: carrick_core::affinity::CpuAffinity,
                             caller_task: u64,
                             caller_serial: u64| {
            let entry = page
                .stock(
                    index,
                    EntryIdentity {
                        tid,
                        visible_tid: tid,
                        thread_serial: u64::from(tid) + 100,
                        birth: control.host_birth_identity().unwrap().birth(),
                        uid_credit: 0,
                    },
                )
                .unwrap();
            let slot = &sibling_controls[index];
            page.bind_control_address(entry, slot as *const _ as u64)
                .unwrap();
            slot.reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
                .unwrap();
            slot.set_affinity(mask).unwrap();
            assert!(slot.publish_visible_tid(tid));
            let claim = page.claim(entry).unwrap();
            page.record_born(
                claim,
                carrick_el1_abi::BornRecord {
                    caller_task,
                    caller_serial,
                    clone_flags: 0x10f00,
                    clear_child_tid: 0,
                    blocked: carrick_el1_abi::BlockedMask(0),
                },
            )
            .unwrap();
            page.thread_born().unwrap();
            page.publish(entry).unwrap();
            Ok(())
        };
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        use carrick_personality_linux::identity::ProcessIdentityVenue;
        use carrick_personality_linux::lifecycle::ProcessNative;

        entry.set_calling_tid(999);
        assert_eq!(
            entry.get_uids(),
            Err(carrick_personality_linux::identity::IdentityReadError::MissingThread)
        );
        assert_eq!(
            entry.get_gids(),
            Err(carrick_personality_linux::identity::IdentityReadError::MissingThread)
        );
        assert_eq!(
            entry.get_groups_count(),
            Err(carrick_personality_linux::identity::IdentityReadError::MissingThread)
        );
        assert_eq!(
            entry.set_fsuid(1234),
            Err(carrick_personality_linux::identity::IdentityReadError::MissingThread)
        );
        assert_eq!(
            entry.set_fsgid(1234),
            Err(carrick_personality_linux::identity::IdentityReadError::MissingThread)
        );
        let mut groups = alloc::vec![1234];
        assert_eq!(
            entry.get_groups(&mut groups),
            Err(carrick_personality_linux::identity::IdentityReadError::MissingThread)
        );
        assert_eq!(groups, alloc::vec![1234]);
        let mut published = false;
        assert_eq!(
            entry.thread_spawned(999, 88, &mut || {
                published = true;
                Ok(())
            }),
            Err(carrick_personality_linux::identity::ESRCH)
        );
        assert!(!published);
        assert_eq!(entry.thread_spawned(41, 88, &mut || Err(-14)), Err(-14));
        assert!(!entry.has_thread(88));
        // Comm per thread
        let mut comm_leader = [0u8; 16];
        let mut comm_worker = [0u8; 16];
        entry.set_calling_tid(41);
        use carrick_core::affinity::CpuAffinity;
        assert_eq!(entry.get_affinity(0).unwrap(), CpuAffinity::all(2));
        entry.set_affinity(0, CpuAffinity::single(0)).unwrap();
        entry.prctl_set_name(b"leader\0\0\0\0\0\0\0\0\0\0");
        let inherited = entry.get_affinity(41).unwrap();
        entry
            .thread_spawned(41, 42, &mut || publish_birth(0, 42, inherited, 41, 101))
            .unwrap();
        assert_eq!(entry.get_affinity(42).unwrap(), CpuAffinity::single(0));
        entry.set_calling_tid(42);
        entry.set_affinity(0, CpuAffinity::single(1)).unwrap();
        assert_eq!(entry.get_affinity(0).unwrap(), CpuAffinity::single(1));
        assert_eq!(
            entry.set_affinity(0, CpuAffinity::single(2)),
            Err(carrick_syscall_abi::LINUX_EINVAL)
        );
        assert_eq!(entry.get_affinity(0).unwrap(), CpuAffinity::single(1));
        assert_eq!(entry.get_affinity(41).unwrap(), CpuAffinity::single(0));
        assert_eq!(
            entry.get_affinity(999),
            Err(carrick_syscall_abi::LINUX_ESRCH)
        );
        assert_eq!(
            entry.set_affinity(999, CpuAffinity::single(0)),
            Err(carrick_syscall_abi::LINUX_ESRCH)
        );
        assert_eq!(
            entry.set_affinity(999, CpuAffinity::from_words(&[0])),
            Err(carrick_syscall_abi::LINUX_ESRCH)
        );
        entry.prctl_set_name(b"worker\0\0\0\0\0\0\0\0\0\0");

        entry.set_calling_tid(41);
        entry.prctl_get_name(&mut comm_leader).unwrap();
        assert_eq!(&comm_leader[..7], b"leader\0");

        entry.set_calling_tid(42);
        entry.prctl_get_name(&mut comm_worker).unwrap();
        assert_eq!(&comm_worker[..7], b"worker\0");

        // Calling from thread 42: change UIDs to 1000
        entry.set_calling_tid(42);
        entry
            .set_resuid(Some(1000), Some(1000), Some(1000))
            .unwrap();
        assert_eq!(entry.get_uids().unwrap(), (1000, 1000, 1000, 1000));
        assert_eq!(
            entry.set_affinity(41, CpuAffinity::single(1)),
            Err(carrick_syscall_abi::LINUX_EPERM)
        );
        assert_eq!(entry.get_affinity(41).unwrap(), CpuAffinity::single(0));
        assert_eq!(
            entry.set_affinity(41, CpuAffinity::from_words(&[0])),
            Err(carrick_syscall_abi::LINUX_EPERM)
        );

        // Calling from thread 41 (leader): UIDs must still be root (0, 0, 0, 0)
        entry.set_calling_tid(41);
        assert_eq!(
            entry.get_uids().unwrap(),
            (0, 0, 0, 0),
            "thread 1 credentials must remain unchanged when thread 2 changes its UID"
        );

        // Spawn thread 43 from thread 42: inherits thread 42's credentials and comm
        let inherited = entry.get_affinity(42).unwrap();
        entry
            .thread_spawned(42, 43, &mut || publish_birth(1, 43, inherited, 42, 142))
            .unwrap();
        entry.set_calling_tid(43);
        assert_eq!(entry.get_affinity(0).unwrap(), CpuAffinity::single(1));
        assert_eq!(entry.get_uids().unwrap(), (1000, 1000, 1000, 1000));
        let mut comm_child = [0u8; 16];
        entry.prctl_get_name(&mut comm_child).unwrap();
        assert_eq!(&comm_child[..7], b"worker\0");

        // Fork from thread 42: child process inherits thread 42's credentials and comm
        entry.set_calling_tid(42);
        let child_pid = entry
            .fork_owned(
                ProcessForkChildTid::NONE,
                &mut carrick_sched_core::ForkIntentSlot::none(),
            )
            .expect("fork from thread 42 succeeds");
        drop(entry);

        let graph = runtime.graph.lock();
        let child_task = graph
            .owner
            .namespace_key(graph.root_key, child_pid)
            .ok()
            .flatten()
            .and_then(|key| graph.owner.task(key).ok())
            .expect("child task found");
        assert_eq!(
            child_task
                .native()
                .resources()
                .affinity_control(child_pid)
                .unwrap()
                .affinity(),
            CpuAffinity::single(1)
        );
        let child_creds = child_task.credentials_for(child_pid).unwrap();
        assert_eq!(
            (
                child_creds.ruid.raw(),
                child_creds.euid.raw(),
                child_creds.suid.raw(),
                child_creds.fsuid.raw(),
            ),
            (1000, 1000, 1000, 1000)
        );
        let child_comm = child_task.comm_for(child_pid).unwrap();
        assert_eq!(&child_comm[..7], b"worker\0");
    }

    #[test]
    fn thread_exit_removes_thread_state_and_stays_bounded() {
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        let key = TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        };
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();

        // Spawn 100 short-lived threads and exit them.
        for i in 0..100 {
            let tid = 1000 + i;
            entry.thread_spawned(41, tid, &mut || Ok(())).unwrap();
            // This fixture has no execution binding for its synthetic row.
            // Remove it in the graph instead of bypassing production custody.
            runtime
                .graph
                .lock()
                .owner
                .task_mut(key)
                .unwrap()
                .remove_thread(tid);
        }

        drop(entry);
        let graph = runtime.graph.lock();
        let t = graph.owner.task(key).unwrap();
        // The list must stay bounded to just the leader thread.
        assert_eq!(t.threads.threads.len(), 1);
        assert!(!t.has_thread(1050));
    }

    #[test]
    fn non_leader_credential_changes_and_calling_thread_authority() {
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        let key = TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        };
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        use carrick_personality_linux::identity::ProcessIdentityVenue;

        // 1. Unregistered TID lookup must be an explicit error, not silent fallback to leader
        {
            let graph = runtime.graph.lock();
            let t = graph.owner.task(key).unwrap();
            assert_eq!(
                t.credentials_for(9999),
                Err(carrick_personality_linux::identity::ESRCH)
            );
        }

        // 2. Caller TID 9999 attempting modify_credentials returns ESRCH
        entry.set_calling_tid(9999);
        let mut missing_name = [0xa5; 16];
        assert_eq!(
            entry.prctl_get_name(&mut missing_name),
            Err(carrick_personality_linux::identity::IdentityReadError::MissingThread)
        );
        assert_eq!(
            missing_name, [0xa5; 16],
            "missing comm must not manufacture an empty name"
        );

        assert_eq!(
            entry.set_uid(1000),
            Err(carrick_personality_linux::identity::ESRCH)
        );

        // 3. Spawning thread 42 from leader 41
        entry.set_calling_tid(41);
        entry.thread_spawned(41, 42, &mut || Ok(())).unwrap();

        // 4. Thread 42 changes credentials to uid 1000
        entry.set_calling_tid(42);
        entry.set_uid(1000).unwrap();
        assert_eq!(entry.get_uids().unwrap().0, 1000);

        // Leader 41 credentials remain root (0)
        entry.set_calling_tid(41);
        assert_eq!(entry.get_uids().unwrap().0, 0);

        // 5. Thread 43 spawned from thread 42 inherits thread 42 credentials (uid 1000)
        entry.thread_spawned(42, 43, &mut || Ok(())).unwrap();
        entry.set_calling_tid(43);
        assert_eq!(entry.get_uids().unwrap().0, 1000);

        // 6. Spawning from unknown caller TID 8888 fails with ESRCH
        {
            let mut graph = runtime.graph.lock();
            let t = graph.owner.task_mut(key).unwrap();
            assert_eq!(
                t.spawn_thread(8888, 44),
                Err(carrick_personality_linux::identity::ESRCH)
            );
        }
    }

    #[test]
    fn capset_restricted_to_pid_zero_and_caller_own_tid() {
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        use carrick_personality_linux::identity::ProcessIdentityVenue;

        entry.set_calling_tid(41);
        entry.thread_spawned(41, 42, &mut || Ok(())).unwrap();

        // From thread 42:
        entry.set_calling_tid(42);
        let caps = entry.capget(0).unwrap();

        // capset on another thread (leader 41) must fail with EPERM
        assert_eq!(
            entry.capset(41, caps),
            Err(carrick_personality_linux::identity::EPERM)
        );
        // capset on negative pid must fail with EPERM
        assert_eq!(
            entry.capset(-1, caps),
            Err(carrick_personality_linux::identity::EPERM)
        );
        // capset on own tid 42 and pid 0 must succeed
        assert_eq!(entry.capset(42, caps), Ok(()));
        assert_eq!(entry.capset(0, caps), Ok(()));
        // capset and prctl_set_dumpable must republish the control slot projection.
        let mut dropped = caps;
        dropped
            .effective
            .remove(carrick_personality_linux::identity::LinuxCapabilitySet::CAP_SYS_PTRACE);
        assert_eq!(entry.capset(0, dropped), Ok(()));
        let published = control.credentials().unwrap().expect("published creds");
        assert_eq!(
            published.cap_flags & carrick_sched_core::ZONE_CRED_CAP_SYS_PTRACE,
            0
        );
        assert_ne!(
            published.cap_flags & carrick_sched_core::ZONE_CRED_CAP_DAC_OVERRIDE,
            0
        );
        assert_eq!(entry.prctl_set_dumpable(0), Ok(()));
        assert_eq!(
            control
                .credentials()
                .unwrap()
                .expect("published creds")
                .dumpable,
            0
        );
        assert_eq!(entry.prctl_set_dumpable(1), Ok(()));
        assert_eq!(
            control
                .credentials()
                .unwrap()
                .expect("published creds")
                .dumpable,
            1
        );
    }

    #[test]
    fn getppid_returns_zero_when_parent_outside_pid_namespace() {
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        use carrick_personality_linux::identity::ProcessIdentityVenue;

        let parent_key = TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        };
        let parent_record = runtime
            .graph
            .lock()
            .owner
            .task(parent_key)
            .unwrap()
            .native()
            .resources()
            .record;

        entry.set_calling_tid(41);
        let child_pid = entry
            .fork_owned(
                ProcessForkChildTid::NONE,
                &mut carrick_sched_core::ForkIntentSlot::none(),
            )
            .expect("fork child succeeds") as i32;
        drop(entry);

        assert!(
            zone.requeue_preempted(
                slot,
                parent_record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
        );
        let child_key = {
            let graph = runtime.graph.lock();
            graph
                .owner
                .namespace_key(graph.root_key, child_pid as u32)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task(key).ok())
                .unwrap()
                .key()
        };
        let (child_address, child_words, child_record) = {
            let graph = runtime.graph.lock();
            let row = graph.owner.task(child_key).unwrap();
            (
                row.native().resources().address,
                *row.context(),
                row.native().resources().record,
            )
        };
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            child_record.id
        );
        zone.install_space(slot, child_address.mm.raw().get())
            .unwrap();
        let child_identity = zone.record(child_record.id).identity();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(child_key.id.raw()),
            carrick_el1_abi::SnapshotGeneration::from_raw(child_identity.generation),
            child_identity.file_table,
        );
        task.mm
            .key
            .store(child_address.mm.raw().get(), Ordering::Release);
        task.mm
            .thread_generation
            .store(child_identity.serial, Ordering::Release);
        task.publish_visible_pid(child_pid as u32);
        task.publish_lifecycle(child_identity.lifecycle_page, child_identity.control_slot);

        let child_entry = runtime
            .enter(source, &task, child_words, &mut service)
            .unwrap();

        // 1. Same namespace: child get_ppid returns parent's pid (41)
        assert_eq!(child_entry.get_ppid(), 41);

        // 2. Parent placed outside caller's pid namespace: get_ppid returns 0
        {
            let mut graph = runtime.graph.lock();
            let parent_task = graph.owner.task_mut(parent_key).unwrap();
            parent_task.metadata_mut().container =
                VisibleNamespace::new(NonZeroU32::new(99).unwrap(), NonZeroU32::new(1).unwrap());
        }
        assert_eq!(child_entry.get_ppid(), 0);
    }

    #[test]
    fn get_robust_list_foreign_nonleader_dispatch_checks() {
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        entry.set_calling_tid(41);

        // 1. Calling thread itself is permitted
        use carrick_personality_linux::lifecycle::ProcessNative;
        assert_eq!(
            entry.read_robust_list(41, &mut |_, _| None).map(|_| ()),
            Ok(())
        );

        // 2. Sibling thread in caller's thread group is permitted without special capability
        entry.thread_spawned(41, 50, &mut || Ok(())).unwrap();
        assert!(entry.has_thread(50));
        assert_eq!(
            entry.read_robust_list(50, &mut |_, _| None),
            Err(carrick_personality_linux::identity::ESRCH)
        );

        // 3. Non-existent PID returns ESRCH
        assert_eq!(
            entry.read_robust_list(999, &mut |_, _| None).map(|_| ()),
            Err(carrick_personality_linux::identity::ESRCH)
        );

        // 4. Another process without ptrace capability returns EPERM
        let child_pid = entry
            .fork_owned(
                ProcessForkChildTid::NONE,
                &mut carrick_sched_core::ForkIntentSlot::none(),
            )
            .expect("fork child succeeds") as u32;
        // Make caller unprivileged (drop CAP_SYS_PTRACE, uid 1000)
        use carrick_personality_linux::identity::ProcessIdentityVenue;
        entry.set_uid(1000).unwrap();
        assert_eq!(
            entry
                .read_robust_list(child_pid, &mut |_, _| None)
                .map(|_| ()),
            Err(carrick_personality_linux::identity::EPERM)
        );
        {
            let mut graph = runtime.graph.lock();
            let credentials = graph
                .owner
                .task(entry.key)
                .unwrap()
                .credentials_for(41)
                .unwrap()
                .clone();
            let peer = graph
                .owner
                .namespace_key(graph.root_key, child_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task_mut(key).ok())
                .unwrap();
            *peer.credentials_for_mut(child_pid).unwrap() = credentials;
            peer.spawn_thread(child_pid, 987).unwrap();
        }
        assert_eq!(
            entry
                .read_robust_list(child_pid, &mut |_, _| None)
                .map(|_| ()),
            Ok(())
        );
        assert_eq!(
            entry.read_robust_list(987, &mut |_, _| None),
            Err(carrick_personality_linux::identity::ESRCH)
        );
        child_controls[1].set_robust_list(0xbeef, 24);
        assert_eq!(
            entry.read_robust_list(child_pid, &mut |_, _| None),
            Ok((0xbeef, 24))
        );
        assert_eq!(
            entry.read_robust_list(987, &mut |_, _| None),
            Err(carrick_personality_linux::identity::ESRCH)
        );
        let peer_entry = {
            let graph = runtime.graph.lock();
            let peer = graph
                .owner
                .namespace_key(graph.root_key, child_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task(key).ok())
                .unwrap();
            let owner = peer
                .native()
                .resources()
                .thread_stock
                .as_ref()
                .and_then(|stock| stock.ring_stock_owner())
                .expect("forked native child holds committed ring-stock owner");
            child_page
                .stock_ring_entry(
                    owner,
                    carrick_el1_abi::THREAD_POOL_ENTRIES - 1,
                    carrick_el1_abi::EntryIdentity {
                        tid: 987,
                        visible_tid: 987,
                        thread_serial: 987,
                        birth: carrick_core_abi::entry::BirthSerial::of_task(
                            carrick_sched_core::process::TaskSerial::from_raw_u64(12).unwrap(),
                        ),
                        uid_credit: 1,
                    },
                    carrick_guest_arch::KernelVa::new(
                        &child_controls[carrick_el1_abi::THREAD_POOL_ENTRIES] as *const _ as u64,
                    ),
                )
                .unwrap()
        };
        child_controls[carrick_el1_abi::THREAD_POOL_ENTRIES]
            .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, peer_entry)
            .unwrap();
        assert!(child_controls[carrick_el1_abi::THREAD_POOL_ENTRIES].publish_visible_tid(987));
        use carrick_el1_abi::Lifecycle;
        child_page.thread_born().unwrap();
        let born = child_page
            .record_born(
                child_page.claim(peer_entry).unwrap(),
                carrick_el1_abi::BornRecord {
                    caller_task: u64::from(child_pid),
                    caller_serial: 1,
                    clone_flags: 0,
                    clear_child_tid: 0,
                    blocked: carrick_el1_abi::BlockedMask(0),
                },
            )
            .unwrap();
        child_page.publish(born).unwrap();
        child_controls[carrick_el1_abi::THREAD_POOL_ENTRIES].set_robust_list(0xcafe, 24);
        assert_eq!(
            entry.read_robust_list(987, &mut |page, reference| {
                assert!(core::ptr::eq(page, &*child_page));
                assert_eq!(reference, peer_entry);
                Some(child_controls[carrick_el1_abi::THREAD_POOL_ENTRIES].robust_list())
            }),
            Ok((0xcafe, 24))
        );
        // PTRACE_MODE_READ_FSCREDS compares filesystem credentials, not the
        // caller's real ids. Read a peer nonleader through the shared router.
        entry
            .update_calling_creds(&mut |c| {
                c.fsuid = carrick_personality_linux::identity::TaskUid::new(2000);
                c.fsgid = carrick_personality_linux::identity::TaskGid::new(2000);
                Ok(())
            })
            .unwrap();
        {
            let mut graph = runtime.graph.lock();
            let peer = graph
                .owner
                .namespace_key(graph.root_key, child_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task_mut(key).ok())
                .unwrap();
            for tid in [child_pid, 987] {
                let c = peer.credentials_for_mut(tid).unwrap();
                c.ruid = carrick_personality_linux::identity::TaskUid::new(2000);
                c.euid = c.ruid;
                c.suid = c.ruid;
                c.rgid = carrick_personality_linux::identity::TaskGid::new(2000);
                c.egid = c.rgid;
                c.sgid = c.rgid;
            }
        }
        struct RetainedVenue<'a> {
            page: &'a ThreadLifecyclePage,
            control: &'a ThreadControlSlot,
            peer: NativeLifecycleResources<'a>,
            foreign_reads: core::cell::Cell<u32>,
        }
        impl super::super::thread_setup::LifecycleVenue for RetainedVenue<'_> {
            fn thread<'a>(
                &'a self,
                _: &'a CurrentTask,
            ) -> Option<carrick_personality_linux::thread::LifecycleThread<'a>> {
                Some(carrick_personality_linux::thread::LifecycleThread {
                    page: self.page,
                    slot: self.control,
                })
            }
            fn born_slot(
                &self,
                page: &ThreadLifecyclePage,
                entry: EntryRef,
            ) -> Option<&ThreadControlSlot> {
                assert!(
                    core::ptr::eq(page, self.peer.page),
                    "foreign lifecycle page must reach born_slot"
                );
                self.foreign_reads.set(self.foreign_reads.get() + 1);
                let slot = self.peer.born_slot(entry)?;
                assert_eq!(page.control_address(entry), Some(slot as *const _ as u64));
                Some(slot)
            }
        }
        struct HostCopy;
        impl crate::file::UserCopy for HostCopy {
            fn copy_in(&mut self, _: &mut [u8], _: u64) -> bool {
                false
            }
            fn copy_out(&mut self, address: u64, bytes: &[u8]) -> bool {
                // SAFETY: this fixture supplies live aligned u64 output words.
                unsafe {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
                }
                true
            }
        }
        let venue = RetainedVenue {
            page: &page,
            control: &control,
            peer: NativeLifecycleResources {
                page: &child_page,
                controls: &*child_controls,
            },
            foreign_reads: core::cell::Cell::new(0),
        };
        let mut head = 0_u64;
        let mut len = 0_u64;
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[0] = 987;
        frame.x[1] = &mut head as *mut u64 as u64;
        frame.x[2] = &mut len as *mut u64 as u64;
        frame.x[8] = carrick_syscall_abi::nr::GET_ROBUST_LIST.raw();
        let names = carrick_el1_abi::InotifyNameCache::new();
        let mut copy = HostCopy;
        let mut pending: super::super::dispatch::El1PendingFamilies<
            '_,
            '_,
            _,
            super::super::sched::FakeCpu,
            super::super::sched::HardwareUserWord,
            _,
            ParkedContextWords,
        > = super::super::dispatch::El1PendingFamilies {
            futex_argument0: None,
            handoff: None,
            lifecycle_user: Some(&mut copy),
            frame: &mut frame,
            counters: &carrick_el1_abi::Counters::new(),
            current_tasks: core::slice::from_ref(&task),
            fd_map: &[],
            object_table: &[],
            open_table: &[],
            inotify_table: &[],
            name_cache: &names,
            zone: None,
            ipc: None,
            lifecycle: Some(&venue),
            process: Some(&mut entry),
            source: Some(source),
            anonymous: None,
            cache_lookup: |_| core::ptr::null_mut(),
        };
        assert_eq!(
            carrick_personality_linux::dispatch::dispatch(
                carrick_syscall_abi::nr::GET_ROBUST_LIST.raw(),
                u64::MAX,
                &mut pending
            ),
            carrick_personality_linux::dispatch::CompletionRoute::WithWork
        );
        drop(pending);
        assert_eq!(
            task.linux.take_served_boundary(),
            Some(carrick_el1_abi::ServedBoundary::Completed)
        );
        assert_eq!(task.linux.take_served_boundary(), None);
        assert_eq!(
            frame.x[0] as i64, 0,
            "filesystem credential match must permit the peer read"
        );
        assert_eq!((head, len), (0xcafe, 24));
        assert_eq!(venue.foreign_reads.get(), 1);
        {
            let mut graph = runtime.graph.lock();
            graph
                .owner
                .namespace_key(graph.root_key, child_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task_mut(key).ok())
                .unwrap()
                .dumpable = 0;
        }
        assert_eq!(
            entry.read_robust_list(987, &mut |_, _| Some((0xcafe, 24))),
            Err(carrick_personality_linux::identity::EPERM)
        );
        {
            let mut graph = runtime.graph.lock();
            let peer = graph
                .owner
                .namespace_key(graph.root_key, child_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task_mut(key).ok())
                .unwrap();
            peer.dumpable = 1;
            peer.credentials_for_mut(987).unwrap().cap_permitted =
                carrick_personality_linux::identity::LinuxCapabilitySet::CAP_SETUID;
        }
        assert_eq!(
            entry.read_robust_list(987, &mut |_, _| Some((0xcafe, 24))),
            Err(carrick_personality_linux::identity::EPERM)
        );
        {
            let mut graph = runtime.graph.lock();
            graph
                .owner
                .namespace_key(graph.root_key, child_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task_mut(key).ok())
                .unwrap()
                .credentials_for_mut(987)
                .unwrap()
                .cap_permitted = carrick_personality_linux::identity::LinuxCapabilitySet::empty();
        }
        // A matching real uid cannot bypass mismatched filesystem credentials.
        entry
            .update_calling_creds(&mut |c| {
                c.ruid = carrick_personality_linux::identity::TaskUid::new(2000);
                c.rgid = carrick_personality_linux::identity::TaskGid::new(2000);
                c.fsuid = carrick_personality_linux::identity::TaskUid::new(1000);
                c.fsgid = carrick_personality_linux::identity::TaskGid::new(1000);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            entry.read_robust_list(987, &mut |_, _| Some((0xcafe, 24))),
            Err(carrick_personality_linux::identity::EPERM)
        );
        {
            let mut graph = runtime.graph.lock();
            let peer = graph
                .owner
                .namespace_key(graph.root_key, child_pid)
                .ok()
                .flatten()
                .and_then(|key| graph.owner.task_mut(key).ok())
                .unwrap();
            *peer.credentials_for_mut(child_pid).unwrap() =
                carrick_personality_linux::identity::TaskCredentials::ROOT;
        }
        entry
            .update_calling_creds(&mut |c| {
                c.cap_effective =
                    carrick_personality_linux::identity::LinuxCapabilitySet::CAP_SETUID;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            entry
                .read_robust_list(child_pid, &mut |_, _| None)
                .map(|_| ()),
            Err(carrick_personality_linux::identity::EPERM)
        );
        entry
            .update_calling_creds(&mut |c| {
                c.cap_effective =
                    carrick_personality_linux::identity::LinuxCapabilitySet::CAP_SYS_PTRACE;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            entry.read_robust_list(child_pid, &mut |_, _| None),
            Ok((0xbeef, 24))
        );
        // A predecessor of a host-completed exec has lost its control stamp.
        // Peer queries must not expose its stale shared owner, even with caps.
        child_controls[1].retire_identity();
        assert_eq!(
            entry.read_robust_list(987, &mut |_, _| Some((0xcafe, 24))),
            Err(carrick_personality_linux::identity::ESRCH)
        );
        assert_eq!(
            carrick_personality_linux::identity::ProcessIdentityVenue::set_pgid(
                &mut entry,
                child_pid as i32,
                child_pid as i32
            ),
            Err(carrick_personality_linux::identity::ESRCH)
        );
    }

    #[test]
    fn prlimit64_resolves_non_leader_tid_of_own_process() {
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        entry.set_calling_tid(41);

        // Spawn a non-leader thread TID 50 in caller process 41
        entry.thread_spawned(41, 50, &mut || Ok(())).unwrap();

        use carrick_personality_linux::sysinfo::ProcessSysinfoVenue;
        // Calling prlimit64 on non-leader TID 50 should resolve to own process limits (not ESRCH)
        let res = entry.prlimit64(50, 7, None);
        assert!(
            res.is_ok(),
            "prlimit64 on non-leader tid should succeed: {:?}",
            res
        );

        // Unprivileged caller on non-leader TID 50 also succeeds because it's own process
        use carrick_personality_linux::identity::ProcessIdentityVenue;
        entry.set_uid(1000).unwrap();
        let res_unpriv = entry.prlimit64(50, 7, None);
        assert!(
            res_unpriv.is_ok(),
            "prlimit64 unprivileged on own non-leader tid should succeed: {:?}",
            res_unpriv
        );

        // Calling prlimit64 on truly nonexistent TID 999 still returns ESRCH
        let res_missing = entry.prlimit64(999, 7, None);
        assert_eq!(res_missing, Err(carrick_personality_linux::sysinfo::ESRCH));
    }

    #[test]
    fn test_lock_order_graph_and_ipc_never_nested() {
        // Documented lock order invariant (N1):
        // Rule: Graph lock and IpcNamespace lock must NEVER be held concurrently.
        // Specifically:
        // 1. exit_owned() clones Arc<SpinLock<IpcNamespace>> out of Graph and drops the Graph guard
        //    before locking IpcNamespace to call exit_process(pid).
        // 2. msgsnd, msgrcv, and semop acquire IpcNamespace lock without holding Graph lock.
        //    Furthermore, get_or_create_channel, prune_ipc_channel, and wake_ipc_channel access
        //    ipc_channels directly on NativeProcessRuntime, so they never acquire Graph lock.
        // 3. Neither lock may be nested within the other on any execution path.
        let ipc = Arc::new(SpinLock::new(IpcNamespace::default()));
        let channels = Arc::new(SpinLock::new(Vec::<(u64, Arc<WaitChannel>)>::new()));
        let _g = ipc.lock();
        let _c = channels.lock();
    }

    #[test]
    fn test_blocked_ipc_returns_eintr_on_signal() {
        for operation in 0..4 {
            blocked_ipc_signal_contract(operation, false, false);
        }
    }
    #[test]
    fn admitted_ingress_record_interrupts_native_ipc_wait() {
        blocked_ipc_signal_contract(0, false, true);
    }
    #[test]
    fn bucket_contention_msgrcv() {
        blocked_ipc_signal_contract(0, true, false);
    }
    #[test]
    fn bucket_contention_semtimedop() {
        blocked_ipc_signal_contract(3, true, false);
    }
    #[test]
    fn arm_timed_semop_expires_at_shared_counter_deadline() {
        blocked_ipc_signal_contract(4, false, false);
    }
    #[test]
    fn msgrcv_resume_rejects_overflowing_msgp_and_restores_message() {
        blocked_ipc_signal_contract(5, false, false);
        blocked_ipc_signal_contract(7, false, false);
    }
    #[test]
    fn failed_ipc_enqueue_returns_timer_admission() {
        blocked_ipc_signal_contract(6, false, false);
    }
    fn blocked_ipc_signal_contract(operation: u8, contended: bool, external: bool) {
        // SAFETY: the lazily committed mapping owns the complete zero-valid compact zone.
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let child_page = Box::new(ThreadLifecyclePage::new());
        let child_controls = Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        }));
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        assert_eq!(page.thread_born(), Some(2)); // retained legacy bootstrap census
        assert!(matches!(
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            ),
            Err(NativeProcessError::Invalid)
        ));
        assert_eq!(page.live(), 2, "admission must not remove a live member");
        page.release_live(1).unwrap(); // fixture settles its bootstrap census
        let registry = Box::leak(Box::new(NativeProcessRegistry::new()));
        let runtime = Arc::new(
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap(),
        );
        if external {
            registry
                .register_root(runtime.clone(), source, &task, address)
                .unwrap();
        }
        // Registration retains the runtime and its pending signal owner.
        // Release that custody before this fixture's local pages disappear,
        // including when an assertion unwinds.
        struct Registration<'a> {
            registry: &'a NativeProcessRegistry<'a, AddressContext<RootGpa>, ParkedContextWords>,
            runtime: Arc<NativeProcessRuntime<'a, AddressContext<RootGpa>, ParkedContextWords>>,
        }
        impl Drop for Registration<'_> {
            fn drop(&mut self) {
                let process = self.runtime.graph.lock().root_key;
                self.registry.unregister_process(&self.runtime, process);
            }
        }
        let _registration = external.then(|| Registration {
            registry,
            runtime: runtime.clone(),
        });
        assert_eq!(page.live(), 1);
        let mut service = Physical {
            zone: &zone,
            page: &child_page,
            controls: &*child_controls,
            copies: Vec::new(),
            tid_words: BTreeMap::new(),
            tid_wakes: 0,
            tid_writes: Vec::new(),
            refuse_copy: false,
            child_copy_error: None,
            prepare_copy_error: None,
            child_copy_error_at: None,
            on_copy_complete: None,
            native_ipc: None,
            waker_slot: carrick_sched_core::SlotId::new(0),
            on_signal_clock: None,
        };
        use carrick_personality_linux::ipc::{IpcOutcome, ProcessIpcVenue};
        use carrick_personality_linux::signal::{
            ProcessSignals, SignalInfo, SignalProcessSelector, SignalRequest,
        };
        let mut entry = if external {
            runtime
                .enter_registered(
                    registry,
                    source,
                    &task,
                    address,
                    &words(address),
                    &mut service,
                )
                .unwrap()
        } else {
            Box::new(
                runtime
                    .enter(source, &task, words(address), &mut service)
                    .unwrap(),
            )
        };
        let queue = entry.msgget(0, 0o600).unwrap();
        let sem = entry.semget(0, 1, 0o600).unwrap();
        let initial_timer_nodes = zone.timer_node_count();
        let waiting = core::sync::atomic::AtomicBool::new(false);
        let probe = |attempt| {
            if attempt == LOCK_SPINS {
                waiting.store(true, Ordering::Release);
            }
        };
        let guards = contended.then(|| {
            (0..carrick_sched_core::ZONE_BUCKETS)
                .map(|bucket| zone.lock(bucket, &BoundedSpin(0)).unwrap())
                .collect::<Vec<_>>()
        });
        entry.publication_wait_probe = Some(&probe);
        release_bucket_when_publisher_waits(guards, &waiting, || match operation {
            0 | 5 | 7 => {
                let msgp = match operation {
                    5 => UserVa::new(u64::MAX - 3),
                    7 => UserVa::new(carrick_guest_arch::USER_CEILING - 4),
                    _ => UserVa::new(0),
                };
                let result = entry.msgrcv(queue, msgp, 0, 0, 8);
                assert!(
                    matches!(result, Ok((IpcOutcome::Suspended, None))),
                    "msgrcv: {result:?}"
                );
            }
            1 => {
                let mut ds = carrick_syscall_abi::ipc::LinuxMsqidDs::default();
                entry
                    .msgctl(queue, carrick_syscall_abi::ipc::IPC_STAT, Some(&mut ds))
                    .unwrap();
                ds.msg_qbytes = 1;
                entry
                    .msgctl(queue, carrick_syscall_abi::ipc::IPC_SET, Some(&mut ds))
                    .unwrap();
                assert!(matches!(
                    entry.msgsnd(queue, 1, &[1], 0),
                    Ok(IpcOutcome::Returned(_))
                ));
                assert!(matches!(
                    entry.msgsnd(queue, 2, &[2], 0),
                    Ok(IpcOutcome::Suspended)
                ));
            }
            6 => {
                let guard = zone
                    .lock(
                        ZoneTables::<ParkedContextWords>::bucket_of_with_context(1, 0x7000),
                        &BoundedSpin(0),
                    )
                    .unwrap();
                let record = entry.record.id;
                let sequence = zone.next_seq(record);
                for index in 0..(carrick_sched_core::ZONE_ENTRIES - 1) {
                    zone.enqueue(&guard, record, sequence, 1, 0x7000, u32::MAX, index as u32)
                        .unwrap();
                }
                drop(guard);
                let ops = [carrick_personality_linux::ipc::LinuxSembuf {
                    sem_num: 0,
                    sem_op: -1,
                    sem_flg: 0,
                }];
                assert!(matches!(
                    entry.semop(sem, &ops, Some(core::time::Duration::from_nanos(1))),
                    Err(error) if error == carrick_syscall_abi::LINUX_EAGAIN.guest_retval()
                ));
            }
            _ => {
                let ops = [carrick_personality_linux::ipc::LinuxSembuf {
                    sem_num: 0,
                    sem_op: -1,
                    sem_flg: 0,
                }];
                let timeout = match operation {
                    3 => Some(core::time::Duration::from_secs(1)),
                    4 => Some(core::time::Duration::from_nanos(1)),
                    _ => None,
                };
                let result = entry.semop(sem, &ops, timeout);
                assert!(
                    matches!(result, Ok(IpcOutcome::Suspended)),
                    "semop: {result:?}"
                );
                assert_eq!(entry.semctl_getncnt(sem, 0), Ok(1));
            }
        });
        entry.publication_wait_probe = None;
        if operation == 6 {
            assert_eq!(zone.timer_node_count(), initial_timer_nodes);
            assert_eq!(runtime.graph.lock().pending.len(), 0);
            assert_eq!(entry.semctl_getncnt(sem, 0), Ok(0));
            return;
        }
        if contended {
            assert!(
                waiting.load(Ordering::Acquire),
                "IPC must reach the held bucket"
            );
        }
        assert_eq!(
            runtime.graph.lock().pending.len(),
            1,
            "one owned enrollment"
        );
        assert!(entry.take_handoff_receipt().is_some());
        assert!(zone.slot(slot).current().is_none());
        if operation == 4 {
            assert_eq!(zone.timer_deadline(slot), Some(1001));
            assert_eq!(
                zone.expire_timer(
                    slot,
                    1001,
                    (-11_i64) as u64,
                    &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    },
                    &carrick_sched_core::OwedPasses::new(),
                    &mut carrick_sched_core::WakeEffects::default()
                ),
                Ok(true)
            );
            let selected = zone
                .switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .expect("timer must wake semop");
            assert_eq!(zone.record_ref(selected), entry.record);
            assert!(
                matches!(entry.resume_pending_wait(), Some(LifecycleOutcome::Returned { result, .. }) if result.raw() == carrick_syscall_abi::LINUX_EAGAIN.guest_retval())
            );
            assert_eq!(entry.semctl_getncnt(sem, 0), Ok(0));
            assert!(zone.timer_owner(slot).is_none());
            return;
        }
        if operation == 5 || operation == 7 {
            assert!(matches!(
                entry.msgsnd(queue, 1, &[7], 0),
                Ok(IpcOutcome::Returned(_))
            ));
            let selected = zone
                .switch_in(slot, &carrick_sched_core::OwedPasses::new())
                .expect("message must wake msgrcv");
            assert_eq!(zone.record_ref(selected), entry.record);
            assert!(
                matches!(entry.resume_pending_wait(), Some(LifecycleOutcome::Returned { result, .. }) if result.raw() == carrick_syscall_abi::LINUX_EFAULT.guest_retval())
            );
            assert!(
                matches!(entry.msgrcv(queue, UserVa::new(0), 0, carrick_syscall_abi::ipc::IPC_NOWAIT, 8), Ok((IpcOutcome::Returned(_), Some((_, 1, data)))) if data == [7])
            );
            return;
        }
        // Publish through the same signal owner while execution capacity is
        // released, using the external transport for the SIGINT case.
        if external {
            let binding = crate::common_entry::execution_binding(&task);
            let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
            queue
                .admit(carrick_el1_abi::ExternalSignalRecord::new(
                    carrick_core_abi::EntryEventIdentity::from_binding(binding),
                    binding,
                    entry.record,
                    carrick_el1_abi::SignalEventGeneration::new(NonZeroU64::MIN),
                    carrick_signal_core::policy::Signal::from_number(2).unwrap(),
                    carrick_el1_abi::ExternalSignalSource::Terminal,
                ))
                .unwrap();
            assert_eq!(
                registry
                    .drain_external_ingress(&zone, &queue, slot, entry.service)
                    .unwrap(),
                1
            );
        } else {
            entry
                .kill(
                    SignalProcessSelector::from_abi(41),
                    SignalRequest::from_abi(10).unwrap(),
                    SignalInfo::Generated(None),
                )
                .unwrap();
        }
        let selected = zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .expect("signal must wake the owned IPC continuation");
        assert_eq!(zone.record_ref(selected), entry.record);
        assert!(
            matches!(entry.resume_pending_wait(), Some(LifecycleOutcome::Returned { result, .. }) if result.raw() == carrick_syscall_abi::LINUX_EINTR.guest_retval())
        );
        assert!(!runtime.graph.lock().pending.contains_key(&entry.key));
        if operation >= 2 {
            assert_eq!(entry.semctl_getncnt(sem, 0), Ok(0));
        }
        assert!(zone.timer_owner(slot).is_none());
        if operation == 1 {
            assert!(
                matches!(entry.msgrcv(queue, UserVa::new(0), 0, carrick_syscall_abi::ipc::IPC_NOWAIT, 8),
                Ok((IpcOutcome::Returned(_), Some((_, 1, data)))) if data == [1])
            );
        }
    }

    struct FaultyPhysical<'a> {
        zone: &'a ZoneTables<ParkedContextWords>,
        child_pages: &'a [ThreadLifecyclePage],
        child_controls: &'a [[ThreadControlSlot; 9]],
        active_loan: Option<usize>,
        next_page: usize,
        loan_in_flight: bool,
        abort_count: usize,
        fail_context: bool,
        fail_fd_table: bool,
        fail_commit: bool,
        committed_children: Vec<(NonZeroU64, NonZeroU64)>,
    }

    impl<'a> NativeProcessService<'a, ParkedContextWords> for FaultyPhysical<'a> {
        fn fault_lane(&self) -> Option<&carrick_el1_abi::PortalGrantSlot> {
            None
        }
        fn vacate_terminal_space(
            &mut self,
            source: BornInZoneSource<'a, ParkedContextWords>,
        ) -> Result<(), NativeFailure> {
            let _ = source;
            Ok(())
        }
        fn release_terminal_space(&mut self, source: BornInZoneSource<'a, ParkedContextWords>) {
            let _ = source.zone.release_space(source.slot);
        }

        type Mm = AddressContext<RootGpa>;
        type PreparedMm = AddressContext<RootGpa>;
        type Born = AddressContext<RootGpa>;
        fn service_mm_handle(
            &self,
            mm: &Self::Mm,
        ) -> Result<carrick_core_abi::El1MmHandle, NativeFailure> {
            self.zone
                .spaces
                .find(mm.mm.raw().get())
                .ok_or(NativeFailure::Stale)?;
            // SAFETY: this test venue owns these never-reused synthetic MM roots.
            Ok(unsafe {
                carrick_core_abi::El1MmHandle::from_admitted_owner(
                    NonZeroU64::MIN,
                    carrick_core_abi::ReservationMm::new(mm.mm.raw().get())
                        .ok_or(NativeFailure::Stale)?,
                    NonZeroU64::MIN,
                )
            })
        }

        fn prepare_mm(
            &mut self,
            _: &Self::Mm,
            _: &ParkedContextWords,
            child: MmGeneration,
            _: &mut carrick_sched_core::ForkIntentSlot,
        ) -> Result<Self::PreparedMm, PrepareMmError<Self::PreparedMm>> {
            assert!(
                !self.loan_in_flight,
                "refusing loan: previous loan is still pending on this vCPU"
            );
            let address = AddressContext {
                root: RootGpa::page_aligned(FrameGpa::new(
                    0x2000 + (self.next_page as u64) * 0x1000,
                ))
                .unwrap(),
                mm: child,
                generation: ContextGeneration::new(NonZeroU64::MIN),
            };
            self.zone
                .spaces
                .publish_closed(child.raw().get(), address.root.address().raw(), 0)
                .ok_or(NativeProcessError::Exhausted)?;
            self.loan_in_flight = true;
            let idx = self.next_page;
            self.next_page += 1;
            self.active_loan = Some(idx);
            Ok(address)
        }

        fn prepared_mm(&self, p: &Self::PreparedMm) -> Self::Mm {
            *p
        }

        fn prepared_context(&self, p: &Self::PreparedMm) -> AddressContext<RootGpa> {
            if self.fail_context {
                let mut bad = *p;
                bad.mm = MmGeneration::new(NonZeroU64::new(bad.mm.raw().get() + 999).unwrap());
                return bad;
            }
            *p
        }

        fn child_lifecycle(&self, _: &Self::PreparedMm) -> NativeLifecycleResources<'a> {
            let idx = self.active_loan.expect("active loan for child_lifecycle");
            NativeLifecycleResources {
                page: &self.child_pages[idx],
                controls: &self.child_controls[idx],
            }
        }

        fn commit_mm(
            &mut self,
            p: Self::PreparedMm,
        ) -> Result<Self::Born, (NativeProcessError, Self::PreparedMm)> {
            if self.fail_commit {
                return Err((NativeProcessError::Busy, p));
            }
            Ok(p)
        }

        fn commit_child(
            &mut self,
            p: Self::PreparedMm,
            child_task: core::num::NonZeroU64,
            child_execution: core::num::NonZeroU64,
            child_entry_task: carrick_core_abi::EntryTaskKey,
        ) -> Result<Self::Born, (NativeProcessError, Self::PreparedMm)> {
            if self.fail_commit {
                return Err((NativeProcessError::Busy, p));
            }
            self.committed_children.push((child_task, child_execution));
            assert_ne!(child_entry_task.raw(), 0);
            Ok(p)
        }

        fn abort_mm(
            &mut self,
            p: Self::PreparedMm,
        ) -> Result<(), (NativeProcessError, Self::PreparedMm)> {
            assert!(
                self.loan_in_flight,
                "abort_mm called without in-flight loan"
            );
            if let Some(index) = self.active_loan {
                assert!(
                    self.child_controls[index]
                        .iter()
                        .all(|control| !control.graph_referenced()),
                    "returning a fork loan must not leave control custody alive"
                );
            }
            self.loan_in_flight = false;
            self.abort_count += 1;
            self.active_loan = None;
            self.zone
                .spaces
                .free(self.zone.spaces.find(p.mm.raw().get()).unwrap());
            Ok(())
        }

        fn settle_mm(&mut self, b: Self::Born) -> Result<(), (NativeProcessError, Self::Born)> {
            assert!(
                self.loan_in_flight,
                "settle_mm called without in-flight loan"
            );
            self.loan_in_flight = false;
            self.active_loan = None;
            self.zone
                .spaces
                .open(self.zone.spaces.find(b.mm.raw().get()).unwrap());
            Ok(())
        }

        fn copy_status(
            &mut self,
            _: &Self::Mm,
            _: UserVa,
            _: LinuxWaitStatus,
        ) -> Result<(), NativeProcessError> {
            Ok(())
        }

        fn quarantine_prepared(&mut self, _: Self::PreparedMm) {
            panic!("unexpected quarantine")
        }

        fn quarantine_fork(
            &mut self,
            _: NativeForkPreparation<'a, Self::Mm, Self::PreparedMm, ParkedContextWords>,
        ) {
            panic!("unexpected fork quarantine")
        }

        fn quarantine_born(&mut self, _: Self::Born) {
            panic!("unexpected quarantine")
        }

        fn retire_mm(&mut self, mm: Self::Mm) {
            let index = (mm.root.address().raw() - 0x2000) as usize / 0x1000;
            assert!(
                self.child_controls[index]
                    .iter()
                    .all(|control| !control.graph_referenced()),
                "retiring a fork child MM must not leave control custody alive on its loaned stock"
            );
            for control in &self.child_controls[index] {
                control
                    .reset_for_host_birth(carrick_el1_abi::BlockedMask(0))
                    .expect("unreferenced control resets through interior mutability");
            }
        }

        fn wake_effects(&mut self, _: WakeEffects) {}
        fn request_ingress_producer_boundary(&mut self) {}

        fn fork_fd_table(&mut self, _: u64, _: u64) -> Result<(), NativeProcessError> {
            if self.fail_fd_table {
                return Err(NativeProcessError::Exhausted);
            }
            Ok(())
        }
    }

    #[test]
    fn fork_failure_injection_after_prepare_loaned_cleans_up_and_subsequent_fork_succeeds() {
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        publish_test_birth(&control, &task);
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 11,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let child_pages: Vec<_> = (0..16).map(|_| ThreadLifecyclePage::new()).collect();
        let child_controls: Vec<_> = (0..16)
            .map(|_| core::array::from_fn(|_| ThreadControlSlot::new()))
            .collect();
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();

        let mut service = FaultyPhysical {
            zone: &zone,
            child_pages: &child_pages,
            child_controls: &child_controls,
            active_loan: None,
            next_page: 0,
            loan_in_flight: false,
            abort_count: 0,
            fail_context: false,
            fail_fd_table: false,
            fail_commit: false,
            committed_children: Vec::new(),
        };

        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();

        // 1. Injected failure at metadata validation (address.mm mismatch)
        entry.service.fail_context = true;
        let outcome1 = entry.fork(ProcessForkChildTid::NONE);
        assert!(matches!(
            outcome1,
            LifecycleOutcome::Returned { result, .. } if result.raw() == NativeFailure::Stale.errno()
        ));
        assert_eq!(entry.service.abort_count, 1);
        assert!(!entry.service.loan_in_flight);
        entry.service.fail_context = false;

        // Next fork succeeds!
        let outcome2 = entry.fork(ProcessForkChildTid::NONE);
        let LifecycleOutcome::Returned { result: pid1, .. } = outcome2 else {
            panic!("expected fork success after metadata validation recovery");
        };
        assert!(
            runtime
                .namespace_child_key(entry.key, pid1.raw() as u32)
                .is_some()
        );
        assert_eq!(pid1.raw(), 43);
        assert_eq!(entry.service.abort_count, 1);
        assert!(!entry.service.loan_in_flight);

        // 2. Injected failure at fork_fd_table
        entry.service.fail_fd_table = true;
        let outcome3 = entry.fork(ProcessForkChildTid::NONE);
        assert!(matches!(
            outcome3,
            LifecycleOutcome::Returned { result, .. } if result.raw() == NativeFailure::Exhausted.errno()
        ));
        assert_eq!(entry.service.abort_count, 2);
        assert!(!entry.service.loan_in_flight);
        entry.service.fail_fd_table = false;

        // Next fork succeeds!
        let outcome4 = entry.fork(ProcessForkChildTid::NONE);
        let LifecycleOutcome::Returned { result: pid2, .. } = outcome4 else {
            panic!("expected fork success after fd_table recovery");
        };
        assert!(
            runtime
                .namespace_child_key(entry.key, pid2.raw() as u32)
                .is_some()
        );
        assert_eq!(pid2.raw(), 45);
        assert!(
            pid2.raw() > pid1.raw(),
            "issued child identities stay distinct"
        );
        assert_eq!(entry.service.abort_count, 2);
        assert!(!entry.service.loan_in_flight);

        // 3. Injected failure at commit_mm
        entry.service.fail_commit = true;
        let outcome5 = entry.fork(ProcessForkChildTid::NONE);
        assert_eq!(
            super::host_test_support::outcome_kind(&outcome5),
            "Transferred",
            "a Busy commit rolls back and retains the fork, never EAGAIN"
        );
        assert_eq!(entry.service.abort_count, 3);
        assert!(!entry.service.loan_in_flight);
        entry.service.fail_commit = false;

        // Next fork succeeds!
        let outcome6 = entry.fork(ProcessForkChildTid::NONE);
        let LifecycleOutcome::Returned { result: pid3, .. } = outcome6 else {
            panic!("expected fork success after commit recovery");
        };
        assert!(
            runtime
                .namespace_child_key(entry.key, pid3.raw() as u32)
                .is_some()
        );
        assert_eq!(pid3.raw(), 47);
        assert!(
            pid3.raw() > pid2.raw(),
            "issued child identities stay distinct"
        );
        assert_eq!(entry.service.abort_count, 3);
        assert!(!entry.service.loan_in_flight);

        // 4. Injected failure at alloc_record exhaustion
        let mut filled_records = Vec::new();
        while let Ok(r) = zone.alloc_record(ThreadIdentity {
            tid: 900 + filled_records.len() as u64,
            serial: 900,
            mm: 1,
            file_table: 5,
            generation: 11,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: &*page as *const _ as u64,
            control_slot: &*control as *const _ as u64,
        }) {
            filled_records.push(r);
        }
        assert!(!filled_records.is_empty());

        let outcome7 = entry.fork(ProcessForkChildTid::NONE);
        assert!(matches!(
            outcome7,
            LifecycleOutcome::Returned { result, .. } if result.raw() == NativeFailure::Exhausted.errno()
        ));
        assert_eq!(entry.service.abort_count, 4);
        assert!(!entry.service.loan_in_flight);

        // Free one record so alloc_record can succeed
        zone.free_record(filled_records.pop().unwrap());

        // Next fork succeeds!
        let outcome8 = entry.fork(ProcessForkChildTid::NONE);
        let LifecycleOutcome::Returned { result: pid4, .. } = outcome8 else {
            panic!("expected fork success after alloc_record exhaustion recovery");
        };
        assert!(
            runtime
                .namespace_child_key(entry.key, pid4.raw() as u32)
                .is_some()
        );
        assert_eq!(pid4.raw(), 49);
        assert!(
            pid4.raw() > pid3.raw(),
            "issued child identities stay distinct"
        );
        assert_eq!(entry.service.abort_count, 4);
        assert!(!entry.service.loan_in_flight);

        for r in filled_records {
            zone.free_record(r);
        }
    }

    #[test]
    fn fork_commits_child_execution_snapshot_independently_of_durable_task_serial() {
        let zone = unsafe {
            carrick_zeroed_pages::ZeroedBox::<ZoneTables<ParkedContextWords>>::new_zeroed()
        };
        let page = Box::new(ThreadLifecyclePage::new());
        let control = Box::new(ThreadControlSlot::new());
        let task = CurrentTask::new();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(77),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        task.publish_visible_pid(41);
        task.publish_lifecycle(&*page as *const _ as u64, &*control as *const _ as u64);
        control.publish_host_birth_identity(
            carrick_core::terminal::ThreadBirthIdentity::from_parts(
                carrick_core_abi::EntryTaskKey::from_raw(41),
                carrick_core_abi::entry::BirthSerial::of_task(
                    TaskSerial::from_raw_u64(11).unwrap(),
                ),
                carrick_core_abi::EntryThreadGeneration::from_raw(101),
            )
            .unwrap(),
        );
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let slot = carrick_sched_core::SlotId::new(0);
        let space = zone.spaces.publish_closed(1, 0x1000, 0).unwrap();
        zone.spaces.open(space);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        zone.enter_guest(slot);
        zone.install_space(slot, 1).unwrap();
        zone.current_or_new(
            slot,
            ThreadIdentity {
                tid: 41,
                serial: 101,
                mm: 1,
                file_table: 5,
                generation: 77,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 1,
                lifecycle_page: &*page as *const _ as u64,
                control_slot: &*control as *const _ as u64,
            },
        )
        .unwrap();
        let source = BornInZoneSource { zone: &zone, slot };
        let child_pages: Vec<_> = (0..4).map(|_| ThreadLifecyclePage::new()).collect();
        let child_controls: Vec<_> = (0..4)
            .map(|_| core::array::from_fn(|_| ThreadControlSlot::new()))
            .collect();
        let runtime =
            NativeProcessRuntime::admit_fixture_root::<carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                source,
                &task,
                &page,
                &control,
                address,
                address,
                words(address),
            )
            .unwrap();
        let mut service = FaultyPhysical {
            zone: &zone,
            child_pages: &child_pages,
            child_controls: &child_controls,
            active_loan: None,
            next_page: 0,
            loan_in_flight: false,
            abort_count: 0,
            fail_context: false,
            fail_fd_table: false,
            fail_commit: false,
            committed_children: Vec::new(),
        };
        let mut entry = runtime
            .enter(source, &task, words(address), &mut service)
            .unwrap();
        let outcome = entry.fork(ProcessForkChildTid::NONE);
        let LifecycleOutcome::Returned {
            result: child_pid, ..
        } = outcome
        else {
            panic!("expected fork success");
        };
        assert_eq!(child_pid.raw(), 42);
        assert_eq!(entry.service.committed_children.len(), 1);
        let (committed_task, committed_execution) = entry.service.committed_children[0];
        let switched = zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .expect("runnable forked child");
        let child_identity = zone.record(switched).identity();
        assert_eq!(committed_task.get(), 102);
        assert_ne!(
            committed_task, committed_execution,
            "child durable TaskSerial must differ from its initial execution snapshot"
        );
        assert_eq!(
            committed_execution.get(),
            child_identity.generation,
            "commit_child must publish the child's actual execution SnapshotGeneration"
        );
        assert_eq!(
            committed_execution.get(),
            carrick_core_abi::SnapshotGeneration::INITIAL.raw()
        );
    }
}
