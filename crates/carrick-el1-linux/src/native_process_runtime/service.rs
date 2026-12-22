//! Native-member service continuations. Slot custody ends at park; semantic
//! process/MM custody ends only after the exact external acknowledgment.
use super::*;
use crate::process_owner::{GuestThreadState, GuestThreads};
use carrick_core_abi::service::{
    ExecSuccessorManifest, ServiceError, ServiceOperation, ServiceRequest, ServiceResult,
};
use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken, ServiceLink};

/// Proof token that [`NativeProcessEntry::drain_copyout`] has already drained
/// any `copyout_ready` output stashed by an inline-completed service before
/// [`NativeProcessEntry::settle_service_exit`] runs (#4164).
///
/// The inner result is private to `service.rs`, so callers across both ISAs
/// cannot pass an undrained service result into `settle_service_exit`.
#[must_use = "pass DrainedServiceExit to settle_service_exit"]
pub(crate) struct DrainedServiceExit(Result<NativeResume, NativeProcessError>);

#[cfg(test)]
impl DrainedServiceExit {
    /// Forge an undrained token inside `native_process_runtime` unit tests to
    /// exercise `settle_service_exit`'s defensive fail-closed refusal.
    pub(super) fn forge_for_test(result: Result<NativeResume, NativeProcessError>) -> Self {
        Self(result)
    }
}

enum ExecClosingOwner {
    This,
    OtherMember,
    Stale,
}

impl PendingExit<'_> {
    fn exec_closing_owner(
        &self,
        record: RecordRef,
        control: &ThreadControlSlot,
    ) -> Option<ExecClosingOwner> {
        // The authenticated exec request retains the caller's exact record.
        let caller = self.exec()?.request.identity.birth.record;
        Some(if caller.id != record.id {
            ExecClosingOwner::OtherMember
        } else if caller == record && core::ptr::eq(self.caller.control(), control) {
            ExecClosingOwner::This
        } else {
            ExecClosingOwner::Stale
        })
    }
}

/// Publish one exact member's retained service capability before execution,
/// or at the first service entry of an already authenticated host member.
pub(super) fn bind_member_service<C: ProcessContext>(
    zone: &ZoneTables<C>,
    process: TaskKey,
    origin: carrick_core_abi::service::ServiceOrigin,
    record: RecordRef,
    thread: carrick_core_abi::EntryThreadGeneration,
    control: &ThreadControlSlot,
    mm: carrick_el1_abi::El1MmHandle,
) -> Result<(), NativeFailure> {
    bind_member_service_queue(zone, record)?;
    control.bind_zone_record(record);
    control
        .service
        .bind(carrick_core_abi::service::ServiceBirth {
            origin,
            process,
            thread,
            record,
            mm,
        })
        .map_err(|error| service_protocol_error(error, NativeServiceQuarantine::ServiceBindBusy))
}

fn bind_member_service_queue<C: ProcessContext>(
    zone: &ZoneTables<C>,
    record: RecordRef,
) -> Result<(), NativeFailure> {
    let wait = ObjectWaitKey::native_service(record).ok_or(NativeFailure::Stale)?;
    if zone
        .object_wait(wait, &carrick_sched_core::ShortLockSpin, &|owned| {
            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
        })
        .is_ok()
    {
        return Ok(());
    }
    zone.bind_object_wait(wait, &carrick_sched_core::ShortLockSpin, &|owned| {
        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
    })
    .map_err(|_| NativeFailure::Quarantined)
}

fn native_exception_signal(
    kind: carrick_core_abi::service::NativeExceptionKind,
) -> (carrick_signal_core::policy::Signal, i32) {
    use carrick_core_abi::service::NativeExceptionKind;
    match kind {
        NativeExceptionKind::Breakpoint => (
            carrick_signal_core::policy::Signal::TRAP,
            carrick_syscall_abi::LINUX_TRAP_BRKPT,
        ),
        NativeExceptionKind::SingleStep => (
            carrick_signal_core::policy::Signal::TRAP,
            carrick_syscall_abi::LINUX_TRAP_TRACE,
        ),
        NativeExceptionKind::HardwareBreakpoint => (
            carrick_signal_core::policy::Signal::TRAP,
            carrick_syscall_abi::LINUX_TRAP_HWBKPT,
        ),
        NativeExceptionKind::UndefinedInstruction | NativeExceptionKind::FloatingPoint => (
            carrick_signal_core::policy::Signal::ILL,
            carrick_syscall_abi::LINUX_ILL_ILLOPC,
        ),
        NativeExceptionKind::Alignment => (
            carrick_signal_core::policy::Signal::BUS,
            carrick_syscall_abi::LINUX_BUS_ADRALN,
        ),
    }
}

/// Only the access admission funnel constructs this error. Returning it as
/// a syscall result cannot lose a routing refusal's census evidence.
pub(super) struct CallerAccessFailure(SyscallResult);

impl core::fmt::Debug for CallerAccessFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_tuple("CallerAccessFailure")
            .field(&self.0)
            .finish()
    }
}

impl CallerAccessFailure {
    pub(super) fn into_resume(self) -> NativeResume {
        NativeResume::Returned(self.0)
    }
}

/// Linear receipt proving this execution lane published its selector into
/// `CurrentTask.service_notice` and must hand it to
/// [`NativeProcessEntry::park_published_notice`].
#[must_use = "every published service notice must be handed to park_published_notice"]
struct PublishedNotice {
    #[cfg(test)]
    armed: bool,
}

impl PublishedNotice {
    fn new() -> Self {
        Self {
            #[cfg(test)]
            armed: true,
        }
    }

    fn consume(mut self) {
        #[cfg(test)]
        {
            self.armed = false;
        }
        let _ = &mut self;
    }

    fn abort_on_error(self) {
        self.consume();
    }
}

#[cfg(test)]
impl Drop for PublishedNotice {
    fn drop(&mut self) {
        if self.armed && !std::thread::panicking() {
            panic!("published service notice dropped without parking");
        }
    }
}

fn publish_service_notice(
    slot: &carrick_core_abi::service::ServiceNotice,
    selector: carrick_core_abi::service::ServiceSelector,
) -> Result<PublishedNotice, carrick_core_abi::service::ServiceNoticeBusy> {
    slot.publish_or_observe(selector)
        .map(|()| PublishedNotice::new())
}

/// Linear obligation created when a published service notice parks with
/// [`NativeResume::Left`] on a transport without a synchronous service doorbell.
#[must_use = "an unannounced service park must either exit straight to the carrier or mark pending host work"]
struct UnannouncedNotice {
    #[cfg(test)]
    armed: bool,
}

impl UnannouncedNotice {
    fn new() -> Self {
        Self {
            #[cfg(test)]
            armed: true,
        }
    }

    fn consume(mut self) {
        #[cfg(test)]
        {
            self.armed = false;
        }
        let _ = &mut self;
    }
}

#[cfg(test)]
impl Drop for UnannouncedNotice {
    fn drop(&mut self) {
        if self.armed && !std::thread::panicking() {
            panic!("unannounced service park dropped without carrier exit or host-work mark");
        }
    }
}

/// How an admitted [`NativeProcessEntry`] returns [`NativeResume::Left`] to the
/// ISA lane when a published service notice parks without a synchronous
/// service doorbell.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub(super) enum EntryExitVenue {
    /// Trap, fault, IRQ, or user-return boundary whose `Left` seals straight
    /// into `Action::Idle` (`El1Exit::Idle`) without entering `Sched::idle`.
    DirectCarrierExit,
    /// In-ring scheduler load (`resume_checkpoint`) whose `Left` returns
    /// `LoadResult::Left` into `Sched::idle` and therefore requires a host-work
    /// mark to force carrier intake.
    SchedulerResume,
}

/// Outcome of parking a service request. A parked notice without a physical
/// service doorbell can only be consumed by leaving straight to the carrier or
/// marking pending host work on the slot.
#[must_use = "every service park must either exit straight to the carrier or mark pending host work"]
enum ServiceParkOutcome {
    Announced(NativeResume),
    UnannouncedLeftNone(UnannouncedNotice),
    UnannouncedLeftSome(LinuxWaitStatus, UnannouncedNotice),
}

#[cfg(not(test))]
const _: () =
    assert!(core::mem::size_of::<ServiceParkOutcome>() == core::mem::size_of::<NativeResume>());

impl ServiceParkOutcome {
    fn announced(resumed: NativeResume) -> Self {
        Self::Announced(resumed)
    }

    fn from_published_park(resumed: NativeResume, announced: bool) -> Self {
        if !announced {
            match resumed {
                NativeResume::Left(None) => {
                    return Self::UnannouncedLeftNone(UnannouncedNotice::new());
                }
                NativeResume::Left(Some(status)) => {
                    return Self::UnannouncedLeftSome(status, UnannouncedNotice::new());
                }
                other => return Self::Announced(other),
            }
        }
        Self::Announced(resumed)
    }

    /// Consume at a boundary whose `Left` already returns directly to the
    /// carrier without entering `Sched::idle`.
    fn into_carrier_exit(self) -> NativeResume {
        match self {
            Self::Announced(resumed) => resumed,
            Self::UnannouncedLeftNone(unannounced) => {
                unannounced.consume();
                NativeResume::Left(None)
            }
            Self::UnannouncedLeftSome(status, unannounced) => {
                unannounced.consume();
                NativeResume::Left(Some(status))
            }
        }
    }

    /// Consume on a continuation or contended rerun whose `Left` can return to
    /// `Sched::idle` without a physical service doorbell.
    fn mark_host_work(self, current: &CurrentTask) -> NativeResume {
        match self {
            Self::Announced(resumed) => resumed,
            Self::UnannouncedLeftNone(unannounced) => {
                unannounced.consume();
                current.linux.mark_pending_host_work();
                NativeResume::Left(None)
            }
            Self::UnannouncedLeftSome(status, unannounced) => {
                unannounced.consume();
                current.linux.mark_pending_host_work();
                NativeResume::Left(Some(status))
            }
        }
    }

    /// Consume at an in-ring scheduler resume. The park already enrolled this
    /// record, so probe the slot's notice once: a selector carrier intake
    /// already took needs no ring, and one still published marks pending
    /// host work so `Sched::idle` exits to intake instead of entering WFI.
    fn mark_host_work_if_published(
        self,
        current: &CurrentTask,
        record: carrick_sched_core::RecordId,
    ) -> NativeResume {
        let (resumed, unannounced) = match self {
            Self::Announced(resumed) => return resumed,
            Self::UnannouncedLeftNone(unannounced) => (NativeResume::Left(None), unannounced),
            Self::UnannouncedLeftSome(status, unannounced) => {
                (NativeResume::Left(Some(status)), unannounced)
            }
        };
        unannounced.consume();
        if current.service_notice.names_record(record) {
            current.linux.mark_pending_host_work();
        }
        resumed
    }

    fn discharge_for_entry(
        self,
        venue: EntryExitVenue,
        current: &CurrentTask,
        record: carrick_sched_core::RecordId,
    ) -> NativeResume {
        match venue {
            EntryExitVenue::DirectCarrierExit => self.into_carrier_exit(),
            EntryExitVenue::SchedulerResume => self.mark_host_work_if_published(current, record),
        }
    }
}

enum PreparedService {
    WithPortalWait(ServiceRequest, carrick_core_abi::PortalOwnerWait),
    Published(ServiceRequest, PublishedNotice, bool),
    NoticeWait(
        ServiceRequest,
        carrick_core_abi::service::ServiceSelector,
        bool,
    ),
    Retired(NativeResume),
}

enum NoticeParkOutcome {
    Resumed(NativeResume),
    Published(PublishedNotice, bool),
}

enum NoticeFinishOutcome {
    Resumed(NativeResume),
    Published(PublishedNotice, bool),
    Held(carrick_core_abi::service::ServiceSelector, bool),
}

enum ClosingMemberWait {
    Service,
    Signal,
}

/// What a closing owner does with an adapter still installed in its
/// record's slot.
pub(super) enum Closing {
    CancelInstalled,
    ForbidInstalled(NativeServiceQuarantine),
}

/// Service-ends-first (#3368 P1): the model's closed gate (`Publish` on a
/// cancelled record publishes no row, so no obligation is owed). This lane's
/// record has no service left, its park ended and its row gone, so the
/// closing owner may settle the owner's slot. Only `closing_proof` mints it,
/// on the lane that settles: it is neither `Clone` nor `Copy`, and
/// `settle_closing_slot` consumes it.
///
/// Every `settle_closing_slot` caller is such a closing gate, so there is
/// no `Discharged` arm (#3404 review P1-1, addendum 3): a discharge ends the
/// row inside `resume_service`, and no closing settle follows it on the same
/// path.
pub(super) struct ClosingProof {
    _closed_gate: (),
}

/// Releases an MM's bound fault selection from ring code (#3422): uncount
/// it, then publish the MM's `Selection` edge through the slot-free host
/// completion venue, since the reply's exit names no current slot.
pub(super) trait BoundSelectionRelease: Sync {
    fn release_selection(&self, mm: core::num::NonZeroU64);
}
impl<C: ProcessContext> BoundSelectionRelease for ZoneTables<C> {
    fn release_selection(&self, mm: core::num::NonZeroU64) {
        fn deliver<C: ProcessContext>(
            zone: &ZoneTables<C>,
            _: carrick_sched_core::Waker,
            effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>,
        ) {
            crate::sched::object_wait::deliver_host_completion(zone, effects);
        }
        use carrick_sched_core::spaces::notification::{SpaceReleaseVenue, SpaceWakeDelivery};
        let venue = SpaceReleaseVenue {
            zone: self,
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Function(deliver::<C>),
        };
        if ZoneTables::release_bound_selection(self, mm, venue).is_err() {
            // An uncounted selection left a reply: the count no longer
            // covers the replies, so the fork gate cannot be trusted.
            crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding);
        }
    }
}

/// A fault request's own reply slot. Once a selection is bound into it, the
/// MM's bound-selection count covers it (#3422), and the reply's exit gives
/// it back exactly once: the host's take empties the slot and releases
/// there; any other exit (cancel, abandon, a contended publication, a
/// rollback, `exit_group`) withdraws it here, on drop. The slot is boxed: its
/// address is published in the request.
pub(super) struct FaultReply<'a> {
    slot: Box<carrick_el1_abi::PortalGrantSlot>,
    bound: Option<(core::num::NonZeroU64, core::num::NonZeroU64)>,
    release: &'a dyn BoundSelectionRelease,
}
impl<'a> FaultReply<'a> {
    fn new(
        slot: Box<carrick_el1_abi::PortalGrantSlot>,
        release: &'a dyn BoundSelectionRelease,
    ) -> Self {
        Self {
            slot,
            bound: None,
            release,
        }
    }
}
impl core::ops::Deref for FaultReply<'_> {
    type Target = carrick_el1_abi::PortalGrantSlot;
    fn deref(&self) -> &Self::Target {
        &self.slot
    }
}
impl Drop for FaultReply<'_> {
    fn drop(&mut self) {
        if let Some((mm, sequence)) = self.bound.take()
            && self.slot.withdraw_bound_selection(mm.get(), sequence)
        {
            self.release.release_selection(mm);
        }
    }
}

enum PendingServiceReply<'a> {
    Fault(FaultReply<'a>),
    Exec(Box<ExecSuccessorManifest>),
}
impl PendingServiceReply<'_> {
    fn address(&self) -> carrick_guest_arch::KernelVa {
        let address = match self {
            Self::Fault(reply) => core::ptr::from_ref(&**reply).addr(),
            Self::Exec(reply) => core::ptr::from_ref(&**reply).addr(),
        };
        carrick_guest_arch::KernelVa::new(address as u64)
    }
}

/// Carrier readiness never completes a parked syscall. Its continuation stays
/// owned by the process table until service settlement re-drives it.
enum CarrierContinuation {
    Completed(SyscallResult),
    Parked(TaskKey),
}

/// A staged host-file crossing: the ring-owned request/reply record (its
/// address is published in the request) and the user output it fills.
struct PendingHostFile<'a> {
    call: NativeServiceCall<'a>,
    operation: carrick_core_abi::host_file::HostFileOp,
    record: Box<[u8]>,
    output: Option<carrick_personality_linux::native_host_file::HostFileOutput>,
    map: Option<carrick_personality_linux::native_host_file::NativeMapKey>,
    /// A chdir lookup: completion stores the named directory as the
    /// caller's cwd.
    chdir: bool,
    /// The bytes a socket `send`/`recv` moved in its earlier records: the
    /// call's owned continuation across records (#2414).
    transfer: carrick_personality_linux::native_host_file::NetTransfer,
    /// The call already waited on its member's host-readiness queue: this
    /// record is the call's own again, and a signal that cancels it before
    /// any effect interrupts a blocking call (#2414).
    waited: bool,
}

/// What a host-file service does after its record's completion, when the
/// call is not answered from that record alone (#2414).
enum HostFileContinuation<'a> {
    /// Publish the call's next record: its own record again after a
    /// host-readiness wake, or a socket transfer's next range.
    Publish(PendingHostFile<'a>),
    /// The call's answer.
    Returned(SyscallResult),
    /// Run the call again: its ring owner kept an operation for the rerun
    /// (a readiness set whose carrier sockets the record registered).
    Rerun,
}

/// Ring-owned input of a typed service, retained until completion ACK.
pub(super) struct OwnedCopyout<'a> {
    pub data: CopyoutData,
    pub offset: usize,
    pub result: SyscallResult,
    pub on_fault: CopyFault,
    pub effect: Option<Box<dyn carrick_personality_linux::lifecycle::CopyoutEffect + 'a>>,
}

/// What a call answers when its output faults.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub(super) enum CopyFault {
    /// `EFAULT`.
    Refuse,
    /// The bytes already copied, or `EFAULT` for none.
    Prefix,
    /// `EFAULT` within the first `required` bytes. After them comes the time
    /// left of a wait: Linux ignores a fault there, but a call that cannot
    /// read its time left back does not start again (#4350).
    TimeLeft { required: usize },
}

pub(super) enum CopyoutData {
    Bytes { address: UserVa, bytes: Vec<u8> },
    Poll(Vec<carrick_syscall_abi::PollReventsOutput>),
    Spans(Vec<(UserVa, Vec<u8>)>),
}

impl CopyoutData {
    fn len(&self) -> usize {
        match self {
            Self::Bytes { bytes, .. } => bytes.len(),
            Self::Poll(fields) => fields.len() * 2,
            Self::Spans(spans) => spans.iter().map(|(_, bytes)| bytes.len()).sum(),
        }
    }

    fn unit(&self, offset: usize) -> Result<(UserVa, &[u8]), NativeProcessError> {
        let (address, bytes) = match self {
            Self::Bytes { address, bytes } => {
                let address = address
                    .raw()
                    .checked_add(offset as u64)
                    .ok_or(NativeProcessError::Fault)?;
                (UserVa::new(address), &bytes[offset..])
            }
            Self::Spans(spans) => {
                let mut within = offset;
                let (address, bytes) = spans
                    .iter()
                    .find(|(_, bytes)| {
                        if within < bytes.len() {
                            true
                        } else {
                            within -= bytes.len();
                            false
                        }
                    })
                    .ok_or(NativeProcessError::Fault)?;
                let address = address
                    .raw()
                    .checked_add(within as u64)
                    .ok_or(NativeProcessError::Fault)?;
                (UserVa::new(address), &bytes[within..])
            }
            Self::Poll(fields) => {
                let (address, bytes) = fields[offset / 2]
                    .unit()
                    .map_err(|_| NativeProcessError::Fault)?;
                let within = offset % 2;
                let address = address
                    .checked_add(within as u64)
                    .ok_or(NativeProcessError::Fault)?;
                (address.to_descriptor_va(), &bytes[within..])
            }
        };
        let count = (4096 - (address.raw() as usize & 4095)).min(bytes.len());
        Ok((address, &bytes[..count]))
    }
}

/// Physical preparation is enrolled only after the IPC dispatch stack unwinds.
pub(super) struct AdapterPreparation {
    pub service: ServiceOperation,
    pub sequence: Option<NonZeroU64>,
    pub identity: carrick_sched_core::object_wait::OperationIdentity,
    /// The selected fault's reply, reserved before its copy selected.
    pub reply: Option<Box<carrick_el1_abi::PortalGrantSlot>>,
}

#[derive(::core::clone::Clone, ::core::marker::Copy)]
struct EntropyPreparation {
    address: UserVa,
    prepared: usize,
    flags: NativeEntropyFlags,
    requested: carrick_guest_arch::GuestLen,
}

/// A sample and its exact-member output destination remain owned until ACK.
struct PendingClockSample {
    record: Box<[u8; carrick_core_abi::clock::CLOCK_RECORD_BYTES]>,
    output: UserVa,
}

/// A staged host-file write's gathered prefix, written instead if the
/// stage fault that stopped its gather is refused (Linux's short write), or
/// a message batch's entries before the one that faulted, with its output.
struct RefusedStagePrefix<'a> {
    record: Box<[u8]>,
    output: Option<carrick_personality_linux::native_host_file::HostFileOutput>,
    call: NativeServiceCall<'a>,
}

enum ServicePayload<'a> {
    None,
    Copyin,
    /// A retained signal delivery waits for its frame's memory; it reruns
    /// at its syscall-return checkpoint, never as a retried call (#3004).
    SignalFrame,
    EntropyPreparation(EntropyPreparation),
    // Constructed only from ARM EL1 `begin_exec_stage_fault_service` and tests.
    #[allow(dead_code)]
    StagePrefix(RefusedStagePrefix<'a>),
    Copyout(OwnedCopyout<'a>),
    /// A retained IPC operation's service, with the reply its copy reserved
    /// before it selected (#3398 P0-3): an adapter fault never allocates
    /// once a selection exists, so `Exhausted` cannot follow one.
    Adapter(Option<Box<carrick_el1_abi::PortalGrantSlot>>),
    Exec(Box<[u8]>),
    HostFile(PendingHostFile<'a>),
    Entropy {
        record: Box<[u8]>,
        address: UserVa,
        empty_fault: bool,
    },
    ClockSample(PendingClockSample),
}

pub(super) struct PendingService<'a> {
    reply: Option<PendingServiceReply<'a>>,
    /// Exec input is ring-owned guest memory. Its virtual address is published
    /// in the request and cannot be recycled until completion/cancellation ACK.
    _exec_payload: Option<Box<[u8]>>,
    /// The same custody for a host-file record, which the carrier also writes.
    host_file: Option<PendingHostFile<'a>>,
    entropy: Option<(Box<[u8]>, UserVa, bool)>,
    entropy_preparation: Option<EntropyPreparation>,
    stage_prefix: Option<RefusedStagePrefix<'a>>,
    fault_reply_cancelling: bool,
    /// Zero until the group's first default-fatal signal cancels this exec.
    /// The queue entry may be consumed by a sibling before the service ACK.
    pub(super) exec_fatal_signal: core::sync::atomic::AtomicU8,
    clock_sample: Option<PendingClockSample>,
    copyout: Option<Box<OwnedCopyout<'a>>>,
    copyin: bool,
    /// The service supplies a retained signal delivery's frame memory.
    signal_frame: bool,
    adapter: bool,
    /// The service's link-only park (#3368 P1), set under the park's queue
    /// guard before any waker can end it, and taken by its resume. The
    /// record's operation slot stays its owner's throughout.
    pub(super) link: Option<ServiceLink>,
    exec_successor: Option<Box<dyn ExecSuccessorSlot + 'a>>,
    retry_syscall_after_supply: bool,
    carrier_continuation: Option<CarrierContinuation>,
    request: ServiceRequest,
    pub(super) wait: Option<carrick_core_abi::PortalOwnerWait>,
    notice_wait: Option<carrick_core_abi::service::ServiceSelector>,
    checkpoints_owner: bool,
    pub(super) claim: carrick_core::terminal::NativeServiceClaim<&'a ThreadLifecyclePage>,
    pub(super) control: Arc<carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>>,
}

#[cfg(test)]
impl PendingService<'_> {
    pub(super) fn request_sequence(&self) -> u64 {
        self.request.identity.sequence.get()
    }
}

impl PendingService<'_> {
    /// A caught signal interrupts a guest wait, not an internal obligation
    /// that must finish before its committed context can return to user code.
    /// The service parked on its member's host-readiness queue (#231): no
    /// reply exists, and the call publishes its record again or reports its
    /// interruption.
    fn waited_on_host_readiness(&self) -> bool {
        self.wait
            .is_some_and(|wait| wait.cause() == carrick_core_abi::PortalWaitCause::HostReadiness)
    }

    /// The member's owner continuation re-enters at its syscall: a retried
    /// call, or a signal delivery waiting at its syscall-return checkpoint
    /// (whose supply is a `Fault`, but no faulting instruction reruns).
    fn reenters_at_syscall(&self) -> bool {
        self.retry_syscall_after_supply || self.signal_frame
    }

    fn signal_interruptible(&self) -> bool {
        self.clock_sample.is_none()
            && self.copyout.is_none()
            && !self.copyin
            && !self.adapter
            && !matches!(self.request.operation, ServiceOperation::Exec { .. })
            && !matches!(self.request.operation, ServiceOperation::CarrierWork { .. })
    }
}

/// The custody handles an exec adoption carries across preparation and
/// commitment. Passing this by value into [`ExecServiceCustody::release_handles`]
/// (the only constructor of [`ReleasedExecCustody`]) guarantees that `control`
/// (the `MemberControlCustody` reference on the caller's control slot) and any
/// uncommitted `exec_successor` are dropped before `exec_past_no_return` runs
/// `exit_with_signal` -> `release_exit_mm` (#3799).
struct ExecServiceCustody<'a> {
    claim: carrick_core::terminal::NativeServiceClaim<&'a ThreadLifecyclePage>,
    control: Arc<carrick_core::lifecycle::MemberControlCustody<'a, ThreadControlSlot>>,
    exec_successor: Option<Box<dyn ExecSuccessorSlot + 'a>>,
}

/// Linear proof that an exec's `PendingService` / `MemberControlCustody`
/// handles were dropped before entering `exec_past_no_return`.
struct ReleasedExecCustody(());

impl<'a> ExecServiceCustody<'a> {
    fn release_handles(
        self,
    ) -> (
        carrick_core::terminal::NativeServiceClaim<&'a ThreadLifecyclePage>,
        ReleasedExecCustody,
    ) {
        let Self {
            claim,
            control,
            exec_successor,
        } = self;
        drop(exec_successor);
        drop(control);
        (claim, ReleasedExecCustody(()))
    }
}

impl<'a> PendingService<'a> {
    /// Consume this boxed service state, dropping every field except the three
    /// exec custody handles before returning.
    fn into_exec_custody(self: Box<Self>) -> ExecServiceCustody<'a> {
        let Self {
            claim,
            control,
            exec_successor,
            ..
        } = *self;
        ExecServiceCustody {
            claim,
            control,
            exec_successor,
        }
    }
}

/// Exact immutable proof for the graph/registry/scheduler cutover.  This is
/// boxed by the caller so validation does not add another large EL1 frame.
struct ValidatedExecSuccessor<'a> {
    old_record_identity: ThreadIdentity,
    record_key: NativeRecordKey,
    old_key: NativeExecutionKey,
    new_key: NativeExecutionKey,
    old_group: NativeGroupKey,
    new_group: NativeGroupKey,
    leader_tid: u32,
    caller_credentials: carrick_personality_linux::identity::TaskCredentials,
    page: &'a ThreadLifecyclePage,
    file_table: u64,
}

impl PendingService<'_> {
    /// The pending request's exact identity, for a test that interferes
    /// with its cell.
    #[cfg(test)]
    pub(super) fn request_identity_for_test(&self) -> carrick_core_abi::service::ServiceIdentity {
        self.request.identity
    }

    fn exec_comm(&self) -> Result<[u8; 16], NativeProcessError> {
        let payload = self
            ._exec_payload
            .as_deref()
            .ok_or(NativeProcessError::Stale)?;
        let view = carrick_core_abi::service::ExecPayloadView::parse(payload)
            .map_err(|_| NativeProcessError::Stale)?;
        exec_comm_of(view).ok_or(NativeProcessError::Stale)
    }
}

/// The successor's `comm`: the basename of the name Linux gives the
/// program. An `execveat(fd, "", AT_EMPTY_PATH)` (`fexecve`) names it
/// `/dev/fd/<fd>`, so its comm is the descriptor number; it used to be an
/// empty basename here, which refused the already-committed exec and killed
/// the successor (#1530).
fn exec_comm_of(view: carrick_core_abi::service::ExecPayloadView<'_>) -> Option<[u8; 16]> {
    use carrick_core_abi::service::ExecCall;
    let mut descriptor = [0u8; 11];
    let path = match view.call() {
        ExecCall::Execveat { dirfd, flags }
            if view.path().is_empty() && flags & carrick_abi::LINUX_AT_EMPTY_PATH as u32 != 0 =>
        {
            let mut cursor = descriptor.len();
            let mut value = u32::try_from(dirfd).ok()?;
            loop {
                cursor -= 1;
                descriptor[cursor] = b'0' + (value % 10) as u8;
                value /= 10;
                if value == 0 {
                    break;
                }
            }
            &descriptor[cursor..]
        }
        _ => view.path(),
    };
    let basename = path
        .rsplit(|byte| *byte == b'/')
        .next()
        .filter(|name| !name.is_empty())?;
    let mut comm = [0; 16];
    let length = basename.len().min(comm.len() - 1);
    comm[..length].copy_from_slice(&basename[..length]);
    Some(comm)
}

#[cfg(test)]
mod exec_comm_tests {
    use super::exec_comm_of;
    use carrick_core_abi::service::{EXEC_PAYLOAD_HEADER_BYTES, ExecCall, ExecPayloadView};

    fn payload(call: ExecCall, path: &str) -> std::vec::Vec<u8> {
        let mut bytes = std::vec![0; EXEC_PAYLOAD_HEADER_BYTES];
        bytes.extend_from_slice(path.as_bytes());
        bytes.push(0);
        carrick_core_abi::service::encode_exec_payload_header(
            &mut bytes,
            call,
            path.len() + 1,
            0,
            0,
        )
        .unwrap();
        bytes
    }

    fn comm(call: ExecCall, path: &str) -> Option<std::string::String> {
        let bytes = payload(call, path);
        let comm = exec_comm_of(ExecPayloadView::parse(&bytes).unwrap())?;
        let end = comm
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(comm.len());
        Some(std::string::String::from_utf8(comm[..end].to_vec()).unwrap())
    }

    /// Linux names an `fexecve`'d program `/dev/fd/<fd>`: its comm is the
    /// descriptor number, never an empty name that refuses the exec.
    #[test]
    fn fexecve_comm_is_the_descriptor_number() {
        let at_empty = carrick_abi::LINUX_AT_EMPTY_PATH as u32;
        assert_eq!(
            comm(
                ExecCall::Execveat {
                    dirfd: 3,
                    flags: at_empty
                },
                ""
            ),
            Some("3".into())
        );
        assert_eq!(
            comm(
                ExecCall::Execveat {
                    dirfd: 1234,
                    flags: at_empty
                },
                ""
            ),
            Some("1234".into())
        );
        assert_eq!(comm(ExecCall::Execve, "/usr/bin/dash"), Some("dash".into()));
        assert_eq!(
            comm(
                ExecCall::Execveat {
                    dirfd: -100,
                    flags: 0
                },
                "/bin/averyveryverylongname"
            ),
            Some("averyveryverylo".into())
        );
        // A path that names no file (a trailing slash) still has no comm.
        assert_eq!(comm(ExecCall::Execve, "/bin/"), None);
    }
}

enum ServiceCompletion {
    Inline,
    RetrySyscall,
    OwnerCheckpoint,
}

impl ServiceCompletion {
    fn retries_syscall(&self) -> bool {
        matches!(self, Self::RetrySyscall)
    }

    fn checkpoints_owner(&self) -> bool {
        matches!(self, Self::OwnerCheckpoint)
    }
}

impl<'a, M: Clone, C: ProcessContext> NativeProcessRuntime<'a, M, C> {
    #[cfg(test)]
    pub(crate) fn cancel_futex_owner_wait_for_test(&self, record: RecordRef) {
        let request = self.graph.lock().service_wait(&record).unwrap().request;
        let _queue = self
            .zone
            .object_wait(
                ObjectWaitKey::native_service(record).unwrap(),
                &carrick_sched_core::ShortLockSpin,
                &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
            )
            .unwrap();
        let control = self
            .graph
            .lock()
            .service_wait(&record)
            .unwrap()
            .control
            .clone();
        assert!(control.service.cancel(request.identity).unwrap());
    }

    #[cfg(test)]
    pub(crate) fn has_relative_futex_wait_for_test(&self, record: RecordRef) -> bool {
        self.graph
            .lock()
            .pending
            .member(&record)
            .is_some_and(|state| state.relative_futex_wait.is_some())
    }

    pub(crate) fn abandon_record_fork_intent(&self, record: RecordRef, slot: SlotId) {
        let claim = self.graph.lock().take_fork_intent(&record);
        if let Some(claim) = claim {
            crate::sched::object_wait::space_access(self.zone, slot).abandon_fork_intent(claim);
        }
    }

    pub(crate) fn cancel_service<S: NativeProcessService<'a, C>>(
        &self,
        record: RecordRef,
        slot: SlotId,
        service: &mut S,
    ) -> Result<(), NativeFailure> {
        let member = self.zone.record(record.id);
        // The link's owner decides the pairing (the model's
        // `CancelPairsOwnerTokenWithLink`): under `SERVICE_PARK` the link is
        // the service's, even when it parks on the queue its owner's
        // anonymous edit names, so the pending service is cancelled below
        // and the owner's edit is left for the owner.
        if !member.service_parked()
            && let Some(census) = member.object_wait_census()
            && census.is_anonymous_edit()
        {
            // Cancelled discards the record on behalf of its host execution
            // lane. Scheduler placement is not that authority: a host-loaded
            // record can be marked native-owned while it parks. A ring-born
            // member has no host lane to retire it, so keep it selectable for
            // its own lifecycle checkpoint (#3862, #3778).
            let host_retires = {
                let entryless_retirement = service.entryless_retirement();
                let graph = self.graph.lock();
                graph.owner.tasks().values().any(|row| {
                    let resources = row.native().resources();
                    resources.members.iter().any(|member| {
                        member.record == record
                            && member.host_loaded
                            && (member.control.control().entry().is_some()
                                || entryless_retirement != EntrylessRetirement::Ring)
                    }) && resources
                        .page
                        .process_exit_custody()
                        .cancellation()
                        .is_some()
                })
            };
            let claimed = {
                let passes = carrick_sched_core::OwedPasses::new();
                let owed = self.zone.claim_for_host(
                    record,
                    None,
                    if host_retires {
                        Handback::Cancelled
                    } else {
                        Handback::Signal
                    },
                    &carrick_sched_core::ShortLockSpin,
                    &|owned| crate::sched::object_wait::deliver_completion(self.zone, slot, owned),
                    &passes,
                );
                service.send_owed_passes(passes);
                owed
            };
            if matches!(claimed, carrick_sched_core::HostClaim::Claimed)
                && member.is_native_owned()
                && let Some(carrick_sched_core::NativePlacement::Placed(placement)) = {
                    let passes = carrick_sched_core::OwedPasses::new();
                    let owed = self.zone.place_native_handback(record, &passes);
                    service.send_owed_passes(passes);
                    owed
                }
                && placement.resched
            {
                let mut effects = WakeEffects::default();
                effects.request_reschedule(placement.slot);
                service.wake_effects(effects);
            }
            return Ok(());
        }
        let pending = {
            let graph = self.graph.lock();
            graph
                .service_wait(&record)
                .filter(|pending| {
                    if !matches!(pending.request.operation, ServiceOperation::Exec { .. }) {
                        return pending.signal_interruptible()
                            || pending.claim.cancellation().is_some();
                    }
                    let blocked = carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                        carrick_signal_core::SignalSet::from_bits(pending.control.blocked().0),
                    );
                    let fatal = graph.owner.tasks().values().any(|row| {
                        let resources = row.native().resources();
                        let fatal = resources
                            .members
                            .iter()
                            .any(|member| member.record == record)
                            .then(|| {
                                resources
                                    .signals()
                                    .default_terminating_deliverable(record, blocked)
                            })
                            .flatten();
                        if let Some(signal) = fatal {
                            let _ = pending.exec_fatal_signal.compare_exchange(
                                0,
                                signal.number() as u8,
                                core::sync::atomic::Ordering::Release,
                                core::sync::atomic::Ordering::Relaxed,
                            );
                        }
                        fatal.is_some()
                    });
                    fatal || pending.claim.cancellation().is_some()
                })
                .map(|pending| (pending.request, pending.control.clone()))
        };
        let Some((request, control)) = pending else {
            // Scalar IPC has a retained adapter token, not a host-service cell.
            // Its queue owns cancellation and the existing deferred handback.
            // This is only a snapshot. The queue owner authenticates the
            // exact record incarnation and operation under its guard below.
            if !member.holds_custody() {
                return Ok(());
            }
            let Some(census) = member.object_wait_census() else {
                return Ok(());
            };
            let Some(key) = ObjectWaitKey::new(census.queue, census.generation) else {
                return Ok(());
            };
            let Some(operation) =
                OperationToken::new(census.operation, census.operation_generation)
            else {
                return Ok(());
            };
            if census.queue as usize >= carrick_sched_core::object_wait::ADDRESS_SPACE_WAIT_BASE {
                // Portal service waits carry a distinct operation identity and
                // retain their own cancellation policy. Anonymous edits use
                // the exact space-cause key as their replay token.
                return Ok(());
            }
            if !member.has_adapter_operation() {
                return Ok(());
            }
            let ring_thread = member.is_native_owned();
            let completion =
                |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>| {
                    crate::sched::object_wait::deliver_completion(self.zone, slot, owned)
                };
            let queue = if self.zone.completion_enabled(key) {
                self.zone.object_wait_with_completion(
                    key,
                    &carrick_sched_core::ShortLockSpin,
                    &completion,
                )
            } else {
                self.zone
                    .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    })
            };
            let queue = match queue {
                Ok(queue) => queue,
                // A completed/rebound park no longer needs cancellation.
                // A mode-changing rebind reports Occupied before checking
                // generation; it cannot pass a still-linked old waiter.
                Err(
                    carrick_sched_core::object_wait::ObjectWaitError::Stale
                    | carrick_sched_core::object_wait::ObjectWaitError::Occupied,
                ) => return Ok(()),
                Err(_) => return Err(NativeFailure::Quarantined),
            };
            let passes = carrick_sched_core::OwedPasses::new();
            let owned = queue.wake_owner_operation(
                record,
                operation.identity(),
                slot,
                Handback::Signal,
                &passes,
            );
            drop(queue);
            service.send_owed_passes(passes);
            if let Some(owned) = owned {
                if !ring_thread {
                    // The host loads this thread, so it resumes it too (#4366).
                    crate::sched::object_wait::deliver_completion(self.zone, slot, owned);
                    return Ok(());
                }
                // The interrupted waiter of an in-zone object is the ring's
                // own: publish its exact detached transfer here and place it,
                // as the anonymous-edit arm above does. A carrier completion
                // chain is no venue for it: x86 CPL0 drains none (#2620).
                let mut placed = WakeEffects::default();
                let (_, effects) = owned.deliver_handbacks(&mut |handed| {
                    if let Some(carrick_sched_core::NativePlacement::Placed(placement)) = {
                        let passes = carrick_sched_core::OwedPasses::new();
                        let owed = self.zone.place_native_handback(handed, &passes);
                        service.send_owed_passes(passes);
                        owed
                    } && placement.resched
                    {
                        placed.request_reschedule(placement.slot);
                    }
                });
                service.wake_effects(effects);
                service.wake_effects(placed);
            }
            return Ok(());
        };
        let key = ObjectWaitKey::native_service(record).ok_or(NativeFailure::Stale)?;
        let guard = self
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .map_err(|_| NativeFailure::Quarantined)?;
        // Completion may have consumed the captured request before this
        // queue lock was acquired. A signal targets the member, not an old
        // service sequence; never cancel its replacement or fail the run.
        if self
            .graph
            .lock()
            .service_wait(&record)
            .map(|pending| pending.request)
            != Some(request)
        {
            return Ok(());
        }
        control.service.cancel(request.identity).map_err(|error| {
            service_protocol_error(error, NativeServiceQuarantine::ServiceCancelBusy)
        })?;
        let wait = self
            .graph
            .lock()
            .service_wait(&record)
            .and_then(|pending| pending.wait);
        let mut effects = WakeEffects::default();
        if let Some(wait) = wait {
            drop(guard);
            // The queue the owner wait parked on: a host-readiness wait
            // (#231) parks on the member's own queue, a reservation-pool wait
            // on the carrier's pool queue, and every other cause on its MM
            // resource's (`park_owner_wait`).
            let key = match wait.cause() {
                carrick_core_abi::PortalWaitCause::HostReadiness => {
                    if wait.handle() != request.identity.birth.mm {
                        return Err(NativeFailure::Stale);
                    }
                    ObjectWaitKey::native_host_ready(record).ok_or(NativeFailure::Stale)?
                }
                carrick_core_abi::PortalWaitCause::ReservationPool => {
                    if wait.handle() != request.identity.birth.mm {
                        return Err(NativeFailure::Stale);
                    }
                    ObjectWaitKey::reservation_pool(request.identity.birth.mm.carrier())
                }
                _ => carrick_core_abi::wait::PortalWaitEnrollment::for_owner(
                    self.zone,
                    request.identity.birth.mm,
                    wait,
                )
                .map_err(|_| NativeFailure::Stale)?
                .key(),
            };
            let completion =
                |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>| {
                    crate::sched::object_wait::deliver_completion(self.zone, slot, owned);
                };
            // An MM resource queue runs its own completion; a member's
            // host-readiness queue is a plain object queue.
            let queue = if self.zone.completion_enabled(key) {
                self.zone.object_wait_with_completion(
                    key,
                    &carrick_sched_core::ShortLockSpin,
                    &completion,
                )
            } else {
                self.zone
                    .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    })
            }
            .map_err(|_| NativeFailure::Stale)?;
            // Recheck after queue admission: a completed wait may already have
            // moved to its successor. Cancellation remains sticky in the cell.
            let link = {
                self.graph
                    .lock()
                    .service_wait(&record)
                    .filter(|pending| pending.request == request && pending.wait == Some(wait))
                    .map(|pending| pending.link)
            };
            if let Some(link) = link {
                #[cfg(test)]
                if link.is_some_and(|l| queue.has_parked_service_link(l)) {
                    super::host_test_support::model_stop(
                        carrick_model::service_park_view::ParkStop::Cancelled,
                        self,
                        record,
                        Some(request.identity.sequence.get()),
                    );
                }
                // The service's own link, never the owner's slot: a member
                // that has not linked yet has nothing to wake (cancellation
                // is sticky in the cell).
                let passes = carrick_sched_core::OwedPasses::new();
                let owned = link.and_then(|link| queue.wake_service_link(link, slot, &passes));
                drop(queue);
                service.send_owed_passes(passes);
                if let Some(owned) = owned {
                    let (_, wake) = owned.into_parts();
                    effects = wake;
                }
            } else {
                drop(queue);
            }
        } else {
            let notice_wait = self
                .graph
                .lock()
                .service_wait(&record)
                .and_then(|pending| pending.notice_wait);
            if let Some(holder) = notice_wait {
                drop(guard);
                let Some(holder_key) = ObjectWaitKey::native_service(holder.record) else {
                    self.abandon_record_fork_intent(record, slot);
                    return Ok(());
                };
                let Ok(queue) = self.zone.object_wait(
                    holder_key,
                    &carrick_sched_core::ShortLockSpin,
                    &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    },
                ) else {
                    self.abandon_record_fork_intent(record, slot);
                    return Ok(());
                };
                let link = {
                    self.graph
                        .lock()
                        .service_wait(&record)
                        .filter(|pending| {
                            pending.request == request && pending.notice_wait == Some(holder)
                        })
                        .map(|pending| pending.link)
                };
                if let Some(link) = link {
                    #[cfg(test)]
                    if link.is_some_and(|l| queue.has_parked_service_link(l)) {
                        super::host_test_support::model_stop(
                            carrick_model::service_park_view::ParkStop::Cancelled,
                            self,
                            record,
                            Some(request.identity.sequence.get()),
                        );
                    }
                    let passes = carrick_sched_core::OwedPasses::new();
                    let owned = link.and_then(|link| queue.wake_service_link(link, slot, &passes));
                    drop(queue);
                    service.send_owed_passes(passes);
                    if let Some(owned) = owned {
                        let (_, wake) = owned.into_parts();
                        effects = wake;
                    }
                } else {
                    drop(queue);
                }
            } else {
                #[cfg(test)]
                {
                    let parked_link = self
                        .graph
                        .lock()
                        .service_wait(&record)
                        .filter(|pending| pending.request == request)
                        .and_then(|pending| pending.link);
                    if parked_link.is_some_and(|l| guard.has_parked_service_link(l)) {
                        super::host_test_support::model_stop(
                            carrick_model::service_park_view::ParkStop::Cancelled,
                            self,
                            record,
                            Some(request.identity.sequence.get()),
                        );
                    }
                }
                guard
                    .notify_object(slot, &mut effects)
                    .map_err(|_| NativeFailure::Quarantined)?;
                drop(guard);
            }
        }
        // Every wait queue guard is dropped above; abandon any retained fork
        // intent for this cancelled service without nesting queue locks (#3633).
        self.abandon_record_fork_intent(record, slot);
        service.wake_effects(effects);
        Ok(())
    }
}

impl<'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>
    NativeProcessEntry<'_, 'a, M, C, S>
{
    #[inline(never)]
    pub(super) fn release_service_claim(
        &mut self,
        claim: carrick_core::terminal::NativeServiceClaim<&'a ThreadLifecyclePage>,
    ) -> Result<(), NativeFailure> {
        claim.acknowledge(|notification| {
            if let Some(notification) = notification {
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
            Ok(())
        })
    }

    #[inline(never)]
    pub(super) fn drain_copyout(
        &mut self,
        mut result: Result<NativeResume, NativeProcessError>,
    ) -> Result<NativeResume, NativeProcessError> {
        while result.is_ok() {
            let Some(output) = self.copyout_ready.take() else {
                break;
            };
            result = match self.finish_copyout(*output) {
                Err(NativeProcessError::Fault) => Ok(NativeResume::Returned(
                    SyscallResult::from_errno(carrick_syscall_abi::LINUX_EFAULT),
                )),
                result => result,
            };
        }
        result
    }

    #[inline(always)]
    pub(crate) fn drain_copyout_exit(
        &mut self,
        result: Result<NativeResume, NativeProcessError>,
    ) -> DrainedServiceExit {
        DrainedServiceExit(self.drain_copyout(result))
    }

    /// Drain any inline-completed `copyout_ready` output and settle the service
    /// exit through one shared funnel on both ISAs (#4164).
    ///
    /// Inlined so `drain_copyout` and `settle_service_exit` stay sequential
    /// `#[inline(never)]` sibling frames under the EL1 stack budget.
    #[inline(always)]
    pub(crate) fn drain_and_settle_service_exit(
        &mut self,
        result: Result<NativeResume, NativeProcessError>,
    ) -> Result<NativeResume, NativeProcessError> {
        let drained = self.drain_copyout_exit(result);
        self.settle_service_exit(drained)
    }

    /// Commit a completed ring answer a bounded page at a time. Owner waits
    /// retain both the answer and its next unwritten byte in the service row.
    #[inline(never)]
    pub(super) fn finish_copyout(
        &mut self,
        mut output: OwnedCopyout<'a>,
    ) -> Result<NativeResume, NativeProcessError> {
        if output.on_fault == CopyFault::Refuse
            && let CopyoutData::Bytes { address, bytes } = &output.data
            && !carrick_guest_arch::lower_half_range(address.raw(), bytes.len() as u64)
        {
            return Err(NativeProcessError::Fault);
        }
        let mut prepared_offset = None;
        while output.offset < output.data.len() {
            let previous_prepared_offset = prepared_offset.take();
            let (address, bytes) = output.data.unit(output.offset)?;
            let count = bytes.len();
            if matches!(output.data, CopyoutData::Poll(_) | CopyoutData::Spans(_))
                && !carrick_guest_arch::lower_half_range(address.raw(), count as u64)
            {
                return self.copy_fault(&output);
            }
            match self.copy_owner_frame(address, bytes) {
                Ok(()) => output.offset += count,
                Err(NativeProcessError::OwnerWait(wait)) => {
                    return self.begin_service_inner(
                        ServiceOperation::CarrierWork {
                            entry: OwnerEntry::Syscall,
                            demand: carrick_core_abi::service::CarrierDemand::Work,
                        },
                        None,
                        Some(wait),
                        ServicePayload::Copyout(output),
                        ServiceCompletion::Inline,
                    );
                }
                Err(NativeProcessError::Busy) => {
                    return self.begin_service_inner(
                        ServiceOperation::CarrierWork {
                            entry: OwnerEntry::Syscall,
                            demand: carrick_core_abi::service::CarrierDemand::Work,
                        },
                        None,
                        None,
                        ServicePayload::Copyout(output),
                        ServiceCompletion::Inline,
                    );
                }
                Err(NativeProcessError::NeedsSupply) => {
                    if previous_prepared_offset == Some(output.offset) {
                        return Err(NativeProcessError::Unsupported);
                    }
                    let preparation =
                        self.prepare_owner_output(carrick_core::mm::transaction::CopyoutRequest {
                            address,
                            len: carrick_guest_arch::GuestLen::new(count as u64),
                        });
                    match preparation {
                        Ok(()) => {
                            prepared_offset = Some(output.offset);
                            continue;
                        }
                        Err(NativeProcessError::OwnerWait(wait)) => {
                            return self.begin_service_inner(
                                ServiceOperation::CarrierWork {
                                    entry: OwnerEntry::Syscall,
                                    demand: carrick_core_abi::service::CarrierDemand::Work,
                                },
                                None,
                                Some(wait),
                                ServicePayload::Copyout(output),
                                ServiceCompletion::Inline,
                            );
                        }
                        Err(NativeProcessError::Busy) => {
                            return self.begin_service_inner(
                                ServiceOperation::CarrierWork {
                                    entry: OwnerEntry::Syscall,
                                    demand: carrick_core_abi::service::CarrierDemand::Work,
                                },
                                None,
                                None,
                                ServicePayload::Copyout(output),
                                ServiceCompletion::Inline,
                            );
                        }
                        Err(NativeProcessError::SupplySelected) => {
                            let (fault, sequence) = self
                                .service
                                .copyout_fault(address)
                                .ok_or(NativeProcessError::Unsupported)?;
                            return self.begin_service_inner(
                                ServiceOperation::Fault(fault),
                                Some(sequence),
                                None,
                                ServicePayload::Copyout(output),
                                ServiceCompletion::RetrySyscall,
                            );
                        }
                        Err(NativeProcessError::Fault) => return self.copy_fault(&output),
                        Err(error) => return Err(error),
                    }
                }
                Err(NativeProcessError::Fault) => return self.copy_fault(&output),
                Err(error) => return Err(error),
            }
        }
        if let Some(effect) = output.effect.as_mut() {
            effect.commit().unwrap_or_else(|_| {
                crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::PipeOutput)
            });
        }
        Ok(NativeResume::Returned(output.result))
    }

    /// Answer a copy-out whose next byte faults ([`CopyFault`]).
    fn copy_fault(
        &mut self,
        output: &OwnedCopyout<'a>,
    ) -> Result<NativeResume, NativeProcessError> {
        match output.on_fault {
            CopyFault::Prefix => Ok(entropy_copy_fault(output.offset)),
            CopyFault::TimeLeft { required } if output.offset >= required => {
                let _ = self.take_interrupted_child_wait();
                Ok(NativeResume::Returned(output.result))
            }
            CopyFault::Refuse | CopyFault::TimeLeft { .. } => Err(NativeProcessError::Fault),
        }
    }

    /// Authenticate retained adapter custody while the caller holds the graph.
    /// A service payload may be empty at the CarrierWork bridge even though
    /// the exact member still owns its separately installed IPC operation.
    fn retains_adapter_under(&self, graph: &Graph<'a, M, C>) -> bool {
        // A service parks by its link, so an installed adapter operation is
        // always its IPC owner's, with or without a service row.
        let _ = graph;
        self.source
            .zone
            .record(self.record.id)
            .has_adapter_operation()
    }

    /// Only a retained IPC operation authorizes this refusal handback. The
    /// record, not the exit's shape, decides: whenever this record retains an
    /// adapter operation (a ring call's carrier work, or a readiness set's
    /// host record), the exit retains it with its IPC owner. A native service
    /// token has its own pending row and is not an IPC pin.
    fn retains_ipc_operation(&self) -> bool {
        self.retains_adapter_under(&self.runtime.graph.lock())
    }

    /// Settle every native service exit, on every ISA, after preparation
    /// unwinds. A retained IPC operation leaves with its owner through the
    /// service checkpoint on contention ("not now", #2306), which reselects
    /// its preparation. With nothing retained the result is the exit's own,
    /// unchanged: an owner checkpoint with no pending row resumes as
    /// `NoPending` and would return to user space without running the call.
    #[inline(never)]
    pub(crate) fn settle_service_exit(
        &mut self,
        drained: DrainedServiceExit,
    ) -> Result<NativeResume, NativeProcessError> {
        let result = drained.0;
        // Validate before mutating phase or settlement state: an armed
        // `copyout_ready` must never fall through into `Ok(NoPending)` and
        // resume EL0 with its untouched `arg0` as a fake return value (#4164).
        if result.is_ok() && self.copyout_ready.is_some() {
            return Err(NativeProcessError::Quarantined);
        }
        // Preserve the owner of a refused operation. A later refusal while
        // folding a non-stale result belongs to settlement itself.
        if !matches!(&result, Err(NativeProcessError::Stale)) {
            self.service_phase = NativeServicePhase::Settlement;
        }
        if !self.retains_ipc_operation() {
            let result = result?;
            if matches!(result, NativeResume::Left(_)) && self.take_handoff_receipt().is_none() {
                return Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::HandoffAuthentication,
                ));
            }
            return Ok(result);
        }
        let result = result.map_err(|error| match error {
            NativeProcessError::ForkRefused(refusal) => refusal.error(),
            error => error,
        });
        let result = match result {
            Ok(NativeResume::RetrySyscall) => self.yield_service_checkpoint()?,
            Ok(result) => result,
            Err(
                error @ (NativeProcessError::Invalid
                | NativeProcessError::Stale
                | NativeProcessError::Quarantined
                | NativeProcessError::ServiceQuarantined(_)),
            ) => return Err(error),
            // The wrapper was decoded above; another wrapper is a codec invariant.
            Err(NativeProcessError::ForkRefused(_)) => return Err(NativeProcessError::Invalid),
            Err(
                NativeProcessError::Busy
                | NativeProcessError::Exhausted
                | NativeProcessError::OwnerWait(_)
                | NativeProcessError::GroupExitCustody,
            ) => {
                // The same IPC owner reselects preparation at its checkpoint,
                // including enrollment on an explicit owner dependency. No
                // user result or fresh syscall may replace the retained token.
                self.yield_service_checkpoint()?
            }
            Err(NativeProcessError::Fault) => self.retire_adapter_failure(NativeFailure::Fault)?,
            Err(NativeProcessError::NoMemory) => {
                self.retire_adapter_failure(NativeFailure::NoMemory)?
            }
            Err(
                NativeProcessError::Unsupported
                | NativeProcessError::NeedsSupply
                | NativeProcessError::SupplySelected,
            ) => self.retire_adapter_failure(NativeFailure::Unsupported)?,
            Err(NativeProcessError::NoChild) => {
                self.retire_adapter_failure(NativeFailure::NoChild)?
            }
        };
        if matches!(result, NativeResume::Left(_)) && self.take_handoff_receipt().is_none() {
            // The operation is still installed: an empty receipt after a
            // deferred preparation is not failed execution authentication.
            let result = self.yield_service_checkpoint()?;
            self.take_handoff_receipt()
                .ok_or(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::HandoffAuthentication,
                ))?;
            return Ok(result);
        }
        Ok(result)
    }

    /// A retained operation's terminal failure answers its errno. Linux
    /// restores a `pselect6`/`ppoll` temporary mask on every return but
    /// EINTR, so a forwarded wait mask is disarmed with the answer.
    fn retire_adapter_failure(
        &mut self,
        failure: NativeFailure,
    ) -> Result<NativeResume, NativeProcessError> {
        self.abandon_adapter_preparation();
        let answer = self.retire_adapter_result(SyscallResult::new(failure.errno()))?;
        if let Some(saved) = self.control.take_forwarded_wait_mask() {
            self.control.init_blocked(saved);
        }
        Ok(NativeResume::Returned(answer))
    }

    /// Intake may capture backing, but never waits for another guest. The
    /// owning request is visible to terminal close before its physical intake.
    #[inline(never)]
    // Called from ARM EL1 `dispatch::begin_native_service` and unit tests.
    #[allow(dead_code)]
    pub(crate) fn begin_service(
        &mut self,
        operation: ServiceOperation,
        fault_sequence: Option<core::num::NonZeroU64>,
    ) -> Result<NativeResume, NativeProcessError> {
        self.begin_service_inner(
            operation,
            fault_sequence,
            None,
            ServicePayload::None,
            ServiceCompletion::Inline,
        )
    }
    /// A completed host member must retain its exact native return owner even
    /// when carrier intake ACKs before the service wait can enroll.
    #[inline(never)]
    pub(super) fn begin_return_work(&mut self) -> Result<NativeResume, NativeProcessError> {
        let outcome = self.begin_service_inner(
            ServiceOperation::CarrierWork {
                entry: OwnerEntry::Syscall,
                demand: carrick_core_abi::service::CarrierDemand::Work,
            },
            None,
            None,
            ServicePayload::None,
            ServiceCompletion::OwnerCheckpoint,
        )?;
        if matches!(outcome, NativeResume::Left(_)) && self.take_handoff_receipt().is_none() {
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::ReturnWorkHandoff,
            ));
        }
        Ok(outcome)
    }

    /// Take this record's retained delivery, putting back on the record the
    /// operation the delivery held while its frame copy was parked. A record
    /// that cannot take it back is broken custody (`Stale`).
    #[inline(never)]
    pub(crate) fn last_selected_forced_fault(&self) -> bool {
        self.last_forced_fault
    }

    pub(crate) fn is_namespace_init(&self) -> bool {
        let graph = self.runtime.graph.lock();
        graph
            .owner
            .task(self.key)
            .is_ok_and(|task| task.metadata().namespace_pid == 1)
    }

    pub(crate) fn take_pending_signal_delivery(
        &mut self,
    ) -> Result<Option<Box<PendingSignalDelivery>>, NativeProcessError> {
        let mut graph = self.runtime.graph.lock();
        let Ok(task) = graph.owner.task_mut(self.key) else {
            return Ok(None);
        };
        let resources = task.native_mut().resources_mut();
        let Some(pending) = resources.pending_signal_deliveries.remove(&self.record) else {
            return Ok(None);
        };
        // A terminal cancellation outranks a delivery retained for its frame
        // supply (#3018). Replaying it would skip the fatal signal's own
        // selection and request again the supply the cancellation discards,
        // on every checkpoint. The cause is never cleared once published, so
        // the removal above is final.
        if resources
            .page
            .process_exit_custody()
            .cancellation()
            .is_some_and(carrick_core::terminal::ProcessCancellation::is_terminal)
        {
            return Ok(None);
        }
        Ok((signal_record_exists(self.source.zone, self.record)
            && resources.members.iter().any(|member| {
                member.record == self.record
                    && core::ptr::eq(member.control.control(), self.control)
                    && member.expected_host == pending.expected_host
            }))
        .then_some(pending))
    }

    /// Drop an owed adapter preparation on an exit that will not publish
    /// it, withdrawing its unbound selection from this CPU's lane (#3398
    /// P0-3, the model's `Abandon`; `AbandonWithoutWithdraw` orphans it).
    pub(super) fn abandon_adapter_preparation(&mut self) {
        if let Some(preparation) = self.adapter_ready.take() {
            self.cancel_unpublished_fault(preparation.service, preparation.sequence);
        }
    }

    fn cancel_unpublished_fault(&self, operation: ServiceOperation, sequence: Option<NonZeroU64>) {
        if let (ServiceOperation::Fault(_), Some(sequence)) = (operation, sequence) {
            self.cancel_copyout_fault(sequence);
        }
    }

    fn cancel_copyout_fault(&self, sequence: NonZeroU64) {
        let mm = self
            .current
            .mm
            .key
            .load(core::sync::atomic::Ordering::Acquire);
        if let Some(mm) = NonZeroU64::new(mm)
            && self
                .service
                .fault_lane()
                .is_some_and(|lane| lane.withdraw_native_demand(mm.get(), sequence.get()))
        {
            self.source.zone.release_selection(mm);
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn retain_and_defer_signal_delivery(
        &mut self,
        sig: carrick_signal_core::policy::Signal,
        info: &mut Option<carrick_syscall_abi::LinuxSiginfo>,
        action: carrick_signal_core::policy::Action,
        saved_mask: carrick_signal_core::policy::SigBlockMask,
        thread_blocked: carrick_signal_core::policy::SigBlockMask,
        deferral: SignalCopyDeferral,
    ) -> Result<(), NativeProcessError> {
        {
            let mut graph = self.runtime.graph.lock();
            let Ok(task) = graph.owner.task_mut(self.key) else {
                drop(graph);
                if let SignalCopyDeferral::Supply { sequence, .. } = deferral {
                    self.cancel_copyout_fault(sequence);
                }
                return Err(NativeProcessError::Stale);
            };
            let resources = task.native_mut().resources_mut();
            let expected_host = signal_record_exists(self.source.zone, self.record)
                .then(|| {
                    resources
                        .members
                        .iter()
                        .find(|member| {
                            member.record == self.record
                                && core::ptr::eq(member.control.control(), self.control)
                        })
                        .map(|member| member.expected_host)
                })
                .flatten();
            let Some(expected_host) = expected_host else {
                drop(graph);
                if let SignalCopyDeferral::Supply { sequence, .. } = deferral {
                    self.cancel_copyout_fault(sequence);
                }
                return Err(NativeProcessError::Stale);
            };
            let retained = Box::new(PendingSignalDelivery::new(
                expected_host,
                sig,
                info.take(),
                action,
                saved_mask,
                thread_blocked,
            ));
            // A caught signal's handler borrows execution while the wait it
            // interrupted keeps its operation (a replay receipt or an IPC
            // pin) installed on the record: the frame copy's service parks
            // by its link alone (#3368 P1), so nothing is borrowed.
            resources
                .pending_signal_deliveries
                .insert(self.record, retained);
        }
        let carrier_work = ServiceOperation::CarrierWork {
            entry: OwnerEntry::Syscall,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        };
        let (operation, sequence, owner_wait) = match deferral {
            SignalCopyDeferral::Portal(wait) => (carrier_work, None, Some(wait)),
            SignalCopyDeferral::Service => (carrier_work, None, None),
            SignalCopyDeferral::Supply { fault, sequence } => {
                (ServiceOperation::Fault(fault), Some(sequence), None)
            }
        };
        let result = self.begin_service_inner(
            operation,
            sequence,
            owner_wait,
            ServicePayload::SignalFrame,
            ServiceCompletion::Inline,
        );
        match self.finish_service_handoff(result) {
            Ok(NativeResume::Left(status)) => {
                if let Some(status) = status {
                    self.root_exit = Some(status);
                }
                Ok(())
            }
            Ok(NativeResume::Returned(_)) | Ok(NativeResume::NoPending) => {
                // The holder released before the post-enrolment probe. The
                // retained delivery stays; leave through the owner
                // checkpoint so the next entry rebuilds it under a fresh
                // lease rather than looping inside this one.
                let left = match self.begin_return_work() {
                    Ok(resume) => matches!(resume, NativeResume::Left(_)),
                    Err(error) => {
                        let _ = self.take_pending_signal_delivery();
                        return Err(error);
                    }
                };
                if !left {
                    let _ = self.take_pending_signal_delivery();
                    return Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::SignalReturnWork,
                    ));
                }
                Ok(())
            }
            Ok(_) => {
                let _ = self.take_pending_signal_delivery();
                Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::SignalDeferralOutcome,
                ))
            }
            Err(error) => {
                let _ = self.take_pending_signal_delivery();
                Err(error)
            }
        }
    }

    /// The owner refused the memory a retained signal frame needs. Mark
    /// the retained delivery so its rerun takes the frame-failure verdict
    /// (`force_delivery_fault`: SIGSEGV, or the group's end when the frame
    /// was SIGSEGV's), with that path's own custody handoff, instead of
    /// rerunning into the same refusal. A delivery teardown already removed
    /// has nothing left to refuse.
    fn refuse_signal_frame_supply(&mut self) -> Result<NativeResume, NativeProcessError> {
        let mut graph = self.runtime.graph.lock();
        if let Ok(task) = graph.owner.task_mut(self.key)
            && let Some(retained) = task
                .native_mut()
                .resources_mut()
                .pending_signal_deliveries
                .get_mut(&self.record)
        {
            retained.frame_refused = true;
        }
        Ok(NativeResume::NoPending)
    }

    pub(super) fn begin_adapter_service(
        &mut self,
        operation: ServiceOperation,
        sequence: Option<NonZeroU64>,
        identity: carrick_sched_core::object_wait::OperationIdentity,
        reply: Option<Box<carrick_el1_abi::PortalGrantSlot>>,
    ) -> Result<NativeResume, NativeProcessError> {
        let census = self
            .source
            .zone
            .record(self.record.id)
            .object_wait_census()
            .ok_or(NativeProcessError::Stale)?;
        let installed = OperationToken::new(census.operation, census.operation_generation)
            .ok_or(NativeProcessError::Stale)?;
        if installed.identity() != identity {
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::AdapterOperationIdentity,
            ));
        }
        self.begin_service_inner(
            operation,
            sequence,
            None,
            ServicePayload::Adapter(reply),
            ServiceCompletion::RetrySyscall,
        )
    }
    /// Supply the memory a refused guest copy needs (readable for an input,
    /// writable for an output), then retry the exact SVC before any effect. A refused supply becomes
    /// `EFAULT` from the copy rather than a user data-abort signal.
    pub(super) fn prepare_guest_input(
        &mut self,
        request: carrick_core::user_copy::GuestCopyRequest,
        observe: &mut dyn FnMut(carrick_personality_linux::lifecycle::InputPreparationRefusal),
    ) -> Result<LifecycleOutcome, NativeProcessError> {
        use carrick_personality_linux::lifecycle::InputPreparationRefusal;
        // Bad user ranges are an ABI fault before they can be confused
        // with an invalid owner operation or overflowing transfer record.
        if !carrick_guest_arch::lower_half_range(request.address.raw(), request.len.raw()) {
            observe(InputPreparationRefusal::Fault);
            return Ok(returned(carrick_syscall_abi::LINUX_EFAULT.guest_retval()));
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
        // A refused output (a thread exit's clear-child-tid word, #2359) is
        // prepared for the access its rerun needs: a page made only
        // readable would refuse the same write again.
        let prepared = if request.access == carrick_guest_arch::Access::Write {
            self.service.prepare_owned_write(
                &mm,
                carrick_core::mm::transaction::CopyoutRequest {
                    address: request.address,
                    len: request.len,
                },
            )
        } else {
            self.service.prepare_owned_read(&mm, request)
        };
        let (operation, sequence, wait) = match prepared {
            Ok(()) => return Ok(LifecycleOutcome::Redispatch),
            Err(NativeProcessError::Fault) => {
                observe(InputPreparationRefusal::Fault);
                return Ok(returned(carrick_syscall_abi::LINUX_EFAULT.guest_retval()));
            }
            Err(NativeProcessError::OwnerWait(wait)) => {
                observe(InputPreparationRefusal::OwnerDependency);
                (
                    ServiceOperation::CarrierWork {
                        entry: OwnerEntry::Syscall,
                        demand: carrick_core_abi::service::CarrierDemand::Work,
                    },
                    None,
                    Some(wait),
                )
            }
            Err(NativeProcessError::Busy) => {
                observe(InputPreparationRefusal::OwnerBusy);
                (
                    ServiceOperation::CarrierWork {
                        entry: OwnerEntry::Syscall,
                        demand: carrick_core_abi::service::CarrierDemand::Work,
                    },
                    None,
                    None,
                )
            }
            Err(NativeProcessError::SupplySelected) => {
                let (mut fault, sequence) = self
                    .service
                    .copyout_fault(request.address)
                    .ok_or(NativeProcessError::Unsupported)?;
                fault.access = request.access;
                (ServiceOperation::Fault(fault), Some(sequence), None)
            }
            Err(error) => return Err(error),
        };
        self.retry_guest_input(operation, sequence, wait)
    }

    // Mapping authentication and physical operand supply share the same
    // exact-member syscall retry custody. A returned portal wait already
    // identifies the owner; do not ask a different copy venue to recreate it.
    pub(super) fn retry_guest_input(
        &mut self,
        operation: ServiceOperation,
        sequence: Option<NonZeroU64>,
        wait: Option<carrick_core_abi::PortalOwnerWait>,
    ) -> Result<LifecycleOutcome, NativeProcessError> {
        let result = self.begin_service_inner(
            operation,
            sequence,
            wait,
            ServicePayload::Copyin,
            ServiceCompletion::RetrySyscall,
        )?;
        match result {
            NativeResume::RetrySyscall => Ok(LifecycleOutcome::Redispatch),
            NativeResume::Returned(result) => Ok(LifecycleOutcome::Returned {
                result,
                work: false,
            }),
            NativeResume::Left(None) => Ok(LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                result: SyscallResult::new(0),
            }),
            _ => Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::ServiceOutcome,
            )),
        }
    }

    /// Supply user memory a staged call needs, then retry its exact SVC. A
    /// refused supply is EFAULT, unless the stage gathered a write `prefix`
    /// first: that prefix is then written and its count returned.
    // Called from ARM EL1 `dispatch::begin_native_service` and unit tests.
    #[allow(dead_code)]
    pub(crate) fn begin_exec_stage_fault_service(
        &mut self,
        fault: carrick_guest_arch::FaultInfo,
        fault_sequence: Option<core::num::NonZeroU64>,
        owner_wait: Option<carrick_core_abi::PortalOwnerWait>,
        prefix: Option<(
            Box<[u8]>,
            Option<carrick_personality_linux::native_host_file::HostFileOutput>,
            NativeServiceCall<'a>,
        )>,
    ) -> Result<NativeResume, NativeProcessError> {
        self.begin_service_inner(
            ServiceOperation::Fault(fault),
            fault_sequence,
            owner_wait,
            match prefix {
                Some((record, output, call)) => ServicePayload::StagePrefix(RefusedStagePrefix {
                    record,
                    output,
                    call,
                }),
                None => ServicePayload::None,
            },
            ServiceCompletion::RetrySyscall,
        )
    }
    pub(crate) fn begin_exec_service(
        &mut self,
        payload: Box<[u8]>,
        table: Option<[u64; 3]>,
        call: NativeServiceCall<'_>,
    ) -> Result<NativeResume, NativeProcessError> {
        // The carrier's exec service resolves and checks access with exactly
        // the caller's own cwd and credentials, which the ring seals into
        // the payload from the caller's task row (#1392), and resolves a
        // descriptor `execveat` names in the caller's ring table (#1530).
        let access = match self.caller_access(call) {
            Ok(access) => access,
            Err(failure) => return Ok(failure.into_resume()),
        };
        let mut sealed = payload.into_vec();
        if let Err(error) =
            carrick_core_abi::service::seal_exec_payload_access(&mut sealed, &access, table)
        {
            return Ok(NativeResume::Returned(SyscallResult::from_errno(
                match error {
                    carrick_core_abi::service::ExecPayloadError::TooLarge => {
                        carrick_syscall_abi::LINUX_E2BIG
                    }
                    carrick_core_abi::service::ExecPayloadError::Invalid => {
                        carrick_syscall_abi::LINUX_EINVAL
                    }
                },
            )));
        }
        self.publish_exec(sealed.into_boxed_slice(), call)
    }
    /// Begin a staged exec through the same owner on every ISA, for an entry
    /// whose service settles inline (x86): the copyout drain and handoff
    /// receipt are this call's, as for [`Self::begin_host_file_call`]. The
    /// initial host root retains its filesystem custody in the carrier
    /// (#1714 option A, #2142): its request crosses unsealed and resolves
    /// under the root's own capability.
    ///
    /// External crates must enter through this drained entry rather than the
    /// crate-private undrained `begin_exec_service` helper (#4164):
    ///
    /// ```compile_fail,E0624
    /// use carrick_el1_linux::native_process_runtime::{
    ///     NativeProcessEntry, NativeProcessService, NativeServiceCall,
    /// };
    /// use carrick_guest_arch::ProcessContext;
    /// fn bypass_drain<'r, 'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>(
    ///     entry: &mut NativeProcessEntry<'r, 'a, M, C, S>,
    ///     payload: Box<[u8]>,
    ///     call: NativeServiceCall<'_>,
    /// ) {
    ///     let _ = entry.begin_exec_service(payload, None, call);
    /// }
    /// ```
    pub fn begin_exec_call(
        &mut self,
        payload: Box<[u8]>,
        table: Option<[u64; 3]>,
        call: NativeServiceCall<'_>,
    ) -> Result<NativeResume, NativeProcessError> {
        let result = if self.host_root_retains_filesystem() {
            match carrick_core_abi::service::ExecPayloadView::parse(&payload) {
                Ok(view) if view.access().is_none() => self.publish_exec(payload, call),
                _ => Ok(NativeResume::Returned(SyscallResult::from_errno(
                    carrick_syscall_abi::LINUX_EINVAL,
                ))),
            }
        } else {
            self.begin_exec_service(payload, table, call)
        };
        self.drain_and_settle_service_exit(result)
    }
    fn publish_exec(
        &mut self,
        payload: Box<[u8]>,
        call: NativeServiceCall<'_>,
    ) -> Result<NativeResume, NativeProcessError> {
        self.service_phase = NativeServicePhase::Capability;
        let capability = self
            .runtime
            .exec_capability()
            .ok_or(NativeProcessError::Stale)?;
        let descriptor = carrick_core_abi::service::ExecPayloadDescriptor::checked(
            carrick_guest_arch::GuestVa::new(payload.as_ptr().addr() as u64),
            carrick_guest_arch::GuestLen::new(payload.len() as u64),
            call.ordinal,
        )
        .ok_or(NativeProcessError::Exhausted)?;
        // A vfork parent stays suspended: this exec can still fail and
        // return to the child, which runs before its parent (clone(2)). The
        // exec commit releases it (`complete_exec_prepared`), or the exit.
        self.begin_service_inner(
            ServiceOperation::Exec {
                capability,
                payload: descriptor,
            },
            None,
            None,
            ServicePayload::Exec(payload),
            ServiceCompletion::Inline,
        )
    }
    /// Keep a carrier-retained private-mapping source for this record:
    /// `key` names the exact `mmap` retry that consumes it.
    fn stash_map_source(
        &self,
        key: carrick_personality_linux::native_host_file::NativeMapKey,
        source: carrick_core_abi::HostBackingIdentity,
        object: Option<carrick_core_abi::HostFileObjectIdentity>,
        window: bool,
    ) -> Result<(), NativeProcessError> {
        let mut graph = self.runtime.graph.lock();
        graph
            .owner
            .task_mut(self.key)
            .map_err(|_| NativeProcessError::Stale)?
            .native_mut()
            .resources_mut()
            .map_stash
            .get_or_insert_with(self.record, Default::default)
            .retain(key, source, object, window);
        Ok(())
    }

    /// Retain a bounded clock sample and its exact-MM output through transport
    /// and memory-owner waits. The caller supplies the admitted run capability;
    /// no task lookup or root-dispatch fallback can grant one here.
    pub fn begin_clock_sample(
        &mut self,
        capability: carrick_core_abi::clock::ClockCapabilityId,
        clock_id: u64,
        output: UserVa,
        ordinal: carrick_guest_arch::NativeOrdinal,
    ) -> Result<NativeResume, NativeProcessError> {
        let mut record = Box::new([0; carrick_core_abi::clock::CLOCK_RECORD_BYTES]);
        carrick_core_abi::clock::encode_sample_request(&mut record, clock_id);
        let payload = carrick_core_abi::service::ClockPayloadDescriptor::checked(
            carrick_guest_arch::GuestVa::new(record.as_ptr().addr() as u64),
            carrick_guest_arch::GuestLen::new(record.len() as u64),
            ordinal,
        )
        .ok_or(NativeProcessError::Stale)?;
        let result = self.begin_service_inner(
            ServiceOperation::Clock {
                capability,
                payload,
            },
            None,
            None,
            ServicePayload::ClockSample(PendingClockSample { record, output }),
            ServiceCompletion::Inline,
        );
        self.drain_copyout(result)
    }

    /// Stage one typed host-file crossing for the carrier venue. Fd-based
    /// calls carry no credential decision: the open description's access
    /// mode, checked by the staging step, is the authority Linux applies. A
    /// path record leads with the caller's own access context from its task
    /// row; a caller the carrier cannot check exactly (an unknown cwd, file
    /// capabilities that disagree with its fsuid) is a counted ENOSYS.
    pub(crate) fn begin_host_file_service(
        &mut self,
        record: Box<[u8]>,
        output: Option<carrick_personality_linux::native_host_file::HostFileOutput>,
        resolves_path: bool,
        map: Option<carrick_personality_linux::native_host_file::NativeMapKey>,
        chdir: bool,
        call: NativeServiceCall<'a>,
    ) -> Result<NativeResume, NativeProcessError> {
        // A path resolves under the caller's own access context (its task
        // row's credentials, umask, cwd and root), carried in the record.
        let record = if resolves_path {
            let access = match self.caller_access(call) {
                Ok(access) => access,
                Err(failure) => return Ok(failure.into_resume()),
            };
            match carrick_personality_linux::native_host_file::stamp_access_context(
                &record, &access,
            ) {
                Some(record) => record,
                // The context and path do not fit one record.
                None => {
                    return Ok(NativeResume::Returned(SyscallResult::from_errno(
                        carrick_syscall_abi::LINUX_ENAMETOOLONG,
                    )));
                }
            }
        } else {
            record
        };
        let mut record = match self.stamp_net_caller(record) {
            Ok(record) => record,
            Err(resume) => return resume,
        };
        carrick_personality_linux::native_host_file::stamp_write_file_size_limit(
            &mut record,
            || self.caller_file_size_soft_limit(),
        )?;
        self.stamp_call_serial(&mut record)?;
        self.publish_host_file(record, output, map, chdir, call)
    }

    /// A waiting call's ring serial, new at the call's own entry: the
    /// carrier keys a poll's deadline (#2414) and a socket timeout's (#2878)
    /// on it. Any other record is left as staged.
    fn stamp_call_serial(&self, record: &mut [u8]) -> Result<(), NativeProcessError> {
        if carrick_core_abi::host_file::request_parts(record).is_some_and(|(header, _, _)| {
            carrick_core_abi::host_file::call_serial_arg(header.op).is_some()
        }) && !carrick_personality_linux::native_host_file::stamp_call_serial(
            record,
            self.next_host_call_serial(),
        ) {
            return Err(NativeProcessError::Invalid);
        }
        Ok(())
    }

    /// A socket call runs under the caller's own identity (#231): its task,
    /// pid and credentials, from its task row, lead the record. Any other
    /// record is returned as staged. `Err` is the call's own answer.
    fn stamp_net_caller(
        &self,
        record: Box<[u8]>,
    ) -> Result<Box<[u8]>, Result<NativeResume, NativeProcessError>> {
        if !carrick_core_abi::host_file::request_parts(&record).is_some_and(|(header, _, _)| {
            header.op == carrick_core_abi::host_file::HostFileOp::NetSyscall
        }) {
            return Ok(record);
        }
        let caller = self
            .caller_net()
            .map_err(|errno| Ok(NativeResume::Returned(SyscallResult::from_errno(errno))))?;
        carrick_personality_linux::native_host_file::stamp_net_caller(&record, &caller)
            .ok_or(Err(NativeProcessError::Invalid))
    }

    /// A new host call's ring serial: unique within this runtime.
    fn next_host_call_serial(&self) -> carrick_core_abi::host_file::HostCallSerial {
        let raw = self
            .runtime
            .host_call_serials
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        carrick_core_abi::host_file::HostCallSerial::new(
            NonZeroU64::new(raw).unwrap_or(NonZeroU64::MIN),
        )
    }

    fn host_root_retains_filesystem(&self) -> bool {
        self.is_root_process()
            && self
                .runtime
                .graph
                .lock()
                .owner
                .task(self.key)
                .is_ok_and(|task| task.fs.is_none())
    }

    /// Retain a file call under the caller's filesystem authority. The initial
    /// host root retains its exact resource custody in the carrier.
    ///
    /// External crates must enter through this drained entry rather than the
    /// crate-private undrained `begin_host_file_service` helper (#4164):
    ///
    /// ```compile_fail,E0624
    /// use carrick_el1_linux::native_process_runtime::{
    ///     NativeProcessEntry, NativeProcessService, NativeServiceCall,
    /// };
    /// use carrick_guest_arch::ProcessContext;
    /// fn bypass_drain<'r, 'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>(
    ///     entry: &mut NativeProcessEntry<'r, 'a, M, C, S>,
    ///     record: Box<[u8]>,
    ///     call: NativeServiceCall<'a>,
    /// ) {
    ///     let _ = entry.begin_host_file_service(record, None, false, None, false, call);
    /// }
    /// ```
    pub fn begin_host_file_call(
        &mut self,
        record: Box<[u8]>,
        output: Option<carrick_personality_linux::native_host_file::HostFileOutput>,
        resolves_path: bool,
        map: Option<carrick_personality_linux::native_host_file::NativeMapKey>,
        chdir: bool,
        call: NativeServiceCall<'a>,
    ) -> Result<NativeResume, NativeProcessError> {
        let result = if self.host_root_retains_filesystem() {
            self.begin_root_host_file(record, output, map, chdir, call)
        } else {
            self.begin_host_file_service(record, output, resolves_path, map, chdir, call)
        };
        self.drain_and_settle_service_exit(result)
    }

    /// The initial host root's file call, under the resource custody the
    /// carrier retains for it.
    fn begin_root_host_file(
        &mut self,
        mut record: Box<[u8]>,
        output: Option<carrick_personality_linux::native_host_file::HostFileOutput>,
        map: Option<carrick_personality_linux::native_host_file::NativeMapKey>,
        chdir: bool,
        call: NativeServiceCall<'a>,
    ) -> Result<NativeResume, NativeProcessError> {
        {
            // The carrier retains the root's resource custody (#1714 option
            // A): it resolves paths with the root's filesystem authority and
            // stamps a write's `RLIMIT_FSIZE` from the root's own limits, so
            // its path and write records cross unstamped. Only the cwd stays
            // the host's.
            carrick_core_abi::host_file::HostFileRequestView::parse(&mut record)
                .map_err(|_| NativeProcessError::Invalid)?;
            // A socket call is the root's own as every member's is (#1906):
            // its record leads with its task row's identity, and a poll of
            // its host sockets or a socket call carries its call serial.
            let stamped = match self.stamp_net_caller(record) {
                Ok(record) => record,
                Err(resume) => return resume,
            };
            record = stamped;
            self.stamp_call_serial(&mut record)?;
            if chdir {
                call.counters.record_refusal(
                    call.ordinal,
                    carrick_core_abi::service::ServiceOrigin::Initial,
                    carrick_el1_abi::RefusalVenue::Ring,
                );
                Ok(NativeResume::Returned(SyscallResult::from_errno(
                    carrick_syscall_abi::LINUX_ENOSYS,
                )))
            } else {
                self.publish_host_file(record, output, map, chdir, call)
            }
        }
    }

    fn publish_host_file(
        &mut self,
        mut record: Box<[u8]>,
        output: Option<carrick_personality_linux::native_host_file::HostFileOutput>,
        map: Option<carrick_personality_linux::native_host_file::NativeMapKey>,
        chdir: bool,
        call: NativeServiceCall<'a>,
    ) -> Result<NativeResume, NativeProcessError> {
        let mut view = carrick_core_abi::host_file::HostFileRequestView::parse(&mut record)
            .map_err(|_| NativeProcessError::Invalid)?;
        let operation = view.header().op;
        if operation == carrick_core_abi::host_file::HostFileOp::Readlinkat {
            // This is the process PID validated for the exact calling task,
            // used only to recognize the numeric spelling of its self link.
            view.set_args([u64::from(self.current.visible_pid().unwrap_or(0)), 0, 0, 0]);
        }
        self.publish_pending_host_file(PendingHostFile {
            call,
            operation,
            record,
            output,
            map,
            chdir,
            transfer: Default::default(),
            waited: false,
        })
    }

    /// Publish one record of a host-file call, with the call's retained
    /// continuation state.
    fn publish_pending_host_file(
        &mut self,
        file: PendingHostFile<'a>,
    ) -> Result<NativeResume, NativeProcessError> {
        let record = &file.record;
        let call = file.call;
        self.service_phase = NativeServicePhase::Capability;
        let capability = self
            .runtime
            .exec_capability()
            .ok_or(NativeProcessError::Stale)?;
        let payload = carrick_core_abi::service::HostFilePayloadDescriptor::checked(
            carrick_guest_arch::GuestVa::new(record.as_ptr().addr() as u64),
            carrick_guest_arch::GuestLen::new(record.len() as u64),
            call.ordinal,
        )
        .ok_or(NativeProcessError::Exhausted)?;
        self.begin_service_inner(
            ServiceOperation::HostFile {
                capability,
                payload,
            },
            None,
            None,
            ServicePayload::HostFile(file),
            ServiceCompletion::Inline,
        )
    }

    /// The next step of a host-file call whose record's service completed
    /// (`Supplied` or `Cancelled`), when that record alone does not answer
    /// it (#2414). `None` keeps the record's own completion.
    /// - A record that waited on its member's host-readiness queue made no
    ///   effect. Once the host object is ready, the call publishes its own
    ///   record again: the same staged input (Linux reads a poll set and a
    ///   send's bytes once per call), its poll serial and its transfer,
    ///   which keep the call's deadline and the bytes it already moved. A
    ///   signal that interrupted the wait answers EINTR, or the bytes the
    ///   call already moved.
    /// - A record of a call that already waited or moved bytes, cancelled
    ///   before any effect of its own, interrupts that call the same way: a
    ///   regular-file restart would run the call again from its first byte,
    ///   and Linux never restarts a poll.
    /// - A refused record of a call that already moved bytes answers them:
    ///   they are on the wire, and a counted ENOSYS would lose them.
    /// - A socket transfer's record copies its received bytes back, then
    ///   the call continues with its next range or answers the bytes moved
    ///   ([`carrick_personality_linux::native_host_file::net_transfer_step`]).
    #[inline(never)]
    fn continue_host_file(
        &mut self,
        pending: &mut PendingService<'a>,
        result: ServiceResult,
    ) -> Result<Option<HostFileContinuation<'a>>, NativeProcessError> {
        use carrick_personality_linux::native_host_file::{self as venue, NetTransferStep};
        let waited = pending.waited_on_host_readiness();
        let Some(file) = pending.host_file.as_ref() else {
            return Ok(None);
        };
        if file.operation == carrick_core_abi::host_file::HostFileOp::ReadinessSetCtl {
            return self.continue_readiness_set(result, &file.record).map(Some);
        }
        if result == ServiceResult::Refused {
            return Ok((file.transfer.done() != 0).then(|| {
                HostFileContinuation::Returned(
                    file.transfer
                        .stopped(SyscallResult::from_errno(carrick_syscall_abi::LINUX_ENOSYS)),
                )
            }));
        }
        if carrick_core_abi::host_file::reply(&file.record).is_none() {
            let continued = waited || file.waited || file.transfer.done() != 0;
            return Ok(Some(match result {
                ServiceResult::Supplied if waited => {
                    let mut file = pending.host_file.take().ok_or(NativeProcessError::Stale)?;
                    file.record =
                        venue::request_again(&file.record).ok_or(NativeProcessError::Invalid)?;
                    file.waited = true;
                    HostFileContinuation::Publish(file)
                }
                // Linux's interrupted blocking socket call or poll: EINTR, or
                // the bytes it already moved. One that moved nothing and
                // that Linux restarts (a socket call, a read or write; never
                // a poll) is retained for the shared signal policy, which
                // restarts it under SA_RESTART on either ISA.
                ServiceResult::Cancelled if continued => {
                    if file.transfer.done() == 0 && venue::restarts_after_interrupt(&file.record) {
                        self.retain_interrupted_syscall()
                            .map_err(NativeProcessError::from)?;
                    }
                    HostFileContinuation::Returned(
                        file.transfer
                            .stopped(SyscallResult::from_errno(carrick_syscall_abi::LINUX_EINTR)),
                    )
                }
                // A first record cancelled before any effect is the venue's
                // restart; a supply without a reply or a wait is a transport
                // violation. Both keep the record's own completion.
                _ => return Ok(None),
            }));
        }
        if !venue::is_net_transfer(&file.record) {
            return Ok(None);
        }
        let mut copy_out = |address: u64, bytes: &[u8]| {
            self.copy_syscall_output(carrick_guest_arch::UserVa::new(address), bytes)
                .is_ok()
        };
        let chunk = venue::completion(&file.record, file.output).deliver(&mut copy_out);
        let step = venue::net_transfer_step(
            &file.record,
            chunk,
            file.transfer,
            result == ServiceResult::Cancelled,
        )
        .ok_or(NativeProcessError::Invalid)?;
        let (transfer, address, len, send) = match step {
            NetTransferStep::Complete(answer) => {
                // Linux raises SIGPIPE only for a send that moved nothing.
                if answer.raw() == carrick_syscall_abi::LINUX_EPIPE.guest_retval()
                    && venue::sigpipe_on_epipe(&file.record)
                {
                    carrick_personality_linux::signal::ProcessSignals::raise_sigpipe(self);
                }
                return Ok(Some(HostFileContinuation::Returned(answer)));
            }
            NetTransferStep::Next {
                transfer,
                address,
                len,
                send,
            } => (transfer, address, len, send),
        };
        let bytes = if send {
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(len)
                .map_err(|_| NativeProcessError::Exhausted)?;
            bytes.resize(len, 0);
            match self.copy_syscall_input(carrick_guest_arch::UserVa::new(address), &mut bytes) {
                Ok(()) => Some(bytes),
                // A sibling unmapped the rest of the buffer since staging:
                // the call answers what it moved, as Linux's send does.
                Err(
                    NativeProcessError::Fault
                    | NativeProcessError::Unsupported
                    | NativeProcessError::NeedsSupply,
                ) => {
                    return Ok(Some(HostFileContinuation::Returned(SyscallResult::new(
                        transfer.done() as i64,
                    ))));
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let (record, output) =
            venue::net_transfer_record(&file.record, address, len, bytes.as_deref())
                .ok_or(NativeProcessError::Invalid)?;
        let mut file = pending.host_file.take().ok_or(NativeProcessError::Stale)?;
        file.record = record;
        file.output = Some(output);
        file.transfer = transfer;
        Ok(Some(HostFileContinuation::Publish(file)))
    }
    fn finish_service_handoff(
        &mut self,
        result: Result<NativeResume, NativeProcessError>,
    ) -> Result<NativeResume, NativeProcessError> {
        let result = result?;
        if matches!(result, NativeResume::Left(_)) && self.take_handoff_receipt().is_none() {
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::HandoffAuthentication,
            ));
        }
        Ok(result)
    }

    /// Stage a native entropy call through the same owner on every ISA.
    /// Physical completion may precede enrollment, but copyout and resume still
    /// pass through the exact service continuation and its handoff receipt.
    ///
    /// External crates must enter through this drained entry rather than the
    /// crate-private undrained `begin_entropy_service` helper (#4164):
    ///
    /// ```compile_fail,E0624
    /// use carrick_el1_linux::native_process_runtime::{
    ///     NativeEntropyFlags, NativeProcessEntry, NativeProcessService,
    /// };
    /// use carrick_guest_arch::{GuestLen, ProcessContext, UserVa};
    /// fn bypass_drain<'r, 'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>(
    ///     entry: &mut NativeProcessEntry<'r, 'a, M, C, S>,
    /// ) {
    ///     let _ = entry.begin_entropy_service(
    ///         UserVa::new(0x1000),
    ///         32,
    ///         NativeEntropyFlags::from_bits_retain(0),
    ///         GuestLen::new(32),
    ///     );
    /// }
    /// ```
    ///
    /// External crates also cannot call `settle_service_exit` directly:
    ///
    /// ```compile_fail,E0624
    /// use carrick_el1_linux::native_process_runtime::{
    ///     NativeProcessEntry, NativeProcessService,
    /// };
    /// use carrick_guest_arch::ProcessContext;
    /// fn bypass_settle<'r, 'a, M: Clone, C: ProcessContext, S: NativeProcessService<'a, C, Mm = M>>(
    ///     entry: &mut NativeProcessEntry<'r, 'a, M, C, S>,
    /// ) {
    ///     let _ = entry.settle_service_exit(todo!());
    /// }
    /// ```
    pub fn begin_entropy_call(
        &mut self,
        args: NativeEntropyArgs,
    ) -> Result<NativeResume, NativeProcessError> {
        let (address, capacity, flags, requested) = native_entropy_stage(args);
        let result = self.begin_entropy_service(address, capacity, flags, requested);
        self.drain_and_settle_service_exit(result)
    }

    /// Retain bounded entropy staging until this exact ticket settles. The
    /// exact MM prepares the accessible output prefix before publication.
    pub(crate) fn begin_entropy_service(
        &mut self,
        address: UserVa,
        mut capacity: usize,
        flags: NativeEntropyFlags,
        requested: carrick_guest_arch::GuestLen,
    ) -> Result<NativeResume, NativeProcessError> {
        use carrick_core_abi::service::entropy;
        if capacity > entropy::MAX_ENTROPY_BYTES {
            return Err(NativeProcessError::Invalid);
        }
        capacity = capacity.min(usize::try_from(requested.raw()).unwrap_or(usize::MAX));
        // Invalid flags must reach the shared handler before any user-memory
        // decision. A zero-capacity request asks it only for that validation.
        if !carrick_abi::getrandom_flags_valid(flags.bits()) {
            capacity = 0;
        }
        // Permissions and COW are page-granular. Prepare each bounded piece
        // once: halving a failed whole range loses valid bytes before a fault.
        let mut prepared = 0;
        while prepared < capacity {
            let Some(next) = address.raw().checked_add(prepared as u64) else {
                break;
            };
            let count = (4096 - (next as usize & 4095)).min(capacity - prepared);
            let target = UserVa::new(next);
            match self.prepare_owner_output(carrick_core::mm::transaction::CopyoutRequest {
                address: target,
                len: carrick_guest_arch::GuestLen::new(count as u64),
            }) {
                Ok(()) => prepared += count,
                Err(NativeProcessError::Fault) => break,
                Err(NativeProcessError::Busy) => {
                    return self.begin_service_inner(
                        ServiceOperation::CarrierWork {
                            entry: OwnerEntry::Syscall,
                            demand: carrick_core_abi::service::CarrierDemand::Work,
                        },
                        None,
                        None,
                        ServicePayload::Copyin,
                        ServiceCompletion::RetrySyscall,
                    );
                }
                Err(NativeProcessError::OwnerWait(wait)) => {
                    return self.begin_service_inner(
                        ServiceOperation::CarrierWork {
                            entry: OwnerEntry::Syscall,
                            demand: carrick_core_abi::service::CarrierDemand::Work,
                        },
                        None,
                        Some(wait),
                        ServicePayload::Copyin,
                        ServiceCompletion::RetrySyscall,
                    );
                }
                Err(NativeProcessError::SupplySelected) => {
                    let (fault, sequence) = self
                        .service
                        .copyout_fault(target)
                        .ok_or(NativeProcessError::Unsupported)?;
                    return self.begin_service_inner(
                        ServiceOperation::Fault(fault),
                        Some(sequence),
                        None,
                        ServicePayload::EntropyPreparation(EntropyPreparation {
                            address,
                            prepared,
                            flags,
                            requested,
                        }),
                        ServiceCompletion::RetrySyscall,
                    );
                }
                Err(error) => return Err(error),
            }
        }
        capacity = prepared;
        let mut record =
            alloc::vec![0; entropy::ENTROPY_HEADER_BYTES + capacity].into_boxed_slice();
        entropy::encode_request(&mut record, flags.bits())
            .map_err(|_| NativeProcessError::Invalid)?;
        let payload = entropy::EntropyPayloadDescriptor::checked(
            carrick_guest_arch::GuestVa::new(record.as_ptr().addr() as u64),
            carrick_guest_arch::GuestLen::new(record.len() as u64),
        )
        .ok_or(NativeProcessError::Invalid)?;
        self.begin_service_inner(
            ServiceOperation::Entropy { payload },
            None,
            None,
            ServicePayload::Entropy {
                record,
                address,
                empty_fault: requested.raw() != 0 && capacity == 0,
            },
            ServiceCompletion::Inline,
        )
    }

    /// The caller's own `RLIMIT_FSIZE` soft limit, which the ring owns.
    pub(super) fn caller_file_size_soft_limit(&self) -> Result<u64, NativeProcessError> {
        let graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task(self.key)
            .map_err(|_| NativeProcessError::Stale)?;
        task.rlimits
            .get(carrick_abi::LINUX_RLIMIT_FSIZE as usize)
            .map(|limit| limit.rlim_cur)
            .ok_or(NativeProcessError::Stale)
    }
    /// The calling thread's encoded access context: its credentials, and
    /// its process's umask, cwd and root, all from the caller's task row.
    pub(super) fn caller_access(
        &self,
        call: NativeServiceCall<'_>,
    ) -> Result<Vec<u8>, CallerAccessFailure> {
        self.encode_caller_access().map_err(|errno| {
            if errno == carrick_syscall_abi::LINUX_ENOSYS {
                call.counters.record_refusal(
                    call.ordinal,
                    if self.is_root_process() {
                        carrick_core_abi::service::ServiceOrigin::Initial
                    } else {
                        carrick_core_abi::service::ServiceOrigin::Descendant
                    },
                    carrick_el1_abi::RefusalVenue::Ring,
                );
            }
            CallerAccessFailure(SyscallResult::from_errno(errno))
        })
    }

    /// The caller of a socket call (#231): its task key, its pid as its pid
    /// namespace sees it, and its calling thread's credentials, from its own
    /// task row.
    fn caller_net(
        &self,
    ) -> Result<carrick_core_abi::host_file::NetCaller, carrick_syscall_abi::LinuxErrno> {
        let graph = self.runtime.graph.lock();
        let stale = carrick_syscall_abi::LINUX_ESRCH;
        let task = graph.owner.task(self.key).map_err(|_| stale)?;
        let credentials = task.credentials_for(self.calling_tid).map_err(|_| stale)?;
        carrick_personality_linux::native_host_file::net_caller(
            self.key,
            task.metadata().namespace_pid,
            credentials,
        )
        .ok_or(stale)
    }

    fn encode_caller_access(&self) -> Result<Vec<u8>, carrick_syscall_abi::LinuxErrno> {
        let graph = self.runtime.graph.lock();
        let stale = carrick_syscall_abi::LINUX_ESRCH;
        let task = graph.owner.task(self.key).map_err(|_| stale)?;
        let credentials = task.credentials_for(self.calling_tid).map_err(|_| stale)?;
        let mut access = Vec::new();
        // A child whose root fork seed was refused has no known cwd: its
        // path and exec calls are left unrouted.
        task.fs
            .as_ref()
            .ok_or(carrick_syscall_abi::LINUX_ENOSYS)?
            .encode_access(credentials, task.umask, &mut access)?;
        Ok(access)
    }
    /// Store a served chdir lookup's directory as the caller's cwd: the one
    /// writer of a ring process's cwd.
    fn complete_chdir(
        &self,
        record: &[u8],
        call: NativeServiceCall<'a>,
    ) -> Result<SyscallResult, NativeProcessError> {
        let target = match carrick_personality_linux::native_host_file::chdir_target(record) {
            Ok(target) => target,
            Err(result) => return Ok(result),
        };
        let mut graph = self.runtime.graph.lock();
        let task = graph
            .owner
            .task_mut(self.key)
            .map_err(|_| NativeProcessError::Stale)?;
        let Some(fs) = task.fs.as_mut() else {
            let origin = if self.key == graph.root_key {
                carrick_core_abi::service::ServiceOrigin::Initial
            } else {
                carrick_core_abi::service::ServiceOrigin::Descendant
            };
            call.counters
                .record_refusal(call.ordinal, origin, carrick_el1_abi::RefusalVenue::Ring);
            return Ok(SyscallResult::from_errno(carrick_syscall_abi::LINUX_ENOSYS));
        };
        fs.cwd = target;
        Ok(SyscallResult::new(0))
    }
    /// Park the exact ring operation on the producer observed before its
    /// failed admission. No physical service notice is published.
    // Called from ARM EL1 `dispatch::begin_native_service` and unit tests.
    #[allow(dead_code)]
    pub(crate) fn begin_owner_service_wait(
        &mut self,
        operation: ServiceOperation,
        wait: carrick_core_abi::PortalOwnerWait,
    ) -> Result<NativeResume, NativeProcessError> {
        self.begin_service_inner(
            operation,
            None,
            Some(wait),
            ServicePayload::None,
            ServiceCompletion::Inline,
        )
    }
    #[inline(never)]
    fn begin_service_inner(
        &mut self,
        operation: ServiceOperation,
        fault_sequence: Option<core::num::NonZeroU64>,
        owner_wait: Option<carrick_core_abi::PortalOwnerWait>,
        payload: ServicePayload<'a>,
        completion: ServiceCompletion,
    ) -> Result<NativeResume, NativeProcessError> {
        // Publish into the existing boxed pending owner before descending into
        // completion. Admission's payload/manifests and rollback locals must
        // unwind before a ready reply walks four descriptor-table levels.
        let prepared = match self.prepare_service_inner(
            operation,
            fault_sequence,
            owner_wait,
            payload,
            completion.retries_syscall(),
            completion.checkpoints_owner(),
        ) {
            Ok(PreparedService::Retired(result)) => {
                self.cancel_unpublished_fault(operation, fault_sequence);
                PreparedService::Retired(result)
            }
            Ok(other) => other,
            // Every exit that does not park withdraws an unbound selection,
            // an adapter's contention included (#3398 P0-3, the model's
            // `KeepOnBusy`): its rerun re-dispatches the retained IPC
            // operation, whose copy selects again with a fresh sequence.
            Err(error) => {
                self.cancel_unpublished_fault(operation, fault_sequence);
                return Err(error);
            }
        };
        let outcome = match prepared {
            PreparedService::WithPortalWait(request, wait) => self
                .park_owner_wait(&request, wait)
                .map(ServiceParkOutcome::announced),
            PreparedService::Published(request, notice, adapter) => self.park_published_notice(
                &request,
                notice,
                adapter || completion.checkpoints_owner(),
                false,
            ),
            PreparedService::NoticeWait(request, holder, adapter) => {
                #[cfg(test)]
                {
                    let hook = super::host_test_support::SERVICE_NOTICE_WAIT_HOOK
                        .with(|hook| hook.borrow_mut().take());
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                match self.park_notice_wait(
                    &request,
                    holder,
                    adapter || completion.checkpoints_owner(),
                )? {
                    NoticeParkOutcome::Resumed(result) => Ok(ServiceParkOutcome::announced(result)),
                    NoticeParkOutcome::Published(notice, defer_completion) => {
                        let resumed = self
                            .park_published_notice(&request, notice, defer_completion, true)?
                            .mark_host_work(self.current);
                        Ok(ServiceParkOutcome::announced(resumed))
                    }
                }
            }
            PreparedService::Retired(result) => Ok(ServiceParkOutcome::announced(result)),
        }?;
        Ok(outcome.discharge_for_entry(self.exit_venue, self.current, self.record.id))
    }

    #[inline(never)]
    fn prepare_service_inner(
        &mut self,
        operation: ServiceOperation,
        fault_sequence: Option<core::num::NonZeroU64>,
        owner_wait: Option<carrick_core_abi::PortalOwnerWait>,
        payload: ServicePayload<'a>,
        retry_syscall_after_supply: bool,
        checkpoints_owner: bool,
    ) -> Result<PreparedService, NativeProcessError> {
        self.service_phase = NativeServicePhase::Payload;
        let (payload, entropy_preparation, stage_prefix) = match payload {
            ServicePayload::EntropyPreparation(preparation) => {
                (ServicePayload::Copyin, Some(preparation), None)
            }
            ServicePayload::StagePrefix(prefix) => (ServicePayload::None, None, Some(prefix)),
            payload => (payload, None, None),
        };
        let signal_frame = matches!(&payload, ServicePayload::SignalFrame);
        let copyin = matches!(
            &payload,
            ServicePayload::Copyin | ServicePayload::SignalFrame
        );
        let mut reserved_reply = None;
        let (payload, copyout, adapter) = match payload {
            ServicePayload::Copyin | ServicePayload::SignalFrame => {
                (ServicePayload::None, None, false)
            }
            ServicePayload::Copyout(output) => {
                (ServicePayload::None, Some(Box::new(output)), false)
            }
            ServicePayload::Adapter(reply) => {
                reserved_reply = reply;
                (ServicePayload::None, None, true)
            }
            // A readiness set's carrier record (#1051): the set's IPC
            // operation stays retained on this record across the service,
            // exactly as an adapter's does, and the service parks under it.
            ServicePayload::HostFile(file)
                if file.operation == carrick_core_abi::host_file::HostFileOp::ReadinessSetCtl =>
            {
                if !self
                    .source
                    .zone
                    .record(self.record.id)
                    .has_adapter_operation()
                {
                    return Err(NativeProcessError::Stale);
                }
                (ServicePayload::HostFile(file), None, true)
            }
            payload => (payload, None, false),
        };
        // Clock admission requires the retained operation and exact reply storage.
        let (payload, clock_sample) = match (operation, payload) {
            (ServiceOperation::Clock { payload, .. }, ServicePayload::ClockSample(sample))
                if payload.address().raw() == sample.record.as_ptr().addr() as u64 =>
            {
                (ServicePayload::None, Some(sample))
            }
            (ServiceOperation::Clock { .. }, _) | (_, ServicePayload::ClockSample(_)) => {
                return Err(NativeProcessError::Stale);
            }
            (_, payload) => (payload, None),
        };
        let (exec_payload, host_file, entropy) = match (operation, payload) {
            (ServiceOperation::Exec { .. }, ServicePayload::Exec(payload)) => {
                (Some(payload), None, None)
            }
            (ServiceOperation::HostFile { .. }, ServicePayload::HostFile(pending)) => {
                (None, Some(pending), None)
            }
            (
                ServiceOperation::Entropy { payload },
                ServicePayload::Entropy {
                    record,
                    address,
                    empty_fault,
                },
            ) if payload.address().raw() == record.as_ptr().addr() as u64
                && payload.length().raw() == record.len() as u64 =>
            {
                (None, None, Some((record, address, empty_fault)))
            }
            // A clock request reaches here only with its retained sample above.
            (
                ServiceOperation::Exec { .. }
                | ServiceOperation::HostFile { .. }
                | ServiceOperation::Entropy { .. },
                _,
            )
            | (
                _,
                ServicePayload::Exec(_)
                | ServicePayload::HostFile(_)
                | ServicePayload::Entropy { .. },
            ) => {
                return Err(NativeProcessError::Stale);
            }
            (_, ServicePayload::None) => (None, None, None),
            (
                _,
                ServicePayload::Copyout(_)
                | ServicePayload::Copyin
                | ServicePayload::SignalFrame
                | ServicePayload::Adapter(_)
                | ServicePayload::EntropyPreparation(_)
                | ServicePayload::ClockSample(_)
                | ServicePayload::StagePrefix(_),
            ) => {
                return Err(NativeProcessError::Stale);
            }
        };
        self.service_phase = NativeServicePhase::Member;
        let mut closing_wait = None;
        let member = {
            let mut graph = self.runtime.graph.lock();
            if graph.has_member_wait(&self.record) {
                // Process close can wake an exact retained service or signal
                // wait directly into an already captured SVC or IRQ entry.
                // Settle a service; discard a signal wait whose syscall can no
                // longer return; then retire before this entry publishes work.
                // A wait without terminal authority remains broken custody.
                if graph.pending.has_exit(&self.key) {
                    closing_wait = Some(if let Some(pending) = graph.service_wait(&self.record) {
                        if !core::ptr::eq(pending.control.control(), self.control) {
                            return Err(NativeProcessError::ServiceQuarantined(
                                NativeServiceQuarantine::RetainedServiceControl,
                            ));
                        }
                        ClosingMemberWait::Service
                    } else {
                        graph.remove_signal_wait(&self.record).ok_or(
                            NativeProcessError::ServiceQuarantined(
                                NativeServiceQuarantine::RetainedSignalWaitMissing,
                            ),
                        )?;
                        ClosingMemberWait::Signal
                    });
                    None
                } else {
                    // IPC keeps its separately retained operation on refusal.
                    // A bridge owns the executing exact member and cannot also
                    // have an outstanding suspended operation on that member.
                    return Err(
                        if adapter
                            || (matches!(operation, ServiceOperation::CarrierWork { .. })
                                && self.retains_adapter_under(&graph))
                        {
                            NativeProcessError::Busy
                        } else {
                            NativeProcessError::ServiceQuarantined(
                                NativeServiceQuarantine::MemberWaitInstalled,
                            )
                        },
                    );
                }
            } else {
                let resources = graph
                    .owner
                    .task(self.key)
                    .map_err(|_| NativeProcessError::Stale)?
                    .native()
                    .resources();
                let member = resources
                    .members
                    .iter()
                    .find(|member| {
                        member.record == self.record
                            && core::ptr::eq(member.control.control(), self.control)
                    })
                    .ok_or(NativeProcessError::Stale)?;
                Some((resources.page, member.control.clone(), resources.mm.clone()))
            }
        };
        let Some((page, control, mm)) = member else {
            return match closing_wait {
                Some(ClosingMemberWait::Service) => self
                    .settle_retained_service_for_closing_entry()
                    .map(PreparedService::Retired),
                Some(ClosingMemberWait::Signal) => {
                    let proof = self.closing_proof()?;
                    self.settle_closing_slot(
                        Closing::ForbidInstalled(NativeServiceQuarantine::SignalWaitAdapter),
                        proof,
                    )?;
                    self.retire_closing_entry().map(PreparedService::Retired)
                }
                None => Err(NativeProcessError::Stale),
            };
        };
        self.service_phase = NativeServicePhase::Birth;
        let birth =
            match control
                .service
                .bound_birth(self.key, self.binding.thread_generation, self.record)
            {
                Ok(birth) => {
                    // Rehome moves an idle birth to a new exact record. Bind
                    // its quiescent queue after releasing the graph guard,
                    // preserving the existing service-queue -> graph order.
                    bind_member_service_queue(self.source.zone, self.record)?;
                    birth
                }
                Err(ServiceError::Busy) => {
                    // Fork binds a child's service cell at publication. The root
                    // and an authenticated unbound member use this same owner. Its first exact
                    // registered operation binds the same retained capability.
                    self.service_phase = NativeServicePhase::Mm;
                    let handle = self.service.service_mm_handle(&mm)?;
                    self.service_phase = NativeServicePhase::Bind;
                    bind_member_service(
                        self.source.zone,
                        self.key,
                        if self.is_root_process() {
                            carrick_core_abi::service::ServiceOrigin::Initial
                        } else {
                            carrick_core_abi::service::ServiceOrigin::Descendant
                        },
                        self.record,
                        self.binding.thread_generation,
                        control.control(),
                        handle,
                    )?;
                    self.service_phase = NativeServicePhase::Birth;
                    control
                        .service
                        .bound_birth(self.key, self.binding.thread_generation, self.record)
                        .map_err(|error| {
                            service_protocol_error(
                                error,
                                NativeServiceQuarantine::ServiceBirthReadBusy,
                            )
                        })?
                }
                Err(error) => {
                    return Err(service_protocol_error(
                        error,
                        NativeServiceQuarantine::ServiceBirthProbeBusy,
                    )
                    .into());
                }
            };
        self.service_phase = NativeServicePhase::Unspecified;
        let exec_successor = matches!(operation, ServiceOperation::Exec { .. })
            .then(|| {
                self.runtime
                    .zone
                    .mm_issuer()
                    .allocate()
                    .and_then(|mm| carrick_core_abi::ReservationMm::new(mm.raw().get()))
                    .ok_or(NativeProcessError::Exhausted)
                    .and_then(|mm| self.service.prepare_exec_successor_slot(mm))
            })
            .transpose()?;
        let carrier_continuation =
            matches!(operation, ServiceOperation::CarrierWork { .. }).then(|| {
                if self.owns_parked_operation() {
                    CarrierContinuation::Parked(self.key)
                } else {
                    CarrierContinuation::Completed(SyscallResult::new(
                        self.words.syscall_return() as i64
                    ))
                }
            });
        // A selected fault's request carries its own slot: its selection
        // (#3393) and, for a backing supply, the reply.
        let mut reply = match operation {
            ServiceOperation::Fault(_) if fault_sequence.is_some() => {
                Some(PendingServiceReply::Fault(FaultReply::new(
                    match reserved_reply.take() {
                        Some(reply) => reply,
                        // An adapter's copy reserves its reply before it selects.
                        None if adapter => return Err(NativeProcessError::Stale),
                        None => {
                            FallibleBox::<carrick_el1_abi::PortalGrantSlot>::try_reserve()?.zeroed()
                        }
                    },
                    self.source.zone,
                )))
            }
            ServiceOperation::Exec { .. } => Some(PendingServiceReply::Exec(
                FallibleBox::<ExecSuccessorManifest>::try_reserve()?.zeroed(),
            )),
            _ => None,
        };
        // The selection leaves this CPU's lane with its request (#3393).
        if let (Some(sequence), Some(PendingServiceReply::Fault(reply))) =
            (fault_sequence, &mut reply)
        {
            let mm = self
                .current
                .mm
                .key
                .load(core::sync::atomic::Ordering::Acquire);
            let counted = core::num::NonZeroU64::new(mm).ok_or(NativeProcessError::Stale)?;
            // The lane's count moves with the selection. If binding fails,
            // the lane guard releases it only if it withdraws the selection.
            let release = |mm| reply.release.release_selection(mm);
            if self
                .service
                .fault_lane()
                .and_then(|lane| lane.lane_selection(counted, sequence, &release))
                .and_then(|selection| selection.bind_into(&reply.slot))
                .is_none()
            {
                return Err(NativeProcessError::Stale);
            }
            reply.bound = Some((counted, sequence));
        }
        self.service_phase = NativeServicePhase::Park;
        let owner_queue = owner_wait
            .map(|_| {
                let key =
                    ObjectWaitKey::native_service(self.record).ok_or(NativeProcessError::Stale)?;
                self.source
                    .zone
                    .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    })
                    .map_err(|_| NativeProcessError::Stale)
            })
            .transpose()?;
        // Claim acquisition refuses only on counter overflow, not contention.
        let claim = carrick_core::terminal::NativeServiceClaim::acquire(page).map_err(|_| {
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::ClaimOverflow)
        })?;
        self.service_phase = NativeServicePhase::Publication;
        let mut closing = false;
        let published = {
            let graph = self.runtime.graph.lock();
            if !claim.admitted() {
                // Close publishes its gate and pending operation under this
                // lock. A terminal gate without that owner is broken custody.
                closing = graph.pending.has_exit(&self.key);
                Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::ClosedGateNoExitRow,
                ))
            } else if graph.has_member_wait(&self.record) {
                Err(
                    if adapter
                        || (matches!(operation, ServiceOperation::CarrierWork { .. })
                            && self.retains_adapter_under(&graph))
                    {
                        NativeProcessError::Busy
                    } else {
                        NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::MemberWaitInstalled,
                        )
                    },
                )
            } else if let Some(wait) = owner_wait {
                self.control
                    .service
                    .begin_owner_wait(birth, self.binding.generation, operation, wait)
                    .map_err(|error| {
                        service_protocol_error(error, NativeServiceQuarantine::OwnerWaitPublishBusy)
                            .into()
                    })
            } else {
                self.control
                    .service
                    .publish_with_reply(
                        birth,
                        self.binding.generation,
                        operation,
                        fault_sequence,
                        reply.as_ref().map(PendingServiceReply::address),
                    )
                    .map_err(|error| {
                        service_protocol_error(error, NativeServiceQuarantine::ServicePublishBusy)
                            .into()
                    })
            }
        };
        let request = match published {
            Ok(request) => request,
            Err(error) => {
                drop(owner_queue);
                self.release_service_claim(claim)?;
                if closing {
                    // No request reached the transport. Cancel the exact
                    // retained IPC owner before terminal retirement: the
                    // scheduler deliberately requeues records with operations
                    // still attached, and their endpoint pins must not leak.
                    let proof = self.closing_proof()?;
                    self.settle_closing_slot(Closing::CancelInstalled, proof)?;
                    return self.retire_closing_entry().map(PreparedService::Retired);
                }
                return Err(error);
            }
        };
        if let Some(PendingServiceReply::Exec(manifest)) = reply.as_mut() {
            **manifest = ExecSuccessorManifest::propose(
                request.identity,
                exec_successor
                    .as_ref()
                    .ok_or(NativeProcessError::Stale)?
                    .mm(),
                exec_successor
                    .as_ref()
                    .ok_or(NativeProcessError::Stale)?
                    .root_generation(),
            );
        }
        #[cfg(test)]
        super::host_test_support::model_stop(
            carrick_model::service_park_view::ParkStop::Began,
            self.runtime,
            self.record,
            Some(request.identity.sequence.get()),
        );
        // The service parks by its link alone (#3368 P1): whatever the
        // owner holds in the record's operation slot (an IPC adapter's
        // operation, a woken edit's replay receipt, or nothing) stays there.
        self.runtime.graph.lock().insert_member_wait(
            self.record,
            MemberWait::Service(Box::new(PendingService {
                reply,
                _exec_payload: exec_payload,
                host_file,
                entropy,
                entropy_preparation,
                stage_prefix,
                fault_reply_cancelling: false,
                exec_fatal_signal: core::sync::atomic::AtomicU8::new(0),
                clock_sample,
                copyout,
                copyin,
                signal_frame,
                adapter,
                link: None,
                exec_successor,
                retry_syscall_after_supply,
                carrier_continuation,
                request,
                wait: owner_wait,
                notice_wait: None,
                checkpoints_owner,
                claim,
                control,
            })),
        );
        drop(owner_queue);
        // Intake can run before park enrollment. Publish the exact temporary
        // continuation before its notice, preserving a host member's permanent
        // execution ownership. The service cell authenticates this record/MM.
        let entry = if retry_syscall_after_supply || signal_frame {
            OwnerEntry::Syscall
        } else {
            match operation {
                ServiceOperation::Fault(_) | ServiceOperation::Exception(_) => {
                    OwnerEntry::Exception
                }
                ServiceOperation::CarrierWork { entry, .. } => entry,
                _ => OwnerEntry::Syscall,
            }
        };
        // SAFETY: this admitted lane owns the exact running record, and its
        // retained service has been published before exposing the notice.
        unsafe {
            self.source
                .zone
                .record(self.record.id)
                .publish_owner_continuation(entry);
        }
        if let Some(wait) = owner_wait {
            return Ok(PreparedService::WithPortalWait(request, wait));
        }
        self.service_phase = NativeServicePhase::Notice;
        let notice =
            match publish_service_notice(&self.current.service_notice, request.identity.into()) {
                Ok(notice) => notice,
                Err(carrick_core_abi::service::ServiceNoticeBusy::Held(holder)) => {
                    if let Some(pending) = self.runtime.graph.lock().service_wait_mut(&self.record)
                    {
                        pending.notice_wait = Some(holder);
                        return Ok(PreparedService::NoticeWait(request, holder, adapter));
                    }
                    return self.abort_unpublished_service(request, NativeProcessError::Stale);
                }
                Err(carrick_core_abi::service::ServiceNoticeBusy::Duplicate(_)) => {
                    return self.abort_unpublished_service(
                        request,
                        NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::NoticePublishDuplicate,
                        ),
                    );
                }
                Err(carrick_core_abi::service::ServiceNoticeBusy::Corrupt) => {
                    return self.abort_unpublished_service(
                        request,
                        NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::NoticePublishBusy,
                        ),
                    );
                }
            };
        #[cfg(test)]
        super::host_test_support::run_service_published_hook(self.runtime as *const _ as usize);
        Ok(PreparedService::Published(request, notice, adapter))
    }

    /// Retire or reject an installed IPC adapter operation before terminal
    /// member retirement. When a closing service continuation already
    /// published `OwnerContinuation` onto this record, preserve that terminal
    /// continuation across `retire_adapter_result`'s user-return cleanup so
    /// `resume_pending_lifecycle` consumes it cleanly.
    pub(super) fn settle_closing_slot(
        &mut self,
        closing: Closing,
        proof: ClosingProof,
    ) -> Result<(), NativeProcessError> {
        let ClosingProof { _closed_gate: () } = proof;
        #[cfg(test)]
        super::host_test_support::model_stop(
            carrick_model::service_park_view::ParkStop::Settled,
            self.runtime,
            self.record,
            None,
        );
        let record = self.source.zone.record(self.record.id);
        if !record.has_adapter_operation() {
            return Ok(());
        }
        match closing {
            Closing::ForbidInstalled(quarantine) => {
                Err(NativeProcessError::ServiceQuarantined(quarantine))
            }
            Closing::CancelInstalled => {
                let continuation = match record.resume_disposition() {
                    carrick_sched_core::object_wait::ResumeDisposition::OwnerContinuation(
                        entry,
                    ) => Some(entry),
                    _ => None,
                };
                self.retire_adapter_result(SyscallResult::new(0))?;
                self.abandon_adapter_preparation();
                if let Some(entry) = continuation {
                    // SAFETY: this admitted lane still owns the exact closing
                    // record and restores the terminal continuation published
                    // by `finish_service` before `resume_pending_lifecycle`.
                    unsafe {
                        self.source
                            .zone
                            .record(self.record.id)
                            .publish_owner_continuation(entry);
                    }
                }
                Ok(())
            }
        }
    }

    /// A terminal close may wake an exact retained service into a newer SVC
    /// or IRQ frame before the ordinary owner checkpoint consumes the old
    /// service. The old service remains authoritative: finish it once, then
    /// retire through the existing close transaction without publishing the
    /// newer operation.
    #[inline(never)]
    fn settle_retained_service_for_closing_entry(
        &mut self,
    ) -> Result<NativeResume, NativeProcessError> {
        match self
            .resume_service()
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::RetainedServiceMissing,
            ))?? {
            NativeResume::NoPending => {}
            deferred @ NativeResume::Left(_) => {
                if let Some(cause) = self.take_run_failure() {
                    self.handoff = None;
                    return Err(
                        crate::native_run_failure::native_process_error_from_run_failure(
                            cause.reason,
                        ),
                    );
                }
                return Ok(deferred);
            }
            _ => {
                return Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::RetainedServiceUnexpectedResume,
                ));
            }
        }
        let outcome = self.resume_pending_lifecycle();
        if let Some(cause) = self.take_run_failure() {
            self.handoff = None;
            return Err(
                crate::native_run_failure::native_process_error_from_run_failure(cause.reason),
            );
        }
        let outcome = outcome.ok_or(NativeProcessError::ServiceQuarantined(
            NativeServiceQuarantine::RetainedLifecycleMissing,
        ))?;
        match outcome {
            LifecycleOutcome::HostCustody => {
                if self.yield_terminal_host_custody().is_err() {
                    return Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::RetainedHostCustody,
                    ));
                }
                Ok(NativeResume::Left(None))
            }
            LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                ..
            } if self.handoff.is_some() => Ok(NativeResume::Left(self.take_root_exit())),
            _ => Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::RetainedLifecycleOutcome,
            )),
        }
    }

    /// This member's pending service's link, while its park is pending.
    #[inline(never)]
    fn service_link(&self) -> Option<ServiceLink> {
        self.runtime
            .graph
            .lock()
            .service_wait(&self.record)
            .and_then(|pending| pending.link)
    }

    /// Mint the [`ClosingProof`] for this lane's record: its service park
    /// ended and no service row is left for it. Anything else is the
    /// terminal-release fatal: a closing owner runs only after its service
    /// was woken and consumed.
    #[inline(never)]
    pub(super) fn closing_proof(&self) -> Result<ClosingProof, NativeProcessError> {
        self.require_service_park_ended(NativeServiceQuarantine::TerminalServiceParked)?;
        if self
            .runtime
            .graph
            .lock()
            .service_wait(&self.record)
            .is_some()
        {
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::TerminalServiceParked,
            ));
        }
        Ok(ClosingProof { _closed_gate: () })
    }

    /// The 4.2 fatals' one precondition (#3368 P1): a `SERVICE_PARK` flag
    /// still set on this lane's own record after its service was woken and
    /// consumed. Callers run only past that consume (the exec adoption in
    /// the exec service's resume, a terminal retire on the lane), so a set
    /// flag there is a broken invariant.
    #[inline(never)]
    pub(super) fn require_service_park_ended(
        &self,
        quarantine: NativeServiceQuarantine,
    ) -> Result<(), NativeProcessError> {
        if self.source.zone.record(self.record.id).service_parked() {
            return Err(NativeProcessError::ServiceQuarantined(quarantine));
        }
        Ok(())
    }

    /// Record (or clear) the pending service's link in its row.
    #[inline(never)]
    fn record_service_link(&self, link: Option<ServiceLink>) {
        if let Some(pending) = self.runtime.graph.lock().service_wait_mut(&self.record) {
            pending.link = link;
        }
    }

    /// The model's `Repark`: a woken or held service that parks again under
    /// its same row first ends its pending link, and that link's obligation
    /// is discharged into the row it keeps. Nothing pending: no change.
    #[inline(never)]
    fn repark_pending_service(&self) -> Result<(), NativeProcessError> {
        let Some(link) = self.service_link() else {
            return Ok(());
        };
        let obligation = carrick_core::wait::consume_service_record(
            self.source.zone,
            self.source.slot,
            self.source.zone.record(self.record.id).identity(),
            link,
        )
        .map_err(|_| NativeProcessError::Stale)?;
        self.record_service_link(None);
        obligation
            .discharge(|record, sequence| {
                self.runtime
                    .graph
                    .lock()
                    .service_wait(&record)
                    .is_some_and(|pending| pending.request.identity.sequence == sequence)
            })
            .map(|_| ())
            .map_err(|_| NativeProcessError::Stale)
    }

    /// A park that a host request or a ready completion closed: keep the
    /// service pending without a queue link, so this record still reaches
    /// its native resume through the owner checkpoint.
    #[inline(never)]
    fn hold_service(
        &self,
        request: &ServiceRequest,
        queue: ObjectWaitKey,
    ) -> Result<(), NativeProcessError> {
        let link = carrick_core::wait::hold_service_record(
            self.source.zone,
            self.source.slot,
            self.source.zone.record(self.record.id).identity(),
            request.identity.sequence,
            queue,
        )
        .map_err(|_| {
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::RetainOperation)
        })?;
        self.record_service_link(Some(link));
        #[cfg(test)]
        super::host_test_support::model_stop(
            carrick_model::service_park_view::ParkStop::Held,
            self.runtime,
            self.record,
            Some(request.identity.sequence.get()),
        );
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn hold_adapter_work_for_test(
        &mut self,
        operation: ServiceOperation,
    ) -> Result<(), NativeProcessError> {
        let PreparedService::Published(request, notice, true) = self.prepare_service_inner(
            operation,
            None,
            None,
            ServicePayload::Adapter(None),
            true,
            false,
        )?
        else {
            return Err(NativeProcessError::Stale);
        };
        let queue = ObjectWaitKey::native_service(self.record).ok_or(NativeProcessError::Stale)?;
        let held = self.hold_service(&request, queue);
        // The fixture stages an unlinked park so the contended drain can
        // perform the handoff itself.
        notice.consume();
        held
    }

    // The caller retains the request snapshot through nested completion. Borrow
    // its full birth/MM identity instead of retaining another aggregate copy.
    #[inline(never)]
    pub(super) fn park_service(
        &mut self,
        request: &ServiceRequest,
        defer_completion: bool,
    ) -> Result<NativeResume, NativeProcessError> {
        self.service_phase = NativeServicePhase::Park;
        use carrick_sched_core::object_wait::ObjectWaitError;
        let zone = self.source.zone;
        let key = ObjectWaitKey::native_service(self.record).ok_or(NativeProcessError::Stale)?;
        // These queues are bound as guest-owned queues at birth. A host
        // continuation domain may not take over a native member's operation.
        if zone.completion_enabled(key) {
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::HostCompletionQueue,
            ));
        }
        self.repark_pending_service()?;
        let entry = match request.operation {
            _ if self
                .runtime
                .graph
                .lock()
                .service_wait(&self.record)
                .is_some_and(|pending| pending.reenters_at_syscall()) =>
            {
                OwnerEntry::Syscall
            }
            ServiceOperation::Fault(_) | ServiceOperation::Exception(_) => OwnerEntry::Exception,
            ServiceOperation::Crossing { .. }
            | ServiceOperation::Exec { .. }
            | ServiceOperation::HostFile { .. }
            | ServiceOperation::Entropy { .. }
            | ServiceOperation::Clock { .. } => OwnerEntry::Syscall,
            ServiceOperation::CarrierWork { entry, .. } => entry,
        };
        let mut completion = None;
        let mut completed_pending = None;
        let mut failure = None;
        let mut deferred = false;
        let parked = carrick_core::wait::park_service_link_record(
            zone,
            self.source.slot,
            carrick_core::wait::ServiceParkRequest::owner(
                key,
                // SAFETY: the save_context closure below probes completion,
                // cancellation and service ownership under this same queue.
                unsafe { carrick_core::wait::OwnerProbeUnderQueueLock::for_save_context_probe() },
            ),
            request.identity.sequence,
            entry,
            &|_| {},
            || {
                let (interruptible, exec) =
                    self.runtime.graph.lock().service_wait(&self.record).map_or(
                        (false, false),
                        |pending| {
                            (
                                pending.signal_interruptible(),
                                matches!(pending.request.operation, ServiceOperation::Exec { .. }),
                            )
                        },
                    );
                if (((interruptible && self.signal_interrupts_current())
                    || (exec && self.latch_default_terminating_exec_signal()))
                    || self.runtime.graph.lock().pending.has_exit(&self.key))
                    && let Err(error) = self.control.service.cancel(request.identity)
                {
                    failure = Some(service_protocol_error(
                        error,
                        NativeServiceQuarantine::ParkCancelBusy,
                    ));
                    return Err(ObjectWaitError::Stale);
                }
                if defer_completion {
                    match self.control.service.completion_ready(request.identity) {
                        Ok(true) => {
                            deferred = true;
                            return Err(ObjectWaitError::Changed);
                        }
                        Ok(false) | Err(ServiceError::Busy) => {}
                        Err(error) => {
                            failure = Some(service_protocol_error(
                                error,
                                NativeServiceQuarantine::ParkReadyBusy,
                            ));
                            return Err(ObjectWaitError::Stale);
                        }
                    }
                } else {
                    match self.control.service.consume(request.identity) {
                        Ok(result) => {
                            if let ServiceResult::Wait(wait) = result {
                                let mut graph = self.runtime.graph.lock();
                                let Some(pending) = graph.service_wait_mut(&self.record) else {
                                    failure = Some(NativeFailure::Stale);
                                    return Err(ObjectWaitError::Stale);
                                };
                                pending.wait = Some(wait);
                            } else {
                                completed_pending =
                                    self.runtime.graph.lock().remove_service_wait(&self.record);
                            }
                            completion = Some(result);
                            return Err(ObjectWaitError::Changed);
                        }
                        Err(ServiceError::Busy) => {}
                        Err(error) => {
                            failure = Some(service_protocol_error(
                                error,
                                NativeServiceQuarantine::ParkConsumeBusy,
                            ));
                            return Err(ObjectWaitError::Stale);
                        }
                    }
                }
                // SAFETY: this slot still owns the exact OnCpu record.
                unsafe {
                    *zone.record(self.record.id).ctx_mut() = *self.words;
                }
                Ok((self.record.id, false))
            },
            || true,
            link_service_row(self.runtime, self.record),
        );
        let parked = match parked {
            Ok(parked) => Some(parked),
            Err(error) => {
                // A host request closed park admission for this running
                // record (#1467). That is contention, not a broken invariant:
                // keep the service pending on the record and leave through
                // the owner checkpoint, so the slot's exit honours the
                // request and the next owner entry reparks.
                let host_contended = error == ObjectWaitError::Occupied
                    && failure.is_none()
                    && completion.is_none()
                    && !deferred
                    && self.host_requested_current();
                if host_contended || deferred {
                    self.hold_service(request, key)?;
                }
                if host_contended {
                    return Ok(self.yield_service_checkpoint_as(entry)?);
                }
                if error != ObjectWaitError::Changed && failure.is_none() {
                    return Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::ServiceParkRefused(error),
                    ));
                }
                None
            }
        };
        if let Some(error) = failure {
            return Err(error.into());
        }
        if deferred {
            return Ok(self.yield_service_checkpoint()?);
        }
        if let Some(result) = completion {
            return match result {
                ServiceResult::Wait(wait) => self.park_owner_wait(request, wait),
                _ => self.finish_service(
                    request,
                    result,
                    completed_pending.ok_or(NativeProcessError::Stale)?,
                ),
            };
        }
        let mut parked = parked.ok_or(NativeProcessError::ServiceQuarantined(
            NativeServiceQuarantine::ParkResultMissing,
        ))?;
        self.handoff = parked.take_receipt();
        Ok(NativeResume::Left(None))
    }

    /// Whether a host requester holds this lane's exact running record: its
    /// OnCpuRequested claim on this slot refuses every new park.
    pub(super) fn host_requested_current(&self) -> bool {
        carrick_core::entry::host_requested_running(self.binding, self.source, self.record.id)
    }

    /// A supply that won before enrollment is ready work, not a reason to
    /// finish under the IPC dispatch stack. The exact record keeps its token.
    #[inline(never)]
    pub(super) fn yield_service_checkpoint(&mut self) -> Result<NativeResume, NativeFailure> {
        self.yield_service_checkpoint_as(OwnerEntry::Syscall)
    }

    /// Test seam: a host requester acting between the requeue and the
    /// receipt it licenses.
    fn yield_receipt_race(&self) {
        #[cfg(test)]
        if let Some(hook) = self.runtime.yield_receipt_race_hook.lock().take() {
            hook();
        }
    }

    /// Contention is "not now" (#2306): keep this running member's owner
    /// continuation for `entry` and leave through its run queue, whose next
    /// selection reruns the owner checkpoint. A retained object operation
    /// leaves with it; without one, the record is requeued exactly as a host
    /// request on a refused park is (#1467).
    pub(super) fn yield_owner_checkpoint(
        &mut self,
        entry: OwnerEntry,
    ) -> Result<NativeResume, NativeFailure> {
        if self.source.zone.record(self.record.id).holds_custody() {
            return self.yield_service_checkpoint_as(entry);
        }
        // SAFETY: this admitted lane still owns this exact OnCpu record.
        unsafe {
            let record = self.source.zone.record(self.record.id);
            *record.ctx_mut() = *self.words;
            record.publish_owner_continuation(entry);
        }
        self.yield_retained_wait(self.record.id)?;
        Ok(NativeResume::Left(None))
    }

    /// Leave through the owner checkpoint that resumes `entry`'s service.
    #[inline(never)]
    pub(super) fn yield_service_checkpoint_as(
        &mut self,
        entry: OwnerEntry,
    ) -> Result<NativeResume, NativeFailure> {
        let start = carrick_core::entry::prepare_handoff(self.binding, self.source, self.record.id)
            .ok_or(NativeFailure::Stale)?;
        // SAFETY: this exact admitted record is still held by this lane.
        unsafe {
            let record = self.source.zone.record(self.record.id);
            *record.ctx_mut() = *self.words;
            record.publish_owner_continuation(entry);
        }
        // Requeue at the head rather than through `release_current`
        // (`unswitch`): a thread yielding here has already published its
        // updated `*record.ctx_mut()` and `OwnerContinuation`, so a prior wake
        // handback (`Handback::Woken` from an earlier wait) must not overwrite
        // its saved syscall return on resume, while head placement ensures an
        // inline-completed continuation runs before peers. The requeue stores
        // `Handback::Resumed` only for an owner yield: a service-parked
        // record keeps its owner's live `Signal` or `Timeout`, and its
        // switch-in hands the service no result.
        let was_free =
            self.source.zone.record(self.record.id).claim() == carrick_sched_core::Claim::Free;
        let requeue = {
            let passes = carrick_sched_core::OwedPasses::new();
            let owed =
                self.source
                    .zone
                    .requeue_checkpoint_head(self.source.slot, self.record.id, &passes);
            self.service.send_owed_passes(passes);
            owed
        };
        if !requeue.is_queued() {
            return Err(NativeFailure::ServiceQuarantined(
                NativeServiceQuarantine::RequeueRefused,
            ));
        }
        if was_free {
            self.source.zone.clear_current(self.source.slot);
        }
        // From here the queued record may already be the host's (#1467):
        // the requeue itself, not a later claim read, is the publication.
        self.yield_receipt_race();
        let receipt = carrick_core::entry::publish_handoff_yield(start, requeue);
        self.handoff = Some(receipt.ok_or(NativeFailure::ServiceQuarantined(
            NativeServiceQuarantine::HandoffReceipt,
        ))?);
        Ok(NativeResume::Left(None))
    }

    pub(super) fn resume_service(&mut self) -> Option<Result<NativeResume, NativeProcessError>> {
        let request = self
            .runtime
            .graph
            .lock()
            .service_wait(&self.record)?
            .request;
        // The service's resume (#3368 P1): its link must name this exact,
        // unlinked record. Consuming it ends `SERVICE_PARK` and mints the
        // row's one obligation; the owner's slot is not read.
        let Some(link) = self.service_link() else {
            return Some(Err(NativeProcessError::Stale));
        };
        let obligation = match carrick_core::wait::consume_service_record(
            self.source.zone,
            self.source.slot,
            self.source.zone.record(self.record.id).identity(),
            link,
        ) {
            Ok(obligation) => obligation,
            Err(_) => return Some(Err(NativeProcessError::Stale)),
        };
        self.record_service_link(None);
        #[cfg(test)]
        super::host_test_support::model_stop(
            carrick_model::service_park_view::ParkStop::Resumed,
            self.runtime,
            self.record,
            Some(request.identity.sequence.get()),
        );
        let (wait, notice_wait, checkpoints_owner, adapter) =
            self.runtime.graph.lock().service_wait(&self.record).map_or(
                (None, None, false, false),
                |pending| {
                    (
                        pending.wait,
                        pending.notice_wait,
                        pending.checkpoints_owner,
                        pending.adapter,
                    )
                },
            );
        let result = if notice_wait.is_some() {
            match self.finish_notice_wait(&request, adapter || checkpoints_owner) {
                Ok(NoticeFinishOutcome::Resumed(result)) => Ok(result),
                Ok(NoticeFinishOutcome::Published(notice, defer_completion)) => self
                    .park_published_notice(&request, notice, defer_completion, true)
                    .map(|outcome| outcome.mark_host_work(self.current)),
                Ok(NoticeFinishOutcome::Held(holder, defer_completion)) => {
                    match self.park_notice_wait(&request, holder, defer_completion) {
                        Ok(NoticeParkOutcome::Resumed(result)) => Ok(result),
                        Ok(NoticeParkOutcome::Published(notice, defer_completion)) => self
                            .park_published_notice(&request, notice, defer_completion, true)
                            .map(|outcome| outcome.mark_host_work(self.current)),
                        Err(error) => Err(error),
                    }
                }
                Err(error) => Err(error),
            }
        } else if wait.is_some() {
            self.finish_owner_wait(&request)
        } else {
            self.park_service(&request, false)
        };
        // Discharge the resumed row's obligation once, on every branch: the
        // finish removed this request's row under this lane, a follow-on
        // request replaced it, or the service parked (or held) again under
        // the same row. A row left unparked with its request is a broken
        // invariant. The owner's slot and wake state were never touched.
        let discharged = obligation.discharge(|record, sequence| {
            self.runtime
                .graph
                .lock()
                .service_wait(&record)
                .is_none_or(|pending| {
                    pending.request.identity.sequence != sequence || pending.link.is_some()
                })
        });
        #[cfg(test)]
        super::host_test_support::model_stop(
            carrick_model::service_park_view::ParkStop::Discharged,
            self.runtime,
            self.record,
            Some(request.identity.sequence.get()),
        );
        match (result, discharged) {
            (Err(error), _) => Some(Err(error)),
            (Ok(_), Err(_)) => Some(Err(NativeProcessError::Stale)),
            (Ok(result), Ok(_)) => Some(Ok(result)),
        }
    }

    /// Park a request whose selector was just published into `service_notice`.
    /// Callers must explicitly consume the returned [`ServiceParkOutcome`] via
    /// either a direct carrier exit or a host-work mark when no synchronous
    /// service doorbell announced this publication.
    #[inline(never)]
    fn park_published_notice(
        &mut self,
        request: &ServiceRequest,
        notice: PublishedNotice,
        defer_completion: bool,
        contended_rerun: bool,
    ) -> Result<ServiceParkOutcome, NativeProcessError> {
        notice.consume();
        let physical_checkpoint = self.service.native_service_doorbell();
        let resumed = self.park_service(request, physical_checkpoint || defer_completion)?;
        Ok(ServiceParkOutcome::from_published_park(
            resumed,
            physical_checkpoint && !contended_rerun,
        ))
    }

    #[inline(never)]
    fn park_owner_wait(
        &mut self,
        request: &ServiceRequest,
        wait: carrick_core_abi::PortalOwnerWait,
    ) -> Result<NativeResume, NativeProcessError> {
        self.service_phase = NativeServicePhase::Park;
        use carrick_sched_core::object_wait::ObjectWaitError;
        let zone = self.source.zone;
        // A host-readiness wait (#231) parks on the member's own queue and a
        // reservation-pool wait on the carrier's pool queue, both sampled by
        // the carrier before its failed probe; every other cause is an MM
        // resource's.
        let enrollment = match wait.cause() {
            carrick_core_abi::PortalWaitCause::HostReadiness
            | carrick_core_abi::PortalWaitCause::ReservationPool => {
                if wait.handle() != request.identity.birth.mm {
                    return Err(NativeProcessError::Stale);
                }
                None
            }
            _ => Some(
                carrick_core_abi::wait::PortalWaitEnrollment::for_owner(
                    zone,
                    request.identity.birth.mm,
                    wait,
                )
                .map_err(|_| NativeProcessError::Stale)?,
            ),
        };
        self.repark_pending_service()?;
        let park = match &enrollment {
            Some(enrollment) => enrollment.service_request(),
            None => match wait.cause() {
                carrick_core_abi::PortalWaitCause::HostReadiness => {
                    carrick_core_abi::wait::ServiceParkRequest::host_readiness(
                        self.record,
                        wait,
                        None,
                    )
                    .ok_or(NativeProcessError::Stale)?
                }
                carrick_core_abi::PortalWaitCause::ReservationPool => {
                    carrick_core_abi::wait::ServiceParkRequest::reservation_pool(
                        request.identity.birth.mm,
                        wait,
                    )
                    .ok_or(NativeProcessError::Stale)?
                }
                _ => return Err(NativeProcessError::Stale),
            },
        };
        let park_key = park.key;
        let parked = carrick_core::wait::park_service_link_record(
            zone,
            self.source.slot,
            park,
            request.identity.sequence,
            OwnerEntry::Exception,
            &|owned| {
                crate::sched::object_wait::deliver_completion(zone, self.source.slot, owned);
            },
            || {
                // MM queue -> service queue is the only nested queue order.
                let key =
                    ObjectWaitKey::native_service(self.record).ok_or(ObjectWaitError::Stale)?;
                let _queue =
                    zone.object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    })?;
                let (interruptible, exec, output_cancelled) =
                    self.runtime.graph.lock().service_wait(&self.record).map_or(
                        (true, false, false),
                        |pending| {
                            (
                                pending.signal_interruptible(),
                                matches!(pending.request.operation, ServiceOperation::Exec { .. }),
                                (pending.copyout.is_some() || pending.copyin)
                                    && pending.claim.cancellation().is_some(),
                            )
                        },
                    );
                if output_cancelled
                    || (interruptible && self.signal_interrupts_current())
                    || (exec && self.latch_default_terminating_exec_signal())
                    || self.runtime.graph.lock().pending.has_exit(&self.key)
                {
                    self.control
                        .service
                        .cancel(request.identity)
                        .map_err(|_| ObjectWaitError::Stale)?;
                }
                if !enrollment
                    .as_ref()
                    .is_none_or(|enrollment| enrollment.is_live())
                    || self
                        .control
                        .service
                        .owner_wait_cancelled(request.identity)
                        .map_err(|_| ObjectWaitError::Stale)?
                {
                    return Err(ObjectWaitError::Changed);
                }
                // SAFETY: this slot owns the admitted native record and saved context.
                unsafe {
                    *zone.record(self.record.id).ctx_mut() = *self.words;
                }
                Ok((self.record.id, false))
            },
            || true,
            link_service_row(self.runtime, self.record),
        );
        match parked {
            Ok(mut parked) => {
                self.service.note_owner_wait_parked();
                self.handoff = parked.take_receipt();
                Ok(NativeResume::Left(None))
            }
            Err(ObjectWaitError::Changed) => self.finish_owner_wait(request),
            Err(ObjectWaitError::Occupied) if self.host_requested_current() => {
                // Host contention, as in `park_service` (#1467): the pending
                // owner wait resumes at this record's next owner entry.
                self.hold_service(request, park_key)?;
                Ok(self.yield_service_checkpoint()?)
            }
            Err(_) => Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::OwnerWaitParkRefused,
            )),
        }
    }
    fn finish_owner_wait(
        &mut self,
        request: &ServiceRequest,
    ) -> Result<NativeResume, NativeProcessError> {
        let key = ObjectWaitKey::native_service(self.record).ok_or(NativeProcessError::Stale)?;
        let queue = self
            .source
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .map_err(|_| NativeProcessError::Stale)?;
        let result = self
            .control
            .service
            .finish_owner_wait(request.identity)
            .map_err(|error| {
                service_protocol_error(error, NativeServiceQuarantine::OwnerWaitFinishBusy)
            })?;
        // Remove the phase under the service queue before cancellation observes IDLE.
        let pending = self
            .runtime
            .graph
            .lock()
            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::Stale)?;
        drop(queue);
        self.finish_service(request, result, pending)
    }

    #[inline(never)]
    fn abort_unpublished_service<T>(
        &mut self,
        request: ServiceRequest,
        error: NativeProcessError,
    ) -> Result<T, NativeProcessError> {
        let key = ObjectWaitKey::native_service(self.record).ok_or(NativeProcessError::Stale)?;
        let guard = self
            .source
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .map_err(|_| {
                NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::DuplicateNoticeQueue,
                )
            })?;
        // SAFETY: notice publication failed, so no transport can hold
        // this identity. The queue also excludes concurrent cancellation.
        unsafe { self.control.service.abort_unpublished(request.identity) }
            .map_err(|err| service_protocol_error(err, NativeServiceQuarantine::NoticeAbortBusy))?;
        self.control
            .service
            .consume(request.identity)
            .map_err(|err| {
                service_protocol_error(err, NativeServiceQuarantine::NoticeConsumeBusy)
            })?;
        let pending = self
            .runtime
            .graph
            .lock()
            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::DuplicateNoticeCleanup,
            ))?;
        drop(guard);
        self.release_service_claim(pending.claim)?;
        self.cancel_unpublished_fault(request.operation, request.fault_sequence);
        Err(error)
    }

    #[inline(never)]
    fn cancel_unpublished_service(
        &mut self,
        request: &ServiceRequest,
    ) -> Result<NativeResume, NativeProcessError> {
        let key = ObjectWaitKey::native_service(self.record).ok_or(NativeProcessError::Stale)?;
        let guard = self
            .source
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .map_err(|_| NativeProcessError::Stale)?;
        // SAFETY: this identity never published a notice into `service_notice`,
        // so no carrier ticket exists; `guard` excludes `cancel_service`.
        unsafe { self.control.service.abort_unpublished(request.identity) }
            .map_err(|err| service_protocol_error(err, NativeServiceQuarantine::NoticeAbortBusy))?;
        let result = self
            .control
            .service
            .consume(request.identity)
            .map_err(|err| {
                service_protocol_error(err, NativeServiceQuarantine::NoticeConsumeBusy)
            })?;
        let pending = self
            .runtime
            .graph
            .lock()
            .remove_service_wait(&self.record)
            .ok_or(NativeProcessError::Stale)?;
        drop(guard);
        self.finish_service(request, result, pending)
    }

    fn service_owner_entry(&self, request: &ServiceRequest) -> OwnerEntry {
        match request.operation {
            _ if self
                .runtime
                .graph
                .lock()
                .service_wait(&self.record)
                .is_some_and(|pending| pending.reenters_at_syscall()) =>
            {
                OwnerEntry::Syscall
            }
            ServiceOperation::Fault(_) | ServiceOperation::Exception(_) => OwnerEntry::Exception,
            ServiceOperation::Crossing { .. }
            | ServiceOperation::Exec { .. }
            | ServiceOperation::HostFile { .. }
            | ServiceOperation::Entropy { .. }
            | ServiceOperation::Clock { .. } => OwnerEntry::Syscall,
            ServiceOperation::CarrierWork { entry, .. } => entry,
        }
    }

    fn should_cancel_unpublished(
        &mut self,
        identity: carrick_core_abi::service::ServiceIdentity,
    ) -> bool {
        if self.control.service.cancel_queued(identity) {
            return true;
        }
        let (interruptible, exec, output_cancelled) =
            self.runtime.graph.lock().service_wait(&self.record).map_or(
                (false, false, false),
                |pending| {
                    (
                        pending.signal_interruptible(),
                        matches!(pending.request.operation, ServiceOperation::Exec { .. }),
                        (pending.copyout.is_some() || pending.copyin)
                            && pending.claim.cancellation().is_some(),
                    )
                },
            );
        output_cancelled
            || (interruptible && self.signal_interrupts_current())
            || (exec && self.latch_default_terminating_exec_signal())
            || self.runtime.graph.lock().pending.has_exit(&self.key)
    }

    /// Park an unpublished service request on the live peer currently holding
    /// this slot's `service_notice` (#2532). Probing `publish_or_observe` once
    /// under `holder`'s native-service queue lock closes the race with the
    /// carrier's `take` + `complete` + `notify_object` without nesting two
    /// members' native-service queue locks.
    #[inline(never)]
    fn park_notice_wait(
        &mut self,
        request: &ServiceRequest,
        holder: carrick_core_abi::service::ServiceSelector,
        defer_completion: bool,
    ) -> Result<NoticeParkOutcome, NativeProcessError> {
        self.service_phase = NativeServicePhase::Park;
        use carrick_core_abi::service::ServiceNoticeBusy;
        use carrick_sched_core::object_wait::ObjectWaitError;
        let zone = self.source.zone;
        let holder_key =
            ObjectWaitKey::native_service(holder.record).ok_or(NativeProcessError::Stale)?;
        if zone.completion_enabled(holder_key) {
            return self.abort_unpublished_service(
                *request,
                NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::HostCompletionQueue,
                ),
            );
        }
        self.repark_pending_service()?;
        let entry = self.service_owner_entry(request);
        let mut save_context_ran = false;
        let mut cancelled = false;
        let mut published = None;
        let mut holder_changed = false;
        let mut failure = None;
        let on_linked = link_service_row(self.runtime, self.record);
        let parked = carrick_core::wait::park_service_link_record(
            zone,
            self.source.slot,
            carrick_core::wait::ServiceParkRequest::owner(
                holder_key,
                // SAFETY: `save_context` probes `service_notice` and sticky
                // cancellation under `holder_key`'s queue lock, which the
                // carrier holds to complete `holder` and `notify_object` after
                // draining `service_notice`.
                unsafe { carrick_core::wait::OwnerProbeUnderQueueLock::for_save_context_probe() },
            ),
            request.identity.sequence,
            entry,
            &|_| {},
            || {
                save_context_ran = true;
                if self.should_cancel_unpublished(request.identity) {
                    cancelled = true;
                    return Err(ObjectWaitError::Changed);
                }
                match publish_service_notice(&self.current.service_notice, request.identity.into())
                {
                    Ok(notice) => {
                        published = Some(notice);
                        Err(ObjectWaitError::Changed)
                    }
                    Err(ServiceNoticeBusy::Held(live)) if live == holder => {
                        // SAFETY: this slot still owns the exact OnCpu record.
                        unsafe {
                            *zone.record(self.record.id).ctx_mut() = *self.words;
                        }
                        Ok((self.record.id, false))
                    }
                    Err(ServiceNoticeBusy::Held(_)) => {
                        holder_changed = true;
                        Err(ObjectWaitError::Changed)
                    }
                    Err(ServiceNoticeBusy::Duplicate(_)) => {
                        failure = Some(NativeServiceQuarantine::NoticePublishDuplicate);
                        Err(ObjectWaitError::Stale)
                    }
                    Err(ServiceNoticeBusy::Corrupt) => {
                        failure = Some(NativeServiceQuarantine::NoticePublishBusy);
                        Err(ObjectWaitError::Stale)
                    }
                }
            },
            || true,
            on_linked,
        );
        match parked {
            Ok(mut parked) => {
                self.handoff = parked.take_receipt();
                // Parking this contender can remove the final runnable
                // member while the holder's notice is waiting for carrier
                // intake. Force the idle boundary to drain that notice and
                // wake both parked members through the holder's release.
                self.current.linux.mark_pending_host_work();
                Ok(NoticeParkOutcome::Resumed(NativeResume::Left(None)))
            }
            Err(error) => {
                if let Some(reason) = failure {
                    return self.abort_unpublished_service(
                        *request,
                        NativeProcessError::ServiceQuarantined(reason),
                    );
                }
                if cancelled {
                    return self
                        .cancel_unpublished_service(request)
                        .map(NoticeParkOutcome::Resumed);
                }
                if let Some(notice) = published {
                    if let Some(pending) = self.runtime.graph.lock().service_wait_mut(&self.record)
                    {
                        pending.notice_wait = None;
                    }
                    #[cfg(test)]
                    super::host_test_support::run_service_published_hook(
                        self.runtime as *const _ as usize,
                    );
                    return Ok(NoticeParkOutcome::Published(notice, defer_completion));
                }
                let holder_retired = !save_context_ran && error == ObjectWaitError::Stale;
                let host_contended = error == ObjectWaitError::Occupied
                    && !holder_changed
                    && self.host_requested_current();
                if holder_changed || holder_retired || host_contended {
                    self.hold_service(request, holder_key)?;
                    return Ok(NoticeParkOutcome::Resumed(
                        self.yield_service_checkpoint_as(entry)?,
                    ));
                }
                Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::NoticeParkRefused(error),
                ))
            }
        }
    }

    #[inline(never)]
    fn finish_notice_wait(
        &mut self,
        request: &ServiceRequest,
        defer_completion: bool,
    ) -> Result<NoticeFinishOutcome, NativeProcessError> {
        self.service_phase = NativeServicePhase::Notice;
        use carrick_core_abi::service::ServiceNoticeBusy;
        if self.should_cancel_unpublished(request.identity) {
            return self
                .cancel_unpublished_service(request)
                .map(NoticeFinishOutcome::Resumed);
        }
        match publish_service_notice(&self.current.service_notice, request.identity.into()) {
            Ok(notice) => {
                if let Some(pending) = self.runtime.graph.lock().service_wait_mut(&self.record) {
                    pending.notice_wait = None;
                } else {
                    notice.abort_on_error();
                    return Err(NativeProcessError::Stale);
                }
                #[cfg(test)]
                super::host_test_support::run_service_published_hook(
                    self.runtime as *const _ as usize,
                );
                Ok(NoticeFinishOutcome::Published(notice, defer_completion))
            }
            Err(ServiceNoticeBusy::Held(holder)) => {
                if let Some(pending) = self.runtime.graph.lock().service_wait_mut(&self.record) {
                    pending.notice_wait = Some(holder);
                } else {
                    return Err(NativeProcessError::Stale);
                }
                Ok(NoticeFinishOutcome::Held(holder, defer_completion))
            }
            Err(ServiceNoticeBusy::Duplicate(_)) => self.abort_unpublished_service(
                *request,
                NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::NoticePublishDuplicate,
                ),
            ),
            Err(ServiceNoticeBusy::Corrupt) => self.abort_unpublished_service(
                *request,
                NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::NoticePublishBusy),
            ),
        }
    }

    /// Publish the already-installed successor through the graph, registry,
    /// scheduler record and current-task projection as one owned cutover.
    /// Every fallible validation is complete before this is called. Returns
    /// the exec obligations its stores completed, which the settlement
    /// carries to the carrier's exec owner.
    #[inline(never)]
    fn commit_exec_successor(
        &mut self,
        successor: NativeExecSuccessor<M, C>,
        service_rebind: carrick_core_abi::service::PreparedServiceRebind<'_>,
        comm: [u8; 16],
        validated: Box<ValidatedExecSuccessor<'a>>,
    ) -> Result<carrick_el1_abi::ExecCommitEffects, NativeFailure> {
        use carrick_el1_abi::ExecCommitEffects;
        let registry = self.runtime.registry.get().ok_or(NativeFailure::Stale)?;
        let mut state = registry.state.lock();
        let record = self.source.zone.record(self.record.id);
        let old_key = *state
            .records
            .get(&validated.record_key)
            .filter(|key| **key == validated.old_key)
            .ok_or(NativeFailure::Stale)?;
        let old_member = state
            .members
            .get(&old_key)
            .cloned()
            .ok_or(NativeFailure::Stale)?;
        if old_member.process != self.key
            || old_member.record != self.record
            || old_member.address != self.caller_address
            || successor.address.mm.raw().get() != validated.new_key.mm
            || successor.address.root.address().raw() != validated.new_key.root
            || successor.address.generation.raw().get() != validated.new_key.address_generation
            || record.identity() != validated.old_record_identity
            || self.control.visible_tid() != Some(self.calling_tid)
        {
            return Err(NativeFailure::Stale);
        }
        let leader = self.key.id;
        let next_generation = validated
            .new_key
            .task
            .issued()
            .ok_or(NativeFailure::Stale)?
            .generation;
        if old_key != validated.new_key && state.members.contains_key(&validated.new_key) {
            return Err(NativeFailure::Stale);
        }
        let mut graph = self.runtime.graph.lock();
        let row = graph
            .owner
            .task_mut(self.key)
            .map_err(|_| NativeFailure::Stale)?;
        if row.metadata().namespace_pid != validated.leader_tid {
            return Err(NativeFailure::Stale);
        }
        let caller = row
            .threads
            .threads
            .iter()
            .find(|thread| thread.tid == self.calling_tid)
            .cloned()
            .ok_or(NativeFailure::Stale)?;
        if caller.credentials != validated.caller_credentials {
            return Err(NativeFailure::Stale);
        }
        {
            let resources = row.native_mut().resources_mut();
            if resources.members.len() != 1
                || resources.members[0].record != self.record
                || resources.address != self.caller_address
                || !core::ptr::eq(resources.page, validated.page)
                || resources.file_table != validated.file_table
            {
                return Err(NativeFailure::Stale);
            }
        }
        let (old_group, keys) = state
            .by_process
            .get(&(old_key.carrier, self.key))
            .cloned()
            .ok_or(NativeFailure::Stale)?;
        if old_group != validated.old_group
            || keys.as_slice() != [old_key]
            || !state.groups.contains_key(&validated.old_group)
        {
            return Err(NativeFailure::Stale);
        }
        let mut member = old_member.clone();
        let new_control_custody = if !core::ptr::eq(row.native().resources().control, self.control)
        {
            Some(
                carrick_core::lifecycle::MemberControlCustody::retain(self.control)
                    .map_err(|_| NativeFailure::Stale)?,
            )
        } else {
            None
        };

        // All lookups and equality checks are complete.  The closed gate and
        // exact OnCpu ownership make the following stores one non-refusing
        // publication sequence.
        let resources = row.native_mut().resources_mut();
        let old_control_custody = new_control_custody
            .map(|custody| core::mem::replace(&mut resources._control_custody, custody));
        resources.record = self.record;
        resources.control = self.control;
        resources.execution_generation = next_generation;
        resources.mm = successor.mm.clone();
        resources.address = successor.address;
        // #3799 step 7: the carrier's adoption moved a borrower's record to
        // its own successor MM. The row now owns that MM like a fork child.
        drop(resources.vfork_lifecycle.take());
        resources.interrupted_child_waits.clear();
        resources.restart_blocks.clear();
        resources.pending_signal_deliveries.clear();
        let mut effects = ExecCommitEffects::DELIVERIES_CLEARED;
        resources.pending_child_tid = None;
        resources.signals.reset_for_exec_survivor(self.record);
        effects = effects.with(ExecCommitEffects::SIGNALS_RESET);
        resources.members[0].thread = validated.new_key.task;
        *row.context_mut() = *successor.words;
        row.threads = GuestThreads {
            threads: vec![GuestThreadState {
                tid: validated.leader_tid,
                credentials: caller.credentials,
                comm,
            }],
        };
        let diagnostic_length = comm.iter().position(|byte| *byte == 0).unwrap_or(15);
        row.metadata_mut().diagnostic_name = core::str::from_utf8(&comm[..diagnostic_length])
            .map(alloc::string::String::from)
            .unwrap_or_default();
        row.has_execed = true;
        row.dumpable = 1;
        graph.pending.remove_process_child_waits(&self.key);

        member.address = successor.address;
        let _ = state.members.remove(&old_key);
        state
            .records
            .insert(validated.record_key, validated.new_key);
        state.members.insert(validated.new_key, member);
        state.groups.remove(&validated.old_group);
        state
            .groups
            .insert(validated.new_group, (old_member.runtime.clone(), self.key));
        state.by_process.insert(
            (validated.new_key.carrier, self.key),
            (validated.new_group, vec![validated.new_key]),
        );

        // SAFETY: validation above proved this exact predecessor identity and
        // the closed process owns the sole live member.
        unsafe {
            self.control
                .promote_exec_identity_owned(validated.leader_tid);
        }
        effects = effects.with(ExecCommitEffects::LEADER_PROMOTED);
        self.control.set_robust_list(0, 0);
        self.control.set_clear_child_tid(0);
        effects = effects.with(ExecCommitEffects::ROBUST_CLEARED);
        self.control
            .write_altstack(carrick_personality_linux::abi::thread::AltStack::DISABLED);
        effects = effects.with(ExecCommitEffects::ALTSTACK_DISABLED);
        let mut new_record_identity = validated.old_record_identity;
        new_record_identity.tid = leader.raw() as u64;
        new_record_identity.mm = successor.address.mm.raw().get();
        new_record_identity.generation = next_generation.raw();
        // SAFETY: this entry owns the exact OnCpu record and checked its old
        // registry identity under both owner locks.
        unsafe {
            record.rebind_exec_owned(new_record_identity);
        }
        // SAFETY: the same OnCpu custody gives exclusive context access.
        unsafe {
            *self.source.zone.record(self.record.id).ctx_mut() = *successor.words;
        }
        self.current.set(
            carrick_el1_abi::El1TaskId::from(leader),
            next_generation,
            validated.file_table,
        );
        self.current.mm.key.store(
            successor.address.mm.raw().get(),
            core::sync::atomic::Ordering::Release,
        );
        self.current
            .publish_root_generation(successor.address.generation);
        service_rebind.commit();
        self.binding.task = carrick_core_abi::EntryTaskKey::from_raw(leader.raw() as u64);
        self.binding.generation = next_generation;
        self.binding.mm = carrick_core_abi::EntryMmKey::from_raw(successor.address.mm.raw().get());
        self.calling_tid = validated.leader_tid;
        self.caller_address = successor.address;
        self.words = successor.words;
        drop(graph);
        drop(state);
        drop(old_control_custody);
        Ok(effects)
    }

    /// Prove every fallible graph and scheduler condition before the consuming
    /// host adoption crossing. The exec-draining lifecycle gate and sole-member
    /// check keep these rows stable until `commit_exec_successor` publishes.
    #[inline(never)]
    fn validate_exec_successor(
        &self,
        address: AddressContext<RootGpa>,
    ) -> Result<Box<ValidatedExecSuccessor<'a>>, NativeFailure> {
        let registry = self.runtime.registry.get().ok_or(NativeFailure::Stale)?;
        let state = registry.state.lock();
        let record_key = NativeProcessRegistry::<M, C>::record_key(self.source.zone, self.record);
        let old_key = *state.records.get(&record_key).ok_or(NativeFailure::Stale)?;
        let old_member = state.members.get(&old_key).ok_or(NativeFailure::Stale)?;
        if old_member.process != self.key || old_member.record != self.record {
            return Err(NativeFailure::Stale);
        }
        let (old_group, keys) = state
            .by_process
            .get(&(old_key.carrier, self.key))
            .ok_or(NativeFailure::Stale)?;
        if keys.as_slice() != [old_key]
            || self.control.visible_tid() != Some(self.calling_tid)
            // The record names its task key, the entry's own binding task;
            // the calling tid is the namespace view, another domain.
            || self.source.zone.record(self.record.id).identity().tid != self.binding.task.raw()
        {
            return Err(NativeFailure::Stale);
        }
        let graph = self.runtime.graph.lock();
        let row = graph
            .owner
            .task(self.key)
            .map_err(|_| NativeFailure::Stale)?;
        let resources = row.native().resources();
        // A cloned non-leader may hold an earlier (or unissued) generation
        // than the thread-group leader it is promoting into; advance
        // monotonically from the process's highest issued generation (#3435).
        let current_generation =
            old_key
                .task
                .issued()
                .map_or(resources.execution_generation.raw(), |issued| {
                    issued
                        .generation
                        .raw()
                        .max(resources.execution_generation.raw())
                });
        let next_generation = current_generation
            .checked_add(1)
            .filter(|generation| *generation != 0)
            .map(carrick_core_abi::SnapshotGeneration::from_raw)
            .ok_or(NativeFailure::Exhausted)?;
        let new_key = NativeExecutionKey {
            carrier: old_key.carrier,
            task: NativeThreadIdentity::Issued(IssuedExecution {
                id: self.key.id,
                generation: next_generation,
            }),
            thread_generation: old_key.thread_generation,
            mm: address.mm.raw().get(),
            root: address.root.address().raw(),
            address_generation: address.generation.raw().get(),
        };
        if old_key != new_key && state.members.contains_key(&new_key) {
            return Err(NativeFailure::Stale);
        }
        if resources.members.len() != 1
            || resources.members[0].record != self.record
            || resources.address != self.caller_address
            || row
                .threads
                .threads
                .iter()
                .all(|thread| thread.tid != self.calling_tid)
        {
            return Err(NativeFailure::Stale);
        }
        let leader_tid = row.metadata().namespace_pid;
        let caller_credentials = row
            .threads
            .threads
            .iter()
            .find(|thread| thread.tid == self.calling_tid)
            .ok_or(NativeFailure::Stale)?
            .credentials
            .clone();
        let new_group = NativeProcessRegistry::<M, C>::group_key(
            self.source.zone,
            address,
            resources.page,
            leader_tid,
        );
        Ok(Box::new(ValidatedExecSuccessor {
            old_record_identity: self.source.zone.record(self.record.id).identity(),
            record_key,
            old_key,
            new_key,
            old_group: *old_group,
            new_group,
            leader_tid,
            caller_credentials,
            page: resources.page,
            file_table: resources.file_table,
        }))
    }

    /// Retire an exec caller after a concurrent `exec`, `exit_group`, or fatal
    /// `SIGKILL` won process closing, keeping that winner's terminal status
    /// through `resume_pending_lifecycle` rather than overwriting it with
    /// `SIGSEGV`.
    #[inline(never)]
    fn retire_lost_exec_race(&mut self) -> NativeResume {
        if !self.runtime.graph.lock().pending.has_exit(&self.key)
            && self
                .exit_with_signal(carrick_signal_core::policy::Signal::KILL)
                .is_ok()
        {
            return NativeResume::Left(None);
        }
        // SAFETY: this exact selected record consumed its exec continuation on
        // entry to `finish_exec_closing_ready`; republishing syscall owner
        // continuation hands custody directly to `resume_pending_lifecycle`
        // below without returning to user mode.
        unsafe {
            self.source
                .zone
                .record(self.record.id)
                .publish_owner_continuation(OwnerEntry::Syscall);
        }
        if let Some(LifecycleOutcome::HostCustody) = self.resume_pending_lifecycle() {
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
            if self.handoff.is_some() {
                self.current.linux.mark_pending_host_work();
            }
        }
        if self.handoff.is_some() {
            NativeResume::Left(None)
        } else {
            let _ = self.run_failed(NativeFailure::Quarantined.run_failure_reason());
            NativeResume::Left(None)
        }
    }

    /// A prepared exec failure past the point of no return is a process
    /// outcome, not a carrier failure: `execve(2)` kills the process with
    /// `ExecPastNoReturn` (`SIGSEGV`). If a concurrent `exec`, `exit_group`, or
    /// fatal `SIGKILL` already won, yield to that winner's terminal status.
    ///
    /// Taking [`ReleasedExecCustody`] enforces structurally that the caller
    /// already dropped its `PendingService` / `MemberControlCustody` handles
    /// before `exit_with_signal` runs `release_exit_mm` -> `return_vfork_lifecycle`
    /// (#3799).
    #[inline(never)]
    fn exec_past_no_return(&mut self, _released: ReleasedExecCustody) -> NativeResume {
        let lost_race = {
            let graph = self.runtime.graph.lock();
            graph.pending.has_exit(&self.key)
                || graph.owner.task(self.key).is_ok_and(|row| {
                    row.native()
                        .resources()
                        .page
                        .process_exit_custody()
                        .cancellation()
                        .is_some_and(carrick_core::terminal::ProcessCancellation::is_terminal)
                })
        };
        if lost_race {
            return self.retire_lost_exec_race();
        }
        if self
            .exit_with_signal(carrick_signal_core::policy::ExecPastNoReturn::SIGNAL)
            .is_ok()
        {
            return NativeResume::Left(None);
        }
        self.retire_lost_exec_race()
    }

    #[inline(never)]
    fn abort_adopted_exec_past_no_return(
        &mut self,
        custody: ExecServiceCustody<'a>,
    ) -> NativeResume {
        let (claim, released) = custody.release_handles();
        let _ = self.release_service_claim(claim);
        self.exec_past_no_return(released)
    }

    #[inline(never)]
    fn cancel_refused_exec(
        &mut self,
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
        custody: ExecServiceCustody<'a>,
    ) -> NativeResume {
        let cancelled = self.service.cancel_exec_successor(receipt);
        let (claim, released_custody) = custody.release_handles();
        let released = self.release_service_claim(claim);
        if let Err(failure) = cancelled.and(released) {
            let _ = self.run_failed(failure.run_failure_reason());
            return NativeResume::Left(None);
        }
        self.exec_past_no_return(released_custody)
    }

    #[inline(never)]
    fn complete_exec_prepared(
        &mut self,
        request: ServiceRequest,
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
        mut pending: Box<PendingService<'a>>,
    ) -> Result<NativeResume, NativeProcessError> {
        let manifest = match pending.reply.take() {
            Some(PendingServiceReply::Exec(manifest)) => manifest,
            _ => {
                return Ok(self.cancel_refused_exec(receipt, pending.into_exec_custody()));
            }
        };
        let Some(sealed) = manifest.open(request.identity, receipt) else {
            return Ok(self.cancel_refused_exec(receipt, pending.into_exec_custody()));
        };
        let Some(mm) = NonZeroU64::new(sealed.successor_mm.raw()) else {
            return Ok(self.cancel_refused_exec(receipt, pending.into_exec_custody()));
        };
        if pending.exec_successor.as_ref().is_none_or(|slot| {
            slot.mm() != sealed.successor_mm || slot.root_generation() != sealed.root_generation
        }) {
            return Ok(self.cancel_refused_exec(receipt, pending.into_exec_custody()));
        }
        let expected_address = AddressContext {
            root: sealed.root,
            mm: MmGeneration::new(mm),
            generation: carrick_guest_arch::ContextGeneration::new(sealed.root_generation),
        };
        let comm = match pending.exec_comm() {
            Ok(comm) => comm,
            Err(error) => {
                let _ = error;
                return Ok(self.cancel_refused_exec(receipt, pending.into_exec_custody()));
            }
        };
        // Consume `pending` into its sole three exec custody handles here so no
        // second `Arc<MemberControlCustody>` clone exists; `service_rebind`
        // borrows `&control.service` directly and the borrow checker prevents
        // moving `control` into any terminal exit while `service_rebind` lives.
        let ExecServiceCustody {
            claim,
            control,
            mut exec_successor,
        } = pending.into_exec_custody();
        // Fold any exact host-retirement receipts published by drained
        // siblings under the graph lock before validating sole membership
        // (#3435).
        if let Some(registry) = self.runtime.registry.get() {
            let fold_wakes = registry.fold_host_receipts(self.runtime, self.key);
            if !fold_wakes.is_empty()
                && let Err(error) = self.publish_signal_wakes(fold_wakes)
            {
                self.run_failure = Some(error.run_failure_reason().at_caller());
            }
        }
        let validated = match self.validate_exec_successor(expected_address) {
            Ok(validated) => validated,
            Err(error) => {
                let _ = error;
                return Ok(self.cancel_refused_exec(
                    receipt,
                    ExecServiceCustody {
                        claim,
                        control,
                        exec_successor,
                    },
                ));
            }
        };
        let sole_member = {
            let graph = self.runtime.graph.lock();
            graph
                .owner
                .task(self.key)
                .is_ok_and(|row| row.native().resources().members.len() == 1)
        };
        if !sole_member {
            return Ok(self.cancel_refused_exec(
                receipt,
                ExecServiceCustody {
                    claim,
                    control,
                    exec_successor,
                },
            ));
        }
        let (resources_borrowed, custody, prepared_fds) = {
            let graph = self.runtime.graph.lock();
            let resources = match graph.owner.task(self.key) {
                Ok(row) => row.native().resources(),
                Err(_) => {
                    drop(graph);
                    return Ok(self.cancel_refused_exec(
                        receipt,
                        ExecServiceCustody {
                            claim,
                            control,
                            exec_successor,
                        },
                    ));
                }
            };
            if resources.members.len() != 1 {
                drop(graph);
                return Ok(self.cancel_refused_exec(
                    receipt,
                    ExecServiceCustody {
                        claim,
                        control,
                        exec_successor,
                    },
                ));
            }
            // #3799 step 7: read the row's loan here, under the graph lock
            // this block already holds and before the descriptor stage takes
            // the shared fd-map guard. The order is graph, then fd map: a
            // graph lock taken while `prepared_fds` is live inverts it
            // against another child's exec in this same block, and both
            // CPUs spin (the #3860 large-image regression). Only this task
            // changes its own loan, and it is here.
            // A borrowing child leaves its lender's MM to its lender. An MM
            // owner whose MM a borrower may still hold asks the carrier to
            // retain it: that form is right whatever the borrowers do before
            // the commit, so this read decides nothing about the loan. The
            // decision is `leave_for_exec`, once, after the adoption. `Owned`
            // is stable here: only this process's threads or a holder of
            // this MM open a loan on it, and this exec's caller is its sole
            // member.
            let resources_borrowed = resources.vfork_lifecycle.is_some();
            let lent = matches!(
                graph.vfork_loans.tenancy_on(
                    self.key,
                    carrick_el1_abi::ReservationMm::new(self.caller_address.mm.raw().get())
                        .ok_or(NativeProcessError::Stale)?,
                ),
                vfork_loans::MmTenancy::Lent { .. }
            );
            let custody = if !resources_borrowed && lent {
                carrick_el1_abi::ExecPredecessorCustody::Retain
            } else {
                carrick_el1_abi::ExecPredecessorCustody::Replace
            };
            let result = resources.prepare_close_on_exec(
                self.key,
                self.service.exec_fd_map(),
                self.service.exec_open_table(),
            );
            if result.is_err() {
                drop(result);
                drop(graph);
                return Ok(self.cancel_refused_exec(
                    receipt,
                    ExecServiceCustody {
                        claim,
                        control,
                        exec_successor,
                    },
                ));
            }
            match result {
                Ok(prepared) => (resources_borrowed, custody, prepared),
                Err(_) => {
                    return Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::ExecAdoption,
                    ));
                }
            }
        };
        let Some(successor_slot) = exec_successor.as_ref() else {
            drop(prepared_fds);
            return Ok(self.cancel_refused_exec(
                receipt,
                ExecServiceCustody {
                    claim,
                    control,
                    exec_successor,
                },
            ));
        };
        let successor_service = match successor_slot.prepare_adoption() {
            Ok(handle) => handle,
            Err(error) => {
                drop(prepared_fds);
                let _ = error;
                return Ok(self.cancel_refused_exec(
                    receipt,
                    ExecServiceCustody {
                        claim,
                        control,
                        exec_successor,
                    },
                ));
            }
        };
        let Ok(service_rebind) = control
            .service
            .prepare_exec_rebind(request.identity.birth, successor_service)
        else {
            drop(prepared_fds);
            return Ok(self.cancel_refused_exec(
                receipt,
                ExecServiceCustody {
                    claim,
                    control,
                    exec_successor,
                },
            ));
        };
        // Successor-clean: this adoption runs in the exec service's own
        // resume, after `consume_service_park` ended its park. A record still
        // service-parked here was adopted around its service, a broken
        // invariant, never contention.
        #[cfg(test)]
        super::host_test_support::model_stop(
            carrick_model::service_park_view::ParkStop::Retired { adopt: true },
            self.runtime,
            self.record,
            None,
        );
        self.require_service_park_ended(NativeServiceQuarantine::ExecAdoptServiceParked)?;
        let successor =
            match self
                .service
                .adopt_exec_successor(request.identity, receipt, &manifest, custody)
            {
                Ok(successor) => successor,
                Err(error) => {
                    drop(service_rebind);
                    drop(prepared_fds);
                    let _ = error;
                    return Ok(self.cancel_refused_exec(
                        receipt,
                        ExecServiceCustody {
                            claim,
                            control,
                            exec_successor,
                        },
                    ));
                }
            };
        let Some(successor_slot) = exec_successor.take() else {
            drop(service_rebind);
            drop(prepared_fds);
            return Ok(self.abort_adopted_exec_past_no_return(ExecServiceCustody {
                claim,
                control,
                exec_successor,
            }));
        };
        successor_slot.commit();
        if successor.address != expected_address {
            drop(service_rebind);
            drop(prepared_fds);
            return Ok(self.abort_adopted_exec_past_no_return(ExecServiceCustody {
                claim,
                control,
                exec_successor,
            }));
        }
        let successor_address = successor.address;
        let (table_custody, releases) = carrick_fd_core::exec::commit(prepared_fds);
        drop(releases);
        // #3799: the adoption was the point of no return, and the caller gives
        // up its hold on its predecessor MM here, in one step under the graph
        // lock. The descriptor stage's fd-map guard went with `releases` above:
        // the lock order is graph, then fd map, and a graph lock taken under
        // that guard deadlocks against another exec staging its descriptors (a
        // vfork child's exec beside its lender's,
        // `..._child_exec_races_its_lenders_exec`).
        //
        // - For an owner of a retained predecessor (`Retain`), `leave_for_exec`
        //   either orphans it for live borrowers or retires it as last holder.
        // - For a borrowing vfork child (`resources_borrowed`), `depart_on`
        //   gives up its loan hold and, when the owner already left (by exit
        //   or exec) and this child is the last holder of that non-root MM,
        //   inherits its retirement (#3861).
        //
        // The run root's MM is never fork stock: nobody retires it.
        let predecessor_retires = match (resources_borrowed, custody) {
            (false, carrick_el1_abi::ExecPredecessorCustody::Replace) => Some(false),
            (false, carrick_el1_abi::ExecPredecessorCustody::Retain) => {
                let root = self.is_root_process();
                let predecessor =
                    carrick_el1_abi::ReservationMm::new(self.caller_address.mm.raw().get())
                        .ok_or(NativeProcessError::Stale)?;
                let verdict = self.runtime.graph.lock().vfork_loans.leave_for_exec(
                    self.key,
                    predecessor,
                    root,
                );
                match verdict {
                    Some(vfork_loans::ExecLeave::Retire) if !root => Some(true),
                    Some(_) => None,
                    // An MM owner holds no loan of its own.
                    None => vfork_loan_mismatch(),
                }
            }
            (true, _) => {
                let predecessor =
                    carrick_el1_abi::ReservationMm::new(self.caller_address.mm.raw().get())
                        .ok_or(NativeProcessError::Stale)?;
                let verdict =
                    self.runtime
                        .graph
                        .lock()
                        .vfork_loans
                        .depart_on(self.key, predecessor, false);
                match verdict {
                    vfork_loans::ExitMm::Inherit => Some(true),
                    vfork_loans::ExitMm::Return => None,
                    // A row holding `vfork_lifecycle` must hold a live loan.
                    vfork_loans::ExitMm::Retire | vfork_loans::ExitMm::Orphan => {
                        vfork_loan_mismatch()
                    }
                }
            }
        };
        // #3799 step 7: a predecessor that another holder still runs on (a
        // borrower leaving its lender's MM, or a lender leaving an orphaned MM
        // to live borrowers) is `Borrowed`, typed so no venue can close or
        // retire it. A predecessor this caller holds last leaves as `Owned`,
        // and when its adoption was borrowed/retained its settlement tells the
        // carrier to return its stock (`PREDECESSOR_RETIRED`).
        let predecessor = match predecessor_retires {
            None => NativeExecPredecessor::Borrowed(self.caller_address),
            Some(_) => NativeExecPredecessor::Owned(self.caller_address),
        };
        let retired = if predecessor_retires == Some(true) {
            carrick_el1_abi::ExecCommitEffects::PREDECESSOR_RETIRED
        } else {
            carrick_el1_abi::ExecCommitEffects::empty()
        };
        // Adoption consumed the exec receipt: failure is terminal from here.
        // No delegated-map guard survives this point and no table/object lock
        // crosses graph publication. Native fork owns a private table and the
        // sole-member check above excludes concurrent descriptor mutation.
        // A fork child's ring-owned namespace, or the x86 run root's
        // carrier-retained one: the ring allocates the root's descriptors
        // there too, so it closes their close-on-exec ones in place, and the
        // carrier's Kernel half keeps the namespace for the successor
        // (#2142).
        let root_namespace = self.host_root_retains_filesystem();
        if let Some((region, map)) = self.service.exec_ipc_binding()
            && let Some(raw) = map.lookup_owned(table_custody.file_table()).or_else(|| {
                root_namespace
                    .then(|| map.lookup_retained_binding(table_custody.file_table()))
                    .flatten()
            })
        {
            let table = carrick_fd_core::TableId::from_raw(raw);
            if crate::ipc::release_exec_record_locks(
                &region,
                Some((self.source.zone, self.source.slot)),
                self.current,
                table,
            )
            .is_err()
                || region
                    .fd(carrick_sched_core::ShortLockSpin)
                    .exec_deferred(table)
                    .is_err()
            {
                drop(service_rebind);
                return Ok(self.abort_adopted_exec_past_no_return(ExecServiceCustody {
                    claim,
                    control,
                    exec_successor,
                }));
            }
            self.current.linux.mark_pending_host_work();
        }

        let settled = self
            .commit_exec_successor(successor, service_rebind, comm, validated)
            .map_err(NativeProcessError::from)
            .and_then(|effects| {
                self.service.finish_exec_successor(
                    predecessor,
                    successor_address,
                    effects.with(retired),
                )
            });
        if settled.is_err() {
            return Ok(self.abort_adopted_exec_past_no_return(ExecServiceCustody {
                claim,
                control,
                exec_successor,
            }));
        }
        let (claim, _) = ExecServiceCustody {
            claim,
            control,
            exec_successor,
        }
        .release_handles();
        self.release_service_claim(claim)?;
        // Past the point of no return the child has left its parent's
        // image: release a suspended vfork parent (clone(2): "until the
        // child ... calls execve"). A failed exec never reaches here.
        self.release_vfork_parent()?;
        Ok(NativeResume::NoPending)
    }

    #[inline(never)]
    fn park_exec_closing(
        &mut self,
        channel: &Arc<WaitChannel>,
    ) -> Result<bool, NativeProcessError> {
        let zone = self.source.zone;
        let record = zone
            .slot(self.source.slot)
            .current()
            .or_else(|| zone.slot(self.source.slot).host_record())
            .ok_or(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::WaitRecordMissing,
            ))?;
        let start = carrick_core::entry::prepare_handoff(self.binding, self.source, record).ok_or(
            NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::WaitHandoffStart),
        )?;
        let address = WaitChannel::address(channel);
        let guard = zone.short_lock(
            ZoneTables::<C>::bucket_of_with_context(channel.mm, address),
            &NativeBucketWait {
                lifetime: core::marker::PhantomData,
                #[cfg(test)]
                probe: self.publication_wait_probe,
            },
        );
        let ready = {
            let graph = self.runtime.graph.lock();
            let page = graph
                .owner
                .task(self.key)
                .map_err(|_| NativeProcessError::Stale)?
                .native()
                .resources()
                .page;
            graph.pending.exit(&self.key).is_some_and(|pending| {
                pending.exec().is_some()
                    && core::ptr::eq(pending.caller.control(), self.control)
                    && pending.ready_or_record(page, true)
            })
        };
        if ready {
            return Ok(false);
        }
        let sequence = zone.next_seq(record);
        zone.enqueue(&guard, record, sequence, channel.mm, address, u32::MAX, 0)
            .map_err(|_| {
                NativeProcessError::ServiceQuarantined(NativeServiceQuarantine::WaitEnqueue)
            })?;
        // SAFETY: this entry still owns the current record through the guarded
        // park publication.
        unsafe {
            *zone.record(record).ctx_mut() = *self.words;
            zone.record(record)
                .publish_owner_continuation(OwnerEntry::Syscall);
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
        }
        .ok_or(NativeProcessError::ServiceQuarantined(
            NativeServiceQuarantine::WaitHandoffReceipt,
        ))?;
        drop(guard);
        zone.clear_current(self.source.slot);
        self.handoff = Some(receipt);
        Ok(true)
    }

    fn clear_exec_abort_wait(&self, key: ObjectWaitKey) {
        let mut graph = self.runtime.graph.lock();
        if let Some(exec) = graph.pending.exec_mut(&self.key)
            && exec.abort_wait == Some(key)
        {
            exec.abort_wait = None;
        }
    }

    /// Enrol the sole-member exec caller on the owed fork abort's observed
    /// MM owner wait (#3250), keeping `PendingExecAdoption` and its claim
    /// intact. Returns `Ok(true)` if the caller parked or yielded and must
    /// leave; `Ok(false)` if the holder already released before enrolment so
    /// the caller probes once and reruns in place.
    #[inline(never)]
    fn park_exec_owed_abort_wait(
        &mut self,
        wait: carrick_core_abi::PortalOwnerWait,
    ) -> Result<bool, NativeProcessError> {
        use carrick_sched_core::object_wait::ObjectWaitError;
        let predecessor = self
            .runtime
            .graph
            .lock()
            .pending
            .exec(&self.key)
            .ok_or(NativeProcessError::Stale)?
            .request
            .identity
            .birth
            .mm;
        // The abort's holder is on the predecessor MM, or (#3708) on the
        // owed child's own release source: the child-side refusals name the
        // never-published child, which only this process's owed abort holds.
        let expected = if wait.handle() == predecessor {
            predecessor
        } else if wait.handle().carrier() == predecessor.carrier()
            && self.owed_fork_abort_child_mm() == Some(wait.handle().mm())
        {
            wait.handle()
        } else {
            return Err(NativeProcessError::Stale);
        };
        let zone = self.source.zone;
        let enrollment =
            carrick_core_abi::wait::PortalWaitEnrollment::for_owner(zone, expected, wait)
                .map_err(|_| NativeProcessError::Stale)?;
        let key = enrollment.key();
        let token = OperationToken::new(u64::from(key.index()), key.generation())
            .ok_or(NativeProcessError::Stale)?;
        let request = carrick_core::wait::ObjectParkRequest::owner_from_locked_snapshot(
            key,
            enrollment.observed_snapshot(),
            token,
            OwnerEntry::Syscall,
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
                if !enrollment.is_live() {
                    return Err(ObjectWaitError::Changed);
                }
                let mut graph = self.runtime.graph.lock();
                let exec = graph
                    .pending
                    .exec_mut(&self.key)
                    .ok_or(ObjectWaitError::Stale)?;
                if exec.abort_wait.is_some() {
                    return Err(ObjectWaitError::Occupied);
                }
                exec.abort_wait = Some(key);
                // SAFETY: this slot owns the admitted native record and saved context.
                unsafe {
                    *zone.record(record.id).ctx_mut() = *self.words;
                }
                Ok((record.id, false))
            },
            || enrollment.is_live(),
        );
        match parked {
            Ok(mut parked) => {
                self.handoff = parked.take_receipt();
                Ok(true)
            }
            Err((ObjectWaitError::Changed, _)) => {
                self.clear_exec_abort_wait(key);
                Ok(false)
            }
            Err((ObjectWaitError::Occupied, _)) if self.host_requested_current() => {
                self.clear_exec_abort_wait(key);
                let _ = self.yield_owner_checkpoint(OwnerEntry::Syscall)?;
                Ok(true)
            }
            Err(_) => {
                self.clear_exec_abort_wait(key);
                Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::OwnerWaitParkRefused,
                ))
            }
        }
    }

    /// Settle any owed fork abort against the predecessor MM before exec
    /// settles process closing and replaces the MM (#3250). Contention is
    /// "not now": keep the pending exec adoption and its claim, enrol on the
    /// abort's observed owner wait (the parent's, or the owed child's own,
    /// #3708), probe once, and rerun. Every production abort refusal names
    /// its holder's release, so a bare `Busy` is a broken invariant, never a
    /// requeue-retry. Returns `Ok(true)` if the caller left the CPU waiting
    /// to rerun, `Ok(false)` once no abort is owed.
    #[inline(never)]
    fn settle_exec_owed_fork_abort(&mut self) -> Result<bool, NativeProcessError> {
        loop {
            let Err(error) = self.run_owed_fork_abort() else {
                return Ok(false);
            };
            match error.failure() {
                Ok(failure) => return Err(failure.into()),
                Err(contention) => match contention.owner_wait() {
                    Some(wait) => {
                        if self.park_exec_owed_abort_wait(wait)? {
                            return Ok(true);
                        }
                    }
                    None => {
                        return Err(NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::OwedForkAbortUnnamedContention,
                        ));
                    }
                },
            }
        }
    }

    #[inline(never)]
    fn finish_exec_closing_ready(
        &mut self,
        page: &ThreadLifecyclePage,
    ) -> Result<NativeResume, NativeProcessError> {
        if self.settle_exec_owed_fork_abort()? {
            return Ok(NativeResume::Left(None));
        }
        let (pending, settled) = self
            .runtime
            .graph
            .lock()
            .pending
            .remove_settled_exec(&self.key, page)
            .ok_or(NativeProcessError::Stale)?;
        page.clear_exit_wait();
        page.await_exec_binding_after_close()
            .map_err(|_| NativeProcessError::Stale)?;
        let result = self.complete_exec_prepared(pending.request, pending.receipt, pending.pending);
        if matches!(result, Ok(NativeResume::NoPending)) {
            // Only a committed successor reopens admission. A refused exec is
            // converted into process closing and must never resurrect the
            // predecessor gate.
            if settled.retract_exec_cancellation(page).is_err() {
                return Ok(self.retire_lost_exec_race());
            }
            page.reopen_after_exec_binding()
                .map_err(|_| NativeProcessError::Stale)?;
        }
        result
    }

    #[inline(never)]
    pub(super) fn resume_exec_closing(
        &mut self,
    ) -> Option<Result<NativeResume, NativeProcessError>> {
        let (page, channel, abort_wait) = {
            let mut graph = self.runtime.graph.lock();
            let pending = graph.pending.exit_mut(&self.key)?;
            match pending.exec_closing_owner(self.record, self.control)? {
                ExecClosingOwner::This => {}
                // The sibling still owes its own service and lifecycle resume.
                ExecClosingOwner::OtherMember => return None,
                ExecClosingOwner::Stale => return Some(Err(NativeProcessError::Stale)),
            }
            let abort_wait = pending.exec_mut().and_then(|exec| exec.abort_wait.take());
            let channel = pending.channel.clone();
            let page = graph.owner.task(self.key).ok()?.native().resources().page;
            (page, channel, abort_wait)
        };
        if let Some(expected) = abort_wait {
            match carrick_core::wait::take_object_operation(
                self.source.zone,
                self.source.slot,
                self.source.zone.record(self.record.id).identity(),
            ) {
                Ok(Some(token))
                    if token.index() == u64::from(expected.index())
                        && token.generation() == expected.generation() => {}
                _ => return Some(Err(NativeProcessError::Stale)),
            }
        }
        // SAFETY: this exact record resumed the owned exec continuation.
        unsafe {
            self.source
                .zone
                .record(self.record.id)
                .consume_owner_continuation();
        }
        Some(match self.park_exec_closing(&channel) {
            Ok(true) => Ok(NativeResume::Left(None)),
            Ok(false) => self.finish_exec_closing_ready(page),
            Err(error) => Err(error),
        })
    }

    /// The one completion of a readiness set's `ReadinessSetCtl` record,
    /// total over every service result (#1051). The set kept its operation
    /// for this rerun: once the carrier registered its host members, the
    /// rerun takes it and harvests the whole set. A cancelled record (a
    /// signal interrupted the registration) also reruns with the operation
    /// still owed: the ring's one interrupted-wait path then answers EINTR
    /// with the call's remaining timeout written back and the temporary
    /// mask armed for the signal checkpoint, or, when no signal is pending
    /// any more, rebuilds the set and stages its record again. Anything
    /// else retires the operation first, then answers:
    /// - the carrier's errno (nothing registered), or a counted ENOSYS for a
    ///   refused record (a member the venue cannot serve exactly): Linux
    ///   restores a `pselect6` mask before any return but EINTR, so the
    ///   temporary mask is disarmed here and no signal it unblocked is
    ///   delivered on this return;
    /// - a broken service invariant (a backing fault, a failure, a wait or
    ///   a reply-less supply, none of which this record can produce)
    ///   quarantines the service.
    #[inline(never)]
    fn continue_readiness_set(
        &mut self,
        result: ServiceResult,
        record: &[u8],
    ) -> Result<HostFileContinuation<'a>, NativeProcessError> {
        let reply = carrick_core_abi::host_file::reply(record).map(|reply| reply.result);
        let answer = match (result, reply) {
            (ServiceResult::Supplied, Some(registered)) if registered >= 0 => {
                self.register_readiness_set()?;
                return Ok(HostFileContinuation::Rerun);
            }
            (ServiceResult::Cancelled, _) => return Ok(HostFileContinuation::Rerun),
            (ServiceResult::Supplied, Some(errno)) => Ok(errno),
            (ServiceResult::Refused, _) => Ok(carrick_syscall_abi::LINUX_ENOSYS.guest_retval()),
            (ServiceResult::Supplied, None) | (ServiceResult::Failed(_), _) => {
                Err(NativeServiceQuarantine::UnexpectedFailureResult)
            }
            (ServiceResult::BackingFault, _) => {
                Err(NativeServiceQuarantine::UnexpectedBackingFault)
            }
            (ServiceResult::Wait(_) | ServiceResult::ExecPrepared(_), _) => {
                Err(NativeServiceQuarantine::UnexpectedFailureResult)
            }
        };
        self.retire_readiness_set()?;
        let errno = answer.map_err(NativeProcessError::ServiceQuarantined)?;
        if let Some(saved) = self.control.take_forwarded_wait_mask() {
            self.control.init_blocked(saved);
        }
        Ok(HostFileContinuation::Returned(SyscallResult::new(errno)))
    }

    /// The carrier registered a readiness set's host members: the operation
    /// its call kept stops being owed, so the rerun harvests it whole (an
    /// owed one is rebuilt from the call's entry instead).
    #[inline(never)]
    fn register_readiness_set(&mut self) -> Result<(), NativeProcessError> {
        let identity = self.source.zone.record(self.record.id).identity();
        let token =
            carrick_core::wait::take_object_operation(self.source.zone, self.source.slot, identity)
                .map_err(|_| {
                    NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::AdapterResultOperationTake,
                    )
                })?
                .ok_or(NativeProcessError::Stale)?;
        let (region, _) = self
            .service
            .exec_ipc_binding()
            .ok_or(NativeProcessError::Stale)?;
        let token = crate::ipc::register_native_set_hosts(&region, self.binding, token)?;
        carrick_core::wait::restore_object_operation(
            self.source.zone,
            self.source.slot,
            identity,
            token,
        )
        .map_err(|_| {
            NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::AdapterResultOperationTake,
            )
        })
    }

    /// Retire the readiness-set operation a `ReadinessSetCtl` record's call
    /// kept for its rerun, when the record registered nothing.
    #[inline(never)]
    fn retire_readiness_set(&mut self) -> Result<(), NativeProcessError> {
        let token = carrick_core::wait::take_object_operation(
            self.source.zone,
            self.source.slot,
            self.source.zone.record(self.record.id).identity(),
        )
        .map_err(|_| {
            NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::AdapterResultOperationTake,
            )
        })?
        .ok_or(NativeProcessError::Stale)?;
        let (region, _) = self
            .service
            .exec_ipc_binding()
            .ok_or(NativeProcessError::Stale)?;
        crate::ipc::retire_native_operation(
            &region,
            self.source.zone,
            self.source.slot,
            self.current,
            self.binding,
            token,
        )?;
        Ok(())
    }

    #[inline(never)]
    fn retire_adapter_result(
        &mut self,
        error: SyscallResult,
    ) -> Result<SyscallResult, NativeProcessError> {
        let token = carrick_core::wait::take_object_operation(
            self.source.zone,
            self.source.slot,
            self.source.zone.record(self.record.id).identity(),
        )
        .map_err(|_| {
            NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::AdapterResultOperationTake,
            )
        })?
        .ok_or(NativeProcessError::Stale)?;
        let (region, _) = self
            .service
            .exec_ipc_binding()
            .ok_or(NativeProcessError::Stale)?;
        let written = crate::ipc::retire_native_operation(
            &region,
            self.source.zone,
            self.source.slot,
            self.current,
            self.binding,
            token,
        )?;
        // SAFETY: this exact admitted record still owns the completed adapter.
        unsafe {
            self.source
                .zone
                .record(self.record.id)
                .consume_owner_continuation()
        };
        Ok(if written == 0 {
            error
        } else {
            SyscallResult::new(written as i64)
        })
    }

    #[inline(never)]
    fn finish_adapter_service(
        &mut self,
        result: ServiceResult,
        claim: carrick_core::terminal::NativeServiceClaim<&'a ThreadLifecyclePage>,
    ) -> Result<NativeResume, NativeProcessError> {
        let value = if result == ServiceResult::Supplied {
            None
        } else {
            Some(self.retire_adapter_result(SyscallResult::new(
                carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
            ))?)
        };
        self.release_service_claim(claim)?;
        Ok(value.map_or(NativeResume::RetrySyscall, NativeResume::Returned))
    }

    #[inline(never)]
    fn finish_service(
        &mut self,
        request: &ServiceRequest,
        mut result: ServiceResult,
        mut pending: Box<PendingService<'a>>,
    ) -> Result<NativeResume, NativeProcessError> {
        self.service_phase = NativeServicePhase::Completion;
        if pending.request != *request {
            return Err(NativeProcessError::ServiceQuarantined(
                NativeServiceQuarantine::CompletionRequestMismatch,
            ));
        }
        let retry_syscall_after_supply = pending.retry_syscall_after_supply;
        let exiting = self.runtime.graph.lock().pending.has_exit(&self.key)
            || ((pending.copyout.is_some() || pending.copyin)
                && pending.claim.cancellation().is_some());
        pending.fault_reply_cancelling |=
            matches!(&pending.reply, Some(PendingServiceReply::Fault(_)))
                && (exiting || result == ServiceResult::Cancelled);
        if pending.fault_reply_cancelling
            && let Some(PendingServiceReply::Fault(reply)) = &pending.reply
        {
            match self
                .service
                .apply_fault_reply(reply, super::FaultReplyDisposition::Cancel)
            {
                Ok(()) => {}
                Err(carrick_core::mm::transaction::MmError::Wait(wait)) => {
                    let next = self.prepare_fault_repark(request, pending, wait)?;
                    return self.park_owner_wait(&next, wait);
                }
                Err(_) => {
                    return Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::FaultReplyCancellation,
                    ));
                }
            }
        }
        if pending.fault_reply_cancelling {
            result = ServiceResult::Cancelled;
        }
        if matches!(request.operation, ServiceOperation::Exec { .. })
            && result == ServiceResult::Cancelled
        {
            // The cancellation choice belongs to the group, not the next
            // lowest-numbered signal taken by this old-image member. Its
            // original fatal signal remains authoritative after another
            // thread consumes the pending entry.
            let group_closing = self.runtime.graph.lock().pending.has_exit(&self.key)
                || pending
                    .claim
                    .cancellation()
                    .is_some_and(carrick_core::terminal::ProcessCancellation::is_terminal);
            let fatal = carrick_signal_core::policy::Signal::from_number(
                pending
                    .exec_fatal_signal
                    .load(core::sync::atomic::Ordering::Acquire) as i32,
            );
            self.discard_rerun_answers();
            self.release_service_claim(pending.claim)?;
            if group_closing {
                return Ok(self.retire_lost_exec_race());
            }
            if let Some(signal) = fatal
                && self.exit_with_signal(signal).is_ok()
            {
                return Ok(NativeResume::Left(None));
            }
            return Ok(self.retire_lost_exec_race());
        }
        if exiting || result == ServiceResult::Cancelled {
            self.cancel_unpublished_fault(request.operation, request.fault_sequence);
        }
        if exiting {
            self.discard_rerun_answers();
            if let (ServiceOperation::Exec { .. }, ServiceResult::ExecPrepared(receipt)) =
                (request.operation, result)
            {
                self.service.cancel_exec_successor(receipt)?;
            }
            // The terminal checkpoint must consume both winner and losing
            // caller custody; none may return a cancelled service to EL0.
            unsafe {
                self.source
                    .zone
                    .record(self.record.id)
                    .publish_owner_continuation(
                        if retry_syscall_after_supply || pending.signal_frame {
                            OwnerEntry::Syscall
                        } else {
                            match request.operation {
                                ServiceOperation::Fault(_) | ServiceOperation::Exception(_) => {
                                    OwnerEntry::Exception
                                }
                                ServiceOperation::Crossing { .. }
                                | ServiceOperation::Exec { .. }
                                | ServiceOperation::HostFile { .. }
                                | ServiceOperation::Entropy { .. }
                                | ServiceOperation::Clock { .. } => OwnerEntry::Syscall,
                                ServiceOperation::CarrierWork { entry, .. } => entry,
                            }
                        },
                    );
            }
            self.release_service_claim(pending.claim)?;
            return Ok(NativeResume::NoPending);
        }
        if result == ServiceResult::Supplied
            && let Some(PendingServiceReply::Fault(reply)) = &pending.reply
        {
            match self
                .service
                .apply_fault_reply(reply, super::FaultReplyDisposition::Apply)
            {
                Ok(()) => {}
                Err(carrick_core::mm::transaction::MmError::Wait(wait)) => {
                    let next = self.prepare_fault_repark(request, pending, wait)?;
                    return self.park_owner_wait(&next, wait);
                }
                Err(_) => result = ServiceResult::Refused,
            }
        }
        self.finish_service_result(request, result, pending, retry_syscall_after_supply)
    }

    #[inline(never)]
    fn prepare_fault_repark(
        &mut self,
        request: &ServiceRequest,
        mut pending: Box<PendingService<'a>>,
        wait: carrick_core_abi::PortalOwnerWait,
    ) -> Result<ServiceRequest, NativeProcessError> {
        // Pending already owns the reply and lifecycle claim outside the graph.
        // Return the small request by value so allocation failure cannot
        // discard that custody before its replacement wait is published.
        let key = ObjectWaitKey::native_service(self.record).ok_or(NativeProcessError::Stale)?;
        let queue = self
            .source
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .map_err(|_| NativeProcessError::Stale)?;
        let next = self
            .control
            .service
            .begin_owner_wait(
                request.identity.birth,
                self.binding.generation,
                request.operation,
                wait,
            )
            .map_err(|error| {
                service_protocol_error(error, NativeServiceQuarantine::WaitCompletionBusy)
            })?;
        pending.request = next;
        pending.wait = Some(wait);
        #[cfg(test)]
        super::host_test_support::transfer_model_baseline(
            self.runtime,
            self.record,
            request.identity.sequence.get(),
            next.identity.sequence.get(),
        );
        self.runtime
            .graph
            .lock()
            .insert_member_wait(self.record, MemberWait::Service(pending));
        drop(queue);
        Ok(next)
    }

    // Fault application above must not retain exec-close or host-file result
    // locals. Pending payloads stay in their existing box across this boundary.
    #[inline(never)]
    fn finish_service_result(
        &mut self,
        request: &ServiceRequest,
        result: ServiceResult,
        mut pending: Box<PendingService<'a>>,
        retry_syscall_after_supply: bool,
    ) -> Result<NativeResume, NativeProcessError> {
        if let (ServiceOperation::Exec { .. }, ServiceResult::ExecPrepared(receipt)) =
            (request.operation, result)
        {
            // SAFETY: completion belongs to this exact selected record. A
            // drain publishes a new owned continuation before giving up CPU.
            unsafe {
                self.source
                    .zone
                    .record(self.record.id)
                    .consume_owner_continuation();
            }
            let (page, channel) =
                self.begin_closing(PendingCloseOperation::Exec(PendingExecAdoption {
                    request: *request,
                    receipt,
                    pending,
                    abort_wait: None,
                }))?;
            let started = self
                .runtime
                .graph
                .lock()
                .pending
                .exit(&self.key)
                .is_some_and(|pending| {
                    pending.exec().is_some()
                        && core::ptr::eq(pending.caller.control(), self.control)
                });
            if !started {
                return Ok(NativeResume::NoPending);
            }
            self.current.linux.mark_pending_host_work();
            return if self.park_exec_closing(&channel)? {
                Ok(NativeResume::Left(None))
            } else {
                self.finish_exec_closing_ready(page)
            };
        }
        // SAFETY: completion belongs to this exact selected record.
        unsafe {
            self.source
                .zone
                .record(self.record.id)
                .consume_owner_continuation();
        }
        if pending.signal_frame
            && matches!(request.operation, ServiceOperation::Fault(_))
            && matches!(
                result,
                ServiceResult::Refused | ServiceResult::BackingFault | ServiceResult::Failed(_)
            )
        {
            self.release_service_claim(pending.claim)?;
            return self.refuse_signal_frame_supply();
        }
        if retry_syscall_after_supply
            && matches!(
                result,
                ServiceResult::Refused | ServiceResult::BackingFault | ServiceResult::Failed(_)
            )
            && let Some(preparation) = pending.entropy_preparation
            && preparation.prepared != 0
        {
            self.release_service_claim(pending.claim)?;
            return self.begin_entropy_service(
                preparation.address,
                preparation.prepared,
                preparation.flags,
                preparation.requested,
            );
        }
        if retry_syscall_after_supply
            && matches!(
                result,
                ServiceResult::Refused | ServiceResult::BackingFault | ServiceResult::Failed(_)
            )
            && let Some(prefix) = pending.stage_prefix.take()
        {
            // The staged call made no effect before its fault: serve the
            // gathered prefix now, as Linux returns what moved before it.
            self.release_service_claim(pending.claim)?;
            return self.begin_host_file_service(
                prefix.record,
                prefix.output,
                false,
                None,
                false,
                prefix.call,
            );
        }
        // A readiness set's record completes through its own total
        // continuation for every result; it never reaches the adapter's.
        let readiness_set = pending.host_file.as_ref().is_some_and(|file| {
            file.operation == carrick_core_abi::host_file::HostFileOp::ReadinessSetCtl
        });
        if matches!(request.operation, ServiceOperation::HostFile { .. })
            && (readiness_set
                || matches!(
                    result,
                    ServiceResult::Supplied | ServiceResult::Cancelled | ServiceResult::Refused
                ))
            && let Some(next) = self.continue_host_file(&mut pending, result)?
        {
            self.release_service_claim(pending.claim)?;
            return match next {
                HostFileContinuation::Publish(file) => self.publish_pending_host_file(file),
                HostFileContinuation::Returned(result) => Ok(NativeResume::Returned(result)),
                HostFileContinuation::Rerun => Ok(NativeResume::RetrySyscall),
            };
        }
        let mut output = pending.copyout.take();
        if matches!(request.operation, ServiceOperation::Entropy { .. })
            && matches!(result, ServiceResult::Supplied | ServiceResult::Cancelled)
            && let Some((record, address, empty_fault)) = pending.entropy.as_ref()
            && let Ok((value, bytes)) = carrick_core_abi::service::entropy::reply(record)
        {
            output = Some(Box::new(OwnedCopyout {
                data: CopyoutData::Bytes {
                    address: *address,
                    bytes: bytes.to_vec(),
                },
                offset: 0,
                result: SyscallResult::new(if value == 0 && *empty_fault {
                    carrick_syscall_abi::LINUX_EFAULT.guest_retval()
                } else {
                    value
                }),
                on_fault: CopyFault::Prefix,
                effect: None,
            }));
        }
        if pending.adapter {
            return self.finish_adapter_service(result, pending.claim);
        }
        let completed = (|| {
            if output.is_some() {
                return if matches!(request.operation, ServiceOperation::Fault(_))
                    && result != ServiceResult::Supplied
                {
                    match output.take().map(|output| self.copy_fault(&output)) {
                        Some(Ok(answer)) => Ok(answer),
                        Some(Err(_)) | None => Ok(NativeResume::Returned(SyscallResult::new(
                            carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
                        ))),
                    }
                } else {
                    Ok(NativeResume::NoPending)
                };
            }
            if retry_syscall_after_supply {
                if let ServiceOperation::CarrierWork {
                    demand: demand @ carrick_core_abi::service::CarrierDemand::ThreadStock,
                    ..
                } = request.operation
                {
                    // The clone reruns either way; its retained answer tells
                    // that rerun whether an empty pool waits again (#1974).
                    if result != ServiceResult::Cancelled {
                        self.retain_thread_stock_reply(
                            carrick_core_abi::service::CarrierWorkReply::for_result(demand, result)
                                .ok_or(NativeProcessError::ServiceQuarantined(
                                    NativeServiceQuarantine::ThreadStockReply,
                                ))?,
                        );
                    }
                    return Ok(NativeResume::RetrySyscall);
                }
                if result != ServiceResult::Supplied {
                    let _ = ProcessNative::take_relative_futex_wait(self);
                }
                return match result {
                    ServiceResult::Supplied => Ok(NativeResume::RetrySyscall),
                    ServiceResult::Refused
                    | ServiceResult::BackingFault
                    | ServiceResult::Cancelled
                    | ServiceResult::Failed(_) => Ok(NativeResume::Returned(SyscallResult::new(
                        carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
                    ))),
                    ServiceResult::Wait(_) | ServiceResult::ExecPrepared(_) => {
                        Err(NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::RelativeFutexReply,
                        ))
                    }
                };
            }
            match (request.operation, result) {
                (ServiceOperation::Clock { .. }, ServiceResult::Supplied) => {
                    let sample = pending
                        .clock_sample
                        .take()
                        .ok_or(NativeProcessError::Stale)?;
                    match carrick_core_abi::clock::parse_reply(&*sample.record).map_err(|_| {
                        NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::ClockReplyDecode,
                        )
                    })? {
                        carrick_core_abi::clock::ClockReply::Sample(Ok((seconds, nanos))) => {
                            let mut bytes = Vec::with_capacity(16);
                            bytes.extend_from_slice(&seconds.to_le_bytes());
                            bytes.extend_from_slice(&u64::from(nanos).to_le_bytes());
                            output = Some(Box::new(OwnedCopyout {
                                data: CopyoutData::Bytes {
                                    address: sample.output,
                                    bytes,
                                },
                                offset: 0,
                                result: SyscallResult::new(0),
                                on_fault: CopyFault::Refuse,
                                effect: None,
                            }));
                            Ok(NativeResume::NoPending)
                        }
                        carrick_core_abi::clock::ClockReply::Sample(Err(errno)) => {
                            Ok(NativeResume::Returned(SyscallResult::new(-i64::from(
                                errno.raw().get(),
                            ))))
                        }
                        _ => Err(NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::ClockReplyVariant,
                        )),
                    }
                }
                // An admitted resource may not disappear or produce an unrelated reply.
                (ServiceOperation::Clock { .. }, _) => Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::ClockOperationResult,
                )),
                (_, ServiceResult::Wait(_)) => Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::UnexpectedWaitResult,
                )),
                (
                    ServiceOperation::CarrierWork { .. },
                    ServiceResult::Supplied | ServiceResult::Cancelled | ServiceResult::Refused,
                ) => {
                    // CarrierWork is a demand captured from this lane's
                    // already-committed boundary, not a new guest operation.
                    // Another executor may drain the work before physical
                    // intake, so refusal is the same bounded completion as an
                    // empty supply: the retained continuation remains the
                    // sole authority for the syscall result or parked owner.
                    match pending.carrier_continuation {
                        // Committed bytes/results survive readiness and cancellation.
                        Some(CarrierContinuation::Completed(result)) => {
                            Ok(NativeResume::Returned(result))
                        }
                        Some(CarrierContinuation::Parked(caller))
                            if caller == self.key && self.owns_parked_operation() =>
                        {
                            // Re-drive after releasing the service claim below.
                            // No scheduling scalar can complete this operation.
                            Ok(NativeResume::NoPending)
                        }
                        _ => Err(NativeProcessError::ServiceQuarantined(
                            NativeServiceQuarantine::CarrierContinuation,
                        )),
                    }
                }
                (ServiceOperation::Entropy { .. }, ServiceResult::Supplied) => {
                    // Supplied requires a valid reply in the retained entropy record.
                    Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::EntropyReplyMissing,
                    ))
                }
                (ServiceOperation::Entropy { .. }, ServiceResult::Cancelled) => {
                    Ok(NativeResume::Returned(SyscallResult::from_errno(
                        carrick_syscall_abi::LINUX_EINTR,
                    )))
                }
                (ServiceOperation::Entropy { .. }, ServiceResult::Refused)
                | (ServiceOperation::Crossing { .. }, ServiceResult::Refused) => {
                    Ok(NativeResume::Returned(SyscallResult::new(
                        carrick_syscall_abi::LINUX_ENOSYS.guest_retval(),
                    )))
                }
                (ServiceOperation::Crossing { .. }, ServiceResult::Cancelled) => {
                    Ok(NativeResume::Returned(SyscallResult::new(
                        carrick_syscall_abi::LINUX_EINTR.guest_retval(),
                    )))
                }
                (
                    ServiceOperation::Fault(_) | ServiceOperation::Exception(_),
                    ServiceResult::Cancelled,
                ) => Ok(NativeResume::NoPending),
                (ServiceOperation::Fault(fault), ServiceResult::BackingFault) => {
                    self.force_fault_info(
                        carrick_signal_core::policy::Signal::BUS,
                        carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                            carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
                        ),
                        carrick_syscall_abi::LinuxSiginfo {
                            si_code: carrick_syscall_abi::LINUX_BUS_ADRERR,
                            si_addr: fault.address.raw(),
                            ..carrick_syscall_abi::LinuxSiginfo::empty()
                        },
                    )
                    .map_err(|_| NativeProcessError::Fault)?;
                    Ok(NativeResume::NoPending)
                }
                (_, ServiceResult::BackingFault) => Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::UnexpectedBackingFault,
                )),
                (ServiceOperation::Exec { .. }, ServiceResult::Failed(failure)) => Ok(
                    NativeResume::Returned(SyscallResult::new(-i64::from(failure.raw()))),
                ),
                (_, ServiceResult::Failed(_)) => Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::UnexpectedFailureResult,
                )),
                (ServiceOperation::Fault(fault), ServiceResult::Refused) => {
                    crate::native_diagnostic::fault_refused(fault, self.key);
                    self.force_sigsegv_info(
                        carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                            carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
                        ),
                        carrick_syscall_abi::LinuxSiginfo {
                            si_code: crate::cow_resolver::segv_code(fault.cause.segv()),
                            si_addr: fault.address.raw(),
                            ..carrick_syscall_abi::LinuxSiginfo::empty()
                        },
                    )
                    .map_err(|_| NativeProcessError::Fault)?;
                    Ok(NativeResume::NoPending)
                }
                (ServiceOperation::Exception(exception), ServiceResult::Refused) => {
                    let (signal, si_code) = native_exception_signal(exception.kind);
                    self.force_fault_info(
                        signal,
                        carrick_signal_core::policy::SigBlockMask::blocking_all_of(
                            carrick_signal_core::SignalSet::from_bits(self.control.blocked().0),
                        ),
                        carrick_syscall_abi::LinuxSiginfo {
                            si_code,
                            si_addr: exception.address.raw(),
                            ..carrick_syscall_abi::LinuxSiginfo::empty()
                        },
                    )
                    .map_err(|_| NativeProcessError::Fault)?;
                    Ok(NativeResume::NoPending)
                }
                (ServiceOperation::Fault(_), ServiceResult::Supplied) => {
                    // Supply changes physical availability only. Retry the exact
                    // faulting instruction; the ring fault resolver still decides
                    // the descriptor transaction or signal.
                    Ok(NativeResume::NoPending)
                }
                (ServiceOperation::Crossing { .. }, ServiceResult::Supplied) => {
                    // No generic host syscall dispatcher owns native semantics.
                    Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::CrossingSupplied,
                    ))
                }
                (ServiceOperation::HostFile { .. }, ServiceResult::Supplied)
                | (ServiceOperation::HostFile { .. }, ServiceResult::Cancelled)
                    if pending.host_file.as_ref().is_some_and(|file| {
                        carrick_core_abi::host_file::reply(&file.record).is_some()
                    }) =>
                {
                    // The carrier writes its reply before acknowledging. A
                    // cancellation that lost the race to an effect still
                    // reports that effect (bytes written stay written); the
                    // ring maps it and copies output to its own user memory.
                    let pending_file = pending
                        .host_file
                        .as_ref()
                        .ok_or(NativeProcessError::Stale)?;
                    if let Some(key) = pending_file.map {
                        // A private file mapping: the carrier retained the
                        // byte source; the ring's reservation owner maps it
                        // on this exact call's immediate retry.
                        return match (
                            carrick_personality_linux::native_host_file::map_source(
                                &pending_file.record,
                            ),
                            result,
                        ) {
                            (Err(result), _) => Ok(NativeResume::Returned(result)),
                            (Ok(source), _) => {
                                // Linux never interrupts mmap: a cancelled
                                // service that already retained the source
                                // still maps it on the restarted call, after
                                // whatever cancelled it is delivered.
                                let is_window = matches!(
                                    carrick_core_abi::host_file::replied_parts(&pending_file.record),
                                    Some((header, _, _))
                                        if header.op == carrick_core_abi::host_file::HostFileOp::MapShared
                                );
                                self.stash_map_source(
                                    key,
                                    carrick_core_abi::HostBackingIdentity::new(
                                        source.source.handle,
                                        source.source.generation,
                                        0,
                                    ),
                                    source.object,
                                    is_window,
                                )?;
                                Ok(NativeResume::RetrySyscall)
                            }
                        };
                    }
                    if pending_file.chdir {
                        return self
                            .complete_chdir(&pending_file.record, pending_file.call)
                            .map(NativeResume::Returned);
                    }
                    let completion = carrick_personality_linux::native_host_file::completion(
                        &pending_file.record,
                        pending_file.output,
                    );
                    if carrick_personality_linux::native_host_file::sigpipe_on_epipe(
                        &pending_file.record,
                    ) {
                        carrick_personality_linux::signal::ProcessSignals::raise_sigpipe(self);
                    }
                    if completion.spans.is_empty() {
                        return Ok(NativeResume::Returned(completion.result));
                    }
                    // The reply's output is the ring's to write into the
                    // caller's memory: the copyout owner supplies a
                    // destination page that is not resident yet and parks on
                    // contention, as Linux faults it in under the copy. A
                    // destination that is not the caller's writable memory
                    // answers the layout's fault answer (#3050).
                    output = Some(Box::new(OwnedCopyout {
                        data: CopyoutData::Spans(
                            completion
                                .spans
                                .into_iter()
                                .map(|(address, bytes)| (UserVa::new(address), bytes))
                                .collect(),
                        ),
                        offset: 0,
                        result: completion.result,
                        on_fault: match completion.on_fault {
                            carrick_personality_linux::native_host_file::FaultAnswer::Delivered => {
                                CopyFault::Prefix
                            }
                            carrick_personality_linux::native_host_file::FaultAnswer::Efault => {
                                CopyFault::Refuse
                            }
                        },
                        effect: None,
                    }));
                    Ok(NativeResume::NoPending)
                }
                (ServiceOperation::HostFile { .. }, ServiceResult::Supplied) => {
                    // Supplied without a reply is a transport violation.
                    Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::HostFileReplyMissing,
                    ))
                }
                (ServiceOperation::HostFile { .. }, ServiceResult::Refused) => {
                    // The venue does not serve this exact request: counted
                    // ENOSYS (hvpatch-native-crossing-refused), never a guess.
                    Ok(NativeResume::Returned(SyscallResult::new(
                        carrick_syscall_abi::LINUX_ENOSYS.guest_retval(),
                    )))
                }
                (ServiceOperation::HostFile { .. }, ServiceResult::Cancelled) => {
                    // No effect happened. The venue's operations on regular
                    // files, directories and paths are not interruptible in
                    // Linux (no EINTR): the call restarts once whatever
                    // cancelled the service has been delivered.
                    Ok(NativeResume::RetrySyscall)
                }
                (ServiceOperation::Exception(_), ServiceResult::Supplied) => {
                    Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::ExceptionSupplied,
                    ))
                }
                (ServiceOperation::Exec { .. }, ServiceResult::Supplied) => {
                    // The successor adoption route consumes successful preparation
                    // before this ordinary syscall-return mapping is reachable.
                    Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::ExecSupplied,
                    ))
                }
                (ServiceOperation::Exec { .. }, ServiceResult::ExecPrepared(_)) => {
                    Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::ExecPreparedConsumed,
                    ))
                }
                (_, ServiceResult::ExecPrepared(_)) => Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::UnexpectedExecPrepared,
                )),
                (ServiceOperation::Exec { .. }, ServiceResult::Refused) => {
                    Ok(NativeResume::Returned(SyscallResult::new(
                        carrick_syscall_abi::LINUX_ENOSYS.guest_retval(),
                    )))
                }
                (ServiceOperation::Exec { .. }, ServiceResult::Cancelled) => {
                    // Cancelled execs retire above before an old-image return.
                    Err(NativeProcessError::ServiceQuarantined(
                        NativeServiceQuarantine::ExecCancelled,
                    ))
                }
            }
        })();
        // Mapping/signal completion still needs the exact member/MM. Release
        // terminal custody only after the ring has made that decision.
        let redrive = matches!(
            pending.carrier_continuation,
            Some(CarrierContinuation::Parked(_))
        ) && matches!(completed, Ok(NativeResume::NoPending));
        self.release_service_claim(pending.claim)?;
        if let Some(output) = output {
            if !matches!(completed, Ok(NativeResume::NoPending)) {
                return completed;
            }
            // Unwind all service/queue frames before the next write attempt.
            // The entering owner drains this exact completed output below.
            self.copyout_ready = Some(output);
            return Ok(NativeResume::NoPending);
        }
        if redrive {
            // Also covers an ACK already ready at enrollment: that caller does
            // not pass through resume_checkpoint before returning to EL0.
            // The retained wait/IPC owner alone commits effects and its result.
            return match self.resume_pending_wait() {
                Some(LifecycleOutcome::Returned { result, .. }) => {
                    Ok(NativeResume::Returned(result))
                }
                Some(LifecycleOutcome::Transferred {
                    progress: carrick_core::Served::Idle,
                    ..
                }) => Ok(NativeResume::Left(None)),
                _ => Err(NativeProcessError::ServiceQuarantined(
                    NativeServiceQuarantine::CompletionLifecycleOutcome,
                )),
            };
        }
        completed
    }
}
fn entropy_copy_fault(committed: usize) -> NativeResume {
    NativeResume::Returned(if committed == 0 {
        SyscallResult::from_errno(carrick_syscall_abi::LINUX_EFAULT)
    } else {
        SyscallResult::new(committed as i64)
    })
}

pub(super) fn service_protocol_error(
    error: ServiceError,
    busy: NativeServiceQuarantine,
) -> NativeFailure {
    match error {
        // All callers either own the exact executing member before transport
        // publication, or hold its native-service queue. The transport takes
        // that same queue for claim and acknowledgment. Expected not-ready
        // consumption is handled before this mapper; a failed transition here
        // means duplicate/mismatched custody, not a releasable resource.
        ServiceError::Busy => NativeFailure::ServiceQuarantined(busy),
        ServiceError::Stale => NativeFailure::Stale,
        ServiceError::Exhausted => NativeFailure::Exhausted,
    }
}

#[cfg(test)]
mod exception_tests {
    use super::native_exception_signal;
    use carrick_core_abi::service::NativeExceptionKind;

    #[test]
    fn native_exception_signal_policy_is_exhaustive() {
        use carrick_signal_core::policy::Signal;
        for (kind, expected) in [
            (
                NativeExceptionKind::Breakpoint,
                (Signal::TRAP, carrick_syscall_abi::LINUX_TRAP_BRKPT),
            ),
            (
                NativeExceptionKind::SingleStep,
                (Signal::TRAP, carrick_syscall_abi::LINUX_TRAP_TRACE),
            ),
            (
                NativeExceptionKind::HardwareBreakpoint,
                (Signal::TRAP, carrick_syscall_abi::LINUX_TRAP_HWBKPT),
            ),
            (
                NativeExceptionKind::UndefinedInstruction,
                (Signal::ILL, carrick_syscall_abi::LINUX_ILL_ILLOPC),
            ),
            (
                NativeExceptionKind::Alignment,
                (Signal::BUS, carrick_syscall_abi::LINUX_BUS_ADRALN),
            ),
            (
                NativeExceptionKind::FloatingPoint,
                (Signal::ILL, carrick_syscall_abi::LINUX_ILL_ILLOPC),
            ),
        ] {
            assert_eq!(native_exception_signal(kind), expected);
        }
    }
}

/// The park's `on_linked`: store the service's link in its row under the
/// park's queue guard (queue, then graph: the order every service park's
/// `save_context` already takes).
fn link_service_row<'r, 'a, M: Clone, C: ProcessContext>(
    runtime: &'r NativeProcessRuntime<'a, M, C>,
    record: RecordRef,
) -> impl FnOnce(ServiceLink) + 'r {
    move |link| {
        if let Some(pending) = runtime.graph.lock().service_wait_mut(&record) {
            pending.link = Some(link);
        }
    }
}
