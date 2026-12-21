//! Owned, generation-authenticated blocking syscall continuations.
//!
//! The Kernel owns a [`BlockedContinuation`] while its logical thread is
//! blocked.  [`CarrierWaitService`] owns only an exact registration referring
//! to that Kernel identity; callbacks publish durable readiness and ask the
//! scheduler to wake the exact thread, but never run guest code.

use std::future::Future;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use carrick_abi::{SigBlockMask, SigSet, WaitSigMask};
use carrick_fatal::carrick_fatal;
use carrick_guest_mem::{CurrentMmMemory, GuestVa, SharedFutexLocation};
use parking_lot::Mutex;

use crate::dispatch::fd_wait::BlockingFdWait;
use crate::dispatch::format_time::{BlockingTimerFdRead, TimerFdPollSource};
use crate::dispatch::{BlockingMqueue, BlockingSemop};
use crate::dispatch::{
    BlockingRecordLock, BlockingWrite, DispatchOutcome, FdWaitCompletion, SyscallDispatcher,
    SyscallRequest, WaitFdAuthority, WaitFds,
};
use crate::kernel::objects::{ExecutionGeneration, ThreadKey};
use crate::kernel::{Kernel, KernelContext, MmId, Task, TaskKey, TaskRevision, VforkParentWait};
use crate::linux_abi::{LINUX_EAGAIN, LINUX_EINTR, LINUX_ETIMEDOUT, LinuxErrno};
use crate::thread::{FutexTable, FutexWait};

static NEXT_CONTINUATION_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_RESOURCE_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct FutexSource(pub(crate) Arc<FutexTable>);

impl std::fmt::Debug for FutexSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FutexSource")
    }
}

pub fn next_nonzero(source: &AtomicU64) -> u64 {
    let value = source.fetch_add(1, Ordering::Relaxed);
    if value == 0 || value == u64::MAX {
        carrick_fatal!(
            "vcpu_loop::continuation_identity",
            "atomic generation counter overflow: value={value}"
        );
    }
    value
}

pub mod ipc;
pub mod ipc_lock;
pub mod output;
use output::{CompletionOutputSource, RetainedOutputCompletion};
pub mod readiness;
pub mod wait_service;

pub(crate) use self::readiness::ReadinessProbe;
pub use self::readiness::{ContinuationWakeToken, ReservedSignal, ResumeContext, StaleThreadCause};
pub use self::readiness::{
    NativeOwnerWaitRegistration, NativeWaitSource, OwnerWaitCancellation, SignalReadinessProbe,
    owner_wait_cancellation, reserve_killable_wait_signal,
};
pub use self::wait_service::{
    CarrierWaitService, ContinuationEventFuture, WaitServiceError, WaitServiceTopology,
    WakePublishReceipt,
};
pub(crate) use self::wait_service::{CarrierWaitServiceInner, RegistrationState};
#[cfg(test)]
pub(crate) use self::wait_service::{CarrierWaitState, RegistrationOperationGate};
pub use crate::kernel::scheduler::ExactWakeTarget;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ContinuationId(u64);

impl ContinuationId {
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartClass {
    Never,
    RestartSyscall,
    RestartNoHand,
    RestartNoIntr,
    RestartBlock,
}

impl RestartClass {
    pub const fn for_syscall_wait(
        nr: u64,
        socket_timeout: carrick_signal_core::wait::SocketWaitTimeout,
    ) -> Self {
        match carrick_signal_core::wait::classify_syscall_restart(nr, socket_timeout) {
            carrick_signal_core::wait::RestartClass::IfSaRestart => Self::RestartSyscall,
            carrick_signal_core::wait::RestartClass::Never => Self::Never,
        }
    }

    pub const fn for_syscall(nr: u64) -> Self {
        Self::for_syscall_wait(
            nr,
            carrick_signal_core::wait::SocketWaitTimeout::NotSocketWait,
        )
    }
}

/// Request descriptor for building a blocked continuation.
#[derive(Clone, Copy, Debug)]
pub enum BlockedContinuationRequest {
    Syscall(SyscallRequest),
    HostReadiness,
}

impl BlockedContinuationRequest {
    pub fn restart_class(self) -> RestartClass {
        match self {
            Self::Syscall(request) => RestartClass::for_syscall(request.number.raw()),
            Self::HostReadiness => RestartClass::Never,
        }
    }
}

impl From<SyscallRequest> for BlockedContinuationRequest {
    fn from(request: SyscallRequest) -> Self {
        Self::Syscall(request)
    }
}

/// Outcome or vfork parent input for building a blocked continuation.
#[derive(Debug)]
pub enum BlockedContinuationInput {
    Dispatch(DispatchOutcome),
    BlockingDispatch(BlockingDispatchOutcome),
    Vfork {
        child: TaskKey,
        wait: VforkParentWait,
    },
}

impl From<DispatchOutcome> for BlockedContinuationInput {
    fn from(outcome: DispatchOutcome) -> Self {
        Self::Dispatch(outcome)
    }
}

impl From<BlockingDispatchOutcome> for BlockedContinuationInput {
    fn from(outcome: BlockingDispatchOutcome) -> Self {
        Self::BlockingDispatch(outcome)
    }
}

/// Prepare a blocked continuation from an active execution lease, binding its
/// optional product futex table and installing any temporary signal mask into
/// the kernel context.
pub fn prepare_blocked_continuation(
    context: &KernelContext,
    lease: &crate::kernel::objects::ThreadExecutionLease,
    request: impl Into<BlockedContinuationRequest>,
    input: impl Into<BlockedContinuationInput>,
    futex: Option<&Arc<FutexTable>>,
) -> Result<BlockedContinuation, ContinuationBuildError> {
    let request = request.into();
    let capture = match request {
        BlockedContinuationRequest::Syscall(syscall) => {
            ContinuationCapture::from_lease(context, lease, syscall, request.restart_class())?
        }
        BlockedContinuationRequest::HostReadiness => {
            ContinuationCapture::from_host_readiness_lease(context, lease)?
        }
    };
    let mut continuation = match input.into() {
        BlockedContinuationInput::Dispatch(outcome) => {
            BlockedContinuation::from_dispatch_outcome(outcome, capture)?
        }
        BlockedContinuationInput::BlockingDispatch(blocking) => {
            BlockedContinuation::from_blocking_outcome(blocking, capture)?
        }
        BlockedContinuationInput::Vfork { child, wait } => {
            BlockedContinuation::from_vfork_parent(capture, child, wait)?
        }
    };
    if let Some(futex) = futex {
        continuation.bind_product_futex(futex);
    }
    continuation.install_temporary_signal_mask(context);
    Ok(continuation)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyscallFrame {
    request: SyscallRequest,
}

impl SyscallFrame {
    pub const fn request(self) -> SyscallRequest {
        self.request
    }
}

/// The boundary that owns a wait. Retained memory work has no return frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ContinuationOrigin {
    Syscall(SyscallFrame),
    HostReadiness,
    RetainedMemory,
    Fault,
}

#[derive(Debug)]
pub struct ContinuationCapture {
    kernel: Weak<Kernel>,
    shared_futex: carrick_thread::platform_futex::SharedFutexTable,
    host_signal: Arc<dyn carrick_hal::HostSignalBridge>,
    task_ref: Weak<Task>,
    file_table: Arc<crate::kernel::objects::FileTable>,
    thread: ThreadKey,
    task: TaskKey,
    task_revision: TaskRevision,
    task_stop_epoch: crate::kernel::objects::JobControlWaitStopEpoch,
    task_wake_generation: u64,
    task_event_generation: u64,
    mm: MmId,
    asid_generation: u64,
    persistent_signal_mask: SigSet,
    restore_after_signal: Option<SigSet>,
    execution: ExecutionGeneration,
    origin: ContinuationOrigin,
    restart: RestartClass,
}

impl ContinuationCapture {
    pub fn from_lease(
        context: &KernelContext,
        lease: &crate::kernel::objects::ThreadExecutionLease,
        request: SyscallRequest,
        restart: RestartClass,
    ) -> Result<Self, ContinuationBuildError> {
        Self::capture_lease(
            context,
            lease,
            ContinuationOrigin::Syscall(SyscallFrame { request }),
            restart,
        )
    }

    /// An internal host-readiness crossing carries no Linux syscall number.
    /// Its owning CPL0 frame is retained by the carrier, and the shared wait
    /// service still authenticates the exact task lease on resume.
    pub fn from_host_readiness_lease(
        context: &KernelContext,
        lease: &crate::kernel::objects::ThreadExecutionLease,
    ) -> Result<Self, ContinuationBuildError> {
        Self::capture_lease(
            context,
            lease,
            ContinuationOrigin::HostReadiness,
            RestartClass::Never,
        )
    }

    fn capture_lease(
        context: &KernelContext,
        lease: &crate::kernel::objects::ThreadExecutionLease,
        origin: ContinuationOrigin,
        restart: RestartClass,
    ) -> Result<Self, ContinuationBuildError> {
        if !context.exact_thread_is_live()
            || lease.thread_key() != context.thread().key()
            || context.thread().execution_state().generation() != Some(lease.generation())
        {
            return Err(ContinuationBuildError::StaleExecutionAuthority);
        }
        let (mm, asid_generation) = lease
            .task_state_authority()
            .map_err(|_| ContinuationBuildError::StaleExecutionAuthority)?;
        if mm != context.shared().mm().id() {
            return Err(ContinuationBuildError::StaleExecutionAuthority);
        }
        let signal_authority = context.signal_authority();
        Ok(Self {
            kernel: Arc::downgrade(context.kernel()),
            shared_futex: context.kernel().shared_futex().clone(),
            host_signal: Arc::clone(context.kernel().host_signal()),
            task_ref: Arc::downgrade(context.task()),
            file_table: context.resources().files(),
            thread: context.thread().key(),
            task: context.task().key(),
            task_revision: context.revision(),
            task_stop_epoch: context.task().wait_stop_epoch(),
            task_wake_generation: context.task().wake_generation(),
            task_event_generation: context.task().task_event_generation(),
            mm,
            asid_generation,
            persistent_signal_mask: signal_authority.blocked(),
            restore_after_signal: signal_authority.armed_restore_mask(),
            execution: lease.generation(),
            origin,
            restart,
        })
    }

    /// Compatibility constructor for callers that have not crossed the Task 2
    /// lease boundary. The HVPatch product path uses [`Self::from_lease`].
    pub fn new(
        context: &KernelContext,
        execution: ExecutionGeneration,
        request: SyscallRequest,
        restart: RestartClass,
    ) -> Result<Self, ContinuationBuildError> {
        if !context.exact_thread_is_live()
            || context.thread().execution_state().generation() != Some(execution)
        {
            return Err(ContinuationBuildError::StaleExecutionAuthority);
        }
        let (mm, asid_generation) = context
            .thread()
            .parked_task_state_authority(execution)
            .ok_or(ContinuationBuildError::StaleExecutionAuthority)?;
        if mm != context.shared().mm().id() {
            return Err(ContinuationBuildError::StaleExecutionAuthority);
        }
        let signal_authority = context.signal_authority();
        Ok(Self {
            kernel: Arc::downgrade(context.kernel()),
            shared_futex: context.kernel().shared_futex().clone(),
            host_signal: Arc::clone(context.kernel().host_signal()),
            task_ref: Arc::downgrade(context.task()),
            file_table: context.resources().files(),
            thread: context.thread().key(),
            task: context.task().key(),
            task_revision: context.revision(),
            task_stop_epoch: context.task().wait_stop_epoch(),
            task_wake_generation: context.task().wake_generation(),
            task_event_generation: context.task().task_event_generation(),
            mm,
            asid_generation,
            persistent_signal_mask: signal_authority.blocked(),
            restore_after_signal: signal_authority.armed_restore_mask(),
            execution,
            origin: ContinuationOrigin::Syscall(SyscallFrame { request }),
            restart,
        })
    }
}

#[derive(Debug)]
pub struct ContinuationAuthority {
    pub(crate) kernel: Weak<Kernel>,
    pub(crate) shared_futex: carrick_thread::platform_futex::SharedFutexTable,
    /// The host-signal bridge of the kernel this continuation was captured
    /// under; readiness probes consult the host pending slot through it.
    pub(crate) host_signal: Arc<dyn carrick_hal::HostSignalBridge>,
    pub(crate) task_ref: Weak<Task>,
    pub(crate) file_table: Arc<crate::kernel::objects::FileTable>,
    pub(crate) thread: ThreadKey,
    pub(crate) task: TaskKey,
    pub(crate) task_revision: TaskRevision,
    pub(crate) task_stop_epoch: crate::kernel::objects::JobControlWaitStopEpoch,
    pub(crate) task_wake_generation: u64,
    pub(crate) task_event_generation: u64,
    pub(crate) execution: ExecutionGeneration,
    origin: ContinuationOrigin,
    pub(crate) restart: RestartClass,
    pub(crate) mm: MmId,
    pub(crate) asid_generation: u64,
}

impl ContinuationAuthority {
    fn from_capture(capture: ContinuationCapture) -> Self {
        Self {
            kernel: capture.kernel,
            shared_futex: capture.shared_futex,
            host_signal: capture.host_signal,
            task_ref: capture.task_ref,
            file_table: capture.file_table,
            thread: capture.thread,
            task: capture.task,
            task_revision: capture.task_revision,
            task_stop_epoch: capture.task_stop_epoch,
            task_wake_generation: capture.task_wake_generation,
            task_event_generation: capture.task_event_generation,
            execution: capture.execution,
            origin: capture.origin,
            restart: capture.restart,
            mm: capture.mm,
            asid_generation: capture.asid_generation,
        }
    }

    pub fn thread(&self) -> ThreadKey {
        self.thread
    }

    pub const fn task(&self) -> TaskKey {
        self.task
    }

    fn namespace_task_id(&self, task: TaskKey) -> Option<i64> {
        let parent = self.task_ref.upgrade()?;
        if parent.key() != self.task {
            return None;
        }
        let raw = u32::try_from(task.id.raw()).ok()?;
        match parent.pid_ns_region() {
            Some(region) => region.host_to_ns(raw).map(i64::from),
            None => Some(i64::from(raw)),
        }
    }

    pub const fn task_revision(&self) -> TaskRevision {
        self.task_revision
    }

    pub const fn execution_generation(&self) -> ExecutionGeneration {
        self.execution
    }

    /// Re-stamp the authority onto the lease that held this continuation
    /// without consuming it. The kernel carries a parked continuation through
    /// any lease that re-parks before resuming it (an executor refused
    /// admission during a fork quiesce, an owner control quantum, an exec or
    /// exit drain); the authority must then name THAT lease, or every such
    /// re-park adds one generation to the succession `resume_continuation`
    /// checks and a blameless thread eventually fails `StaleThread`.
    pub(crate) const fn rebind_execution_generation(&mut self, generation: ExecutionGeneration) {
        self.execution = generation;
    }

    pub const fn mm(&self) -> MmId {
        self.mm
    }

    pub const fn asid_generation(&self) -> u64 {
        self.asid_generation
    }

    pub const fn syscall(&self) -> Option<SyscallFrame> {
        match self.origin {
            ContinuationOrigin::Syscall(frame) => Some(frame),
            ContinuationOrigin::HostReadiness
            | ContinuationOrigin::RetainedMemory
            | ContinuationOrigin::Fault => None,
        }
    }

    pub const fn is_retained_memory_action(&self) -> bool {
        matches!(self.origin, ContinuationOrigin::RetainedMemory)
    }

    pub const fn restart_class(&self) -> RestartClass {
        self.restart
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuestOutputRange {
    start: GuestVa,
    len: usize,
    mm: MmId,
    asid_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalMaskContinuationState {
    persistent: SigSet,
    temporary: Option<WaitSigMask>,
    restore_after_signal: Option<SigSet>,
}

impl SignalMaskContinuationState {
    pub const fn persistent(self) -> SigSet {
        self.persistent
    }

    pub const fn temporary(self) -> Option<WaitSigMask> {
        self.temporary
    }

    pub const fn restore_after_signal(self) -> Option<SigSet> {
        self.restore_after_signal
    }
}

impl GuestOutputRange {
    pub fn new(
        start: GuestVa,
        len: usize,
        mm: MmId,
        asid_generation: u64,
    ) -> Result<Self, ContinuationBuildError> {
        if len == 0 || start.raw().checked_add(len as u64).is_none() {
            return Err(ContinuationBuildError::InvalidGuestOutputRange);
        }
        Ok(Self {
            start,
            len,
            mm,
            asid_generation,
        })
    }

    pub const fn start(self) -> GuestVa {
        self.start
    }

    pub const fn len(self) -> usize {
        self.len
    }

    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    pub const fn mm(self) -> MmId {
        self.mm
    }

    pub const fn asid_generation(self) -> u64 {
        self.asid_generation
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildSelector {
    Exact(TaskKey),
    AnyChildOf(TaskKey),
}

/// Pointer-free diagnostic view of one parked continuation. See
/// [`BlockedContinuation::diagnostic`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationDiagnostic {
    pub id: u64,
    pub family: &'static str,
    pub detail: String,
    pub deadline_ms_remaining: Option<i64>,
    pub zone_futex: Option<ZoneFutexDiagnostic>,
    pub registration: Option<ContinuationRegistrationDiagnostic>,
}

/// Guest-visible fields copied out of a parked record under its bucket lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneFutexDiagnostic {
    pub sequence: u32,
    pub mm: u64,
    pub uaddr: u64,
    pub scheduler_address: u64,
    pub compared_uaddr: Option<u64>,
    pub expected: Option<u32>,
    pub observed: Option<u32>,
    pub frame: Option<ZoneFutexFrame>,
    /// Raw Linux operation, including PRIVATE and CLOCK_REALTIME flags.
    pub op: Option<u64>,
    pub bitset: u32,
    pub timeout: Option<ZoneFutexTimeout>,
    pub deadline_ticks: Option<u64>,
    pub registers: ZoneFutexRegisters,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneFutexFrame {
    pub id: u64,
    pub generation: u64,
    pub source: ZoneFutexFrameSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ZoneFutexFrameSource {
    CommittedGrant,
    RetainedCopy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ZoneFutexIsa {
    Aarch64,
    X86_64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneFutexRegisters {
    pub isa: ZoneFutexIsa,
    pub syscall_number: u64,
    pub args: [u64; 6],
    pub pc: u64,
    pub lr: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ZoneFutexTimeout {
    Relative { timespec: u64 },
    AbsoluteMonotonic { timespec: u64 },
    AbsoluteRealtime { timespec: u64 },
}

impl From<carrick_sched_core::ParkedFutexSnapshot> for ZoneFutexDiagnostic {
    fn from(wait: carrick_sched_core::ParkedFutexSnapshot) -> Self {
        use carrick_abi::{
            LINUX_FUTEX_CLOCK_REALTIME, LINUX_FUTEX_CMD_MASK, LINUX_FUTEX_WAIT,
            LINUX_FUTEX_WAIT_BITSET, syscall::nr,
        };
        let frame = wait.registers;
        use carrick_guest_mem::UserWordFrameSource;
        use carrick_sched_core::GuestIsa;
        let (isa, number) = match frame.isa {
            GuestIsa::Aarch64 => (
                ZoneFutexIsa::Aarch64,
                Some(carrick_abi::CanonicalNr::new(frame.number)),
            ),
            GuestIsa::X86_64 => (
                ZoneFutexIsa::X86_64,
                carrick_abi::syscall_x86_64::canonical_x86_64(carrick_abi::NativeNr(frame.number)),
            ),
        };
        let [_, op, expected, timespec, _, _] = frame.args;
        let scalar = number == Some(nr::FUTEX);
        let timeout = if timespec == 0 {
            None
        } else if scalar && op & LINUX_FUTEX_CMD_MASK == LINUX_FUTEX_WAIT {
            Some(ZoneFutexTimeout::Relative { timespec })
        } else if (scalar && op & LINUX_FUTEX_CMD_MASK == LINUX_FUTEX_WAIT_BITSET)
            || number == Some(nr::FUTEX_WAITV)
        {
            let realtime = if scalar {
                op & LINUX_FUTEX_CLOCK_REALTIME != 0
            } else {
                frame.args[4] == carrick_abi::LINUX_CLOCK_REALTIME as u64
            };
            if realtime {
                Some(ZoneFutexTimeout::AbsoluteRealtime { timespec })
            } else {
                Some(ZoneFutexTimeout::AbsoluteMonotonic { timespec })
            }
        } else {
            None
        };
        Self {
            sequence: wait.sequence,
            mm: wait.mm,
            uaddr: wait.scheduler_address & !3,
            scheduler_address: wait.scheduler_address,
            compared_uaddr: wait.enrollment.map(|sample| sample.address.raw()),
            expected: wait
                .enrollment
                .map(|sample| sample.expected)
                .or_else(|| scalar.then_some(expected as u32)),
            observed: wait.enrollment.map(|sample| sample.observed),
            frame: wait
                .enrollment
                .and_then(|sample| sample.frame)
                .map(|frame| ZoneFutexFrame {
                    id: frame.id.get(),
                    generation: frame.generation.get(),
                    source: match frame.source {
                        UserWordFrameSource::CommittedGrant => ZoneFutexFrameSource::CommittedGrant,
                        UserWordFrameSource::RetainedCopy => ZoneFutexFrameSource::RetainedCopy,
                    },
                }),
            op: scalar.then_some(op),
            bitset: wait.bitset,
            timeout,
            deadline_ticks: wait.deadline_ticks,
            registers: ZoneFutexRegisters {
                isa,
                syscall_number: frame.number,
                args: frame.args,
                pc: frame.pc,
                lr: frame.lr,
            },
        }
    }
}

/// The wait-service side of a parked continuation: the registration the
/// producers publish into, as the service actually holds it right now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationRegistrationDiagnostic {
    pub continuation: u64,
    pub thread_serial: u64,
    pub execution_generation: u64,
    pub registration_generation: u64,
    /// `false` once the owning [`CarrierWaitService`] has been dropped: no
    /// reactor exists to poll this registration's fds any more.
    pub service_alive: bool,
    /// `prepared` / `enrolled` / `ready` / `cancelled(<cause>)` / `consumed`,
    /// or `absent` / `token-mismatch` / `service-dropped` when the service
    /// holds no entry this continuation can be woken through.
    pub state: String,
    pub event: Option<&'static str>,
    pub probe: String,
    /// The signal/task-wake generations this registration was captured at and
    /// the producer task's current values. A child wait rides the task EVENT
    /// generation; `observed_event == current_event` on a parked wait whose
    /// child is already a zombie means no producer edge was ever published.
    pub signal_readiness: String,
    /// Host fds the reactor polls for this registration, with their `poll(2)`
    /// event mask. Empty for probes that are not fd-driven.
    pub poll_fds: Vec<DiagnosticPollFd>,
    pub subscriptions: usize,
    pub has_task_waker: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiagnosticPollFd {
    pub fd: i32,
    pub events: i16,
}

/// The guest side of an fd wait: the exact slots it is authorised against.
/// Rendered as `<fd>@<description>` so a snapshot reader can join straight to
/// the `file_slots` / `file_descriptions` tables and name the pipe, socket or
/// event set the thread is parked on. The host fds in `poll_fds` are private
/// dups and join to nothing.
fn fd_authority_diagnostic(authority: &WaitFdAuthority) -> String {
    let render = |slots: &[crate::kernel::objects::FileSlotAuthority]| {
        slots
            .iter()
            .map(|slot| format!("{}@{}", slot.number().raw(), slot.description().raw()))
            .collect::<Vec<_>>()
            .join(",")
    };
    match authority {
        WaitFdAuthority::Empty => "slots=empty".to_owned(),
        WaitFdAuthority::Missing => "slots=missing".to_owned(),
        WaitFdAuthority::Logical {
            registrations,
            unclassified,
            watched,
        } => {
            let registered = registrations
                .iter()
                .map(|registration| {
                    let slot = registration.slot();
                    format!(
                        "{}@{}:{}",
                        slot.number().raw(),
                        slot.description().raw(),
                        match registration.source() {
                            crate::dispatch::wait_source::WaitSource::Host { .. } => "host",
                            crate::dispatch::wait_source::WaitSource::Description { .. } =>
                                "description",
                            crate::dispatch::wait_source::WaitSource::Dual { .. } => "dual",
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let unclassified = render(
                &unclassified
                    .iter()
                    .map(|slot| slot.slot())
                    .collect::<Vec<_>>(),
            );
            let watched = render(&watched.iter().map(|slot| slot.slot()).collect::<Vec<_>>());
            format!("slots=[{registered}] unclassified=[{unclassified}] watched=[{watched}]")
        }
        WaitFdAuthority::Internal(_) => "slots=internal".to_owned(),
    }
}

fn detail_diagnostic(detail: &ContinuationDetail, futex: Option<ZoneFutexDiagnostic>) -> String {
    match detail {
        ContinuationDetail::Futex { wait, index } => {
            format!("futex addr={:#x} index={index:?}", wait.addr)
        }
        ContinuationDetail::Zone(wait) => {
            let mut detail = format!(
                "zone record={}#{} armed_seq={}",
                wait.record.id.raw(),
                wait.record.incarnation,
                wait.armed_seq
            );
            if let Some(futex) = futex {
                use std::fmt::Write as _;
                let ZoneFutexDiagnostic {
                    sequence,
                    mm,
                    uaddr,
                    scheduler_address: _,
                    compared_uaddr,
                    expected,
                    observed,
                    frame,
                    op,
                    bitset,
                    timeout,
                    deadline_ticks,
                    registers,
                } = futex;
                let ZoneFutexRegisters {
                    syscall_number,
                    args,
                    pc,
                    lr,
                    ..
                } = registers;
                // Graph collection owns the queue and save area only. It has
                // no execution loan or retained guest mapping for a reread.
                let _ = write!(
                    detail,
                    " sequence={sequence} mm={mm} uaddr={uaddr:#x} op={op:?} expected={expected:?} observed={observed:?} compared_uaddr={compared_uaddr:x?} frame={frame:?} reread=unavailable bitset={bitset:#x} timeout={timeout:?} deadline_ticks={deadline_ticks:?} syscall={syscall_number} args={args:x?} pc={pc:#x} lr={lr:x?}",
                );
            }
            detail
        }
        ContinuationDetail::SharedFutex {
            generation, value, ..
        } => format!("shared-futex addr={:#x} value={value}", generation.addr),
        ContinuationDetail::SharedWord {
            generation, value, ..
        } => format!("shared-word addr={:#x} value={value}", generation.addr),
        ContinuationDetail::Fds {
            registrations,
            on_timeout,
            fd_authority,
            ..
        } => format!(
            "fds n={} on_timeout={on_timeout} {}",
            registrations.len(),
            fd_authority_diagnostic(fd_authority)
        ),
        ContinuationDetail::Select {
            registrations,
            fd_authority,
            ..
        } => format!(
            "select n={} {}",
            registrations.len(),
            fd_authority_diagnostic(fd_authority)
        ),
        ContinuationDetail::BlockingWrite(_) => "blocking-write".to_owned(),
        ContinuationDetail::BlockingOpen(_) => "blocking-open".to_owned(),
        ContinuationDetail::TimerFdRead(_) => "timerfd-read".to_owned(),
        ContinuationDetail::Semop(_) => "sysv-semop".to_owned(),
        ContinuationDetail::Mqueue(_) => "posix-mqueue".to_owned(),
        ContinuationDetail::FdWait(_) => "retained-fd-wait".to_owned(),
        ContinuationDetail::RecordLock(_) => "record-lock".to_owned(),
        ContinuationDetail::Process { selector, .. } => match selector {
            ChildSelector::Exact(task) => {
                format!("process exact={}.{}", task.id.raw(), task.serial.raw())
            }
            ChildSelector::AnyChildOf(task) => {
                format!(
                    "process any-child-of={}.{}",
                    task.id.raw(),
                    task.serial.raw()
                )
            }
        },
        ContinuationDetail::Signals { wait_set, .. } => {
            format!("signals wait_set={:#x}", wait_set.raw())
        }
        ContinuationDetail::PtraceStop { tracee, .. } => format!(
            "ptrace-stop tracee={}.{}",
            tracee.id.raw(),
            tracee.serial.raw()
        ),
        ContinuationDetail::Sleep => "sleep".to_owned(),
        ContinuationDetail::Vfork { child, .. } => {
            format!("vfork child={}.{}", child.id.raw(), child.serial.raw())
        }
    }
}

fn probe_diagnostic(probe: &ReadinessProbe) -> (String, Vec<DiagnosticPollFd>) {
    match probe {
        ReadinessProbe::Futex { wait, .. } => (format!("futex addr={:#x}", wait.addr), Vec::new()),
        ReadinessProbe::Zone { record, .. } => (
            format!("zone record={}#{}", record.id.raw(), record.incarnation),
            Vec::new(),
        ),
        ReadinessProbe::Fds { registrations, .. } => (
            format!("fds n={}", registrations.len()),
            registrations
                .iter()
                .map(|registration| DiagnosticPollFd {
                    fd: registration.fd.as_raw_fd(),
                    events: registration.events,
                })
                .collect(),
        ),
        ReadinessProbe::SharedWord { generation, .. } => (
            format!("shared-word addr={:#x}", generation.addr),
            Vec::new(),
        ),
        ReadinessProbe::BlockingWrite {
            poll_fd,
            poll_events,
            ..
        } => (
            format!("blocking-write fd={poll_fd:?} events={poll_events:#x}"),
            poll_fd
                .iter()
                .map(|fd| DiagnosticPollFd {
                    fd: *fd,
                    events: *poll_events,
                })
                .collect(),
        ),
        ReadinessProbe::TimerFdRead { .. } => ("timerfd-read".to_owned(), Vec::new()),
        ReadinessProbe::Semop { .. } => ("sysv-semop".to_owned(), Vec::new()),
        ReadinessProbe::Mqueue { .. } => ("posix-mqueue".to_owned(), Vec::new()),
        ReadinessProbe::RecordLock { .. } => ("record-lock".to_owned(), Vec::new()),
        ReadinessProbe::TaskWake { task, observed, .. } => (
            task.upgrade().map_or_else(
                || format!("task-wake observed={observed} task=dropped"),
                |task| {
                    format!(
                        "task-wake observed={observed} current={} events={}",
                        task.wake_generation(),
                        task.task_event_generation()
                    )
                },
            ),
            Vec::new(),
        ),
        ReadinessProbe::Vfork { .. } => ("vfork".to_owned(), Vec::new()),
        ReadinessProbe::Timer { .. } => ("timer".to_owned(), Vec::new()),
        ReadinessProbe::Passive { .. } => ("passive".to_owned(), Vec::new()),
    }
}

fn event_diagnostic(event: &ContinuationEvent) -> &'static str {
    match event {
        ContinuationEvent::Ready => "ready",
        ContinuationEvent::Timeout => "timeout",
        ContinuationEvent::Signal => "signal",
        ContinuationEvent::ReservedSignal(_) => "reserved-signal",
        ContinuationEvent::OwnerCancelled(_) => "owner-cancelled",
    }
}

fn registration_state_diagnostic(state: RegistrationState) -> String {
    match state {
        RegistrationState::Prepared => "prepared".to_owned(),
        RegistrationState::Enrolled => "enrolled".to_owned(),
        RegistrationState::Ready => "ready".to_owned(),
        RegistrationState::Consumed => "consumed".to_owned(),
        RegistrationState::Cancelled(cause) => format!("cancelled({cause:?})"),
    }
}

fn registration_diagnostic(binding: &RegistrationBinding) -> ContinuationRegistrationDiagnostic {
    let token = binding.token;
    let absent = |state: &str| ContinuationRegistrationDiagnostic {
        continuation: token.continuation.raw(),
        thread_serial: token.thread_serial,
        execution_generation: token.execution_raw,
        registration_generation: token.registration_generation,
        service_alive: true,
        state: state.to_owned(),
        event: None,
        probe: "none".to_owned(),
        signal_readiness: "unavailable".to_owned(),
        poll_fds: Vec::new(),
        subscriptions: 0,
        has_task_waker: false,
    };
    let Some(service) = binding.service.upgrade() else {
        let mut row = absent("service-dropped");
        row.service_alive = false;
        return row;
    };
    let state = service.state.lock();
    let Some(entry) = state.entries.get(&token.continuation) else {
        return absent("absent");
    };
    if entry.token != token {
        return absent("token-mismatch");
    }
    let (probe, poll_fds) = probe_diagnostic(&entry.probe);
    let signal_readiness = entry.signal_readiness.task_ref.upgrade().map_or_else(
        || {
            format!(
                "observed_wake={} observed_event={} task=dropped",
                entry.signal_readiness.observed_task_wake,
                entry.signal_readiness.observed_task_event
            )
        },
        |task| {
            format!(
                "observed_wake={} current_wake={} observed_event={} current_event={}",
                entry.signal_readiness.observed_task_wake,
                task.wake_generation(),
                entry.signal_readiness.observed_task_event,
                task.task_event_generation()
            )
        },
    );
    ContinuationRegistrationDiagnostic {
        signal_readiness,
        continuation: token.continuation.raw(),
        thread_serial: token.thread_serial,
        execution_generation: token.execution_raw,
        registration_generation: token.registration_generation,
        service_alive: true,
        state: registration_state_diagnostic(entry.state),
        event: entry.event.as_ref().map(event_diagnostic),
        probe,
        poll_fds,
        subscriptions: entry.subscriptions.len(),
        has_task_waker: entry.task_waker.is_some(),
    }
}

/// A reactor fd either admitted with its exact host owner, or duplicated from
/// an unowned adapter source. Admitted owners keep IPC subscriptions alive and
/// need no late fcntl pin after dispatch authority has been released.
#[derive(Clone, Debug)]
pub(crate) enum ContinuationFd {
    Admitted(crate::dispatch::fd_table::HostFdRef),
    Duplicated(Arc<OwnedFd>),
}

impl AsRawFd for ContinuationFd {
    fn as_raw_fd(&self) -> i32 {
        match self {
            Self::Admitted(owner) => owner.raw(),
            Self::Duplicated(fd) => fd.as_raw_fd(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct OwnedFdRegistration {
    #[allow(dead_code)]
    pub(crate) fd: ContinuationFd,
    pub(crate) _guards: Arc<Vec<crate::dispatch::wait_authority::WaitFdGuard>>,
    #[allow(dead_code)]
    pub(crate) events: i16,
    #[allow(dead_code)]
    pub(crate) generation: u64,
}

fn own_wait_fds(fds: WaitFds) -> Result<Vec<OwnedFdRegistration>, ContinuationBuildError> {
    let (fds, guards) = fds.into_fd_ownership();
    let guards = Arc::new(guards);
    fds.into_iter()
        .filter(|fd| fd.fd() >= 0)
        .map(|fd| {
            let admitted = guards.iter().find_map(|guard| match guard {
                crate::dispatch::wait_authority::WaitFdGuard::HostFd(owner)
                    if owner.raw() == fd.fd() =>
                {
                    Some(owner.clone())
                }
                _ => None,
            });
            let owner = match admitted {
                Some(owner) => ContinuationFd::Admitted(owner),
                None => {
                    let owned = unsafe { libc::fcntl(fd.fd(), libc::F_DUPFD_CLOEXEC, 0) };
                    if owned < 0 {
                        return Err(ContinuationBuildError::FdPinFailed);
                    }
                    ContinuationFd::Duplicated(Arc::new(unsafe { OwnedFd::from_raw_fd(owned) }))
                }
            };
            Ok(OwnedFdRegistration {
                fd: owner,
                _guards: Arc::clone(&guards),
                events: fd.events(),
                generation: next_nonzero(&NEXT_RESOURCE_GENERATION),
            })
        })
        .collect()
}

fn fd_wait_deadline(
    caller_deadline: Option<Instant>,
    timer_sources: &[TimerFdPollSource],
) -> Option<Instant> {
    timer_sources
        .iter()
        .fold(caller_deadline, |deadline, source| {
            let timer_deadline = source
                .plan()
                .host_timeout
                .map(|timeout| Instant::now() + timeout);
            match (deadline, timer_deadline) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
                (None, None) => None,
            }
        })
}

/// A thread parked in the in-guest scheduler zone ([`crate::el1_zone`]).
/// The zone record, not this continuation, owns the thread's register
/// context and decides how the wait ended ([`carrick_el1_abi::Handback`]);
/// this continuation is the host's handle for waking it and for signals,
/// timeouts and teardown, each of which must first win the record's claim.
#[derive(Debug)]
pub struct ZoneWait {
    pub record: carrick_el1_abi::RecordRef,
    /// The park whose deadline this continuation arms (a timeout claims only
    /// that park; a later in-guest park of the same thread is untimed).
    pub armed_seq: u32,
    /// Set when the runtime resumed the thread from the record, which it then
    /// frees; otherwise dropping the continuation retires the record.
    consumed: std::sync::atomic::AtomicBool,
}

impl ZoneWait {
    pub fn new(proof: carrick_sched_core::HostZonePark, armed_seq: u32) -> Self {
        Self {
            record: proof.record(),
            armed_seq,
            consumed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_placeholder(record: carrick_el1_abi::RecordRef, armed_seq: u32) -> Self {
        Self {
            record,
            armed_seq,
            consumed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn mark_consumed(&self) {
        if !self.consumed.swap(true, Ordering::AcqRel) {
            crate::el1_zone::clear_host_continuation(self.record);
        }
    }
}

impl Drop for ZoneWait {
    fn drop(&mut self) {
        if !self.consumed.load(Ordering::Acquire) {
            crate::el1_zone::cancel(self.record);
            crate::el1_zone::clear_host_continuation(self.record);
        }
    }
}

#[derive(Debug)]
pub enum ContinuationDetail {
    Futex {
        wait: FutexWait,
        index: Option<i64>,
    },
    Zone(ZoneWait),
    SharedFutex {
        location: SharedFutexLocation,
        waiter_key: usize,
        generation: FutexWait,
        value: u32,
        index: Option<i64>,
    },
    SharedWord {
        location: SharedFutexLocation,
        waiter_key: usize,
        generation: FutexWait,
        value: u32,
        sysv: Option<crate::dispatch::SysvWaitState>,
    },
    Fds {
        #[allow(dead_code)]
        registrations: Vec<OwnedFdRegistration>,
        file_table: Arc<crate::kernel::objects::FileTable>,
        fd_authority: WaitFdAuthority,
        on_timeout: i64,
        sig_mask: WaitSigMask,
        timer_sources: Vec<TimerFdPollSource>,
        caller_deadline: Option<Instant>,
        timerfd_admission_stale: bool,
    },
    Select {
        #[allow(dead_code)]
        registrations: Vec<OwnedFdRegistration>,
        file_table: Arc<crate::kernel::objects::FileTable>,
        fd_authority: WaitFdAuthority,
        sig_mask: WaitSigMask,
        timer_sources: Vec<TimerFdPollSource>,
        caller_deadline: Option<Instant>,
        timerfd_admission_stale: bool,
    },
    BlockingWrite(Arc<Mutex<BlockingWrite>>),
    BlockingOpen(Arc<Mutex<Option<crate::dispatch::retained_open::BlockingOpen>>>),
    TimerFdRead(Arc<Mutex<Option<BlockingTimerFdRead>>>),
    Semop(Arc<Mutex<Option<BlockingSemop>>>),
    Mqueue(Arc<Mutex<Option<BlockingMqueue>>>),
    FdWait(Arc<Mutex<Option<BlockingFdWait>>>),
    RecordLock(Arc<BlockingRecordLock>),
    Process {
        selector: ChildSelector,
        sig_mask: WaitSigMask,
        /// The parent's wake generation as of the child scan that concluded
        /// nothing was reapable. Both readiness probes enroll against THIS
        /// rather than against the generation the capture re-reads, because a
        /// child that exits between the scan and the capture publishes its
        /// edge in between. See
        /// [`ChildWaitPrecheck`](crate::kernel::ChildWaitPrecheck).
        precheck: crate::kernel::ChildWaitPrecheck,
    },
    Signals {
        wait_set: SigSet,
        block_mask: SigBlockMask,
    },
    /// A ptrace request parked until its tracee settles into a published
    /// ptrace-stop. `precheck` is the tracer's wake generation as of the
    /// admission that found the stop unsettled; enrollment subscribes at it.
    PtraceStop {
        tracee: TaskKey,
        precheck: crate::kernel::objects::PtraceSettlePrecheck,
    },
    Sleep,
    Vfork {
        child: TaskKey,
        #[allow(dead_code)]
        wait: VforkParentWait,
    },
}

#[derive(Debug)]
struct CleanupState {
    settled: AtomicBool,
    #[cfg(test)]
    probe: Option<Arc<AtomicUsize>>,
}

impl CleanupState {
    fn new() -> Self {
        Self {
            settled: AtomicBool::new(false),
            #[cfg(test)]
            probe: None,
        }
    }

    fn settle(&self) -> usize {
        if self.settled.swap(true, Ordering::AcqRel) {
            return 0;
        }
        #[cfg(test)]
        if let Some(probe) = &self.probe {
            probe.fetch_add(1, Ordering::SeqCst);
        }
        1
    }
}

#[derive(Debug)]
struct RegistrationBinding {
    token: ContinuationWakeToken,
    service: Weak<CarrierWaitServiceInner>,
}

/// Proof that a parked operation's registration is enrolled: its
/// subscriptions are attached and it is live. The registration owner (this
/// module) is its only issuer, and a settlement's deferred step (a vfork
/// child's activation) runs only against it.
///
/// ```compile_fail,E0451
/// let _ = carrick_kernel::kernel::continuation::EnrolledHandoff { _issued: () };
/// ```
#[derive(Debug)]
pub struct EnrolledHandoff {
    _issued: (),
}

/// A scheduler wake can publish a guest continuation only with the
/// exact event granted by its enrolled registration. Control quanta
/// have separate authority and never create guest readiness.
pub(crate) struct EnrolledReady(ContinuationEvent);

/// How a handed-off registration settled.
pub(crate) enum HandoffEnrolment {
    Enrolled(EnrolledHandoff),
    /// It was cancelled inside the handoff window: the wait is already
    /// terminal and nothing was enrolled.
    AlreadyTerminal,
}

/// A prepared registration carried past the scheduler's seat release.
/// Its owner must attach subscriptions after the execution claim is gone.
pub(crate) struct RegistrationEnrolHandoff {
    registration: Option<ContinuationRegistration>,
}

impl RegistrationEnrolHandoff {
    pub(crate) fn enrol(mut self) -> Result<HandoffEnrolment, WaitServiceError> {
        let mut registration = self
            .registration
            .take()
            .ok_or(WaitServiceError::StaleRegistration)?;
        let inner = registration
            .service
            .upgrade()
            .ok_or(WaitServiceError::StaleRegistration)?;
        if registration.enrolled {
            let state = inner.state.lock();
            let entry = state
                .entries
                .get(&registration.token.continuation)
                .filter(|entry| entry.token == registration.token && entry.enrolment_complete)
                .ok_or(WaitServiceError::StaleRegistration)?;
            return match entry.state {
                RegistrationState::Cancelled(_) => Ok(HandoffEnrolment::AlreadyTerminal),
                RegistrationState::Enrolled | RegistrationState::Ready => {
                    Ok(HandoffEnrolment::Enrolled(EnrolledHandoff { _issued: () }))
                }
                _ => Err(WaitServiceError::StaleRegistration),
            };
        }
        let service = CarrierWaitService::from_inner_for_handoff(inner);
        match service.enroll(&mut registration) {
            Ok(()) => Ok(HandoffEnrolment::Enrolled(EnrolledHandoff { _issued: () })),
            Err(WaitServiceError::Cancelled(_)) => Ok(HandoffEnrolment::AlreadyTerminal),
            Err(error) => {
                service
                    .inner
                    .cancel_exact(registration.token, CancellationCause::ServiceShutdown);
                Err(error)
            }
        }
    }
}

impl Drop for RegistrationEnrolHandoff {
    fn drop(&mut self) {
        if let Some(registration) = self.registration.take()
            && let Some(service) = registration.service.upgrade()
        {
            service.cancel_exact(registration.token, CancellationCause::ServiceShutdown);
        }
    }
}

#[derive(Debug)]
pub struct ContinuationState {
    pub(crate) id: ContinuationId,
    pub(crate) authority: ContinuationAuthority,
    pub(crate) deadline: Option<Instant>,
    pub(crate) outputs: Vec<GuestOutputRange>,
    pub(crate) signal_masks: SignalMaskContinuationState,
    pub(crate) detail: ContinuationDetail,
    pub(crate) resource_generation: u64,
    pub(crate) private_futex: Option<FutexSource>,
    pub(crate) producer_completion: Arc<Mutex<Option<DispatchOutcome>>>,
    registration: Option<RegistrationBinding>,
    cleanup: CleanupState,
}

impl Drop for ContinuationState {
    fn drop(&mut self) {
        if let Some(binding) = self.registration.take()
            && let Some(service) = binding.service.upgrade()
        {
            service.cancel_exact(binding.token, CancellationCause::ServiceShutdown);
        }
        let _ = self.cleanup.settle();
    }
}

#[derive(Debug)]
pub enum BlockedContinuation {
    ZoneFutexWait(ContinuationState),
    KillableOwnerZone(ContinuationState),
    FutexWait(ContinuationState),
    FutexWaitv(ContinuationState),
    SharedFutexWait(ContinuationState),
    SharedFutexWaitv(ContinuationState),
    WaitOnSharedWord(ContinuationState),
    WaitOnFds(ContinuationState),
    WaitOnFdsSelect(ContinuationState),
    WaitOnPollFds(ContinuationState),
    BlockingWrite(ContinuationState),
    BlockingOpen(ContinuationState),
    TimerFdRead(ContinuationState),
    Semop(ContinuationState),
    Mqueue(ContinuationState),
    FdWait(ContinuationState),
    BlockingRecordLock(ContinuationState),
    WaitOnHvpatchChild(ContinuationState),
    WaitOnSignals(ContinuationState),
    WaitOnSleep(ContinuationState),
    VforkParent(ContinuationState),
    PtraceStopSettle(ContinuationState),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContinuationFamily {
    ZoneFutexWait,
    KillableOwnerZone,
    FutexWait,
    FutexWaitv,
    SharedFutexWait,
    SharedFutexWaitv,
    WaitOnSharedWord,
    WaitOnFds,
    WaitOnFdsSelect,
    WaitOnPollFds,
    BlockingWrite,
    BlockingOpen,
    TimerFdRead,
    Semop,
    Mqueue,
    FdWait,
    BlockingRecordLock,
    WaitOnHvpatchChild,
    WaitOnSignals,
    WaitOnSleep,
    VforkParent,
    PtraceStopSettle,
}

impl ContinuationFamily {
    /// Stable event-ring representation. Keep this explicit rather than
    /// depending on Rust's enum layout: cores and LLDB scripts outlive builds.
    pub const fn event_code(self) -> u8 {
        match self {
            Self::ZoneFutexWait => 22,
            Self::KillableOwnerZone => 24,
            Self::FutexWait => 1,
            Self::FutexWaitv => 2,
            Self::SharedFutexWait => 3,
            Self::SharedFutexWaitv => 4,
            Self::WaitOnSharedWord => 5,
            Self::WaitOnFds => 6,
            Self::WaitOnFdsSelect => 7,
            Self::WaitOnPollFds => 8,
            Self::BlockingWrite => 9,
            Self::BlockingOpen => 21,
            Self::TimerFdRead => 10,
            Self::Semop => 19,
            Self::Mqueue => 20,
            Self::FdWait => 18,
            Self::BlockingRecordLock => 11,
            Self::WaitOnHvpatchChild => 14,
            Self::WaitOnSignals => 15,
            Self::WaitOnSleep => 16,
            Self::VforkParent => 17,
            Self::PtraceStopSettle => 23,
        }
    }

    /// Waits that Linux performs in `TASK_KILLABLE`: only `SIGKILL` may
    /// interrupt them, while caught signals and non-fatal default actions stay
    /// pending until the wait completes.
    pub const fn is_kill_only_wait(self) -> bool {
        matches!(
            self,
            Self::VforkParent | Self::PtraceStopSettle | Self::KillableOwnerZone
        )
    }

    /// Stable snapshot spelling. Same rule as `event_code`: a wedge snapshot
    /// outlives the build that produced it, so the name is written out rather
    /// than derived from the Rust variant.
    pub(crate) const fn wire_name(self) -> &'static str {
        match self {
            Self::ZoneFutexWait => "zone-futex-wait",
            Self::KillableOwnerZone => "killable-owner-zone",
            Self::FutexWait => "futex-wait",
            Self::FutexWaitv => "futex-waitv",
            Self::SharedFutexWait => "shared-futex-wait",
            Self::SharedFutexWaitv => "shared-futex-waitv",
            Self::WaitOnSharedWord => "wait-on-shared-word",
            Self::WaitOnFds => "wait-on-fds",
            Self::WaitOnFdsSelect => "wait-on-fds-select",
            Self::WaitOnPollFds => "wait-on-poll-fds",
            Self::BlockingWrite => "blocking-write",
            Self::BlockingOpen => "blocking-open",
            Self::TimerFdRead => "timerfd-read",
            Self::Semop => "sysv-semop",
            Self::Mqueue => "posix-mqueue",
            Self::FdWait => "retained-fd-wait",
            Self::BlockingRecordLock => "blocking-record-lock",
            Self::WaitOnHvpatchChild => "wait-on-hvpatch-child",
            Self::WaitOnSignals => "wait-on-signals",
            Self::WaitOnSleep => "wait-on-sleep",
            Self::VforkParent => "vfork-parent",
            Self::PtraceStopSettle => "ptrace-stop-settle",
        }
    }

    /// Whether a published task event is a producer edge for this wait.
    ///
    /// Synthetic logical descriptors have no host fd to poll, so their
    /// producers publish into the descriptor and signal readiness through the
    /// task-event generation. Other families have exact producer generations
    /// (futex/shared-word/vfork), timers, or signal state and must not turn an
    /// unrelated task event into successful completion.
    const fn accepts_task_event(self) -> bool {
        matches!(
            self,
            Self::WaitOnFds | Self::WaitOnFdsSelect | Self::WaitOnPollFds
        )
    }
}

/// Return whether `outcome` is a blocking outcome owned by
/// [`BlockedContinuation`].
///
/// Exhaustive over [`DispatchOutcome`] (no wildcard arm): adding a new variant
/// forces a compile-time decision right beside [`BlockedContinuation::from_blocking_outcome`].
pub const fn is_blocking_dispatch_outcome(outcome: &DispatchOutcome) -> bool {
    match outcome {
        DispatchOutcome::FutexWait { .. }
        | DispatchOutcome::FutexWaitv { .. }
        | DispatchOutcome::SharedFutexWait { .. }
        | DispatchOutcome::SharedFutexWaitv { .. }
        | DispatchOutcome::WaitOnSharedWord { .. }
        | DispatchOutcome::WaitOnFds { .. }
        | DispatchOutcome::BlockingWrite(_)
        | DispatchOutcome::BlockingOpen(_)
        | DispatchOutcome::BlockingTimerFdRead(_)
        | DispatchOutcome::BlockingSemop(_)
        | DispatchOutcome::BlockingMqueue(_)
        | DispatchOutcome::BlockingFdWait { .. }
        | DispatchOutcome::BlockingRecordLock(_)
        | DispatchOutcome::WaitOnHvpatchChild { .. }
        | DispatchOutcome::WaitOnPtraceStopSettle { .. }
        | DispatchOutcome::WaitOnSignals { .. }
        | DispatchOutcome::WaitOnSleep { .. } => true,
        DispatchOutcome::Returned { .. }
        | DispatchOutcome::SchedulerYield
        | DispatchOutcome::Errno { .. }
        | DispatchOutcome::WriteCopyInSuspended(_)
        | DispatchOutcome::SleepCopyInSuspended(_)
        | DispatchOutcome::OwnerCancelled(_)
        | DispatchOutcome::PipeReadSuspended(_)
        | DispatchOutcome::IpcLockContended(_)
        | DispatchOutcome::OutputSuspended(_)
        | DispatchOutcome::OwnerMemoryWait { .. }
        | DispatchOutcome::OwnerMemorySupply { .. }
        | DispatchOutcome::OwnerPhysicalWait { .. }
        | DispatchOutcome::Exit { .. }
        | DispatchOutcome::SignalDeath { .. }
        | DispatchOutcome::Fork { .. }
        | DispatchOutcome::Execve { .. }
        | DispatchOutcome::SetMemoryModel { .. }
        | DispatchOutcome::MapHostAlias { .. }
        | DispatchOutcome::SigReturn
        | DispatchOutcome::CloneThread { .. }
        | DispatchOutcome::ThreadExit { .. }
        | DispatchOutcome::SignalThread { .. }
        | DispatchOutcome::SharedFutexWake { .. }
        | DispatchOutcome::SharedFutexRequeue { .. }
        | DispatchOutcome::ZoneFutexWait { .. }
        | DispatchOutcome::ZoneFutexWoken { .. } => false,
    }
}

/// A [`DispatchOutcome`] proven by [`split_blocking_dispatch_outcome`] to be a
/// blocking outcome owned by [`BlockedContinuation`].
///
/// The inner [`DispatchOutcome`] is private to this module so callers outside
/// `continuation` cannot forge or mutate a [`BlockingDispatchOutcome`]:
///
/// ```compile_fail,E0423
/// use carrick_kernel::dispatch::DispatchOutcome;
/// use carrick_kernel::kernel::continuation::BlockingDispatchOutcome;
///
/// let _forged = BlockingDispatchOutcome(DispatchOutcome::Returned { value: 0 });
/// ```
///
/// ```compile_fail,E0616
/// use std::time::Duration;
/// use carrick_kernel::dispatch::DispatchOutcome;
/// use carrick_kernel::kernel::continuation::{
///     BlockingDispatchSplit, split_blocking_dispatch_outcome,
/// };
///
/// let BlockingDispatchSplit::Blocking(mut blocking) =
///     split_blocking_dispatch_outcome(DispatchOutcome::WaitOnSleep {
///         duration: Duration::from_millis(1),
///         remaining: None,
///     })
/// else {
///     unreachable!();
/// };
/// blocking.0 = DispatchOutcome::Returned { value: 0 };
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a blocking dispatch outcome must escape to a continuation"]
pub struct BlockingDispatchOutcome(DispatchOutcome);

impl BlockingDispatchOutcome {
    /// Inspect the proven-blocking outcome.
    pub const fn as_outcome(&self) -> &DispatchOutcome {
        &self.0
    }

    /// Consume the proof wrapper and return the owned blocking outcome.
    pub fn into_outcome(self) -> DispatchOutcome {
        self.0
    }
}

/// A [`DispatchOutcome`] proven by [`split_blocking_dispatch_outcome`] NOT to
/// belong to [`BlockedContinuation`]'s blocking set.
///
/// The inner [`DispatchOutcome`] is private to this module so callers outside
/// `continuation` cannot forge or mutate a [`NonBlockingDispatchOutcome`]:
///
/// ```compile_fail,E0423
/// use std::time::Duration;
/// use carrick_kernel::dispatch::DispatchOutcome;
/// use carrick_kernel::kernel::continuation::NonBlockingDispatchOutcome;
///
/// let _forged = NonBlockingDispatchOutcome(DispatchOutcome::WaitOnSleep {
///     duration: Duration::from_millis(1),
///     remaining: None,
/// });
/// ```
///
/// ```compile_fail,E0616
/// use std::time::Duration;
/// use carrick_kernel::dispatch::DispatchOutcome;
/// use carrick_kernel::kernel::continuation::{
///     BlockingDispatchSplit, split_blocking_dispatch_outcome,
/// };
///
/// let BlockingDispatchSplit::NonBlocking(mut non_blocking) =
///     split_blocking_dispatch_outcome(DispatchOutcome::Returned { value: 0 })
/// else {
///     unreachable!();
/// };
/// non_blocking.0 = DispatchOutcome::WaitOnSleep {
///     duration: Duration::from_millis(1),
///     remaining: None,
/// };
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a non-blocking dispatch outcome must be serviced by the caller"]
pub struct NonBlockingDispatchOutcome(DispatchOutcome);

impl NonBlockingDispatchOutcome {
    /// Inspect the proven-non-blocking outcome.
    pub const fn as_outcome(&self) -> &DispatchOutcome {
        &self.0
    }

    /// Consume the proof wrapper and return the owned non-blocking outcome.
    pub fn into_outcome(self) -> DispatchOutcome {
        self.0
    }
}

/// Typed partition of a [`DispatchOutcome`] into either a blocking outcome
/// (owned by [`BlockedContinuation`]) or a non-blocking outcome (for the
/// post-dispatch service tail).
#[derive(Debug, PartialEq, Eq)]
#[must_use = "both blocking and non-blocking outcomes must be routed"]
pub enum BlockingDispatchSplit {
    Blocking(BlockingDispatchOutcome),
    NonBlocking(NonBlockingDispatchOutcome),
}

impl BlockingDispatchSplit {
    /// Consume the split and return the underlying [`DispatchOutcome`].
    pub fn into_outcome(self) -> DispatchOutcome {
        match self {
            Self::Blocking(blocking) => blocking.into_outcome(),
            Self::NonBlocking(non_blocking) => non_blocking.into_outcome(),
        }
    }
}

/// Partition `outcome` through the single exhaustive blocking classification in
/// [`is_blocking_dispatch_outcome`].
///
/// Because both [`BlockingDispatchOutcome`] and [`NonBlockingDispatchOutcome`]
/// keep their inner [`DispatchOutcome`] private to this module, any post-dispatch
/// service tail accepting [`NonBlockingDispatchOutcome`] cannot receive a
/// blocking outcome by construction.
pub fn split_blocking_dispatch_outcome(outcome: DispatchOutcome) -> BlockingDispatchSplit {
    if is_blocking_dispatch_outcome(&outcome) {
        BlockingDispatchSplit::Blocking(BlockingDispatchOutcome(outcome))
    } else {
        BlockingDispatchSplit::NonBlocking(NonBlockingDispatchOutcome(outcome))
    }
}

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum ContinuationBuildError {
    #[error("continuation execution authority is stale")]
    StaleExecutionAuthority,
    #[error("HVPatch child selector is stale or invalid")]
    StaleChildSelector,
    #[error("dispatch outcome is not blocking ({0})")]
    NonBlockingOutcome(&'static str),
    #[error("failed to pin an exact fd description")]
    FdPinFailed,
    #[error("guest output range is empty or overflows")]
    InvalidGuestOutputRange,
}

impl BlockedContinuation {
    pub fn from_dispatch_outcome(
        outcome: DispatchOutcome,
        capture: ContinuationCapture,
    ) -> Result<Self, ContinuationBuildError> {
        match split_blocking_dispatch_outcome(outcome) {
            BlockingDispatchSplit::Blocking(blocking) => {
                Self::from_blocking_outcome(blocking, capture)
            }
            BlockingDispatchSplit::NonBlocking(non_blocking) => {
                Err(ContinuationBuildError::NonBlockingOutcome(
                    non_blocking.into_outcome().variant_name(),
                ))
            }
        }
    }

    /// Build a [`BlockedContinuation`] from a [`BlockingDispatchOutcome`]
    /// proven by [`split_blocking_dispatch_outcome`].
    pub fn from_blocking_outcome(
        outcome: BlockingDispatchOutcome,
        mut capture: ContinuationCapture,
    ) -> Result<Self, ContinuationBuildError> {
        let outcome = outcome.into_outcome();
        // The dispatcher publishes SO_RCVTIMEO/SO_SNDTIMEO on the fd wait, while
        // recvmmsg carries its per-call timeout pointer in args[4] without
        // bounding the first-datagram fd wait. Route blocked fd waits through
        // the shared carrick-signal-core restart authority so untimed socket
        // waits restart under SA_RESTART and any socket or recvmmsg deadline
        // forces EINTR (signal(7)).
        if let ContinuationOrigin::Syscall(frame) = capture.origin
            && let DispatchOutcome::WaitOnFds {
                timeout,
                completion: FdWaitCompletion::Fd { .. },
                ..
            } = &outcome
        {
            let request = frame.request();
            if carrick_signal_core::wait::is_timeout_sensitive_socket_call(request.number.raw()) {
                let socket_timeout = carrick_signal_core::wait::SocketWaitTimeout::for_fd_wait(
                    request.number.raw(),
                    request.args.0,
                    timeout.is_some(),
                );
                capture.restart =
                    RestartClass::for_syscall_wait(request.number.raw(), socket_timeout);
            }
        }
        let parent_task = capture.task;
        let persistent_signal_mask = capture.persistent_signal_mask;
        let restore_after_signal = capture.restore_after_signal;
        let kernel = capture.kernel.upgrade();
        let authority = ContinuationAuthority::from_capture(capture);
        let file_table = Arc::clone(&authority.file_table);
        let exact_slot_authorities = |fds: &WaitFds| match fds.authority() {
            WaitFdAuthority::Empty if fds.is_empty() => Ok(WaitFdAuthority::Empty),
            authority @ WaitFdAuthority::Logical { .. } if authority.has_strict_slots() => {
                Ok(authority.clone())
            }
            WaitFdAuthority::Internal(authority) => Ok(WaitFdAuthority::Internal(*authority)),
            WaitFdAuthority::Empty | WaitFdAuthority::Missing | WaitFdAuthority::Logical { .. } => {
                Err(ContinuationBuildError::FdPinFailed)
            }
        };
        let mm = authority.mm();
        let asid_generation = authority.asid_generation();
        let new_state = |deadline, outputs, temporary_signal_mask, detail| ContinuationState {
            id: ContinuationId(next_nonzero(&NEXT_CONTINUATION_ID)),
            authority,
            deadline,
            outputs,
            signal_masks: SignalMaskContinuationState {
                persistent: persistent_signal_mask,
                temporary: temporary_signal_mask,
                restore_after_signal,
            },
            detail,
            resource_generation: next_nonzero(&NEXT_RESOURCE_GENERATION),
            private_futex: None,
            producer_completion: Arc::new(Mutex::new(None)),
            registration: None,
            cleanup: CleanupState::new(),
        };
        let deadline = |duration: Option<Duration>| duration.map(|value| Instant::now() + value);
        Ok(match outcome {
            DispatchOutcome::FutexWait { wait, timeout } => Self::FutexWait(new_state(
                deadline(timeout),
                Vec::new(),
                None,
                ContinuationDetail::Futex { wait, index: None },
            )),
            DispatchOutcome::FutexWaitv {
                wait,
                timeout,
                index,
            } => Self::FutexWaitv(new_state(
                deadline(timeout),
                Vec::new(),
                None,
                ContinuationDetail::Futex {
                    wait,
                    index: Some(index),
                },
            )),
            DispatchOutcome::SharedFutexWait {
                target,
                generation,
                value,
                timeout,
            } => Self::SharedFutexWait(new_state(
                deadline(timeout),
                Vec::new(),
                None,
                ContinuationDetail::SharedFutex {
                    location: target.location,
                    waiter_key: target.waiter_key,
                    generation,
                    value,
                    index: None,
                },
            )),
            DispatchOutcome::SharedFutexWaitv {
                target,
                generation,
                value,
                timeout,
                index,
            } => Self::SharedFutexWaitv(new_state(
                deadline(timeout),
                Vec::new(),
                None,
                ContinuationDetail::SharedFutex {
                    location: target.location,
                    waiter_key: target.waiter_key,
                    generation,
                    value,
                    index: Some(index),
                },
            )),
            DispatchOutcome::WaitOnSharedWord {
                location,
                waiter_key,
                generation,
                value,
                sysv,
            } => Self::WaitOnSharedWord(new_state(
                None,
                Vec::new(),
                None,
                ContinuationDetail::SharedWord {
                    location,
                    waiter_key,
                    generation,
                    value,
                    sysv,
                },
            )),
            DispatchOutcome::WaitOnFds {
                fds,
                timeout,
                sig_mask,
                completion,
            } => match completion {
                FdWaitCompletion::Fd { on_timeout } => {
                    let fd_authority = exact_slot_authorities(&fds)?;
                    let registrations = own_wait_fds(fds)?;
                    let caller_deadline = deadline(timeout);
                    Self::WaitOnFds(new_state(
                        caller_deadline,
                        Vec::new(),
                        Some(sig_mask),
                        ContinuationDetail::Fds {
                            registrations,
                            file_table: Arc::clone(&file_table),
                            fd_authority,
                            on_timeout,
                            sig_mask,
                            timer_sources: Vec::new(),
                            caller_deadline,
                            timerfd_admission_stale: false,
                        },
                    ))
                }
                FdWaitCompletion::Select { clear_on_timeout } => {
                    let fd_authority = exact_slot_authorities(&fds)?;
                    let registrations = own_wait_fds(fds)?;
                    let timer_sources = Vec::new();
                    let timerfd_admission_stale = false;
                    let caller_deadline = deadline(timeout);
                    let outputs = clear_on_timeout
                        .into_iter()
                        .map(|(address, len)| {
                            GuestOutputRange::new(GuestVa::new(address), len, mm, asid_generation)
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    Self::WaitOnFdsSelect(new_state(
                        fd_wait_deadline(caller_deadline, &timer_sources),
                        outputs,
                        Some(sig_mask),
                        ContinuationDetail::Select {
                            registrations,
                            file_table: Arc::clone(&file_table),
                            fd_authority,
                            sig_mask,
                            timer_sources,
                            caller_deadline,
                            timerfd_admission_stale,
                        },
                    ))
                }
                FdWaitCompletion::Poll { on_timeout } => {
                    let fd_authority = exact_slot_authorities(&fds)?;
                    let registrations = own_wait_fds(fds)?;
                    let timer_sources = Vec::new();
                    let timerfd_admission_stale = false;
                    let caller_deadline = deadline(timeout);
                    Self::WaitOnPollFds(new_state(
                        fd_wait_deadline(caller_deadline, &timer_sources),
                        Vec::new(),
                        Some(sig_mask),
                        ContinuationDetail::Fds {
                            registrations,
                            file_table,
                            fd_authority,
                            on_timeout,
                            sig_mask,
                            timer_sources,
                            caller_deadline,
                            timerfd_admission_stale,
                        },
                    ))
                }
            },
            DispatchOutcome::BlockingWrite(write) => Self::BlockingWrite(new_state(
                None,
                Vec::new(),
                Some(WaitSigMask::NONE),
                ContinuationDetail::BlockingWrite(Arc::new(Mutex::new(write))),
            )),
            DispatchOutcome::BlockingTimerFdRead(read) => {
                let plan = read.plan();
                let deadline = plan.host_timeout.map(|duration| Instant::now() + duration);
                Self::TimerFdRead(new_state(
                    deadline,
                    Vec::new(),
                    Some(WaitSigMask::NONE),
                    ContinuationDetail::TimerFdRead(Arc::new(Mutex::new(Some(read)))),
                ))
            }
            DispatchOutcome::BlockingSemop(semop) => Self::Semop(new_state(
                semop.deadline(),
                Vec::new(),
                Some(WaitSigMask::NONE),
                ContinuationDetail::Semop(Arc::new(Mutex::new(Some(semop)))),
            )),
            DispatchOutcome::BlockingMqueue(mqueue) => Self::Mqueue(new_state(
                mqueue.plan().deadline,
                Vec::new(),
                Some(WaitSigMask::NONE),
                ContinuationDetail::Mqueue(Arc::new(Mutex::new(Some(mqueue)))),
            )),
            DispatchOutcome::BlockingFdWait { wait, sig_mask } => Self::FdWait(new_state(
                fd_wait_deadline(wait.caller_deadline(), &wait.timer_sources()),
                Vec::new(),
                Some(sig_mask),
                ContinuationDetail::FdWait(Arc::new(Mutex::new(Some(wait)))),
            )),
            DispatchOutcome::BlockingRecordLock(lock) => Self::BlockingRecordLock(new_state(
                None,
                Vec::new(),
                Some(WaitSigMask::NONE),
                ContinuationDetail::RecordLock(Arc::new(lock)),
            )),
            DispatchOutcome::WaitOnHvpatchChild {
                target,
                sig_mask,
                precheck,
            } => {
                let selector = match target {
                    None => ChildSelector::AnyChildOf(parent_task),
                    Some(pid) => {
                        let id = carrick_personality_linux::identity::task_id_from_linux_pid(pid)
                            .map_err(|_| ContinuationBuildError::StaleChildSelector)?;
                        let kernel = kernel
                            .as_ref()
                            .ok_or(ContinuationBuildError::StaleChildSelector)?;
                        // A child can retire while wait4 captures its continuation.
                        // Retained terminal-clear custody and published zombies both
                        // preserve the exact child selector through this interval.
                        // For live tasks, the waiting process may be either the parent or an
                        // attached ptrace tracer. For zombies, ptrace has already detached at exit
                        // so only the parent may reap.
                        let state = kernel.registry().settled().read();
                        let child_key = if let Some(record) = state.tasks.get(&id) {
                            let child_key = record.task.key();
                            let parent = record.task.parent();
                            let tracer = record.task.ptrace_tracer();
                            if parent != Some(parent_task) && tracer != Some(parent_task) {
                                return Err(ContinuationBuildError::StaleChildSelector);
                            }
                            child_key
                        } else if let Some(record) = state.retiring_tasks.get(&id) {
                            let task = &record.task;
                            if task.parent() != Some(parent_task) {
                                return Err(ContinuationBuildError::StaleChildSelector);
                            }
                            task.key()
                        } else if let Some(record) = state.zombies.get(&id) {
                            if record.zombie.parent != Some(parent_task) {
                                return Err(ContinuationBuildError::StaleChildSelector);
                            }
                            record.zombie.key
                        } else {
                            return Err(ContinuationBuildError::StaleChildSelector);
                        };
                        ChildSelector::Exact(child_key)
                    }
                };
                Self::WaitOnHvpatchChild(new_state(
                    None,
                    Vec::new(),
                    Some(sig_mask),
                    ContinuationDetail::Process {
                        selector,
                        sig_mask,
                        precheck,
                    },
                ))
            }
            DispatchOutcome::WaitOnPtraceStopSettle { tracee, precheck } => {
                // Killable only, like a vfork parent: no temporary mask, and
                // the signal probe reserves nothing but SIGKILL for it.
                Self::PtraceStopSettle(new_state(
                    None,
                    Vec::new(),
                    None,
                    ContinuationDetail::PtraceStop { tracee, precheck },
                ))
            }
            DispatchOutcome::WaitOnSignals {
                wait_set,
                block_mask,
                timeout,
            } => Self::WaitOnSignals(new_state(
                deadline(timeout),
                Vec::new(),
                Some(WaitSigMask::Replace(SigSet::from_raw(block_mask.raw()))),
                ContinuationDetail::Signals {
                    wait_set,
                    block_mask,
                },
            )),
            DispatchOutcome::WaitOnSleep {
                duration,
                remaining,
            } => {
                let outputs = remaining
                    .map(|pointer| {
                        GuestOutputRange::new(
                            GuestVa::new(pointer.0),
                            std::mem::size_of::<libc::timespec>(),
                            mm,
                            asid_generation,
                        )
                    })
                    .transpose()?
                    .into_iter()
                    .collect();
                Self::WaitOnSleep(new_state(
                    Some(Instant::now() + duration),
                    outputs,
                    None,
                    ContinuationDetail::Sleep,
                ))
            }
            DispatchOutcome::BlockingOpen(open) => Self::BlockingOpen(new_state(
                None,
                Vec::new(),
                Some(WaitSigMask::NONE),
                ContinuationDetail::BlockingOpen(Arc::new(Mutex::new(Some(open)))),
            )),
            DispatchOutcome::Returned { .. }
            | DispatchOutcome::SchedulerYield
            | DispatchOutcome::Errno { .. }
            | DispatchOutcome::WriteCopyInSuspended(_)
            | DispatchOutcome::SleepCopyInSuspended(_)
            | DispatchOutcome::OwnerCancelled(_)
            | DispatchOutcome::PipeReadSuspended(_)
            | DispatchOutcome::IpcLockContended(_)
            | DispatchOutcome::OutputSuspended(_)
            | DispatchOutcome::OwnerMemoryWait { .. }
            | DispatchOutcome::OwnerMemorySupply { .. }
            | DispatchOutcome::OwnerPhysicalWait { .. }
            | DispatchOutcome::Exit { .. }
            | DispatchOutcome::SignalDeath { .. }
            | DispatchOutcome::Fork { .. }
            | DispatchOutcome::Execve { .. }
            | DispatchOutcome::SetMemoryModel { .. }
            | DispatchOutcome::MapHostAlias { .. }
            | DispatchOutcome::SigReturn
            | DispatchOutcome::CloneThread { .. }
            | DispatchOutcome::ThreadExit { .. }
            | DispatchOutcome::SignalThread { .. }
            | DispatchOutcome::SharedFutexWake { .. }
            | DispatchOutcome::SharedFutexRequeue { .. }
            // A zone wait is built by `from_zone_park` once the runtime has
            // parked the thread; a zone wake completes at once.
            | DispatchOutcome::ZoneFutexWait { .. }
            | DispatchOutcome::ZoneFutexWoken { .. } => {
                return Err(ContinuationBuildError::NonBlockingOutcome(
                    outcome.variant_name(),
                ));
            }
        })
    }

    pub fn from_vfork_parent(
        capture: ContinuationCapture,
        child: TaskKey,
        wait: VforkParentWait,
    ) -> Result<Self, ContinuationBuildError> {
        let parent_task = capture.task;
        let persistent_signal_mask = capture.persistent_signal_mask;
        let restore_after_signal = capture.restore_after_signal;
        let kernel = capture
            .kernel
            .upgrade()
            .ok_or(ContinuationBuildError::StaleChildSelector)?;
        if !kernel.task_key_is_live(child)
            || kernel.task_parent_key(child).ok().flatten() != Some(parent_task)
        {
            return Err(ContinuationBuildError::StaleChildSelector);
        }
        let signal_masks = SignalMaskContinuationState {
            persistent: persistent_signal_mask,
            temporary: None,
            restore_after_signal,
        };
        Ok(Self::VforkParent(ContinuationState {
            id: ContinuationId(next_nonzero(&NEXT_CONTINUATION_ID)),
            authority: ContinuationAuthority::from_capture(capture),
            deadline: None,
            outputs: Vec::new(),
            signal_masks,
            detail: ContinuationDetail::Vfork { child, wait },
            resource_generation: next_nonzero(&NEXT_RESOURCE_GENERATION),
            private_futex: None,
            producer_completion: Arc::new(Mutex::new(None)),
            registration: None,
            cleanup: CleanupState::new(),
        }))
    }

    /// The continuation of a thread the runtime parked in the in-guest zone
    /// (a host park, or an in-guest park settled at an executor exit). `wait`
    /// names the record and the park its `timeout` belongs to.
    pub fn from_zone_park(
        capture: ContinuationCapture,
        wait: ZoneWait,
        timeout: Option<Duration>,
    ) -> Self {
        let persistent_signal_mask = capture.persistent_signal_mask;
        let restore_after_signal = capture.restore_after_signal;
        let authority = ContinuationAuthority::from_capture(capture);
        Self::ZoneFutexWait(ContinuationState {
            id: ContinuationId(next_nonzero(&NEXT_CONTINUATION_ID)),
            authority,
            deadline: timeout.map(|value| Instant::now() + value),
            outputs: Vec::new(),
            signal_masks: SignalMaskContinuationState {
                persistent: persistent_signal_mask,
                temporary: None,
                restore_after_signal,
            },
            detail: ContinuationDetail::Zone(wait),
            resource_generation: next_nonzero(&NEXT_RESOURCE_GENERATION),
            private_futex: None,
            producer_completion: Arc::new(Mutex::new(None)),
            registration: None,
            cleanup: CleanupState::new(),
        })
    }

    /// An owned memory operation waits for its page owner without consuming
    /// ordinary signals. Only SIGKILL can end this zone park before owner
    /// release.
    pub fn from_killable_owner_zone_park(capture: ContinuationCapture, wait: ZoneWait) -> Self {
        let Self::ZoneFutexWait(state) = Self::from_zone_park(capture, wait, None) else {
            unreachable!()
        };
        Self::KillableOwnerZone(state)
    }

    /// Retain child TID publication or clearing on the exact zone wait service.
    /// No syscall request, guest output, or restart is invented.
    pub fn from_retained_memory_zone_park(
        context: &KernelContext,
        lease: &crate::kernel::objects::ThreadExecutionLease,
        wait: ZoneWait,
    ) -> Result<Self, ContinuationBuildError> {
        let capture = ContinuationCapture::capture_lease(
            context,
            lease,
            ContinuationOrigin::RetainedMemory,
            RestartClass::Never,
        )?;
        Ok(Self::from_zone_park(capture, wait, None))
    }

    /// A fault retains its CPU snapshot rather than a syscall completion.
    /// Fatal cancellation must still wake it while the root holder runs.
    pub fn from_fault_owner_zone_park(
        context: &KernelContext,
        lease: &crate::kernel::objects::ThreadExecutionLease,
        wait: ZoneWait,
    ) -> Result<Self, ContinuationBuildError> {
        let capture = ContinuationCapture::capture_lease(
            context,
            lease,
            ContinuationOrigin::Fault,
            RestartClass::Never,
        )?;
        Ok(Self::from_killable_owner_zone_park(capture, wait))
    }

    /// The zone record a zone wait parks on.
    pub fn zone_wait(&self) -> Option<&ZoneWait> {
        match &self.state().detail {
            ContinuationDetail::Zone(wait) => Some(wait),
            _ => None,
        }
    }

    /// The syscall request that originated this blocked continuation, if any.
    pub fn syscall_request(&self) -> Option<SyscallRequest> {
        self.state().authority.syscall().map(SyscallFrame::request)
    }

    pub(crate) fn state(&self) -> &ContinuationState {
        match self {
            Self::ZoneFutexWait(state)
            | Self::KillableOwnerZone(state)
            | Self::FutexWait(state)
            | Self::FutexWaitv(state)
            | Self::SharedFutexWait(state)
            | Self::SharedFutexWaitv(state)
            | Self::WaitOnSharedWord(state)
            | Self::WaitOnFds(state)
            | Self::WaitOnFdsSelect(state)
            | Self::WaitOnPollFds(state)
            | Self::BlockingWrite(state)
            | Self::BlockingOpen(state)
            | Self::TimerFdRead(state)
            | Self::Semop(state)
            | Self::Mqueue(state)
            | Self::FdWait(state)
            | Self::BlockingRecordLock(state)
            | Self::WaitOnHvpatchChild(state)
            | Self::WaitOnSignals(state)
            | Self::WaitOnSleep(state)
            | Self::VforkParent(state)
            | Self::PtraceStopSettle(state) => state,
        }
    }

    fn state_mut(&mut self) -> &mut ContinuationState {
        match self {
            Self::ZoneFutexWait(state)
            | Self::KillableOwnerZone(state)
            | Self::FutexWait(state)
            | Self::FutexWaitv(state)
            | Self::SharedFutexWait(state)
            | Self::SharedFutexWaitv(state)
            | Self::WaitOnSharedWord(state)
            | Self::WaitOnFds(state)
            | Self::WaitOnFdsSelect(state)
            | Self::WaitOnPollFds(state)
            | Self::BlockingWrite(state)
            | Self::BlockingOpen(state)
            | Self::TimerFdRead(state)
            | Self::Semop(state)
            | Self::Mqueue(state)
            | Self::FdWait(state)
            | Self::BlockingRecordLock(state)
            | Self::WaitOnHvpatchChild(state)
            | Self::WaitOnSignals(state)
            | Self::WaitOnSleep(state)
            | Self::VforkParent(state)
            | Self::PtraceStopSettle(state) => state,
        }
    }

    pub const fn family(&self) -> ContinuationFamily {
        match self {
            Self::ZoneFutexWait(_) => ContinuationFamily::ZoneFutexWait,
            Self::KillableOwnerZone(_) => ContinuationFamily::KillableOwnerZone,
            Self::FutexWait(_) => ContinuationFamily::FutexWait,
            Self::FutexWaitv(_) => ContinuationFamily::FutexWaitv,
            Self::SharedFutexWait(_) => ContinuationFamily::SharedFutexWait,
            Self::SharedFutexWaitv(_) => ContinuationFamily::SharedFutexWaitv,
            Self::WaitOnSharedWord(_) => ContinuationFamily::WaitOnSharedWord,
            Self::WaitOnFds(_) => ContinuationFamily::WaitOnFds,
            Self::WaitOnFdsSelect(_) => ContinuationFamily::WaitOnFdsSelect,
            Self::WaitOnPollFds(_) => ContinuationFamily::WaitOnPollFds,
            Self::BlockingWrite(_) => ContinuationFamily::BlockingWrite,
            Self::BlockingOpen(_) => ContinuationFamily::BlockingOpen,
            Self::TimerFdRead(_) => ContinuationFamily::TimerFdRead,
            Self::Semop(_) => ContinuationFamily::Semop,
            Self::Mqueue(_) => ContinuationFamily::Mqueue,
            Self::FdWait(_) => ContinuationFamily::FdWait,
            Self::BlockingRecordLock(_) => ContinuationFamily::BlockingRecordLock,
            Self::WaitOnHvpatchChild(_) => ContinuationFamily::WaitOnHvpatchChild,
            Self::WaitOnSignals(_) => ContinuationFamily::WaitOnSignals,
            Self::WaitOnSleep(_) => ContinuationFamily::WaitOnSleep,
            Self::VforkParent(_) => ContinuationFamily::VforkParent,
            Self::PtraceStopSettle(_) => ContinuationFamily::PtraceStopSettle,
        }
    }

    /// Whether a generic scheduler wake is itself a completion edge.
    ///
    /// Families that resume with `Redispatch` re-run the syscall and re-check
    /// their own readiness, so a spurious `Ready` costs one extra dispatch.
    /// The families listed here instead resume with a *result* that asserts
    /// a producer fired: a vfork parent has exactly one producer (its child's
    /// exec/exit release gate) and a futex wait returns 0 only for a counted
    /// `FUTEX_WAKE`. Their exact producers — the futex table subscription,
    /// the task-wake/signal subscription and the reactor deadline — publish
    /// into the registration before calling `Scheduler::wake`, so retry,
    /// signal and task-event wakes must never manufacture readiness for them.
    /// `ltp-pause01` is the witness: a sibling child's exit posted SIGCHLD to
    /// the parent mid-switch-out, the settlement fabricated `Ready` for the
    /// parent's shared checkpoint `FUTEX_WAIT`, and the next child's
    /// `FUTEX_WAKE` counted 0 waiters forever.
    pub(crate) const fn accepts_generic_scheduler_wake(&self) -> bool {
        !matches!(
            self,
            Self::VforkParent(_)
                | Self::ZoneFutexWait(_)
                | Self::KillableOwnerZone(_)
                | Self::FutexWait(_)
                | Self::FutexWaitv(_)
                | Self::SharedFutexWait(_)
                | Self::SharedFutexWaitv(_)
        )
    }

    /// Whether the scheduler may queue this continuation for the current wake.
    /// Exact producers publish into the registration before calling
    /// `Scheduler::wake`, so an already-ready vfork release remains runnable
    /// even though unrelated generic wakes are rejected.
    pub(crate) fn accepts_scheduler_wake_now(&self) -> bool {
        self.accepts_generic_scheduler_wake() || self.ready_event().is_ok()
    }

    pub fn id(&self) -> ContinuationId {
        self.state().id
    }

    pub fn authority(&self) -> &ContinuationAuthority {
        &self.state().authority
    }

    /// The native signal owner decides SA_RESTART after selecting the handler;
    /// this only carries the interrupted operation's restart eligibility.
    /// A socket operation with SO_RCVTIMEO has a caller deadline and Linux
    /// leaves it interrupted even when the handler requests SA_RESTART.
    pub fn native_restart_eligible(&self) -> bool {
        self.authority().restart_class() != RestartClass::Never
            && !matches!(
                &self.state().detail,
                ContinuationDetail::Fds {
                    caller_deadline: Some(_),
                    ..
                }
            )
    }

    /// The lease at `generation` held this continuation and settled without
    /// consuming it; the continuation now answers to that lease. See
    /// [`ContinuationAuthority::rebind_execution_generation`].
    pub(crate) fn carry_through_lease(&mut self, generation: ExecutionGeneration) {
        self.state_mut()
            .authority
            .rebind_execution_generation(generation);
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.state().deadline
    }

    /// Pointer-free diagnostic view of this parked continuation, for the
    /// kernel debug snapshot.
    ///
    /// `Blocked { reason: HostWait, continuation: Some(..) }` says a thread is
    /// parked; it does not say WHAT it is parked on, and a watchdog wedge
    /// snapshot is usually the only evidence a lost wake leaves behind. This
    /// names the family, the exact readiness probe with its polled host fds,
    /// and — decisively — whether the wait service still holds a live
    /// registration for it. A blocked thread whose registration reads
    /// `absent`, `token-mismatch`, `cancelled(..)` or `service-dropped` has no
    /// producer that can ever wake it; one that reads `ready` was woken and
    /// the *scheduler* dropped the edge. Those are different bugs and the
    /// snapshot must tell them apart without a live process to attach to.
    pub fn diagnostic(&self) -> ContinuationDiagnostic {
        let state = self.state();
        let now = Instant::now();
        let zone_futex = match &state.detail {
            ContinuationDetail::Zone(wait) => crate::el1_zone::zone()
                .and_then(|zone| zone.parked_futex_snapshot(wait.record))
                .map(ZoneFutexDiagnostic::from),
            _ => None,
        };
        ContinuationDiagnostic {
            id: state.id.raw(),
            family: self.family().wire_name(),
            detail: detail_diagnostic(&state.detail, zone_futex),
            zone_futex,
            deadline_ms_remaining: state.deadline.map(|deadline| {
                i64::try_from(deadline.saturating_duration_since(now).as_millis())
                    .unwrap_or(i64::MAX)
            }),
            // `None` here is the starkest form of the same defect: the
            // continuation carries no binding at all, so nothing anywhere can
            // publish an event for it.
            registration: state.registration.as_ref().map(registration_diagnostic),
        }
    }

    pub fn guest_outputs(&self) -> &[GuestOutputRange] {
        &self.state().outputs
    }

    pub fn signal_masks(&self) -> SignalMaskContinuationState {
        self.state().signal_masks
    }

    /// Linux signal(7), stop-signal interruption: current Linux preserves
    /// pipe, futex, poll/select, and sleep waits across a group stop.
    fn interrupts_on_group_stop(&self) -> bool {
        use carrick_abi::syscall::nr;
        let Some(frame) = self.authority().syscall() else {
            return false;
        };
        let nr = frame.request().number;
        if matches!(nr, value if value == nr::EPOLL_PWAIT
            || value == nr::EPOLL_PWAIT2
            || value == nr::RT_SIGTIMEDWAIT
            || value == nr::SEMOP
            || value == nr::SEMTIMEDOP)
        {
            return true;
        }
        let timed_socket = matches!(nr, value if value == nr::ACCEPT
            || value == nr::ACCEPT4 || value == nr::CONNECT
            || value == nr::RECVFROM || value == nr::RECVMSG
            || value == nr::RECVMMSG || value == nr::SENDTO
            || value == nr::SENDMSG);
        // Socket blocking_io carries only SO_RCVTIMEO/SO_SNDTIMEO here.
        // Reactor deadlines can also come from unrelated timerfd producers;
        // they are not evidence of a socket timeout.
        timed_socket
            && matches!(&self.state().detail, ContinuationDetail::Fds {
                caller_deadline: Some(_), on_timeout, ..
            } if *on_timeout == LINUX_EAGAIN.guest_retval())
    }

    fn interrupted_by_group_stop(&self, task: &Task) -> bool {
        self.interrupts_on_group_stop()
            && self.authority().task_stop_epoch != task.wait_stop_epoch()
    }

    pub fn is_waiting_for_signal(&self, signal: crate::kernel::LinuxSignal) -> bool {
        match &self.state().detail {
            ContinuationDetail::Signals { wait_set, .. } => wait_set.contains(signal.raw()),
            _ => false,
        }
    }

    pub fn child_selector(&self) -> Option<ChildSelector> {
        match &self.state().detail {
            ContinuationDetail::Process { selector, .. } => Some(*selector),
            ContinuationDetail::Vfork { child, .. } => Some(ChildSelector::Exact(*child)),
            _ => None,
        }
    }

    pub fn vfork_child(&self) -> Option<TaskKey> {
        match &self.state().detail {
            ContinuationDetail::Vfork { child, .. } => Some(*child),
            _ => None,
        }
    }

    pub fn bind_product_futex(&mut self, futex: &Arc<FutexTable>) {
        self.state_mut().private_futex = Some(FutexSource(Arc::clone(futex)));
    }

    pub fn has_product_futex(&self) -> bool {
        self.state().private_futex.is_some()
    }

    fn resource_fingerprint(&self) -> u64 {
        let state = self.state();
        let mut fingerprint = state.resource_generation
            ^ state
                .signal_masks
                .temporary
                .map_or(0, |mask| mask.block_mask().raw());
        fingerprint ^= state.signal_masks.persistent.raw()
            ^ state
                .signal_masks
                .restore_after_signal
                .map_or(0, SigSet::raw);
        match &state.detail {
            ContinuationDetail::Futex { wait, index } => {
                fingerprint ^= wait.addr ^ index.unwrap_or(0) as u64;
            }
            ContinuationDetail::Zone(wait) => {
                fingerprint ^= u64::from(wait.record.id.raw()) ^ wait.record.incarnation;
            }
            ContinuationDetail::SharedFutex {
                location,
                waiter_key,
                generation,
                value,
                index,
            } => {
                fingerprint ^=
                    location.wait_addr().raw() as u64 ^ *waiter_key as u64 ^ u64::from(*value);
                fingerprint ^= generation.ticket();
                fingerprint ^= index.unwrap_or(0) as u64;
            }
            ContinuationDetail::SharedWord {
                location,
                waiter_key,
                generation,
                value,
                sysv,
            } => {
                fingerprint ^=
                    location.wait_addr().raw() as u64 ^ *waiter_key as u64 ^ u64::from(*value);
                fingerprint ^= generation.ticket();
                fingerprint ^= sysv.as_ref().map_or(0, |state| {
                    state.blocked_id() as u64 ^ state.wait_word_fd() as u64
                });
            }
            ContinuationDetail::Fds {
                registrations,
                on_timeout,
                sig_mask,
                ..
            } => {
                fingerprint ^= *on_timeout as u64 ^ sig_mask.block_mask().raw();
                for registration in registrations {
                    fingerprint ^= registration.fd.as_raw_fd() as u64
                        ^ registration.events as u64
                        ^ registration.generation;
                }
            }
            ContinuationDetail::Select {
                registrations,
                sig_mask,
                ..
            } => {
                fingerprint ^= sig_mask.block_mask().raw();
                for registration in registrations {
                    fingerprint ^= registration.fd.as_raw_fd() as u64
                        ^ registration.events as u64
                        ^ registration.generation;
                }
            }
            ContinuationDetail::BlockingWrite(write) => {
                let write = write.lock();
                fingerprint ^= write.poll_fd().map_or(0, |fd| fd as u64) ^ write.offset() as u64;
            }
            ContinuationDetail::BlockingOpen(open) => {
                fingerprint ^= Arc::as_ptr(open) as usize as u64;
            }
            ContinuationDetail::TimerFdRead(read) => {
                if let Some(read) = read.lock().as_ref() {
                    fingerprint ^= read
                        .plan()
                        .deadline
                        .map_or(0, |deadline| deadline.as_nanos() as u64);
                }
            }
            ContinuationDetail::Semop(semop) => {
                fingerprint ^= Arc::as_ptr(semop) as usize as u64;
            }
            ContinuationDetail::Mqueue(mqueue) => {
                fingerprint ^= Arc::as_ptr(mqueue) as usize as u64;
            }
            ContinuationDetail::FdWait(wait) => {
                fingerprint ^= Arc::as_ptr(wait) as usize as u64;
            }
            ContinuationDetail::RecordLock(lock) => {
                fingerprint ^= std::mem::size_of_val(lock) as u64;
            }
            ContinuationDetail::Process {
                selector, sig_mask, ..
            } => {
                fingerprint ^= sig_mask.block_mask().raw();
                fingerprint ^= match selector {
                    ChildSelector::Exact(key) => key.serial.raw(),
                    ChildSelector::AnyChildOf(key) => key.serial.raw().rotate_left(7),
                };
            }
            ContinuationDetail::Signals {
                wait_set,
                block_mask,
            } => fingerprint ^= wait_set.raw() ^ block_mask.raw(),
            ContinuationDetail::PtraceStop { tracee, precheck } => {
                fingerprint ^= tracee.serial.raw() ^ precheck.wake_generation();
            }
            ContinuationDetail::Sleep => {}
            ContinuationDetail::Vfork { child, wait } => {
                fingerprint ^= child.serial.raw()
                    ^ wait.released_reason().map_or(0, |reason| match reason {
                        crate::kernel::VforkReleaseReason::Exec => 1,
                        crate::kernel::VforkReleaseReason::Exit => 2,
                    });
            }
        }
        fingerprint
    }

    pub fn attach_registration(
        &mut self,
        mut registration: ContinuationRegistration,
    ) -> Result<(), WaitServiceError> {
        if !registration.enrolled {
            return Err(WaitServiceError::StaleRegistration);
        }
        self.bind_registration(&mut registration)
    }

    pub(crate) fn attach_registration_for_handoff(
        &mut self,
        mut registration: ContinuationRegistration,
    ) -> Result<RegistrationEnrolHandoff, WaitServiceError> {
        self.bind_registration(&mut registration)?;
        Ok(RegistrationEnrolHandoff {
            registration: Some(registration),
        })
    }

    fn bind_registration(
        &mut self,
        registration: &mut ContinuationRegistration,
    ) -> Result<(), WaitServiceError> {
        let state = self.state();
        if registration.token.continuation != state.id
            || registration.token.thread != state.authority.thread()
            || registration.token.thread_serial != state.authority.thread().serial.raw()
            || registration.token.execution != state.authority.execution_generation()
            || registration.token.execution_raw != state.authority.execution_generation().raw()
            || registration.token.mm_generation != state.authority.mm().raw()
            || registration.token.asid_generation != state.authority.asid_generation()
            || registration.token.resource_generation != state.resource_generation
        {
            return Err(WaitServiceError::StaleRegistration);
        }
        self.state_mut().registration = Some(RegistrationBinding {
            token: registration.token,
            service: registration.service.clone(),
        });
        registration.settled = true;
        Ok(())
    }

    pub fn authorize_resume(&self, resume: ResumeContext) -> Result<(), ContinuationResumeError> {
        use ContinuationResumeError::StaleThread;
        let authority = self.authority();
        if resume.thread != authority.thread()
            || resume.execution != authority.execution_generation()
            || resume.task != authority.task()
        {
            return Err(StaleThread(StaleThreadCause::ResumeIdentity {
                resume_thread: resume.thread,
                resume_execution: resume.execution.raw(),
                authority_thread: authority.thread(),
                authority_execution: authority.execution_generation().raw(),
            }));
        }
        if resume.mm != authority.mm() || resume.asid_generation != authority.asid_generation() {
            return Err(ContinuationResumeError::StaleAddressSpace);
        }
        let kernel = authority
            .kernel
            .upgrade()
            .ok_or(StaleThread(StaleThreadCause::KernelGone))?;
        if !kernel.task_key_is_live(authority.task()) {
            return Err(StaleThread(StaleThreadCause::TaskNotLive));
        }
        if kernel
            .exact_thread_for_scheduler(authority.thread())
            .is_none()
        {
            return Err(StaleThread(StaleThreadCause::ThreadNotSchedulable));
        }
        let current = kernel
            .context(authority.task().id, authority.thread().tid)
            .map_err(|_| StaleThread(StaleThreadCause::ContextUnavailable))?;
        if current.task().key() != authority.task()
            || current.thread().key() != authority.thread()
            || current.shared().mm().id() != authority.mm()
        {
            return Err(StaleThread(StaleThreadCause::ContextMismatch));
        }
        Ok(())
    }

    pub fn install_temporary_signal_mask(&self, context: &KernelContext) {
        let masks = self.state().signal_masks;
        let authority = context.signal_authority();
        if let ContinuationDetail::Signals { wait_set, .. } = &self.state().detail {
            authority.set_active_wait_set(Some(*wait_set));
        }
        let Some(temporary) = masks.temporary else {
            return;
        };
        let effective = match temporary {
            WaitSigMask::Additive(extra) => masks.persistent.union(extra),
            WaitSigMask::Replace(replacement) => replacement,
        };
        authority.arm_restore_mask(Some(masks.restore_after_signal.unwrap_or(masks.persistent)));
        authority.set_blocked(effective);
    }

    /// Control work may displace a parked wait without consuming an event.
    pub(crate) fn enrolment_pending(&self) -> bool {
        self.state()
            .registration
            .as_ref()
            .and_then(|binding| Some((binding.service.upgrade()?, binding.token)))
            .is_some_and(|(service, token)| service.enrolment_pending(token))
    }

    /// The event may already belong to an exact producer. A duplicate
    /// publication must preserve that event and check the same grant.
    pub(crate) fn scheduler_ready(&self) -> Option<EnrolledReady> {
        self.publish_ready_event(ContinuationEvent::Ready);
        self.enrolled_ready().ok()
    }

    pub(crate) fn publish_ready_event(&self, event: ContinuationEvent) -> bool {
        let Some(binding) = self.state().registration.as_ref() else {
            return false;
        };
        let Some(service) = binding.service.upgrade() else {
            return false;
        };
        service
            .publish_event_from_scheduler(binding.token, event)
            .accepted()
    }

    pub fn ready_event(&self) -> Result<ContinuationEvent, ContinuationResumeError> {
        self.enrolled_ready().map(|ready| ready.0)
    }

    /// Whether this continuation still holds a live, non-cancelled wait-service
    /// registration (`Prepared` or `Enrolled`) awaiting a future producer event.
    /// Returns `false` if already `Ready`, `Cancelled`, `Consumed`, or unbound.
    pub fn is_awaiting_event(&self) -> bool {
        let Some(binding) = self.state().registration.as_ref() else {
            return false;
        };
        let Some(service) = binding.service.upgrade() else {
            return false;
        };
        let state = service.state.lock();
        state
            .entries
            .get(&binding.token.continuation)
            .is_some_and(|entry| {
                entry.token == binding.token
                    && matches!(
                        entry.state,
                        RegistrationState::Prepared | RegistrationState::Enrolled
                    )
            })
    }

    pub(crate) fn enrolled_ready(&self) -> Result<EnrolledReady, ContinuationResumeError> {
        let binding = self
            .state()
            .registration
            .as_ref()
            .ok_or(ContinuationResumeError::MissingContinuation)?;
        let service = binding
            .service
            .upgrade()
            .ok_or(ContinuationResumeError::MissingContinuation)?;
        let state = service.state.lock();
        let entry = state
            .entries
            .get(&binding.token.continuation)
            .filter(|entry| {
                entry.token == binding.token
                    && entry.state == RegistrationState::Ready
                    && entry.enrolment_complete
            })
            .ok_or(ContinuationResumeError::MissingContinuation)?;
        entry
            .event
            .clone()
            .map(EnrolledReady)
            .ok_or(ContinuationResumeError::MissingContinuation)
    }

    pub fn resume(
        mut self,
        event: ContinuationEvent,
        context: &KernelContext,
    ) -> Result<ContinuationResult, ContinuationResumeError> {
        if event == ContinuationEvent::Ready
            && matches!(
                &self.state().detail,
                ContinuationDetail::Vfork { wait, .. } if wait.released_reason().is_none()
            )
        {
            return Err(ContinuationResumeError::PrematureVforkRelease);
        }
        if let Err(error) = self.authorize_resume(ResumeContext {
            thread: context.thread().key(),
            task: context.task().key(),
            execution: self.authority().execution_generation(),
            mm: context.shared().mm().id(),
            asid_generation: self.authority().asid_generation(),
        }) {
            if matches!(self.authority().origin, ContinuationOrigin::Fault)
                && error.is_owner_retirement()
            {
                return Ok(self.cancel_retired_fault());
            }
            return Err(error);
        }
        if let Some(binding) = self.state_mut().registration.take()
            && let Some(service) = binding.service.upgrade()
        {
            service.consume_ready_exact(binding.token)?;
        }
        // The runtime resumes a zone wait from its record and frees it.
        if let ContinuationDetail::Zone(wait) = &self.state().detail {
            wait.mark_consumed();
        }
        let exact_file_slots_live = match &self.state().detail {
            ContinuationDetail::Fds {
                file_table,
                fd_authority,
                ..
            }
            | ContinuationDetail::Select {
                file_table,
                fd_authority,
                ..
            } => match fd_authority {
                WaitFdAuthority::Logical { .. } => fd_authority
                    .strict_slots()
                    .into_iter()
                    .all(|authority| file_table.validate_slot_authority(authority)),
                WaitFdAuthority::Empty | WaitFdAuthority::Internal(_) => true,
                WaitFdAuthority::Missing => false,
            },
            ContinuationDetail::FdWait(wait) => wait.lock().as_ref().is_some_and(|wait| match wait
                .authority()
            {
                authority @ WaitFdAuthority::Logical { .. } => {
                    authority.strict_slots().into_iter().all(|slot| {
                        self.state()
                            .authority
                            .file_table
                            .validate_slot_authority(slot)
                    })
                }
                WaitFdAuthority::Empty | WaitFdAuthority::Internal(_) => true,
                WaitFdAuthority::Missing => false,
            }),
            _ => true,
        };
        if !exact_file_slots_live {
            let masks = self.state().signal_masks;
            let authority = context.signal_authority();
            authority.set_active_wait_set(None);
            if masks.temporary.is_some() {
                authority.set_blocked(masks.persistent);
                authority.arm_restore_mask(masks.restore_after_signal);
            }
            self.state_mut().cleanup.settle();
            return Err(ContinuationResumeError::StaleFileSlot);
        }
        let signal_masks = self.state().signal_masks;
        let family = self.family();
        let restart_class = self.authority().restart_class();
        let producer_completion = self.state().producer_completion.lock().take();
        // Terminal publication owns any side effects already performed by
        // the producer. A stop wake cannot turn that result into a failure.
        // Readiness alone owns no result: eligible waits must be interrupted
        // before redispatch can transfer bytes or harvest readiness events.
        let completed = matches!(
            producer_completion,
            Some(DispatchOutcome::Returned { .. } | DispatchOutcome::Errno { .. })
        );
        let event = if completed {
            ContinuationEvent::Ready
        } else {
            event
        };
        let outcome = if self.authority().is_retained_memory_action() {
            // A notification makes the retained action eligible to prepare
            // again. Even a raced signal cannot synthesize a guest return.
            ContinuationCompletion::ResumeRetainedMemory
        } else if matches!(self.authority().origin, ContinuationOrigin::Fault)
            && matches!(event, ContinuationEvent::Ready)
        {
            ContinuationCompletion::ResumeRetainedMemory
        } else if !completed && self.interrupted_by_group_stop(context.task()) {
            ContinuationCompletion::Errno(LINUX_EINTR)
        } else {
            match event {
                ContinuationEvent::OwnerCancelled(cancellation) => {
                    if family != ContinuationFamily::KillableOwnerZone {
                        return Err(ContinuationResumeError::MissingContinuation);
                    }
                    ContinuationCompletion::OwnerCancelled(cancellation)
                }
                ContinuationEvent::Ready => match producer_completion {
                    Some(
                        outcome
                        @ (DispatchOutcome::Returned { .. } | DispatchOutcome::Errno { .. }),
                    ) if family == ContinuationFamily::BlockingWrite => {
                        let write = match &self.state().detail {
                            ContinuationDetail::BlockingWrite(write) => write.lock().clone(),
                            _ => unreachable!("blocking-write family without write state"),
                        };
                        ContinuationCompletion::BlockingWrite {
                            write,
                            outcome: match outcome {
                                DispatchOutcome::Returned { value } => {
                                    BlockingWriteOutcome::Return(value)
                                }
                                DispatchOutcome::Errno { errno } => {
                                    BlockingWriteOutcome::Errno(errno)
                                }
                                _ => unreachable!(),
                            },
                        }
                    }
                    Some(DispatchOutcome::Returned { value }) => {
                        ContinuationCompletion::Return(value)
                    }
                    Some(DispatchOutcome::Errno { errno }) => ContinuationCompletion::Errno(errno),
                    Some(_) => ContinuationCompletion::Redispatch,
                    None => match family {
                        // How a zone wait ended is the record's handback, which the
                        // runtime applies; `Return(0)` only names "woken".
                        ContinuationFamily::ZoneFutexWait
                        | ContinuationFamily::KillableOwnerZone => {
                            ContinuationCompletion::Return(0)
                        }
                        ContinuationFamily::FutexWait => ContinuationCompletion::Return(0),
                        ContinuationFamily::FutexWaitv => {
                            let index = match &self.state().detail {
                                ContinuationDetail::Futex { index, .. }
                                | ContinuationDetail::SharedFutex { index, .. } => {
                                    index.unwrap_or(0)
                                }
                                _ => 0,
                            };
                            ContinuationCompletion::Return(index)
                        }
                        ContinuationFamily::SharedFutexWait => ContinuationCompletion::Return(0),
                        ContinuationFamily::SharedFutexWaitv => {
                            let index = match &self.state().detail {
                                ContinuationDetail::SharedFutex { index, .. } => index.unwrap_or(0),
                                _ => 0,
                            };
                            ContinuationCompletion::Return(index)
                        }
                        ContinuationFamily::BlockingWrite => {
                            let write = match &self.state().detail {
                                ContinuationDetail::BlockingWrite(write) => write.lock().clone(),
                                _ => return Err(ContinuationResumeError::MissingContinuation),
                            };
                            ContinuationCompletion::BlockingWrite {
                                write,
                                outcome: BlockingWriteOutcome::Resume,
                            }
                        }
                        ContinuationFamily::BlockingOpen => {
                            let open = match &self.state().detail {
                                ContinuationDetail::BlockingOpen(open) => open.lock().take(),
                                _ => None,
                            }
                            .ok_or(ContinuationResumeError::MissingContinuation)?;
                            ContinuationCompletion::BlockingOpen(open)
                        }
                        ContinuationFamily::TimerFdRead => {
                            let read = match &self.state().detail {
                                ContinuationDetail::TimerFdRead(read) => read.lock().take(),
                                _ => None,
                            }
                            .ok_or(ContinuationResumeError::MissingContinuation)?;
                            ContinuationCompletion::TimerFdRead(read)
                        }
                        ContinuationFamily::Semop => {
                            let semop = match &self.state().detail {
                                ContinuationDetail::Semop(semop) => semop.lock().take(),
                                _ => None,
                            }
                            .ok_or(ContinuationResumeError::MissingContinuation)?;
                            ContinuationCompletion::Semop(semop)
                        }
                        ContinuationFamily::Mqueue => {
                            let mqueue = match &self.state().detail {
                                ContinuationDetail::Mqueue(mqueue) => mqueue.lock().take(),
                                _ => None,
                            }
                            .ok_or(ContinuationResumeError::MissingContinuation)?;
                            ContinuationCompletion::Mqueue(mqueue)
                        }
                        ContinuationFamily::FdWait => {
                            let wait = match &self.state().detail {
                                ContinuationDetail::FdWait(wait) => wait.lock().take(),
                                _ => None,
                            }
                            .ok_or(ContinuationResumeError::MissingContinuation)?;
                            ContinuationCompletion::FdWait {
                                wait,
                                sig_mask: signal_masks.temporary.unwrap_or(WaitSigMask::NONE),
                            }
                        }
                        ContinuationFamily::VforkParent => {
                            match self
                                .vfork_child()
                                .and_then(|key| self.authority().namespace_task_id(key))
                            {
                                Some(child) => ContinuationCompletion::Return(child),
                                None => ContinuationCompletion::Errno(carrick_abi::LINUX_ESRCH),
                            }
                        }
                        ContinuationFamily::WaitOnSharedWord => match &self.state().detail {
                            ContinuationDetail::SharedWord {
                                sysv: Some(sysv), ..
                            } => sysv.completion_after_wake().map_or(
                                ContinuationCompletion::Redispatch,
                                |outcome| match outcome {
                                    DispatchOutcome::Errno { errno } => {
                                        ContinuationCompletion::Errno(errno)
                                    }
                                    _ => ContinuationCompletion::Redispatch,
                                },
                            ),
                            _ => ContinuationCompletion::Redispatch,
                        },
                        _ => ContinuationCompletion::Redispatch,
                    },
                },
                ContinuationEvent::Timeout => match family {
                    ContinuationFamily::ZoneFutexWait
                    | ContinuationFamily::KillableOwnerZone
                    | ContinuationFamily::FutexWait
                    | ContinuationFamily::FutexWaitv
                    | ContinuationFamily::SharedFutexWait
                    | ContinuationFamily::SharedFutexWaitv => {
                        ContinuationCompletion::Errno(LINUX_ETIMEDOUT)
                    }
                    ContinuationFamily::WaitOnFds | ContinuationFamily::WaitOnPollFds => {
                        let value = match &self.state().detail {
                            ContinuationDetail::Fds { on_timeout, .. } => *on_timeout,
                            _ => 0,
                        };
                        ContinuationCompletion::Return(value)
                    }
                    ContinuationFamily::WaitOnSignals => {
                        ContinuationCompletion::Errno(LINUX_EAGAIN)
                    }
                    ContinuationFamily::WaitOnFdsSelect | ContinuationFamily::WaitOnSleep => {
                        ContinuationCompletion::ReturnWithGuestWrites(
                            0,
                            self.guest_outputs().to_vec(),
                        )
                    }
                    ContinuationFamily::BlockingWrite => {
                        let offset = match &self.state().detail {
                            ContinuationDetail::BlockingWrite(write) => {
                                write.lock().offset() as i64
                            }
                            _ => 0,
                        };
                        ContinuationCompletion::Return(offset)
                    }
                    ContinuationFamily::TimerFdRead => {
                        let read = match &self.state().detail {
                            ContinuationDetail::TimerFdRead(read) => read.lock().take(),
                            _ => None,
                        }
                        .ok_or(ContinuationResumeError::MissingContinuation)?;
                        ContinuationCompletion::TimerFdRead(read)
                    }
                    ContinuationFamily::Semop => {
                        let semop = match &self.state().detail {
                            ContinuationDetail::Semop(semop) => semop.lock().take(),
                            _ => None,
                        }
                        .ok_or(ContinuationResumeError::MissingContinuation)?;
                        ContinuationCompletion::Semop(semop)
                    }
                    ContinuationFamily::Mqueue => {
                        let mqueue = match &self.state().detail {
                            ContinuationDetail::Mqueue(mqueue) => mqueue.lock().take(),
                            _ => None,
                        }
                        .ok_or(ContinuationResumeError::MissingContinuation)?;
                        ContinuationCompletion::Mqueue(mqueue)
                    }
                    ContinuationFamily::FdWait => {
                        let wait = match &self.state().detail {
                            ContinuationDetail::FdWait(wait) => wait.lock().take(),
                            _ => None,
                        }
                        .ok_or(ContinuationResumeError::MissingContinuation)?;
                        ContinuationCompletion::FdWait {
                            wait,
                            sig_mask: signal_masks.temporary.unwrap_or(WaitSigMask::NONE),
                        }
                    }
                    _ => ContinuationCompletion::Redispatch,
                },
                event @ (ContinuationEvent::Signal | ContinuationEvent::ReservedSignal(_)) => {
                    let reserved_signal = event.reserved_signal().cloned();
                    let signal_authority = context.signal_authority();
                    let effective_mask = match signal_masks.temporary {
                        Some(WaitSigMask::Additive(extra)) => signal_masks.persistent.union(extra),
                        Some(WaitSigMask::Replace(replacement)) => replacement,
                        None => signal_masks.persistent,
                    };
                    let deliverable = signal_authority
                        .thread_pending()
                        .union(signal_authority.task_pending())
                        .difference(effective_mask);
                    let deliverable_action = reserved_signal
                        .as_ref()
                        .map(ReservedSignal::action)
                        .or_else(|| {
                            deliverable.lowest_signum().and_then(|signum| {
                                crate::kernel::LinuxSignal::for_signal_number(signum)
                                    .ok()
                                    .map(|signal| signal_authority.action(signal))
                            })
                        });
                    let caught_handler = deliverable_action.is_some_and(|action| {
                        action.sa_handler != carrick_abi::LINUX_SIG_DFL
                            && action.sa_handler != carrick_abi::LINUX_SIG_IGN
                    });
                    let action_requests_restart = caught_handler
                        && deliverable_action.is_some_and(|action| {
                            action.sa_flags & carrick_abi::LINUX_SA_RESTART != 0
                        });
                    let partial_write_progress = match &self.state().detail {
                        ContinuationDetail::BlockingWrite(write) => write.lock().offset() != 0,
                        _ => false,
                    };
                    if let ContinuationDetail::Mqueue(mqueue) = &self.state().detail {
                        if let Some(mqueue) = mqueue.lock().as_ref() {
                            mqueue.cancel();
                        }
                    }
                    let restart = if family != ContinuationFamily::WaitOnSignals
                        && !partial_write_progress
                        && restart_class != RestartClass::Never
                        && action_requests_restart
                    {
                        RestartDecision::Restart
                    } else {
                        RestartDecision::NoRestart
                    };
                    let completion = if family == ContinuationFamily::BlockingWrite {
                        let offset = match &self.state().detail {
                            ContinuationDetail::BlockingWrite(write) => {
                                write.lock().offset() as i64
                            }
                            _ => 0,
                        };
                        if offset != 0 {
                            ContinuationCompletion::Return(offset)
                        } else {
                            ContinuationCompletion::Errno(LINUX_EINTR)
                        }
                    } else if family == ContinuationFamily::WaitOnSleep {
                        ContinuationCompletion::InterruptedSleep {
                            remaining: self.guest_outputs().first().copied().map(|range| {
                                (
                                    range,
                                    self.deadline().map_or(Duration::ZERO, |deadline| {
                                        deadline.saturating_duration_since(Instant::now())
                                    }),
                                )
                            }),
                        }
                    } else {
                        ContinuationCompletion::Errno(LINUX_EINTR)
                    };
                    signal_authority.set_active_wait_set(None);
                    if signal_masks.temporary.is_some() {
                        if let Some(reserved) = reserved_signal.as_ref() {
                            signal_authority.set_blocked(reserved.effective_mask());
                            signal_authority.arm_restore_mask(Some(reserved.persistent_restore()));
                        } else if caught_handler {
                            signal_authority.arm_restore_mask(Some(
                                signal_masks
                                    .restore_after_signal
                                    .unwrap_or(signal_masks.persistent),
                            ));
                        } else {
                            signal_authority.set_blocked(signal_masks.persistent);
                            signal_authority.arm_restore_mask(signal_masks.restore_after_signal);
                        }
                    }
                    self.state_mut().cleanup.settle();
                    return Ok(ContinuationResult {
                        completion,
                        restart,
                        reserved_signal,
                    });
                }
            }
        };
        let authority = context.signal_authority();
        authority.set_active_wait_set(None);
        if signal_masks.temporary.is_some() {
            authority.set_blocked(signal_masks.persistent);
            authority.arm_restore_mask(signal_masks.restore_after_signal);
        }
        self.state_mut().cleanup.settle();
        Ok(ContinuationResult {
            completion: outcome,
            restart: RestartDecision::NoRestart,
            reserved_signal: None,
        })
    }

    /// The runtime still owns this exact handed-back zone record and will
    /// consume its metadata token. Retire only the continuation here.
    fn cancel_retired_fault(self) -> ContinuationResult {
        if let Some(wait) = self.zone_wait() {
            wait.mark_consumed();
        }
        self.cancel(CancellationCause::Exec);
        ContinuationResult {
            completion: ContinuationCompletion::OwnerCancelled(OwnerWaitCancellation::GroupExit),
            restart: RestartDecision::NoRestart,
            reserved_signal: None,
        }
    }

    pub fn cancel(mut self, cause: CancellationCause) -> CancellationReceipt {
        let id = self.id();
        if let Some(binding) = self.state_mut().registration.take()
            && let Some(service) = binding.service.upgrade()
        {
            service.cancel_exact(binding.token, cause);
        }
        let cleanup_count = self.state_mut().cleanup.settle();
        CancellationReceipt {
            continuation: id,
            cause,
            cleanup_count,
        }
    }

    #[cfg(test)]
    fn install_cleanup_probe(&mut self, probe: Arc<AtomicUsize>) {
        self.state_mut().cleanup.probe = Some(probe);
    }

    #[cfg(test)]
    fn pinned_fds_for_test(&self) -> Vec<i32> {
        match &self.state().detail {
            ContinuationDetail::Fds { registrations, .. }
            | ContinuationDetail::Select { registrations, .. } => registrations
                .iter()
                .map(|registration| registration.fd.as_raw_fd())
                .collect(),
            _ => Vec::new(),
        }
    }
}

pub fn resume_continuation(
    lease: &mut crate::kernel::objects::ThreadExecutionLease,
    event: ContinuationEvent,
    context: &KernelContext,
) -> Result<ContinuationResult, ContinuationResumeError> {
    let continuation = lease
        .blocked_continuation()
        .ok_or(ContinuationResumeError::MissingContinuation)?;
    let original = continuation.authority().execution_generation().raw();
    let resumed = lease.generation().raw();
    let valid_successor = original
        .checked_add(1)
        .is_some_and(|first| resumed == first)
        || original
            .checked_add(2)
            .is_some_and(|second| resumed == second);
    if lease.thread_key() != continuation.authority().thread() || !valid_successor {
        return Err(ContinuationResumeError::StaleThread(
            StaleThreadCause::LeaseSuccession {
                lease_thread: lease.thread_key(),
                continuation_thread: continuation.authority().thread(),
                original_generation: original,
                resumed_generation: resumed,
            },
        ));
    }
    let (current_mm, current_asid) = lease
        .task_state_authority()
        .map_err(|_| ContinuationResumeError::StaleAddressSpace)?;
    if current_mm != continuation.authority().mm()
        || current_asid != continuation.authority().asid_generation()
    {
        if matches!(continuation.authority().origin, ContinuationOrigin::Fault) {
            return lease
                .take_blocked_continuation()
                .map(BlockedContinuation::cancel_retired_fault)
                .ok_or(ContinuationResumeError::MissingContinuation);
        }
        return Err(ContinuationResumeError::StaleAddressSpace);
    }
    let continuation = lease
        .take_blocked_continuation()
        .ok_or(ContinuationResumeError::MissingContinuation)?;
    continuation.resume(event, context)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContinuationResumeError {
    StaleThread(StaleThreadCause),
    StaleTaskRevision,
    StaleAddressSpace,
    MissingContinuation,
    StaleFileSlot,
    PrematureVforkRelease,
}

impl ContinuationResumeError {
    fn is_owner_retirement(self) -> bool {
        matches!(
            self,
            Self::StaleAddressSpace
                | Self::StaleTaskRevision
                | Self::StaleThread(
                    StaleThreadCause::KernelGone
                        | StaleThreadCause::TaskNotLive
                        | StaleThreadCause::ThreadNotSchedulable
                        | StaleThreadCause::ContextUnavailable
                        | StaleThreadCause::ContextMismatch
                )
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartDecision {
    Restart,
    NoRestart,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContinuationEvent {
    Ready,
    Timeout,
    Signal,
    ReservedSignal(ReservedSignal),
    OwnerCancelled(OwnerWaitCancellation),
}

impl ContinuationEvent {
    pub fn reserved_signal(&self) -> Option<&ReservedSignal> {
        match self {
            Self::ReservedSignal(signal) => Some(signal),
            Self::Ready | Self::Timeout | Self::Signal | Self::OwnerCancelled(_) => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContinuationCompletion {
    ResumeRetainedMemory,
    OwnerCancelled(OwnerWaitCancellation),
    Return(i64),
    Errno(LinuxErrno),
    Redispatch,
    RedispatchWithPartial(i64),
    ReturnWithGuestWrites(i64, Vec<GuestOutputRange>),
    ErrnoWithGuestWrites(LinuxErrno, Vec<GuestOutputRange>),
    BlockingWrite {
        write: BlockingWrite,
        outcome: BlockingWriteOutcome,
    },
    BlockingOpen(crate::dispatch::retained_open::BlockingOpen),
    TimerFdRead(BlockingTimerFdRead),
    Semop(BlockingSemop),
    Mqueue(BlockingMqueue),
    FdWait {
        wait: BlockingFdWait,
        sig_mask: WaitSigMask,
    },
    InterruptedSleep {
        remaining: Option<(GuestOutputRange, Duration)>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockingWriteOutcome {
    Resume,
    Return(i64),
    Errno(LinuxErrno),
}

pub use carrick_signal_core::is_restartable_syscall;

/// Raise SIGPIPE on the task when a blocking write encounters EPIPE and SIGPIPE is not ignored.
pub fn raise_sigpipe_for_blocking_write(
    dispatcher: &SyscallDispatcher,
    context: &KernelContext,
    write: &BlockingWrite,
    outcome: DispatchOutcome,
) -> DispatchOutcome {
    if write.sigpipe_on_epipe()
        && matches!(
            &outcome,
            DispatchOutcome::Errno {
                errno: carrick_abi::LINUX_EPIPE
            }
        )
        && !dispatcher.signal_is_ignored(context, carrick_abi::LINUX_SIGPIPE)
    {
        dispatcher.mark_signal_pending(context, write.tid(), carrick_abi::LINUX_SIGPIPE);
    }
    outcome
}

/// Broken execution ownership, never a guest pointer fault or an owner wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CompletionFoldError {
    #[error("terminal action cannot be folded into a guest syscall result")]
    TerminalAction,
    #[error("completed output reached a different thread")]
    Thread,
    #[error("completed output reached a different kernel or task")]
    Task,
    #[error("completed output MM/ASID identity changed")]
    AddressSpace,
    #[error("completed output lost its exact execution authority")]
    ExecutionAuthority,
    #[error("completed output range does not match its retained ABI record")]
    OutputLength,
}

/// Interpret and fold a completed continuation outcome into the resulting `DispatchOutcome`.
///
/// Handlers that perform memory operations (like zeroing fd-set ranges on timeout or copying
/// interrupted sleep remaining durations) mutate `memory`. Returns `Some(outcome)` if the continuation
/// completed with a concrete return value, errno, or intermediate wait step, or `None` if the original
/// syscall request must be re-dispatched.
/// `current_mm` is the MM/ASID identity authenticated by the running execution lease.
pub fn fold_continuation_completion<M: CurrentMmMemory>(
    completion: ContinuationCompletion,
    dispatcher: &SyscallDispatcher,
    context: &KernelContext,
    memory: &mut M,
    current_mm: (MmId, u64),
) -> Result<Option<DispatchOutcome>, CompletionFoldError> {
    Ok(match completion {
        ContinuationCompletion::ResumeRetainedMemory
        | ContinuationCompletion::OwnerCancelled(_) => {
            return Err(CompletionFoldError::TerminalAction);
        }
        ContinuationCompletion::Return(value) => Some(DispatchOutcome::Returned { value }),
        ContinuationCompletion::Errno(errno) => Some(DispatchOutcome::Errno { errno }),
        ContinuationCompletion::Redispatch => None,
        ContinuationCompletion::RedispatchWithPartial(value) => {
            Some(DispatchOutcome::Returned { value })
        }
        ContinuationCompletion::ReturnWithGuestWrites(value, writes) => Some(
            RetainedOutputCompletion::completed_wait(Ok(value), writes, context, current_mm)?
                .publish_initial(context, memory, current_mm)?,
        ),
        ContinuationCompletion::ErrnoWithGuestWrites(errno, writes) => Some(
            RetainedOutputCompletion::completed_wait(Err(errno), writes, context, current_mm)?
                .publish_initial(context, memory, current_mm)?,
        ),
        ContinuationCompletion::BlockingWrite { mut write, outcome } => {
            let outcome = match outcome {
                BlockingWriteOutcome::Resume => match crate::dispatch::drive_blocking_write(
                    &mut write,
                    &*dispatcher.host_signal,
                ) {
                    crate::dispatch::BlockingWriteStep::Done(outcome) => outcome,
                    crate::dispatch::BlockingWriteStep::Wait => {
                        return Ok(Some(DispatchOutcome::BlockingWrite(write)));
                    }
                },
                BlockingWriteOutcome::Return(value) => DispatchOutcome::Returned { value },
                BlockingWriteOutcome::Errno(errno) => DispatchOutcome::Errno { errno },
            };
            Some(raise_sigpipe_for_blocking_write(
                dispatcher, context, &write, outcome,
            ))
        }
        ContinuationCompletion::BlockingOpen(open) => match open.complete(dispatcher) {
            crate::dispatch::retained_open::BlockingOpenStep::Done(outcome) => Some(outcome),
            crate::dispatch::retained_open::BlockingOpenStep::Wait(open) => {
                Some(DispatchOutcome::BlockingOpen(open))
            }
        },
        ContinuationCompletion::TimerFdRead(read) => match read.complete(context, memory) {
            crate::dispatch::format_time::TimerFdReadStep::Done(outcome) => Some(outcome),
            crate::dispatch::format_time::TimerFdReadStep::Wait(read) => {
                Some(DispatchOutcome::BlockingTimerFdRead(read))
            }
        },
        ContinuationCompletion::Semop(semop) => match semop.complete() {
            crate::dispatch::BlockingSemopStep::Done(outcome) => Some(outcome),
            crate::dispatch::BlockingSemopStep::Wait(semop) => {
                Some(DispatchOutcome::BlockingSemop(semop))
            }
        },
        ContinuationCompletion::Mqueue(mqueue) => {
            match mqueue.complete(dispatcher, context, memory) {
                crate::dispatch::BlockingMqueueStep::Done(outcome) => Some(outcome),
                crate::dispatch::BlockingMqueueStep::Wait(mqueue) => {
                    Some(DispatchOutcome::BlockingMqueue(mqueue))
                }
            }
        }
        ContinuationCompletion::FdWait { wait, sig_mask } => {
            match wait.complete(context, memory, dispatcher, current_mm) {
                crate::dispatch::fd_wait::BlockingFdWaitStep::InvalidExecution => {
                    return Err(CompletionFoldError::ExecutionAuthority);
                }
                crate::dispatch::fd_wait::BlockingFdWaitStep::Done(outcome) => Some(outcome),
                crate::dispatch::fd_wait::BlockingFdWaitStep::Wait(wait) => {
                    Some(DispatchOutcome::BlockingFdWait { wait, sig_mask })
                }
            }
        }
        ContinuationCompletion::InterruptedSleep { remaining } => {
            let Some((range, duration)) = remaining else {
                return Ok(Some(DispatchOutcome::errno(LINUX_EINTR)));
            };
            // Authenticate the captured destination before encoding or preparing
            // memory. The frozen duration belongs to this completed sleep.
            let mut operation = RetainedOutputCompletion::completed_wait(
                Err(LINUX_EINTR),
                vec![range],
                context,
                current_mm,
            )?;
            use carrick_abi::KernelAbi;
            let record = carrick_abi::LinuxTimespec::new(
                duration.as_secs() as i64,
                i64::from(duration.subsec_nanos()),
            );
            let bytes = record.abi_bytes();
            if range.len() != bytes.len() {
                return Err(CompletionFoldError::OutputLength);
            }
            operation.set_source(CompletionOutputSource::Record(bytes.to_vec()));
            Some(operation.publish_initial(context, memory, current_mm)?)
        }
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationResult {
    pub completion: ContinuationCompletion,
    restart: RestartDecision,
    reserved_signal: Option<ReservedSignal>,
}

/// Signal and restart effects consumed once by the execution lane after a
/// continuation resumes. Redispatch leaves the next syscall's own restart
/// predicates in control.
pub struct ContinuationResumeEffects {
    pub restart: Option<RestartDecision>,
    pub reserved_signal: Option<ReservedSignal>,
}

impl ContinuationResult {
    pub fn take_resume_effects(&mut self) -> ContinuationResumeEffects {
        let restart = match self.completion {
            ContinuationCompletion::Redispatch
            | ContinuationCompletion::RedispatchWithPartial(_) => None,
            _ => Some(self.restart),
        };
        ContinuationResumeEffects {
            restart,
            reserved_signal: self.reserved_signal.take(),
        }
    }
    pub const fn restart(&self) -> RestartDecision {
        self.restart
    }

    pub fn reserved_signal(&self) -> Option<&ReservedSignal> {
        self.reserved_signal.as_ref()
    }

    pub fn take_reserved_signal(&mut self) -> Option<ReservedSignal> {
        self.reserved_signal.take()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancellationCause {
    Exec,
    ThreadExit,
    ProcessExit,
    Quiesce,
    ServiceShutdown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CancellationReceipt {
    continuation: ContinuationId,
    cause: CancellationCause,
    cleanup_count: usize,
}

impl CancellationReceipt {
    pub const fn continuation(self) -> ContinuationId {
        self.continuation
    }

    pub const fn cause(self) -> CancellationCause {
        self.cause
    }

    pub const fn cleanup_count(self) -> usize {
        self.cleanup_count
    }
}

#[derive(Debug)]
pub struct ContinuationRegistration {
    token: ContinuationWakeToken,
    service: Weak<CarrierWaitServiceInner>,
    enrolled: bool,
    settled: bool,
}

impl ContinuationRegistration {
    pub const fn wake_token(&self) -> ContinuationWakeToken {
        self.token
    }
}

impl Drop for ContinuationRegistration {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        if let Some(service) = self.service.upgrade() {
            service.cancel_exact(self.token, CancellationCause::ServiceShutdown);
        }
        self.settled = true;
    }
}

pub async fn yield_runner_quantum() {
    struct YieldOnce(bool);
    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                context.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
    YieldOnce(false).await;
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
