//! Continuation readiness probes and resumption contexts.
//!
//! Owns [`ReadinessProbe`], [`SignalReadinessProbe`], [`ReservedSignal`],
//! [`ResumeContext`], [`StaleThreadCause`], and [`ContinuationWakeToken`].

use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;

use carrick_abi::{SigBlockMask, SigSet, WaitSigMask};
use carrick_guest_mem::SharedFutexLocation;
use parking_lot::Mutex;

use super::{
    BlockedContinuation, ContinuationDetail, ContinuationEvent, ContinuationFamily, ContinuationId,
    ExactWakeTarget, ExecutionGeneration, FutexSource, FutexWait, MmId, OwnedFdRegistration,
    TaskKey, ThreadKey, VforkParentWait, WaitFdAuthority,
};
use crate::dispatch::format_time::{BlockingTimerFdRead, TimerFdPollSource, TimerFdReadPlan};
use crate::dispatch::{BlockingMqueue, BlockingSemop};
use crate::dispatch::{BlockingRecordLock, BlockingWrite, DispatchOutcome};
use crate::kernel::{Kernel, KernelContext, Task};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResumeContext {
    pub(crate) thread: ThreadKey,
    pub(crate) task: TaskKey,
    pub(crate) execution: ExecutionGeneration,
    pub(crate) mm: MmId,
    pub(crate) asid_generation: u64,
}

impl ResumeContext {
    #[cfg(test)]
    pub(crate) fn for_test(
        thread: ThreadKey,
        task: TaskKey,
        execution: ExecutionGeneration,
        mm: MmId,
        asid_generation: u64,
    ) -> Self {
        Self {
            thread,
            task,
            execution,
            mm,
            asid_generation,
        }
    }
}

/// Why a blocked continuation refused to resume on the thread that woke it.
///
/// A resume is a generation-exact hand-off: the lease that resumes must be
/// the continuation's own thread at the successor of the lease that last held
/// the continuation — `+1` when the wake landed during that lease's
/// settlement, `+2` when the wake bumped a parked thread. A lease that
/// re-parks without consuming re-stamps the authority
/// (`BlockedContinuation::carry_through_lease`), so intervening control
/// quanta or refused admissions never widen the window. Naming which check failed is what
/// lets a live refusal be attributed to a scheduling defect instead of being
/// read as an opaque `StaleThread`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StaleThreadCause {
    /// `resume_continuation`: the lease is not the continuation thread, or
    /// its generation is not the continuation generation's +1/+2 successor.
    LeaseSuccession {
        lease_thread: ThreadKey,
        continuation_thread: ThreadKey,
        original_generation: u64,
        resumed_generation: u64,
    },
    /// `authorize_resume`: the resume context names a different thread,
    /// task or execution generation than the continuation authority.
    ResumeIdentity {
        resume_thread: ThreadKey,
        resume_execution: u64,
        authority_thread: ThreadKey,
        authority_execution: u64,
    },
    KernelGone,
    TaskNotLive,
    ThreadNotSchedulable,
    ContextUnavailable,
    ContextMismatch,
}

#[derive(Clone, Copy, Debug)]
enum ReservedSignalSource {
    Kernel(crate::kernel::objects::SignalDequeue),
    HostSlot {
        tid: i32,
        dequeued: crate::kernel::objects::SignalDequeue,
    },
}

struct ReservedSignalInner {
    authority: crate::kernel::objects::SignalAuthority,
    signum: i32,
    siginfo: Option<crate::linux_abi::LinuxSiginfo>,
    job_control_generation: Option<crate::kernel::objects::JobControlStopInvalidationGeneration>,
    action_generation: u64,
    mask_generation: u64,
    action: carrick_abi::LinuxSigaction,
    effective_mask: SigSet,
    persistent_restore: SigSet,
    temporary: WaitSigMask,
    source: ReservedSignalSource,
    settlement: AtomicU8,
}

impl Drop for ReservedSignalInner {
    fn drop(&mut self) {
        if self.settlement.load(Ordering::Acquire) != 0 {
            return;
        }
        match self.source {
            ReservedSignalSource::Kernel(dequeued) => {
                self.authority.requeue_reserved(dequeued);
            }
            ReservedSignalSource::HostSlot { dequeued, .. } => {
                self.authority.requeue_reserved(dequeued);
            }
        }
    }
}

#[derive(Clone)]
pub struct ReservedSignal(Arc<ReservedSignalInner>);

impl PartialEq for ReservedSignal {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ReservedSignal {}

impl std::fmt::Debug for ReservedSignal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReservedSignal")
            .field("signum", &self.signum())
            .field("action_generation", &self.action_generation())
            .field("host_slot_tid", &self.host_slot_tid())
            .finish_non_exhaustive()
    }
}

impl ReservedSignal {
    #[cfg(any(test, feature = "test-support"))]
    pub fn kernel(
        authority: crate::kernel::objects::SignalAuthority,
        dequeued: crate::kernel::objects::SignalDequeue,
        action_generation: u64,
        action: carrick_abi::LinuxSigaction,
        persistent_restore: SigSet,
    ) -> Self {
        let mask_generation = authority.signal_state_generation();
        let effective_mask = authority.blocked();
        Self(Arc::new(ReservedSignalInner {
            authority,
            signum: dequeued.pending.signal.raw(),
            siginfo: dequeued.pending.siginfo,
            job_control_generation: dequeued.job_control_generation,
            action_generation,
            mask_generation,
            action,
            effective_mask,
            persistent_restore,
            temporary: WaitSigMask::NONE,
            source: ReservedSignalSource::Kernel(dequeued),
            settlement: AtomicU8::new(0),
        }))
    }

    pub fn from_kernel_reservation(
        authority: crate::kernel::objects::SignalAuthority,
        reservation: crate::kernel::objects::SignalWaitReservation,
    ) -> Self {
        let dequeue = reservation.dequeue();
        let source = match reservation.origin() {
            crate::kernel::objects::SignalReservationOrigin::Kernel => {
                ReservedSignalSource::Kernel(dequeue)
            }
            crate::kernel::objects::SignalReservationOrigin::HostSlot { tid } => {
                ReservedSignalSource::HostSlot {
                    tid,
                    dequeued: dequeue,
                }
            }
        };
        Self(Arc::new(ReservedSignalInner {
            authority,
            signum: reservation.signum(),
            siginfo: dequeue.pending.siginfo,
            job_control_generation: dequeue.job_control_generation,
            action_generation: reservation.action_generation(),
            mask_generation: reservation.mask_generation(),
            action: reservation.action(),
            effective_mask: reservation.effective_mask(),
            persistent_restore: reservation.persistent_restore(),
            temporary: reservation.temporary(),
            source,
            settlement: AtomicU8::new(0),
        }))
    }

    pub fn signum(&self) -> i32 {
        self.0.signum
    }

    pub fn action(&self) -> carrick_abi::LinuxSigaction {
        self.0.action
    }

    pub fn action_generation(&self) -> u64 {
        self.0.action_generation
    }

    pub fn mask_generation(&self) -> u64 {
        self.0.mask_generation
    }

    pub fn siginfo(&self) -> Option<crate::linux_abi::LinuxSiginfo> {
        self.0.siginfo
    }

    pub fn persistent_restore(&self) -> SigSet {
        self.0.persistent_restore
    }

    pub fn effective_mask(&self) -> SigSet {
        self.0.effective_mask
    }

    pub fn temporary_mask(&self) -> WaitSigMask {
        self.0.temporary
    }

    pub fn host_slot_tid(&self) -> Option<i32> {
        match self.0.source {
            ReservedSignalSource::HostSlot { tid, .. } => Some(tid),
            ReservedSignalSource::Kernel(_) => None,
        }
    }

    pub fn restore_persistent_after_default_action(&self) {
        self.0.authority.set_blocked(self.0.persistent_restore);
        self.0.authority.arm_restore_mask(None);
    }

    pub fn job_control_generation(
        &self,
    ) -> Option<crate::kernel::objects::JobControlStopInvalidationGeneration> {
        self.0.job_control_generation
    }

    /// Transfer the exact dequeued instance to guest delivery. Only the first
    /// caller can consume it; cancellation/drop before this point requeues it.
    pub fn consume(&self) -> bool {
        self.0
            .settlement
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContinuationWakeToken {
    pub(crate) continuation: ContinuationId,
    pub(crate) task: TaskKey,
    pub(crate) thread: ThreadKey,
    pub(crate) thread_serial: u64,
    pub(crate) execution: ExecutionGeneration,
    pub(crate) execution_raw: u64,
    pub(crate) mm_generation: u64,
    pub(crate) asid_generation: u64,
    pub(crate) resource_generation: u64,
    pub(crate) registration_generation: u64,
}

impl ContinuationWakeToken {
    pub const fn continuation(self) -> ContinuationId {
        self.continuation
    }

    pub const fn task(self) -> TaskKey {
        self.task
    }

    pub const fn thread(self) -> ThreadKey {
        self.thread
    }

    pub const fn execution(self) -> ExecutionGeneration {
        self.execution
    }

    pub const fn exact_target(self) -> ExactWakeTarget {
        ExactWakeTarget::new(self.task, self.thread, self.execution)
            .for_continuation(self.continuation)
    }

    #[cfg(test)]
    pub(crate) fn with_thread_serial_offset_for_test(mut self, offset: u64) -> Self {
        self.thread_serial += offset;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_execution_generation_offset_for_test(mut self, offset: u64) -> Self {
        self.execution_raw += offset;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_resource_generation_offset_for_test(mut self, offset: u64) -> Self {
        self.resource_generation += offset;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_mm_generation_offset_for_test(mut self, offset: u64) -> Self {
        self.mm_generation += offset;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_asid_generation_offset_for_test(mut self, offset: u64) -> Self {
        self.asid_generation += offset;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_registration_generation_offset_for_test(mut self, offset: u64) -> Self {
        self.registration_generation += offset;
        self
    }
}

/// Whether a readiness sample reads an fd wait's host descriptors itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HostFdSample {
    /// `poll(…, 0)` the host descriptors now.
    Sample,
    /// The row is enrolled in the reactor's poll set and a reactor cycle is
    /// guaranteed after this sample; the reactor's level-triggered `poll`
    /// reads them.
    ReactorPolls,
}

#[cfg(test)]
thread_local! {
    /// Host `poll` calls an fd-wait readiness sample made on this thread.
    pub(crate) static FDS_HOST_POLLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Debug)]
pub enum ReadinessProbe {
    /// A thread parked in the in-guest zone: ready once the host owns its
    /// record (a waker, a signal, a timeout or its executor handed it back).
    Zone {
        record: carrick_el1_abi::RecordRef,
        armed_seq: u32,
        deadline: Option<Instant>,
    },
    Futex {
        table: FutexSource,
        wait: FutexWait,
        deadline: Option<Instant>,
    },
    Fds {
        registrations: Vec<OwnedFdRegistration>,
        file_table: Arc<crate::kernel::objects::FileTable>,
        fd_authority: WaitFdAuthority,
        caller_deadline: Option<Instant>,
        timer_sources: Vec<TimerFdPollSource>,
        timerfd_admission_stale: bool,
    },
    SharedWord {
        location: SharedFutexLocation,
        table: carrick_thread::platform_futex::SharedFutexTable,
        generation: FutexWait,
        value: u32,
        deadline: Option<Instant>,
    },
    BlockingWrite {
        poll_fd: Option<i32>,
        poll_events: i16,
        write: Arc<Mutex<BlockingWrite>>,
        completion: Arc<Mutex<Option<DispatchOutcome>>>,
        host_signal: Arc<dyn carrick_hal::HostSignalBridge>,
    },
    TimerFdRead {
        read: Arc<Mutex<Option<BlockingTimerFdRead>>>,
        deadline: Option<Instant>,
        plan: TimerFdReadPlan,
    },
    Semop {
        semop: Arc<Mutex<Option<BlockingSemop>>>,
        deadline: Option<Instant>,
        generation: u64,
    },
    Mqueue {
        mqueue: Arc<Mutex<Option<BlockingMqueue>>>,
        deadline: Option<Instant>,
        generation: u64,
        clock_generation: u64,
        virtual_due: Option<std::time::Duration>,
    },
    RecordLock {
        lock: Arc<BlockingRecordLock>,
        completion: Arc<Mutex<Option<DispatchOutcome>>>,
    },
    TaskWake {
        task: Weak<Task>,
        observed: u64,
        deadline: Option<Instant>,
    },
    Vfork {
        wait: VforkParentWait,
    },
    Timer {
        deadline: Instant,
    },
    Passive {
        deadline: Option<Instant>,
    },
}

#[derive(Clone, Debug)]
pub struct SignalReadinessProbe {
    terminal_action: bool,
    pub(crate) kernel: Weak<Kernel>,
    pub(crate) host_signal: Arc<dyn carrick_hal::HostSignalBridge>,
    pub(crate) task_ref: Weak<Task>,
    observed_stop_epoch: crate::kernel::objects::JobControlWaitStopEpoch,
    interrupts_on_group_stop: bool,
    pub(crate) observed_task_wake: u64,
    pub(crate) observed_task_event: u64,
    pub(crate) task: TaskKey,
    pub(crate) thread: ThreadKey,
    pub(crate) temporary: Option<WaitSigMask>,
    pub(crate) family: ContinuationFamily,
    pub(crate) wait_set: Option<SigSet>,
    pub(crate) signal_wait_block: Option<SigBlockMask>,
}

impl SignalReadinessProbe {
    pub fn from_continuation(continuation: &BlockedContinuation) -> Self {
        let state = continuation.state();
        let (wait_set, signal_wait_block) = match state.detail {
            ContinuationDetail::Signals {
                wait_set,
                block_mask,
            } => (Some(wait_set), Some(block_mask)),
            _ => (None, None),
        };
        // A process wait subscribes to the parent's task wake, and
        // `event_after_task_wake` turns ANY such edge into `Ready` for it. It
        // must therefore subscribe at the generation its child scan observed,
        // not at the capture's re-reading, or `subscribe_wake` enrols past the
        // exit edge that already fired. See `ChildWaitPrecheck`.
        let observed_task_wake = match state.detail {
            ContinuationDetail::Process { precheck, .. } => precheck.wake_generation(),
            ContinuationDetail::PtraceStop { precheck, .. } => precheck.wake_generation(),
            _ => state.authority.task_wake_generation,
        };
        Self {
            terminal_action: state.authority.is_retained_memory_action(),
            kernel: state.authority.kernel.clone(),
            host_signal: Arc::clone(&state.authority.host_signal),
            task_ref: state.authority.task_ref.clone(),
            observed_stop_epoch: state.authority.task_stop_epoch,
            interrupts_on_group_stop: continuation.interrupts_on_group_stop(),
            observed_task_wake,
            observed_task_event: state.authority.task_event_generation,
            task: state.authority.task,
            thread: state.authority.thread,
            temporary: state.signal_masks.temporary(),
            family: continuation.family(),
            wait_set,
            signal_wait_block,
        }
    }

    /// Interpret an actual task-wake edge. Child waits deliberately use a
    /// generic task wake as a redispatch hint because the authoritative child
    /// state is consumed by the syscall itself. That rule must
    /// not leak into enrollment's state-only readiness sample: doing so makes
    /// every quiet wait4 continuation immediately runnable and livelocks the
    /// carrier without any producer event.
    pub(crate) fn event_after_task_wake(&self) -> Option<ContinuationEvent> {
        if self.family == ContinuationFamily::WaitOnHvpatchChild {
            return Some(ContinuationEvent::Ready);
        }
        if self.family == ContinuationFamily::PtraceStopSettle {
            // Any tracer wake is a redispatch hint: the ptrace request
            // re-reads the tracee's stop itself. A SIGKILL still wins so the
            // delivery tail terminates the tracer instead of re-parking.
            return self.event().or(Some(ContinuationEvent::Ready));
        }
        self.event()
    }

    /// Sample authoritative signal state without assuming that a producer
    /// edge occurred. This is safe to call during continuation enrollment.
    pub fn event(&self) -> Option<ContinuationEvent> {
        // Terminal actions must finish their retained obligation. Leave every
        // signal pending; a handler cannot restart or return from an exit.
        if self.terminal_action {
            return None;
        }
        let kernel = self.kernel.upgrade()?;
        let context = kernel.context(self.task.id, self.thread.tid).ok()?;
        if context.task().key() != self.task || context.thread().key() != self.thread {
            return None;
        }
        if self.interrupts_on_group_stop
            && context.task().wait_stop_epoch() != self.observed_stop_epoch
            && !context.task().is_job_control_stopped()
        {
            return Some(ContinuationEvent::Signal);
        }
        if self.family == ContinuationFamily::KillableOwnerZone {
            return owner_wait_cancellation(&context).map(ContinuationEvent::OwnerCancelled);
        }
        if context.thread().control_slot().native_signal_owner() {
            let slot = context.thread().control_slot();
            // Guest ingress can move a host signal out of the bridge before a
            // forwarded call enrolls its wait. The native pending projection
            // is then the authority that can wake this exact thread.
            let projected = SigSet::from_raw(context.thread().projected_native_pending().0);
            if self.family.is_kill_only_wait() {
                if projected.contains(crate::linux_abi::LINUX_SIGKILL) {
                    return Some(ContinuationEvent::Signal);
                }
                return self
                    .host_signal
                    .claim_pending_in_for(
                        self.thread.tid.raw(),
                        SigSet::EMPTY.with(crate::linux_abi::LINUX_SIGKILL),
                    )
                    .then_some(ContinuationEvent::Signal);
            }

            // This binding's bridge event belongs to native ingress. A
            // readiness sample may wake the continuation, but importing it
            // into a carrier ReservedSignal would create a second consumer
            // and leave the native producer with no event to publish.
            let persistent = SigSet::from_raw(slot.blocked().0);
            let non_interrupting = SigSet::from_raw(slot.non_interrupting().0);
            let blocked = match self.temporary.unwrap_or(WaitSigMask::NONE) {
                WaitSigMask::Additive(extra) => persistent.union(extra),
                WaitSigMask::Replace(mask) => mask,
            }
            .union(non_interrupting);
            if !projected.difference(blocked).is_empty() {
                return Some(ContinuationEvent::Signal);
            }
            return self
                .host_signal
                .claim_unblocked_pending_for(
                    self.thread.tid.raw(),
                    SigBlockMask::blocking_all_of(blocked),
                )
                .then_some(ContinuationEvent::Signal);
        }
        let authority = context.signal_authority();
        if self.family.is_kill_only_wait() {
            return reserve_killable_wait_signal(&context).map(ContinuationEvent::ReservedSignal);
        }

        let host_signum = self.host_signal.take_pending_for(self.thread.tid.raw());
        if let Some(wait_set) = self.wait_set {
            if host_signum != 0 && wait_set.contains(host_signum) {
                self.host_signal
                    .publish_pending_for(self.thread.tid.raw(), host_signum);
                return Some(ContinuationEvent::Ready);
            }
            if authority.has_pending_in(wait_set) {
                if host_signum != 0 {
                    self.host_signal
                        .publish_pending_for(self.thread.tid.raw(), host_signum);
                }
                return Some(ContinuationEvent::Ready);
            }
            let blocked =
                SigSet::from_raw(self.signal_wait_block.unwrap_or(SigBlockMask::NONE).raw());
            let reservation = if host_signum == 0 {
                authority.reserve_deliverable_for_wait(WaitSigMask::Replace(blocked))
            } else {
                authority.reserve_deliverable_for_wait_with_host_slot(
                    WaitSigMask::Replace(blocked),
                    self.thread.tid.raw(),
                    host_signum,
                )
            };
            return reservation.map(|reservation| {
                ContinuationEvent::ReservedSignal(ReservedSignal::from_kernel_reservation(
                    authority,
                    reservation,
                ))
            });
        }
        let temporary = self.temporary.unwrap_or(WaitSigMask::NONE);
        let reservation = if host_signum == 0 {
            authority.reserve_deliverable_for_wait(temporary)
        } else {
            authority.reserve_deliverable_for_wait_with_host_slot(
                temporary,
                self.thread.tid.raw(),
                host_signum,
            )
        };
        reservation.map(|reservation| {
            ContinuationEvent::ReservedSignal(ReservedSignal::from_kernel_reservation(
                authority,
                reservation,
            ))
        })
    }
}

impl ReadinessProbe {
    /// Whether a cycle of the carrier reactor has to touch this registration to
    /// build its `pollfd` array. Everything else — a futex, a timer, a child
    /// wait, a vfork release — is woken by its producer or by its deadline, and
    /// re-examining it on every cycle is the O(live blocked tasks) scan
    /// [`super::wait_service::ReactorWorkSet`] exists to remove.
    pub(crate) const fn contributes_pollfds(&self) -> bool {
        matches!(
            self,
            Self::Fds { .. }
                | Self::BlockingWrite {
                    poll_fd: Some(_),
                    ..
                }
        )
    }

    pub(crate) fn from_continuation(continuation: &BlockedContinuation) -> Self {
        let state = continuation.state();
        match &state.detail {
            ContinuationDetail::Fds {
                registrations,
                file_table,
                fd_authority,
                caller_deadline,
                timer_sources,
                timerfd_admission_stale,
                ..
            }
            | ContinuationDetail::Select {
                registrations,
                file_table,
                fd_authority,
                caller_deadline,
                timer_sources,
                timerfd_admission_stale,
                ..
            } => Self::Fds {
                registrations: registrations.clone(),
                file_table: Arc::clone(file_table),
                fd_authority: fd_authority.clone(),
                caller_deadline: *caller_deadline,
                timer_sources: timer_sources.clone(),
                timerfd_admission_stale: *timerfd_admission_stale,
            },
            ContinuationDetail::FdWait(wait) => {
                let wait = wait.lock();
                if let Some(wait) = wait.as_ref() {
                    Self::Fds {
                        registrations: wait
                            .registrations()
                            .iter()
                            .map(|registration| OwnedFdRegistration {
                                fd: super::ContinuationFd::Duplicated(Arc::clone(&registration.fd)),
                                _guards: Arc::new(Vec::new()),
                                events: registration.events,
                                generation: super::next_nonzero(&super::NEXT_RESOURCE_GENERATION),
                            })
                            .collect(),
                        file_table: Arc::clone(&state.authority.file_table),
                        fd_authority: wait.authority().clone(),
                        caller_deadline: wait.caller_deadline(),
                        timer_sources: wait.timer_sources(),
                        timerfd_admission_stale: false,
                    }
                } else {
                    Self::Passive {
                        deadline: Some(Instant::now()),
                    }
                }
            }
            ContinuationDetail::BlockingOpen(open) => {
                let open_guard = open.lock();
                if let Some(open) = open_guard.as_ref() {
                    let fd = open.registration_fd();
                    let owned = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
                    if owned >= 0 {
                        Self::Fds {
                            registrations: vec![OwnedFdRegistration {
                                fd: super::ContinuationFd::Duplicated(Arc::new(unsafe {
                                    std::os::fd::OwnedFd::from_raw_fd(owned)
                                })),
                                _guards: Arc::new(Vec::new()),
                                events: libc::POLLIN,
                                generation: super::next_nonzero(&super::NEXT_RESOURCE_GENERATION),
                            }],
                            file_table: Arc::clone(&state.authority.file_table),
                            fd_authority: WaitFdAuthority::internal(
                                crate::dispatch::InternalWaitKind::CarrierControl,
                            ),
                            caller_deadline: None,
                            timer_sources: Vec::new(),
                            timerfd_admission_stale: false,
                        }
                    } else {
                        Self::Passive {
                            deadline: Some(Instant::now()),
                        }
                    }
                } else {
                    Self::Passive {
                        deadline: Some(Instant::now()),
                    }
                }
            }
            ContinuationDetail::SharedFutex {
                location,
                generation,
                value,
                ..
            }
            | ContinuationDetail::SharedWord {
                location,
                generation,
                value,
                ..
            } => Self::SharedWord {
                location: *location,
                table: state.authority.shared_futex.clone(),
                generation: generation.clone(),
                value: *value,
                deadline: state.deadline,
            },
            ContinuationDetail::BlockingWrite(write) => {
                let (poll_fd, poll_events) = {
                    let write_guard = write.lock();
                    (write_guard.poll_fd(), write_guard.poll_events())
                };
                Self::BlockingWrite {
                    poll_fd,
                    poll_events,
                    write: Arc::clone(write),
                    completion: Arc::clone(&state.producer_completion),
                    host_signal: Arc::clone(&state.authority.host_signal),
                }
            }
            ContinuationDetail::TimerFdRead(read) => {
                let plan = read
                    .lock()
                    .as_ref()
                    .map(BlockingTimerFdRead::plan)
                    .unwrap_or(TimerFdReadPlan {
                        host_timeout: None,
                        virtual_due: None,
                        ready: true,
                        deadline: None,
                        expirations: 0,
                        timer_generation: 0,
                        clock_generation: 0,
                    });
                Self::TimerFdRead {
                    read: Arc::clone(read),
                    deadline: state.deadline,
                    plan,
                }
            }
            ContinuationDetail::Semop(semop) => {
                let generation = semop
                    .lock()
                    .as_ref()
                    .map(BlockingSemop::observed_generation)
                    .unwrap_or(u64::MAX);
                Self::Semop {
                    semop: Arc::clone(semop),
                    deadline: state.deadline,
                    generation,
                }
            }
            ContinuationDetail::Mqueue(mqueue) => {
                let plan = mqueue.lock().as_ref().map(BlockingMqueue::plan);
                Self::Mqueue {
                    mqueue: Arc::clone(mqueue),
                    deadline: plan.and_then(|plan| plan.deadline),
                    generation: plan.map_or(u64::MAX, |plan| plan.queue_generation),
                    clock_generation: plan.map_or(u64::MAX, |plan| plan.clock_generation),
                    virtual_due: plan.and_then(|plan| plan.virtual_due),
                }
            }
            // Enroll against the generation the CHILD SCAN observed, never
            // the one the capture re-read: the capture happens after the
            // syscall has already decided to block, so a child that exits in
            // that window publishes its wake edge before the reading and the
            // probe then compares equal forever. See `ChildWaitPrecheck`.
            ContinuationDetail::Process { precheck, .. } => Self::TaskWake {
                task: state.authority.task_ref.clone(),
                observed: precheck.wake_generation(),
                deadline: state.deadline,
            },
            // A signal park must hear `task.wake()` — THE single door — like
            // every other park: a thread-directed post to a FORKED task's
            // sigsuspend/sigtimedwait park has no other prompt vehicle (the
            // root task's raw lane masked this; the container lane's child
            // task saw its handler run only on a late fallback sweep,
            // sigsuspendxthread `suspended_thread_woke=false`).
            ContinuationDetail::Signals { .. } => {
                let task = state.authority.task_ref.clone();
                let observed = state.authority.task_wake_generation;
                Self::TaskWake {
                    task,
                    observed,
                    deadline: state.deadline,
                }
            }
            ContinuationDetail::Vfork { wait, .. } => Self::Vfork { wait: wait.clone() },
            // Enroll against the tracer generation the ptrace admission
            // sampled before it read the tracee's stop: the settlement edge
            // publishes `settled` and then wakes the tracer, so it is always
            // past this reading. See `PtraceSettlePrecheck`.
            ContinuationDetail::PtraceStop { precheck, .. } => Self::TaskWake {
                task: state.authority.task_ref.clone(),
                observed: precheck.wake_generation(),
                deadline: state.deadline,
            },
            ContinuationDetail::Sleep => state
                .deadline
                .map_or(Self::Passive { deadline: None }, |deadline| Self::Timer {
                    deadline,
                }),
            ContinuationDetail::Zone(wait) => Self::Zone {
                record: wait.record,
                armed_seq: wait.armed_seq,
                deadline: state.deadline,
            },
            ContinuationDetail::Futex { wait, .. } => state.private_futex.as_ref().map_or(
                Self::Passive {
                    deadline: state.deadline,
                },
                |table| Self::Futex {
                    table: table.clone(),
                    wait: wait.clone(),
                    deadline: state.deadline,
                },
            ),
            ContinuationDetail::RecordLock(lock) => Self::RecordLock {
                lock: Arc::clone(lock),
                completion: Arc::clone(&state.producer_completion),
            },
        }
    }

    /// Sample every readiness source now. `HostFdSample::ReactorPolls`
    /// leaves an fd wait's host descriptors to the reactor's next cycle;
    /// every other source (deadlines, timerfd plans) is still sampled.
    pub(crate) fn poll(&mut self, host_fds: HostFdSample) -> Option<ContinuationEvent> {
        let deadline_event = |deadline: Option<Instant>| {
            deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
                .then_some(ContinuationEvent::Timeout)
        };
        match self {
            Self::Zone {
                record, deadline, ..
            } => {
                if carrick_el1_abi::zone_tables()
                    .is_some_and(|zone| zone.host_resume_readiness(*record).unwrap_or(true))
                {
                    return Some(ContinuationEvent::Ready);
                }
                // The publish gate claims the record for the timeout, or
                // refuses it if the park it belongs to already ended.
                deadline_event(*deadline)
            }
            Self::Futex {
                table,
                wait,
                deadline,
            } => {
                if let Some(event) = deadline_event(*deadline) {
                    return Some(event);
                }
                // Never dequeue here: the reactor's poll is a pure read and
                // the queue slot must stay live for `FUTEX_WAKE` to count it.
                table.0.is_woken(wait).then_some(ContinuationEvent::Ready)
            }
            Self::Fds {
                registrations,
                caller_deadline,
                timer_sources,
                timerfd_admission_stale,
                ..
            } => {
                if *timerfd_admission_stale {
                    return Some(ContinuationEvent::Ready);
                }
                if let Some(event) = deadline_event(*caller_deadline) {
                    return Some(event);
                }
                // A timerfd deadline is a readiness edge.  It must wake the
                // retained poll/select operation to sample its sources, not
                // manufacture the caller's timeout completion.
                if timer_sources.iter().any(|source| {
                    let plan = source.plan();
                    plan.ready || plan.host_timeout.is_some_and(|duration| duration.is_zero())
                }) {
                    return Some(ContinuationEvent::Ready);
                }
                if registrations.is_empty() || host_fds == HostFdSample::ReactorPolls {
                    return None;
                }
                #[cfg(test)]
                FDS_HOST_POLLS.with(|polls| polls.set(polls.get() + 1));
                let mut pollfds = registrations
                    .iter()
                    .map(|registration| libc::pollfd {
                        fd: registration.fd.as_raw_fd(),
                        events: registration.events,
                        revents: 0,
                    })
                    .collect::<Vec<_>>();
                let ready =
                    unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, 0) };
                (ready > 0).then_some(ContinuationEvent::Ready)
            }
            Self::SharedWord {
                location,
                generation,
                value,
                deadline,
                ..
            } => {
                if let Some(event) = deadline_event(*deadline) {
                    return Some(event);
                }
                if generation.is_woken() {
                    return Some(ContinuationEvent::Ready);
                }
                // SAFETY: the continuation pins the exact MM generation and
                // owns the wait token; cancellation precedes MM teardown.
                let current = unsafe {
                    (location.wait_addr().raw() as *const std::sync::atomic::AtomicU32)
                        .as_ref()
                        .map(|word| word.load(Ordering::Acquire))
                };
                current
                    .is_none_or(|current| current != *value)
                    .then_some(ContinuationEvent::Ready)
            }
            Self::BlockingWrite {
                write,
                completion,
                host_signal,
                ..
            } => {
                let outcome = {
                    let mut write = write.lock();
                    match crate::dispatch::drive_blocking_write(&mut write, &**host_signal) {
                        crate::dispatch::BlockingWriteStep::Done(outcome) => Some(outcome),
                        crate::dispatch::BlockingWriteStep::Wait => None,
                    }
                };
                if let Some(outcome) = outcome {
                    *completion.lock() = Some(outcome);
                    Some(ContinuationEvent::Ready)
                } else {
                    None
                }
            }
            Self::TimerFdRead { deadline, .. } => deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
                .then_some(ContinuationEvent::Timeout),
            Self::Semop { deadline, .. } => deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
                .then_some(ContinuationEvent::Timeout),
            Self::Mqueue { deadline, .. } => deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
                .then_some(ContinuationEvent::Timeout),
            Self::RecordLock { lock, completion } => {
                let outcome = match crate::dispatch::try_drive_blocking_record_lock(lock) {
                    crate::dispatch::BlockingRecordLockStep::Done(outcome) => Some(outcome),
                    crate::dispatch::BlockingRecordLockStep::Wait => None,
                };
                if let Some(outcome) = outcome {
                    *completion.lock() = Some(outcome);
                    Some(ContinuationEvent::Ready)
                } else {
                    None
                }
            }
            Self::TaskWake {
                task,
                observed,
                deadline,
            } => {
                if let Some(event) = deadline_event(*deadline) {
                    return Some(event);
                }
                let current = task
                    .upgrade()
                    .map_or(u64::MAX, |task| task.wake_generation());
                (current != *observed).then_some(ContinuationEvent::Ready)
            }
            Self::Vfork { wait } => wait
                .released_reason()
                .is_some()
                .then_some(ContinuationEvent::Ready),
            Self::Timer { deadline } => {
                (Instant::now() >= *deadline).then_some(ContinuationEvent::Timeout)
            }
            Self::Passive { deadline } => deadline_event(*deadline),
        }
    }
}

/// One cancellation answer from the task's selected signal owner. Native
/// signals stay in their native queue. This query never dequeues a signal;
/// legacy delivery reserves its selected SIGKILL only after the wake wins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerWaitCancellation {
    NativeFatal,
    GroupExit,
    Carrier,
}

pub fn owner_wait_cancellation(context: &KernelContext) -> Option<OwnerWaitCancellation> {
    use carrick_core::terminal::ProcessCancellation;
    use carrick_el1_abi::Lifecycle;
    let page = context.lifecycle_page();
    let exit = page.process_exit_custody();
    if exit.cancellation().is_none()
        && context.thread().control_slot().native_signal_owner()
        && context.exact_thread_is_live()
    {
        // The host bridge wakes subscriptions before native ingress can run.
        // Ingress may also have drained it into this thread's native pending
        // projection before a wait enrolls. Either state owns the same kill
        // cancellation; leave delivery with native ingress in both cases.
        let bridge = context.kernel().host_signal();
        let kill = SigSet::EMPTY.with(crate::linux_abi::LINUX_SIGKILL);
        let projected_kill = SigSet::from_raw(context.thread().projected_native_pending().0)
            .contains(crate::linux_abi::LINUX_SIGKILL);
        let bridge_kill = if projected_kill {
            false
        } else {
            #[cfg(test)]
            context
                .kernel()
                .native_owner_waits
                .bridge_claims
                .fetch_add(1, Ordering::Relaxed);
            bridge.claim_pending_in_for(context.thread().registry_id().raw(), kill)
        };
        if projected_kill || bridge_kill {
            let publication = exit
                .cancellation_authority()
                .request(ProcessCancellation::FatalSignal);
            // Drain with no bridge, topology or subscription lock held. The
            // atomic publication elects one rebroadcast, including when two
            // callbacks claim the same retained signal concurrently. Siblings
            // checked earlier in the original fanout must see cancellation too.
            if publication.publish(core::hint::spin_loop)
                == carrick_core::cancellation::CancellationPublicationStatus::First
            {
                context.task().publish_wake_subscriptions();
            }
        }
    }
    let cause = exit.cancellation()?;
    Some(if context.thread().control_slot().native_signal_owner() {
        OwnerWaitCancellation::NativeFatal
    } else {
        match cause {
            ProcessCancellation::FatalSignal => OwnerWaitCancellation::Carrier,
            ProcessCancellation::GroupExit | ProcessCancellation::Exec => {
                OwnerWaitCancellation::GroupExit
            }
        }
    })
}

/// Exact record and physical owner waits notified by native host work.
/// Signals fan out once; retirement indexes only the released member.
/// Ordinary syscall boundaries never walk this registry.
#[derive(Debug, Default)]
pub struct NativeOwnerWaitRegistry {
    waits: Mutex<std::collections::BTreeMap<ThreadKey, Vec<Weak<NativeOwnerWaitInterest>>>>,
    #[cfg(test)]
    pub(super) bridge_claims: std::sync::atomic::AtomicUsize,
}

/// Why a retained native owner asks the existing host-work venue for a wake.
pub enum NativeWaitSource {
    Cancellation,
    RecordRetirement {
        record: carrick_el1_abi::RecordRef,
        recheck: Arc<dyn Fn() + Send + Sync>,
    },
}
impl std::fmt::Debug for NativeWaitSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancellation => formatter.write_str("Cancellation"),
            Self::RecordRetirement { record, .. } => formatter
                .debug_tuple("RecordRetirement")
                .field(record)
                .finish(),
        }
    }
}

struct NativeOwnerWaitInterest {
    context: KernelContext,
    source: NativeWaitSource,
}
impl std::fmt::Debug for NativeOwnerWaitInterest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeOwnerWaitInterest")
            .field("thread", &self.context.thread().key())
            .field("source", &self.source)
            .finish()
    }
}

#[derive(Debug)]
pub struct NativeOwnerWaitRegistration {
    registry: Arc<NativeOwnerWaitRegistry>,
    interest: Arc<NativeOwnerWaitInterest>,
}
impl NativeOwnerWaitRegistration {
    pub fn enroll(context: &KernelContext, source: NativeWaitSource) -> Option<Self> {
        if matches!(&source, NativeWaitSource::Cancellation)
            && !context.thread().control_slot().native_signal_owner()
        {
            return None;
        }
        let registry = Arc::clone(&context.kernel().native_owner_waits);
        let interest = Arc::new(NativeOwnerWaitInterest {
            context: context.retain_exact(),
            source,
        });
        registry
            .waits
            .lock()
            .entry(context.thread().key())
            .or_default()
            .push(Arc::downgrade(&interest));
        Some(Self { registry, interest })
    }
}
impl Drop for NativeOwnerWaitRegistration {
    fn drop(&mut self) {
        let mut waits = self.registry.waits.lock();
        let key = self.interest.context.thread().key();
        if let Some(entries) = waits.get_mut(&key) {
            entries.retain(|entry| entry.as_ptr() != Arc::as_ptr(&self.interest));
            if entries.is_empty() {
                waits.remove(&key);
            }
        }
    }
}

/// [`Kernel::publish_idle_root_exit`] found no consistent exiting owner: a
/// broken invariant of the authenticated crossing, never contention.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IdleRootExitRefusal {
    #[error("root exit binding names no issued thread")]
    UnissuedBinding,
    #[error("root exit owner {owner} is not a live host thread")]
    OwnerGone { owner: ThreadKey },
    /// A ring-owned exiting member whose process has no live host member
    /// the zone's records name (#4123). The census fields are the real
    /// values the lookup saw, for the stuck row's read-only pass.
    #[error(
        "root exit owner {owner} is not a live host thread, and no host member of its process was found: \
         exiting record {exiting_found} on page {page:#x}; {page_records} record(s) on that page \
         (first tid {first_tid} serial {first_serial}); {mm_records} record(s) on its MM \
         (first tid {mm_first_tid} serial {mm_first_serial} page {mm_first_page:#x}); \
         any-MM record with its tid: serial {tid_serial} mm {tid_mm:#x} page {tid_page:#x}; \
         crossing mm {crossing_mm:#x}"
    )]
    NoHostMember {
        owner: ThreadKey,
        exiting_found: bool,
        page: u64,
        page_records: u32,
        first_tid: u64,
        first_serial: u64,
        mm_records: u32,
        mm_first_tid: u64,
        mm_first_serial: u64,
        mm_first_page: u64,
        tid_serial: u64,
        tid_mm: u64,
        tid_page: u64,
        crossing_mm: u64,
    },
    #[error("root exit owner {owner} runs mm {task_mm:?}, the crossing named {crossing_mm:?}")]
    MmMismatch {
        owner: ThreadKey,
        task_mm: carrick_core_abi::EntryMmKey,
        crossing_mm: carrick_core_abi::EntryMmKey,
    },
    #[error("root exit of {owner}'s process was already published")]
    AlreadyPublished { owner: ThreadKey },
}

impl Kernel {
    /// Hand an authenticated root exit that crossed on an idle vCPU to the
    /// exact exiting thread's host member.
    ///
    /// The in-ring process owner crosses its root exit from whichever vCPU
    /// runs it. On an executor waiting in the guest scheduler no host task is
    /// loaded, so no binding can enter the process terminal there. The
    /// crossing's authenticated execution names the exiting thread (task key
    /// = its tid, thread generation = its serial) and MM. The status is
    /// retained on that thread's task, owed to that thread only; a task that
    /// merely shares the MM (a vfork child before exec) is never selected.
    /// The returned thread is the one to wake.
    pub fn publish_idle_root_exit(
        &self,
        binding: carrick_core_abi::ExecutionBinding,
        status: carrick_sched_core::process::TerminationStatus,
    ) -> Result<ThreadKey, IdleRootExitRefusal> {
        let exiting = ThreadKey::from_execution_binding(binding)
            .ok_or(IdleRootExitRefusal::UnissuedBinding)?;
        // A ring-owned member (#4114, #4123) has no host thread: the ring's
        // owner already decided the process's exit, and a host member of the
        // same process applies it.
        let thread = match self.exact_thread_for_scheduler(exiting) {
            Some(thread) => thread,
            None => self.ring_member_terminal_host(binding, exiting)?,
        };
        let owner = thread.key();
        let task = thread
            .task()
            .ok_or(IdleRootExitRefusal::OwnerGone { owner })?;
        let task_mm = task.shared().mm().id().entry_key();
        if task_mm != binding.mm {
            return Err(IdleRootExitRefusal::MmMismatch {
                owner,
                task_mm,
                crossing_mm: binding.mm,
            });
        }
        if !task.publish_native_root_exit(owner, status) {
            return Err(IdleRootExitRefusal::AlreadyPublished { owner });
        }
        Ok(owner)
    }

    /// The live host member that applies a root exit a ring-owned member
    /// took: the exiting member's zone record names its process by lifecycle
    /// page and MM, and the first record of that same page and MM that is a
    /// live host thread owns the terminal. Records of another process,
    /// including a vfork child sharing the MM, name another page.
    fn ring_member_terminal_host(
        &self,
        binding: carrick_core_abi::ExecutionBinding,
        owner: ThreadKey,
    ) -> Result<Arc<crate::kernel::objects::Thread>, IdleRootExitRefusal> {
        let Some(zone) = crate::el1_zone::zone() else {
            return Err(IdleRootExitRefusal::OwnerGone { owner });
        };
        let records = || {
            (1..carrick_sched_core::ZONE_RECORDS).filter_map(|raw| {
                let id = carrick_sched_core::RecordId::from_raw(raw as u32)?;
                let identity = zone.record(id).identity();
                (identity.tid != 0 && identity.mm == binding.mm.raw()).then_some(identity)
            })
        };
        let exiting = records().find(|identity| {
            identity.tid == binding.task.raw() && identity.serial == binding.thread_generation.raw()
        });
        let page = exiting.map_or(0, |identity| identity.lifecycle_page);
        if page != 0
            && let Some(thread) = records()
                .filter(|identity| identity.lifecycle_page == page)
                .find_map(|identity| self.live_host_thread_on_mm(identity.tid, binding.mm))
        {
            return Ok(thread);
        }
        let any_tid = (1..carrick_sched_core::ZONE_RECORDS).find_map(|raw| {
            let id = carrick_sched_core::RecordId::from_raw(raw as u32)?;
            let identity = zone.record(id).identity();
            (identity.tid == binding.task.raw()).then_some(identity)
        });
        let on_page: Vec<_> = records()
            .filter(|identity| page != 0 && identity.lifecycle_page == page)
            .collect();
        let on_mm: Vec<_> = records()
            .filter(|identity| {
                identity.tid != binding.task.raw()
                    || identity.serial != binding.thread_generation.raw()
            })
            .collect();
        Err(IdleRootExitRefusal::NoHostMember {
            owner,
            exiting_found: exiting.is_some(),
            page,
            page_records: on_page.len() as u32,
            first_tid: on_page.first().map_or(0, |identity| identity.tid),
            first_serial: on_page.first().map_or(0, |identity| identity.serial),
            mm_records: on_mm.len() as u32,
            mm_first_tid: on_mm.first().map_or(0, |identity| identity.tid),
            mm_first_serial: on_mm.first().map_or(0, |identity| identity.serial),
            mm_first_page: on_mm.first().map_or(0, |identity| identity.lifecycle_page),
            tid_serial: any_tid.map_or(0, |identity| identity.serial),
            tid_mm: any_tid.map_or(0, |identity| identity.mm),
            tid_page: any_tid.map_or(0, |identity| identity.lifecycle_page),
            crossing_mm: binding.mm.raw(),
        })
    }

    /// The live host thread with zone tid `tid` whose task runs `mm`. A
    /// ring-admitted record names its thread by tid and its process's birth
    /// serial, not the host thread serial (soft A64 run 49499719842: the
    /// root's record is tid 10039 serial 6), so the tid, unique among live
    /// threads, and the MM select the host member.
    fn live_host_thread_on_mm(
        &self,
        tid: u64,
        mm: carrick_core_abi::EntryMmKey,
    ) -> Option<Arc<crate::kernel::objects::Thread>> {
        let tid = crate::kernel::LinuxTid::from_registry_allocation(std::num::NonZeroI32::new(
            i32::try_from(tid).ok()?,
        )?);
        let state = self.registry().settled().read();
        state.tasks.values().find_map(|record| {
            let thread = record.task.thread(tid)?;
            (record.task.shared().mm().id().entry_key() == mm).then_some(thread)
        })
    }

    /// Deliver only the released member's record interests. Record reuse and a
    /// later park cannot receive this notification; enrollment's own probe
    /// handles a release which preceded registration.
    pub(crate) fn notify_native_terminal_wait(
        &self,
        zone: &carrick_el1_abi::ZoneTables,
        identity: carrick_el1_abi::ThreadIdentity,
    ) {
        let Some(key) = i32::try_from(identity.tid)
            .ok()
            .zip(std::num::NonZeroU64::new(identity.serial))
            .and_then(|(tid, serial)| ThreadKey::from_zone_identity(tid, serial))
        else {
            return;
        };
        let interests = self
            .native_owner_waits
            .waits
            .lock()
            .get(&key)
            .map(|entries| entries.iter().filter_map(Weak::upgrade).collect::<Vec<_>>())
            .unwrap_or_default();
        for interest in interests {
            if interest.context.exact_thread_is_live()
                && interest.context.shared().mm().id().raw() == identity.mm
                && let NativeWaitSource::RecordRetirement { record, recheck } = &interest.source
                && zone.host_resume_readiness(*record).is_none()
            {
                recheck();
            }
        }
    }

    pub(crate) fn notify_native_owner_waits(&self) {
        let contexts = self
            .native_owner_waits
            .waits
            .lock()
            .values()
            .flatten()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        let mut notified = std::collections::BTreeSet::new();
        for interest in contexts {
            let context = &interest.context;
            if context.exact_thread_is_live()
                && context.thread().control_slot().native_signal_owner()
                && owner_wait_cancellation(context).is_some()
                && notified.insert(context.task().key())
            {
                context.task().wake();
            }
        }
    }
}

/// Reserve only SIGKILL at an internal kernel lock wait. Ordinary host and
/// kernel signals remain pending until the syscall's return boundary.
pub fn reserve_killable_wait_signal(context: &KernelContext) -> Option<ReservedSignal> {
    let host_signal = context.kernel().host_signal();
    let authority = context.signal_authority();
    let host_signum = host_signal.take_pending_in_for(
        context.thread().key().tid.raw(),
        SigSet::EMPTY.with(crate::linux_abi::LINUX_SIGKILL),
    );
    let kill_only = WaitSigMask::Replace(
        SigSet::EMPTY
            .complement()
            .without(crate::linux_abi::LINUX_SIGKILL),
    );
    let reservation = if host_signum == crate::linux_abi::LINUX_SIGKILL {
        authority.reserve_deliverable_for_wait_with_host_slot(
            kill_only,
            context.thread().key().tid.raw(),
            host_signum,
        )
    } else {
        authority.reserve_deliverable_for_wait(kill_only)
    };
    reservation.map(|reservation| ReservedSignal::from_kernel_reservation(authority, reservation))
}
