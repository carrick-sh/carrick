//! The forward-settlement core every carrier exit service shares (#3631).
//!
//! A carrier stops a guest task on a call the ring hands to the host (a
//! forward). Decoding the stopped register frame into a [`SyscallRequest`] is
//! ISA mechanics and stays with each [`super::IsaExitService`]. What the host
//! then decides is not:
//!
//! - whose authority the forward runs under ([`ForwardAuthority`]): the
//!   bound task, a member of its thread group, or an in-zone child;
//! - how a dispatched outcome settles ([`settle_dispatched`]): it finishes
//!   now, ends the process, parks on the bound task's own lease, or is a
//!   typed refusal ([`ForwardAuthorityRefusal`]);
//! - the frame a parked task keeps while its continuation waits
//!   ([`RetainedForwardSlot`], [`block_forward`]), and how that task's
//!   resume completes, re-dispatches or parks it again
//!   ([`resume_retained_forward`], over a [`ForwardSeat`]);
//! - which dispatch outcomes are neutral and settle the same on every ISA
//!   ([`serve_neutral`]): a result, an exit, a signal death and a zone
//!   futex wake; and which only the stopped CPU's seat can apply
//!   ([`SeatForward`], [`serve_seat_forward`]);
//! - what a carrier does with a settled disposition, once for every ISA
//!   ([`lower_forwarded_outcome`]): complete the stopped call, retire only
//!   the calling thread, or end the process;
//! - what a resumed continuation's effects mean ([`route_resume_effects`]);
//! - the run root binding every executor's idle lane serves ([`RootBinding`]).
//!
//! x86 CPL0 (KVM and the soft x86 CPU) is the first client; the soft A64
//! exit service is the second (#3631 step 3).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use carrick_guest_mem::CurrentMmMemory;
use carrick_hal::TrapError;
use carrick_kernel::compat::CompatReporter;
use carrick_kernel::dispatch::{
    DispatchContention, DispatchOutcome, HostAliasBacking, HostAliasTransaction, SharedFutexTarget,
    StdioDispatched, StdioSinkWork, SyscallDispatcher, SyscallRequest,
};
use carrick_kernel::kernel::KernelContext;
use carrick_kernel::kernel::continuation::{
    BlockedContinuationRequest, BlockingDispatchOutcome, BlockingDispatchSplit,
    ContinuationResumeEffects, OwnerWaitCancellation, RestartDecision,
    fold_continuation_completion, split_blocking_dispatch_outcome,
};

use super::{
    CarrierSeat, IsaTaskBinding, Lane, block_on_continuation, restart_interrupted,
    resume_blocked_lease,
};
use crate::vcpu_loop::executor::{ExecutorExit, ExecutorSubmissionContext};

#[cfg(test)]
mod tests;

/// A guest process exit status as the carrier reports it: the low eight bits
/// of the Linux exit code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GuestExitStatus(u8);

impl GuestExitStatus {
    pub(crate) const fn from_linux_code(code: i32) -> Self {
        Self(code as u8)
    }

    pub(crate) const fn code(self) -> i32 {
        self.0 as i32
    }
}

/// The signal that ended a guest process: a Linux signal number, 1 to 64.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GuestDeathSignal(u8);

impl GuestDeathSignal {
    /// The death signal `signum`; a number outside Linux's signal range is a
    /// broken dispatcher invariant, never a guest status.
    pub(crate) fn from_linux(signum: i32) -> Result<Self, TrapError> {
        u8::try_from(signum)
            .ok()
            .filter(|signum| (1..=64).contains(signum))
            .map(Self)
            .ok_or_else(|| {
                TrapError::Hypervisor(format!("signal death names no Linux signal: {signum}"))
            })
    }

    pub(crate) const fn signum(self) -> u8 {
        self.0
    }

    /// The shell status of a death by this signal (`128 + signum`).
    pub(crate) const fn shell_status(self) -> i32 {
        128 + self.0 as i32
    }
}

/// The host's disposition of one Linux call forwarded by the shared guest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ForwardDisposition {
    Return(i64),
    Refused(carrick_abi::LinuxErrno),
    Exit(GuestExitStatus),
    /// A non-last thread's raw `exit(2)`: retires only the calling thread,
    /// leaving its siblings and process alive.
    ThreadExit(GuestExitStatus),
    /// The call ended the process with a signal (a seccomp or launch-policy
    /// kill): a waiting parent sees `WIFSIGNALED`, never an exit code.
    Signaled(GuestDeathSignal),
}

/// What a carrier does with a forward's settled [`ForwardDisposition`]: the
/// one lowering every ISA and backend applies (#3948 L1, #3951).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ForwardAction {
    /// Resume the stopped call with this guest return value (a result, or a
    /// refusal's negative errno).
    Complete(i64),
    /// Retire only the calling thread: a raw `exit(2)` beside a live
    /// sibling. Its code is that thread's, never the process's status.
    RetireThread(GuestExitStatus),
    /// End the run's process with this terminal.
    EndProcess(GuestTerminal),
}

/// Lower `disposition` to the one [`ForwardAction`] every carrier applies.
pub(crate) const fn lower_forwarded_outcome(disposition: ForwardDisposition) -> ForwardAction {
    match disposition {
        ForwardDisposition::Return(value) => ForwardAction::Complete(value),
        ForwardDisposition::Refused(errno) => ForwardAction::Complete(errno.guest_retval()),
        ForwardDisposition::Exit(status) => {
            ForwardAction::EndProcess(GuestTerminal::Exited(status))
        }
        ForwardDisposition::ThreadExit(status) => ForwardAction::RetireThread(status),
        ForwardDisposition::Signaled(signal) => {
            ForwardAction::EndProcess(GuestTerminal::Signaled(signal))
        }
    }
}

/// A mapping of host memory into the stopped task's address space
/// (`DispatchOutcome::MapHostAlias`): the dispatcher's reserved alias
/// transaction and the backing it installs. Only the stopped CPU's seat owns
/// the stage-2 and stage-1 tables that install it.
pub(crate) struct HostAliasForward {
    pub(crate) transaction: HostAliasTransaction,
    pub(crate) va: carrick_guest_mem::GuestVa,
    pub(crate) ipa: carrick_guest_mem::Gpa,
    pub(crate) len: u64,
    pub(crate) success_retval: i64,
    pub(crate) payload: Vec<u8>,
    pub(crate) backing: HostAliasBacking,
    pub(crate) prot: u64,
    pub(crate) prot_none: bool,
}

/// Typed split of a [`DispatchOutcome`] into either [`HostAliasForward`] (the
/// payload of [`SeatForward::HostAlias`]) or every other outcome untouched.
#[must_use = "both host-alias and non-alias outcomes must be routed"]
pub(crate) enum HostAliasSplit {
    HostAlias(HostAliasForward),
    Other(DispatchOutcome),
}

impl HostAliasForward {
    /// Lower a [`DispatchOutcome::MapHostAlias`] into
    /// [`HostAliasSplit::HostAlias`] (the payload of
    /// [`SeatForward::HostAlias`]), returning every other outcome untouched.
    ///
    /// Both [`serve_neutral`] (via [`SeatForward::HostAlias`]) and
    /// `vcpu_loop/mod.rs` route `MapHostAlias` through this single lowering so
    /// no second `DispatchOutcome::MapHostAlias` matcher lives outside
    /// `forward.rs`.
    pub(crate) fn split_outcome(outcome: DispatchOutcome) -> HostAliasSplit {
        match outcome {
            DispatchOutcome::MapHostAlias {
                transaction,
                va,
                ipa,
                len,
                success_retval,
                payload,
                backing,
                prot,
                prot_none,
            } => HostAliasSplit::HostAlias(Self {
                transaction,
                va,
                ipa,
                len,
                success_retval,
                payload,
                backing,
                prot,
                prot_none,
            }),
            other => HostAliasSplit::Other(other),
        }
    }
}

/// A dispatch outcome only the stopped CPU's seat can apply: it edits that
/// CPU's registers or its translation tables (#3631 L2b).
pub(crate) enum SeatForward {
    /// `prctl(PR_SET_MEM_MODEL)`: the vCPU's memory-ordering model.
    MemoryModel {
        tso: bool,
    },
    HostAlias(HostAliasForward),
}

impl SeatForward {
    pub(crate) const fn kind(&self) -> SeatForwardKind {
        match self {
            Self::MemoryModel { .. } => SeatForwardKind::MemoryModel,
            Self::HostAlias(_) => SeatForwardKind::HostAlias,
        }
    }
}

/// Which seat-applied outcome a seat served or refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeatForwardKind {
    MemoryModel,
    HostAlias,
}

/// A seat's answer to a [`SeatForward`]: the guest's return value, or a
/// typed refusal when this seat has no such mechanism (x86 has no
/// memory-model register and no host-alias install yet; #3631 seam).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SeatServed {
    Return(i64),
    Unserved(SeatForwardKind),
}

/// A cross-process shared-futex wake or requeue settled immediately on the
/// shared futex seam (`wait_wake::shared_futex_wake` / `shared_futex_requeue`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SharedFutexForward {
    Wake {
        target: SharedFutexTarget,
        count: u32,
    },
    Requeue {
        from: SharedFutexTarget,
        to: SharedFutexTarget,
        wake: u32,
        requeue: u32,
    },
}

/// Serve a [`SharedFutexForward`] once for every carrier, using the shared
/// `wait_wake::shared_futex_wake` / `wait_wake::shared_futex_requeue` seam.
pub(crate) fn serve_shared_futex(
    dispatcher: &SyscallDispatcher,
    forward: SharedFutexForward,
) -> ForwardDisposition {
    let shared = dispatcher.shared_futex();
    let count = match forward {
        SharedFutexForward::Wake { target, count } => {
            crate::vcpu_loop::wait_wake::shared_futex_wake(&shared, target.location, count)
        }
        SharedFutexForward::Requeue {
            from,
            to,
            wake,
            requeue,
        } => crate::vcpu_loop::wait_wake::shared_futex_requeue(&shared, from, to, wake, requeue),
    };
    ForwardDisposition::Return(count)
}

/// A private-futex wait in an EL1 zone queue (`DispatchOutcome::ZoneFutexWait`).
#[derive(Debug)]
pub(crate) struct ZoneFutexWaitForward {
    pub(crate) queue: carrick_kernel::el1_zone::ZoneFutexQueue,
    pub(crate) guest_address: carrick_guest_arch::UserVa,
    pub(crate) scheduler_address: u64,
    pub(crate) value: u32,
    pub(crate) bitset: u32,
    pub(crate) timeout: Option<std::time::Duration>,
    pub(crate) index: u32,
}

/// Which non-blocking process/thread/signal control outcome reached a carrier
/// host forward instead of its ring/lifecycle owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnservedForwardOutcomeKind {
    Fork,
    Execve,
    CloneThread,
    SignalThread,
    SigReturn,
}

/// Which carrier-specific deferred outcome a carrier without an EL1 zone or
/// owner-memory venue refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeferredForwardKind {
    ZoneFutexWait,
    Contention,
    OwnerCancelled,
}

/// A non-blocking deferred outcome produced during [`resume_retained_forward`]
/// that only an owner-venue / zone carrier (such as Soft A64) can park or
/// settle.
#[derive(Debug)]
pub(crate) enum RetainedDeferred {
    ZoneFutexWait(Box<ZoneFutexWaitForward>),
    Contention(Box<DispatchContention>),
    OwnerCancelled(OwnerWaitCancellation),
}

impl RetainedDeferred {
    pub(crate) const fn kind(&self) -> DeferredForwardKind {
        match self {
            Self::ZoneFutexWait(_) => DeferredForwardKind::ZoneFutexWait,
            Self::Contention(_) => DeferredForwardKind::Contention,
            Self::OwnerCancelled(_) => DeferredForwardKind::OwnerCancelled,
        }
    }
}

/// Record and fail closed when a carrier without an EL1 zone or owner-memory
/// venue (such as x86 CPL0) encounters a [`RetainedDeferred`] outcome.
pub(crate) fn refuse_unserved_deferred(
    stats: &ForwardStats,
    kind: DeferredForwardKind,
) -> Result<ExecutorExit, TrapError> {
    let refusal = ForwardAuthorityRefusal::CarrierUnservedDeferred(kind);
    stats.record_authority_refusal(refusal)?;
    Err(TrapError::Hypervisor(refusal.to_string()))
}

/// What [`serve_neutral`] made of a dispatch outcome.
///
/// Exhaustive over all 43 [`DispatchOutcome`] variants with no untyped catch-all:
/// only [`NeutralOutcome::Blocking`] carries a proven [`BlockingDispatchOutcome`]
/// eligible for [`block_on_continuation`].
pub(crate) enum NeutralOutcome<R = ForwardAuthorityRefusal> {
    /// The call settled the same on every ISA.
    Settled(ForwardDisposition),
    /// Only the stopped CPU's seat can apply it.
    Seat(SeatForward),
    /// A cross-process shared-futex wake or requeue settled via
    /// [`serve_shared_futex`].
    SharedFutex(SharedFutexForward),
    /// A private-futex wait in an EL1 zone queue.
    ZoneFutexWait(Box<ZoneFutexWaitForward>),
    /// Retryable owner-memory, suspended-copyout, or IPC-lock contention
    /// ("not now", never fatal or an errno).
    Contention(Box<DispatchContention>),
    /// An owner-memory wait cancelled by group exit, native SIGKILL, or carrier
    /// abort.
    OwnerCancelled(OwnerWaitCancellation),
    /// A proven blocking outcome owned by
    /// [`carrick_kernel::kernel::continuation::BlockedContinuation`].
    Blocking(Box<BlockingDispatchOutcome>),
    /// An outcome no host crossing can produce: a typed invariant refusal
    /// the caller counts before the run fails closed.
    Refused(R),
}

/// Serve and exhaustively partition every [`DispatchOutcome`] variant once,
/// for every carrier (#3631 L2b, #4174).
///
/// No wildcard arm exists over [`DispatchOutcome`]: blocking outcomes are proven
/// into [`BlockingDispatchOutcome`], contention outcomes into
/// [`DispatchContention`], shared futex wakes/requeues into
/// [`SharedFutexForward`], zone futex waits into [`ZoneFutexWaitForward`],
/// owner cancellations into [`OwnerWaitCancellation`], seat edits into
/// [`SeatForward`], and unserved control outcomes into typed
/// [`ForwardAuthorityRefusal`]s.
pub(crate) fn serve_neutral(outcome: DispatchOutcome) -> Result<NeutralOutcome, TrapError> {
    let non_blocking = match split_blocking_dispatch_outcome(outcome) {
        BlockingDispatchSplit::Blocking(blocking) => {
            return Ok(NeutralOutcome::Blocking(Box::new(blocking)));
        }
        BlockingDispatchSplit::NonBlocking(non_blocking) => non_blocking.into_outcome(),
    };
    let outcome = match non_blocking.into_contention() {
        Ok(contention) => return Ok(NeutralOutcome::Contention(Box::new(contention))),
        Err(outcome) => outcome,
    };
    let settled = match outcome {
        DispatchOutcome::Returned { value } => ForwardDisposition::Return(value),
        DispatchOutcome::Errno { errno } => ForwardDisposition::Refused(errno),
        DispatchOutcome::Exit { code } => {
            ForwardDisposition::Exit(GuestExitStatus::from_linux_code(code))
        }
        DispatchOutcome::ThreadExit { code } => {
            ForwardDisposition::ThreadExit(GuestExitStatus::from_linux_code(code))
        }
        DispatchOutcome::SignalDeath { signum } => {
            ForwardDisposition::Signaled(GuestDeathSignal::from_linux(signum)?)
        }
        DispatchOutcome::SchedulerYield => {
            // `sched_yield` is wire-in-ring on both ISAs and no host
            // crossing allowlist admits it, so no forward dispatches it on
            // the host. Reaching here is a broken invariant, refused typed
            // and counted; the host thread never yields for a guest
            // (#3948 §A.2, #3951).
            return Ok(NeutralOutcome::Refused(
                ForwardAuthorityRefusal::HostSchedulerYield,
            ));
        }
        DispatchOutcome::ZoneFutexWoken { value, woken } => {
            // The wake made these waiters host-owned: hand them back to their
            // continuations before the waker sees its count.
            carrick_kernel::el1_zone::hand_back(&woken);
            ForwardDisposition::Return(value)
        }
        DispatchOutcome::SetMemoryModel { tso } => {
            return Ok(NeutralOutcome::Seat(SeatForward::MemoryModel { tso }));
        }
        DispatchOutcome::MapHostAlias {
            transaction,
            va,
            ipa,
            len,
            success_retval,
            payload,
            backing,
            prot,
            prot_none,
        } => {
            return Ok(NeutralOutcome::Seat(SeatForward::HostAlias(
                HostAliasForward {
                    transaction,
                    va,
                    ipa,
                    len,
                    success_retval,
                    payload,
                    backing,
                    prot,
                    prot_none,
                },
            )));
        }
        DispatchOutcome::SharedFutexWake { target, count } => {
            return Ok(NeutralOutcome::SharedFutex(SharedFutexForward::Wake {
                target,
                count,
            }));
        }
        DispatchOutcome::SharedFutexRequeue {
            from,
            to,
            wake,
            requeue,
        } => {
            return Ok(NeutralOutcome::SharedFutex(SharedFutexForward::Requeue {
                from,
                to,
                wake,
                requeue,
            }));
        }
        DispatchOutcome::ZoneFutexWait {
            queue,
            uaddr,
            value,
            bitset,
            timeout,
            index,
        } => {
            return Ok(NeutralOutcome::ZoneFutexWait(Box::new(
                ZoneFutexWaitForward {
                    queue,
                    guest_address: uaddr.guest_address(),
                    scheduler_address: uaddr.scheduler_address(),
                    value,
                    bitset,
                    timeout,
                    index,
                },
            )));
        }
        DispatchOutcome::OwnerCancelled(cancellation) => {
            return Ok(NeutralOutcome::OwnerCancelled(cancellation));
        }
        DispatchOutcome::Fork { .. } => {
            return Ok(NeutralOutcome::Refused(
                ForwardAuthorityRefusal::UnservedForwardOutcome(UnservedForwardOutcomeKind::Fork),
            ));
        }
        DispatchOutcome::Execve { .. } => {
            return Ok(NeutralOutcome::Refused(
                ForwardAuthorityRefusal::UnservedForwardOutcome(UnservedForwardOutcomeKind::Execve),
            ));
        }
        DispatchOutcome::CloneThread { .. } => {
            return Ok(NeutralOutcome::Refused(
                ForwardAuthorityRefusal::UnservedForwardOutcome(
                    UnservedForwardOutcomeKind::CloneThread,
                ),
            ));
        }
        DispatchOutcome::SignalThread { .. } => {
            return Ok(NeutralOutcome::Refused(
                ForwardAuthorityRefusal::UnservedForwardOutcome(
                    UnservedForwardOutcomeKind::SignalThread,
                ),
            ));
        }
        DispatchOutcome::SigReturn => {
            return Ok(NeutralOutcome::Refused(
                ForwardAuthorityRefusal::UnservedForwardOutcome(
                    UnservedForwardOutcomeKind::SigReturn,
                ),
            ));
        }
        // Exhaustively listed (no wildcard) so adding a new DispatchOutcome
        // variant forces an explicit classification here as well as in
        // `is_blocking_dispatch_outcome` and `into_contention`.
        DispatchOutcome::OwnerMemorySupply { .. }
        | DispatchOutcome::OwnerMemoryWait { .. }
        | DispatchOutcome::OwnerPhysicalWait { .. }
        | DispatchOutcome::OutputSuspended(_)
        | DispatchOutcome::WriteCopyInSuspended(_)
        | DispatchOutcome::PipeReadSuspended(_)
        | DispatchOutcome::SleepCopyInSuspended(_)
        | DispatchOutcome::IpcLockContended(_)
        | DispatchOutcome::FutexWait { .. }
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
        | DispatchOutcome::WaitOnSleep { .. } => {
            unreachable!(
                "blocking and contention outcomes were already partitioned by split_blocking_dispatch_outcome / into_contention"
            );
        }
    };
    Ok(NeutralOutcome::Settled(settled))
}

/// Settle the resumed host-side vfork continuation. The caller has already
/// consumed the scheduler's release and still owns the parent's stopped frame.
/// A normal release restores the parent's identity in the shared MM before
/// exposing the child's syscall return. A terminal completion skips the stamp.
pub(in crate::vcpu_loop) fn settle_vfork_release<M: CurrentMmMemory>(
    resumed: Option<DispatchOutcome>,
    child_pid: i32,
    dispatcher: &SyscallDispatcher,
    parent: Option<&KernelContext>,
    memory: &mut M,
) -> Result<DispatchOutcome, carrick_kernel::run_result::RuntimeError> {
    use carrick_kernel::run_result::RuntimeError;

    match resumed {
        Some(DispatchOutcome::Returned { .. }) => {
            let parent = parent.ok_or_else(|| {
                RuntimeError::Configuration(
                    "vfork parent identity restore lost Kernel context".to_owned(),
                )
            })?;
            carrick_kernel::kernel::identity_page::stamp_identity_page(memory, dispatcher, parent)
                .map_err(|error| {
                    RuntimeError::Trap(TrapError::Hypervisor(format!(
                        "restore vfork parent identity page: {error}"
                    )))
                })?;
            Ok(DispatchOutcome::returned_i32(child_pid))
        }
        Some(outcome @ DispatchOutcome::ThreadExit { .. }) => Ok(outcome),
        _ => Err(RuntimeError::Configuration(
            "vfork parent resumed without release completion".to_owned(),
        )),
    }
}

/// The host side a seat-applied forward edits under.
pub(crate) struct SeatForwardHost<'a> {
    pub(crate) dispatcher: &'a mut SyscallDispatcher,
    pub(crate) context: &'a KernelContext,
}

/// Apply `forward` on `seat` for its loaded `task`. A seat without the
/// mechanism answers [`SeatServed::Unserved`]; that refusal is counted and
/// the run fails closed with it.
pub(crate) fn serve_seat_forward<S: ForwardSeat>(
    seat: &mut S,
    task: S::TaskId,
    host: SeatForwardHost<'_>,
    forward: SeatForward,
    stats: &ForwardStats,
) -> Result<ForwardDisposition, TrapError> {
    let served = match forward {
        SeatForward::MemoryModel { tso } => seat.set_memory_model(task, tso)?,
        SeatForward::HostAlias(alias) => seat.map_host_alias(task, host, alias)?,
    };
    match served {
        SeatServed::Return(value) => Ok(ForwardDisposition::Return(value)),
        SeatServed::Unserved(kind) => {
            let refusal = ForwardAuthorityRefusal::SeatUnserved(kind);
            stats.record_authority_refusal(refusal)?;
            Err(TrapError::Hypervisor(refusal.to_string()))
        }
    }
}

/// The crossing policy's class of one forwarded call: served on the host,
/// or refused with a counted ENOSYS. Each ISA classifies its own numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ForwardClass {
    Host(&'static str),
    Refuse(&'static str),
}

impl ForwardClass {
    pub(crate) const fn family(self) -> &'static str {
        match self {
            Self::Host(family) | Self::Refuse(family) => family,
        }
    }
}

/// Which task of the bound process the stopped CPU authenticated: the task
/// the binding was issued to, or another member of its thread group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StoppedSubject {
    Leader,
    Member,
}

/// Whose authority a stopped forward runs under, from the authenticated task
/// identity the carrier resolved for the stopping CPU. Only the task whose
/// binding this executor holds has a host `KernelContext` and (on a loaded
/// lane) a host execution lease. An in-zone forked child has neither: its fd
/// table, credentials and waits live in the ring, and the root's context or
/// lease must never stand in for them. A member of the bound task's own
/// thread group (#2780) shares the process: the host fd table, credentials
/// and host-root resources are the process's, so its crossing is served
/// under the process's context as a [`HostContextCrossing::Member`]. The
/// execution lease stays the leader's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForwardAuthority {
    Task,
    TaskMember,
    InZoneChild,
}

impl ForwardAuthority {
    /// The authority of the task `stopped` (as `subject` of its process) for
    /// a binding issued to `bound`.
    pub(crate) fn of<T: Eq>(stopped: T, bound: T, subject: StoppedSubject) -> Self {
        if stopped != bound {
            return Self::InZoneChild;
        }
        match subject {
            StoppedSubject::Leader => Self::Task,
            StoppedSubject::Member => Self::TaskMember,
        }
    }

    /// How a crossing that needs the process's host task context is served
    /// for this authority; `None` when the stopped task owns no such context.
    pub(crate) const fn host_context_crossing(
        self,
        has_submission: bool,
    ) -> Option<HostContextCrossing> {
        match self {
            Self::Task => Some(HostContextCrossing::Owner {
                may_park: has_submission,
            }),
            Self::TaskMember => Some(HostContextCrossing::Member),
            Self::InZoneChild => None,
        }
    }

    /// Host-root file resources belong to the bound task's process: every
    /// member of its thread group resolves host files through them.
    pub(crate) const fn holds_host_root_resources(self) -> bool {
        matches!(self, Self::Task | Self::TaskMember)
    }
}

/// Whose crossing runs under the bound process's host task context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostContextCrossing {
    /// The bound task itself. A call that must wait parks on the execution
    /// lease this lane holds, when it holds one.
    Owner { may_park: bool },
    /// Another member of the bound task's thread group. The decision stays
    /// keyed on the member's own task key and generation (the stopped CPU's
    /// authenticated member subject); only the process-wide host state is
    /// shared. Its outcome is a [`MemberCrossing`].
    Member,
}

/// The outcome of a thread-group member's crossing (#2780). A member has no
/// execution lease on this lane, so the split between a call that finished
/// and one that must wait is a type: nothing can park the stopped CPU, or
/// the leader's lease, on a member's wait.
#[derive(Debug)]
pub(crate) enum MemberCrossing {
    /// The call finished without waiting; the stopped CPU resumes the member
    /// with this result.
    NonBlocking(ForwardDisposition),
    /// A cross-process shared-futex wake or requeue that completes without
    /// parking.
    SharedFutex(SharedFutexForward),
    /// The call must wait. It needs a continuation the member owns; the
    /// carrier builds none yet, so the run fails closed with
    /// [`ForwardAuthorityRefusal::BlockingWait`].
    Continuation,
}

impl MemberCrossing {
    /// Classify a member's dispatch outcome, served by [`serve_neutral`]. A
    /// process terminal (an exit or a signal death) is never a member's
    /// crossing: the ring owns thread and group exit.
    pub(crate) fn of(
        neutral: NeutralOutcome,
        native: u64,
    ) -> Result<Self, ForwardAuthorityRefusal> {
        match neutral {
            NeutralOutcome::Settled(
                ForwardDisposition::Exit(_)
                | ForwardDisposition::ThreadExit(_)
                | ForwardDisposition::Signaled(_),
            ) => Err(ForwardAuthorityRefusal::HostTaskContext { native }),
            NeutralOutcome::Settled(disposition) => Ok(Self::NonBlocking(disposition)),
            NeutralOutcome::SharedFutex(shared_futex) => Ok(Self::SharedFutex(shared_futex)),
            NeutralOutcome::Seat(_)
            | NeutralOutcome::ZoneFutexWait(_)
            | NeutralOutcome::Contention(_)
            | NeutralOutcome::OwnerCancelled(_)
            | NeutralOutcome::Blocking(_) => Ok(Self::Continuation),
            NeutralOutcome::Refused(refusal) => Err(refusal),
        }
    }

    pub(crate) fn settle<H>(self) -> Result<ForwardDecision<H>, ForwardAuthorityRefusal> {
        match self {
            Self::NonBlocking(disposition) => Ok(ForwardDecision::Immediate(disposition)),
            Self::SharedFutex(shared_futex) => Ok(ForwardDecision::SharedFutex(shared_futex)),
            Self::Continuation => Err(ForwardAuthorityRefusal::BlockingWait),
        }
    }
}

/// A forward refused before any forward token is taken, because serving it
/// would borrow an authority the stopped task does not own. The run fails
/// closed with this reason; parking for in-zone children is follow-up work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardAuthorityRefusal {
    /// The call needs a host task context (fd table, offsets, credentials)
    /// that an in-zone child does not have, or is a process terminal from a
    /// thread-group member. For a child it is a broken invariant: the ring
    /// answers a fork child's unstaged crossing in ring with a counted
    /// ENOSYS (`carrick_el1_linux::dispatch::unclaimed_native_syscall`), so
    /// none should reach the carrier.
    HostTaskContext { native: u64 },
    /// The call must wait, and a wait parks only on the waiting task's own
    /// execution lease; this executor holds none for the stopped task.
    BlockingWait,
    /// The outcome edits the stopped CPU (its memory model or its
    /// translation tables) and this seat has no such mechanism.
    SeatUnserved(SeatForwardKind),
    /// A forward dispatched `sched_yield` on the host. It is wire-in-ring on
    /// both ISAs and no host crossing allowlist admits it, so this is a
    /// broken invariant, never a host thread yield (#3948 §A.2).
    HostSchedulerYield,
    /// A forward asked a CPL0 carrier to retire one thread on the host. CPL0
    /// has no host thread per guest thread: the ring's lifecycle owner
    /// retires every member, its leader too, in ring (#3958). Reaching here
    /// is a broken invariant, never a run exit with the thread's code.
    HostThreadRetirement,
    /// A host forward produced a process/thread/signal control outcome
    /// (`Fork`, `Execve`, `CloneThread`, `SignalThread`, `SigReturn`) that is
    /// owned by the ring or lifecycle carrier rather than `forward.rs`.
    UnservedForwardOutcome(UnservedForwardOutcomeKind),
    /// A carrier without an EL1 zone or owner-memory venue (such as x86 CPL0)
    /// encountered a zone-futex wait, owner-memory contention, or owner
    /// cancellation outcome.
    CarrierUnservedDeferred(DeferredForwardKind),
}

impl ForwardAuthorityRefusal {
    pub(crate) const fn family(self) -> &'static str {
        match self {
            Self::HostTaskContext { .. } => "authority_host_task_context",
            Self::BlockingWait => "authority_blocking_wait",
            Self::SeatUnserved(SeatForwardKind::MemoryModel) => "seat_unserved_memory_model",
            Self::SeatUnserved(SeatForwardKind::HostAlias) => "seat_unserved_host_alias",
            Self::HostSchedulerYield => "invariant_host_scheduler_yield",
            Self::HostThreadRetirement => "invariant_host_thread_retirement",
            Self::UnservedForwardOutcome(UnservedForwardOutcomeKind::Fork) => {
                "invariant_unserved_forward_fork"
            }
            Self::UnservedForwardOutcome(UnservedForwardOutcomeKind::Execve) => {
                "invariant_unserved_forward_execve"
            }
            Self::UnservedForwardOutcome(UnservedForwardOutcomeKind::CloneThread) => {
                "invariant_unserved_forward_clone_thread"
            }
            Self::UnservedForwardOutcome(UnservedForwardOutcomeKind::SignalThread) => {
                "invariant_unserved_forward_signal_thread"
            }
            Self::UnservedForwardOutcome(UnservedForwardOutcomeKind::SigReturn) => {
                "invariant_unserved_forward_sigreturn"
            }
            Self::CarrierUnservedDeferred(DeferredForwardKind::ZoneFutexWait) => {
                "carrier_unserved_zone_futex_wait"
            }
            Self::CarrierUnservedDeferred(DeferredForwardKind::Contention) => {
                "carrier_unserved_contention"
            }
            Self::CarrierUnservedDeferred(DeferredForwardKind::OwnerCancelled) => {
                "carrier_unserved_owner_cancelled"
            }
        }
    }
}

impl std::fmt::Display for ForwardAuthorityRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostTaskContext { native } => write!(
                formatter,
                "forward refused: native syscall {native} from an in-zone child, or a process terminal from a thread-group member, reached the carrier (the ring answers it); it needs a host task context it does not own"
            ),
            Self::BlockingWait => formatter.write_str(
                "forward refused: a blocking wait needs the stopped task's own execution lease",
            ),
            Self::SeatUnserved(kind) => write!(
                formatter,
                "forward refused: this seat cannot apply a {kind:?} outcome to the stopped CPU"
            ),
            Self::HostSchedulerYield => formatter.write_str(
                "forward refused: sched_yield is wire-in-ring and reached a host forward",
            ),
            Self::HostThreadRetirement => formatter.write_str(
                "forward refused: a thread retirement reached a CPL0 host forward; the ring retires its threads",
            ),
            Self::UnservedForwardOutcome(kind) => write!(
                formatter,
                "forward refused: unserved control outcome {kind:?} reached a host forward"
            ),
            Self::CarrierUnservedDeferred(kind) => write!(
                formatter,
                "forward refused: this carrier cannot service a deferred {kind:?} outcome"
            ),
        }
    }
}

/// What a parked forward resumes as: a guest syscall to dispatch again, or
/// an ISA's host readiness request `H` to sample again.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ForwardRequest<H> {
    Syscall(SyscallRequest),
    HostReadiness(H),
}

impl<H> ForwardRequest<H> {
    pub(crate) fn syscall(self) -> Option<SyscallRequest> {
        match self {
            Self::Syscall(request) => Some(request),
            Self::HostReadiness(_) => None,
        }
    }
}

impl<H> From<ForwardRequest<H>> for BlockedContinuationRequest {
    fn from(request: ForwardRequest<H>) -> Self {
        match request {
            ForwardRequest::Syscall(syscall) => Self::Syscall(syscall),
            ForwardRequest::HostReadiness(_) => Self::HostReadiness,
        }
    }
}

/// The one stdio sink write a forward prepared while its carrier held the
/// dispatcher and stopped-CPU custody guards (#4034, K1-K3).
///
/// The guarded dispatch settles the write as its full length; the carrier
/// releases both guards, runs the sink, and completes the stopped frame with
/// the sink's own result. Only the sink's per-writer lock is held while it
/// runs, so another CPU's forward progresses beside a slow writer.
#[derive(Debug, Default)]
#[must_use = "a deferred stdio write must reach its sink"]
pub(crate) struct DeferredSink(Option<StdioSinkWork>);

impl DeferredSink {
    /// Keep `work` for after the guards; the length the guarded settle sees.
    pub(crate) fn stash(&mut self, work: StdioSinkWork) -> Result<i64, TrapError> {
        if self.0.is_some() {
            return Err(TrapError::Hypervisor(
                "a forward prepared a second stdio sink write".into(),
            ));
        }
        let len = i64::try_from(work.len())
            .map_err(|_| TrapError::Hypervisor("stdio sink write length".into()))?;
        self.0 = Some(work);
        Ok(len)
    }

    /// The outcome a guarded settle sees for a deferring dispatch.
    pub(crate) fn outcome(
        &mut self,
        dispatched: StdioDispatched,
    ) -> Result<DispatchOutcome, TrapError> {
        Ok(match dispatched {
            StdioDispatched::Outcome(outcome) => outcome,
            StdioDispatched::Sink(work) => DispatchOutcome::Returned {
                value: self.stash(work)?,
            },
        })
    }

    /// A forward that settled as anything but a value prepared no sink write.
    pub(crate) fn unsettled(self) -> Result<(), TrapError> {
        match self.0 {
            None => Ok(()),
            Some(work) => Err(TrapError::Hypervisor(format!(
                "a deferred stdio write ({work:?}) settled as no value"
            ))),
        }
    }

    /// Run the stashed sink with no carrier guard held. `settled` is what the
    /// guarded dispatch settled as; with a stash it must be the write's full
    /// length, and the sink's own result replaces it.
    pub(crate) fn run(self, settled: ForwardDisposition) -> Result<ForwardDisposition, TrapError> {
        let Some(work) = self.0 else {
            return Ok(settled);
        };
        match settled {
            ForwardDisposition::Return(value) if u64::try_from(value) == Ok(work.len() as u64) => {
                Ok(ForwardDisposition::Return(work.run()))
            }
            other => Err(TrapError::Hypervisor(format!(
                "a deferred stdio write settled as {other:?}"
            ))),
        }
    }
}

/// What the host decided for one forward.
pub(crate) enum ForwardDecision<H> {
    /// A host-file crossing: the record captured from the guest at `address`,
    /// served once the forward custody is released.
    HostFile {
        address: carrick_guest_arch::KernelVa,
        record: Vec<u8>,
    },
    /// The call settled now; the stopped CPU resumes with this disposition.
    Immediate(ForwardDisposition),
    /// Only the stopped CPU's seat can apply the outcome
    /// ([`serve_seat_forward`]), once the forward's venue is released.
    Seat(SeatForward),
    /// A cross-process shared-futex wake or requeue settled immediately via
    /// [`serve_shared_futex`].
    SharedFutex(SharedFutexForward),
    /// A private-futex wait in an EL1 zone queue.
    ZoneFutexWait(ForwardRequest<H>, Box<ZoneFutexWaitForward>),
    /// Retryable owner-memory, suspended-copyout, or IPC-lock contention.
    Contention(ForwardRequest<H>, Box<DispatchContention>),
    /// An owner-memory wait cancelled by group exit, native SIGKILL, or carrier
    /// abort.
    OwnerCancelled(OwnerWaitCancellation),
    /// The call waits on the bound task's own lease with a proven-blocking
    /// outcome.
    Blocked(ForwardRequest<H>, Box<BlockingDispatchOutcome>),
}

/// Result of settling EL1's per-slot syscall boundary (`served_with_work` and
/// boundary wakes) before deciding whether to dispatch `raw` on the host.
/// Shared by `serve_member_forward`, `SoftA64ExitService::service_syscall`, and
/// `SoftA64ExitService::serve_switched_member` so a ring-served
/// `Action::ServedWithWork` exit is never re-dispatched under another thread's
/// context or left stranded on the slot for the next syscall (#4118).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum El1SyscallBoundary {
    /// EL1 already completed the syscall in-ring (`ServedBoundary::Completed`)
    /// and placed the guest return value in `x0` (`raw.args[0]`).
    Completed(i64),
    /// The host must serve this syscall (with `args[0]` restored from EL1's
    /// saved `orig_arg0` when EL1 returned `ReplayOriginal`/`ForwardOriginal`).
    Forward(carrick_hal::RawSyscall),
}

/// Settle EL1's syscall boundary on `slot` before dispatching `raw`.
pub(crate) fn settle_el1_syscall_boundary(
    slot: usize,
    dispatcher: &SyscallDispatcher,
    mut raw: carrick_hal::RawSyscall,
) -> El1SyscallBoundary {
    match carrick_kernel::el1_delegation::settle_el1_boundary_for(slot, dispatcher) {
        Some(carrick_el1_abi::ServedBoundary::Completed) => {
            El1SyscallBoundary::Completed(raw.args[0] as i64)
        }
        Some(
            carrick_el1_abi::ServedBoundary::ReplayOriginal { x0 }
            | carrick_el1_abi::ServedBoundary::ForwardOriginal { x0 },
        ) => {
            let orig = carrick_el1_abi::get_orig_arg0(slot);
            raw.args[0] = if orig != 0 { orig } else { x0 };
            El1SyscallBoundary::Forward(raw)
        }
        None => El1SyscallBoundary::Forward(raw),
    }
}

/// Owner-memory / IPC-lock / cancellation pre-settlement step for a carrier's
/// bound-owner syscall outcome, shared so backend exit services never carry
/// their own `DispatchOutcome` match tables (#4118, #3948).
#[allow(
    dead_code,
    reason = "used by soft_a64 on Linux/carrier-pool-test-control builds"
)]
pub(crate) enum OwnerSyscallSettlement {
    IpcLockContended(Box<carrick_kernel::kernel::continuation::ipc_lock::RetainedIpcLockOperation>),
    OwnerMemorySupply {
        request: carrick_guest_mem::MemorySupplyRequest,
        committed: u64,
    },
    OwnerMemoryWait {
        wait: carrick_el1_abi::PortalOwnerWait,
        committed: u64,
    },
    OwnerPhysicalWait {
        wait: carrick_guest_mem::OwnedMemoryWait,
        committed: u64,
    },
    OwnerCancelled(carrick_kernel::kernel::continuation::OwnerWaitCancellation),
    Other(DispatchOutcome),
}

/// Route copyin-resume and classify owner-memory / IPC-lock / cancellation
/// outcomes into [`OwnerSyscallSettlement`] once in the shared lowering.
#[allow(
    dead_code,
    reason = "used by soft_a64 on Linux/carrier-pool-test-control builds"
)]
pub(in crate::vcpu_loop) fn classify_owner_syscall_outcome(
    outcome: DispatchOutcome,
) -> (
    OwnerSyscallSettlement,
    Option<crate::vcpu_loop::binding::OwnedSyscallResume>,
) {
    let (routed, copyin_resume) = match outcome.split_suspended_owner() {
        Ok(route) => {
            let (action, operation) = route.into_parts();
            (
                action.into_dispatch_outcome(),
                Some(
                    crate::vcpu_loop::binding::OwnedSyscallResume::from_suspended_owner(operation),
                ),
            )
        }
        Err(other) => (other, None),
    };
    let step = match routed {
        DispatchOutcome::IpcLockContended(pending) => {
            OwnerSyscallSettlement::IpcLockContended(pending)
        }
        DispatchOutcome::OwnerMemorySupply { request, committed } => {
            OwnerSyscallSettlement::OwnerMemorySupply { request, committed }
        }
        DispatchOutcome::OwnerMemoryWait { wait, committed } => {
            OwnerSyscallSettlement::OwnerMemoryWait { wait, committed }
        }
        DispatchOutcome::OwnerPhysicalWait { wait, committed } => {
            OwnerSyscallSettlement::OwnerPhysicalWait { wait, committed }
        }
        DispatchOutcome::OwnerCancelled(cancellation) => {
            OwnerSyscallSettlement::OwnerCancelled(cancellation)
        }
        other => OwnerSyscallSettlement::Other(other),
    };
    (step, copyin_resume)
}

/// Fold any committed owner-memory read prefix from `progress` into a settled
/// `Errno` or `Returned` outcome once in the shared lowering.
#[allow(
    dead_code,
    reason = "used by soft_a64 on Linux/carrier-pool-test-control builds"
)]
pub(crate) fn fold_owner_read_progress(
    outcome: DispatchOutcome,
    progress: &std::sync::atomic::AtomicU64,
) -> Result<DispatchOutcome, TrapError> {
    use std::sync::atomic::Ordering;
    match outcome {
        DispatchOutcome::Errno { .. } if progress.load(Ordering::Acquire) > 0 => {
            let prefix = progress.swap(0, Ordering::AcqRel);
            let value = i64::try_from(prefix)
                .map_err(|_| TrapError::Hypervisor("owner read return overflow".into()))?;
            Ok(DispatchOutcome::Returned { value })
        }
        DispatchOutcome::Returned { value } => {
            let prefix = progress.swap(0, Ordering::AcqRel);
            let value = i64::try_from(prefix)
                .ok()
                .and_then(|prefix| value.checked_add(prefix))
                .ok_or_else(|| TrapError::Hypervisor("owner read return overflow".into()))?;
            Ok(DispatchOutcome::Returned { value })
        }
        other => Ok(other),
    }
}

/// Settle host-side shared-futex wake/requeue outcomes into their guest return
/// value once, for every carrier (`SoftA64`, x86 CPL0, retained resumes, and
/// member forwards), so they never reach `BlockedContinuation::from_dispatch_outcome`
/// as `NonBlockingOutcome`.
pub(crate) fn settle_shared_futex_outcome(
    dispatcher: &SyscallDispatcher,
    outcome: DispatchOutcome,
) -> DispatchOutcome {
    match outcome {
        DispatchOutcome::SharedFutexWake { target, count } => {
            let value = crate::vcpu_loop::wait_wake::shared_futex_wake(
                &dispatcher.shared_futex(),
                target.location,
                count,
            );
            DispatchOutcome::Returned { value }
        }
        DispatchOutcome::SharedFutexRequeue {
            from,
            to,
            wake,
            requeue,
        } => {
            let (carrier_woken, carrier_requeued) = dispatcher.shared_futex().table().requeue(
                carrick_thread::platform_futex::carrier_shared_futex_key(from.location),
                carrick_thread::platform_futex::carrier_shared_futex_key(to.location),
                wake,
                requeue,
            );
            let (ulock_woken, ulock_requeued) = crate::ulock::requeue_counted(
                from.location.wait_addr().raw(),
                from.waiter_key,
                to.location.wait_addr().raw(),
                to.waiter_key,
                wake,
                requeue,
            );
            let value =
                i64::from(carrier_woken.max(ulock_woken) + carrier_requeued.max(ulock_requeued));
            DispatchOutcome::Returned { value }
        }
        other => other,
    }
}

/// Settle the dispatch `outcome` of `request`, served under the bound
/// process's `host_context`. A member's crossing is a [`MemberCrossing`]; the
/// owner's finishes now, ends the process, settles a shared futex, routes a
/// zone/contention/cancellation outcome, or parks on a proven-blocking
/// outcome, and parks only when this lane holds the owner's lease (`may_park`).
/// The outer error is a broken invariant ([`serve_neutral`]); the inner one a
/// typed refusal.
pub(crate) fn settle_dispatched<H>(
    outcome: DispatchOutcome,
    host_context: HostContextCrossing,
    native: u64,
    request: ForwardRequest<H>,
) -> Result<Result<ForwardDecision<H>, ForwardAuthorityRefusal>, TrapError> {
    let neutral = serve_neutral(outcome)?;
    let HostContextCrossing::Owner { may_park } = host_context else {
        return Ok(MemberCrossing::of(neutral, native).and_then(MemberCrossing::settle));
    };
    Ok(match neutral {
        NeutralOutcome::Settled(disposition) => Ok(ForwardDecision::Immediate(disposition)),
        NeutralOutcome::Seat(forward) => Ok(ForwardDecision::Seat(forward)),
        NeutralOutcome::SharedFutex(shared_futex) => Ok(ForwardDecision::SharedFutex(shared_futex)),
        NeutralOutcome::OwnerCancelled(cancellation) => {
            Ok(ForwardDecision::OwnerCancelled(cancellation))
        }
        NeutralOutcome::Refused(refusal) => Err(refusal),
        NeutralOutcome::ZoneFutexWait(_)
        | NeutralOutcome::Contention(_)
        | NeutralOutcome::Blocking(_)
            if !may_park =>
        {
            Err(ForwardAuthorityRefusal::BlockingWait)
        }
        NeutralOutcome::ZoneFutexWait(wait) => Ok(ForwardDecision::ZoneFutexWait(request, wait)),
        NeutralOutcome::Contention(contention) => {
            Ok(ForwardDecision::Contention(request, contention))
        }
        NeutralOutcome::Blocking(blocking) => Ok(ForwardDecision::Blocked(request, blocking)),
    })
}

/// Typed identity of a stopped ring-owned member requesting a plain forward
/// under a bound process's host context (#4125, #4118).
///
/// Same MM alone is never authority: a `vfork` child can share its parent's MM
/// while remaining a distinct task with its own lifecycle page, credentials and
/// file table, and a recycled task slot has a different `TaskSerial`
/// generation. Every component of [`MemberProcessKey`] (`owner_task` with its
/// `TaskSerial` generation, `mm`, `file_table`, and carrier-mapped
/// `lifecycle_page`), plus `native_owned` and an issued `execution_generation`,
/// must match the bound `KernelContext` before EL1's boundary or syscall
/// dispatch runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StoppedMemberIdentity {
    pub(crate) owner_task: Option<carrick_kernel::kernel::TaskKey>,
    pub(crate) mm: u64,
    pub(crate) file_table: u64,
    pub(crate) lifecycle_page: u64,
    pub(crate) execution_generation: u64,
    pub(crate) native_owned: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MemberProcessKey {
    task: carrick_kernel::kernel::TaskKey,
    mm: u64,
    file_table: u64,
    lifecycle_page: u64,
}

/// Serve `raw`, the plain forward of a ring-owned member of the bound
/// process that stopped its CPU, under that process's host task context: the
/// one member crossing x86 CPL0 serves for a stopped
/// [`StoppedSubject::Member`] (#2780), here for an ARM member the ring holds
/// (#4125). `stopped` carries the member's typed zone identity and
/// carrier-resolved owning `TaskKey` (including `TaskSerial` generation): a
/// `vfork` child borrowing the same MM or a stale/foreign task generation fails
/// closed with [`ForwardAuthorityRefusal::HostTaskContext`] before EL1's
/// boundary is taken or anything is dispatched.
///
/// EL1 settles its boundary first (`slot`): a call it completed in ring
/// returns its own result, and a forward of the original call re-runs with
/// its original first argument. Only a call that finishes now is served; a
/// wait or a process terminal is the member's typed refusal
/// ([`MemberCrossing`]), never a park on a lease the member does not hold.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_member_forward(
    dispatcher: &mut SyscallDispatcher,
    executor: Option<&mut carrick_kernel::dispatch::MmExecutorParticipation>,
    context: &KernelContext,
    memory: &mut impl CurrentMmMemory,
    reporter: &CompatReporter,
    slot: usize,
    stopped: StoppedMemberIdentity,
    raw: carrick_hal::RawSyscall,
) -> Result<Result<i64, ForwardAuthorityRefusal>, TrapError> {
    let native = raw.native_number.0;
    let bound_page = context.lifecycle_page();
    let Some(bound_lifecycle_page) = bound_page.guest_page().map(|va| va.raw()) else {
        return Ok(Err(ForwardAuthorityRefusal::HostTaskContext { native }));
    };
    if !stopped.native_owned
        || stopped.execution_generation == 0
        || stopped.lifecycle_page == 0
        || !bound_page.ring_stocked()
        || bound_page
            .owner_task()
            .is_some_and(|owner| owner != context.task().key())
    {
        return Ok(Err(ForwardAuthorityRefusal::HostTaskContext { native }));
    }
    let Some(stopped_owner) = stopped.owner_task else {
        return Ok(Err(ForwardAuthorityRefusal::HostTaskContext { native }));
    };
    let stopped_key = MemberProcessKey {
        task: stopped_owner,
        mm: stopped.mm,
        file_table: stopped.file_table,
        lifecycle_page: stopped.lifecycle_page,
    };
    let bound_key = MemberProcessKey {
        task: context.task().key(),
        mm: context.shared().mm().id().raw(),
        file_table: context.resources().files().id().raw(),
        lifecycle_page: bound_lifecycle_page,
    };
    let Some(HostContextCrossing::Member) =
        ForwardAuthority::of(stopped_key, bound_key, StoppedSubject::Member)
            .host_context_crossing(false)
    else {
        return Ok(Err(ForwardAuthorityRefusal::HostTaskContext { native }));
    };
    let raw = match settle_el1_syscall_boundary(slot, dispatcher, raw) {
        El1SyscallBoundary::Completed(value) => return Ok(Ok(value)),
        El1SyscallBoundary::Forward(raw) => raw,
    };
    let request = SyscallRequest::from_raw(raw);
    let outcome = match executor {
        Some(executor) => {
            dispatcher.dispatch_with_mm_executor(executor, context, request, memory, reporter)
        }
        None => dispatcher.dispatch(context, request, memory, reporter),
    }
    .map_err(|error| TrapError::Hypervisor(format!("dispatch a member's forward: {error}")))?;
    let outcome = settle_shared_futex_outcome(dispatcher, outcome);
    let decision = match settle_dispatched::<core::convert::Infallible>(
        outcome,
        HostContextCrossing::Member,
        native,
        ForwardRequest::Syscall(request),
    )? {
        Ok(decision) => decision,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let ForwardDecision::Immediate(disposition) = decision else {
        return Ok(Err(ForwardAuthorityRefusal::BlockingWait));
    };
    Ok(match lower_forwarded_outcome(disposition) {
        ForwardAction::Complete(value) => Ok(value),
        ForwardAction::RetireThread(_) | ForwardAction::EndProcess(_) => {
            Err(ForwardAuthorityRefusal::HostTaskContext { native })
        }
    })
}

/// The census family a refused host-file serve is counted under
/// (`kernel.native.host-file-venue`, #3951).
pub(crate) const HOST_FILE_VENUE_REFUSAL: ForwardClass = ForwardClass::Refuse("host_file_venue");

/// Answer a host-file `record` whose host serve refused: the record carries
/// the ENOSYS reply the guest sees, and the refusal is counted exactly once,
/// never answered silently.
pub(crate) fn refuse_host_file(record: &mut [u8], stats: &ForwardStats) -> Result<(), TrapError> {
    carrick_core_abi::host_file::HostFileRequestView::parse(record)
        .and_then(|view| view.reply(carrick_abi::LINUX_ENOSYS.guest_retval(), &[]))
        .map_err(|_| TrapError::Hypervisor("host file refusal reply".into()))?;
    stats.record(HOST_FILE_VENUE_REFUSAL)
}

/// A parked forward: the seat's frame token `F` that completes it, and the
/// request it resumes as.
pub(crate) struct RetainedForward<F, H> {
    pub(crate) frame: F,
    pub(crate) request: ForwardRequest<H>,
}

/// The one forward a task binding retains while its continuation waits.
pub(crate) struct RetainedForwardSlot<F, H>(Mutex<Option<RetainedForward<F, H>>>);

impl<F, H> Default for RetainedForwardSlot<F, H> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl<F, H> RetainedForwardSlot<F, H> {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Option<RetainedForward<F, H>>>, TrapError> {
        self.0
            .lock()
            .map_err(|_| TrapError::Hypervisor("retained forward poisoned".into()))
    }

    /// Retain `retained`. A slot already holding a forward refuses and keeps
    /// the one it holds: a task parks on one forward at a time.
    pub(crate) fn retain(&self, retained: RetainedForward<F, H>) -> Result<(), TrapError> {
        let mut slot = self.lock()?;
        if slot.is_some() {
            return Err(TrapError::Hypervisor("forward already retained".into()));
        }
        *slot = Some(retained);
        Ok(())
    }

    /// Take the retained forward for its task's resume.
    pub(crate) fn take(&self) -> Result<RetainedForward<F, H>, TrapError> {
        self.lock()?
            .take()
            .ok_or_else(|| TrapError::Hypervisor("blocked task lost its forward frame".into()))
    }

    pub(crate) fn is_retained(&self) -> Result<bool, TrapError> {
        Ok(self.lock()?.is_some())
    }
}

/// Park the bound task on `outcome`'s continuation, keyed on its own lease in
/// `submission`, and retain `frame` (when this stop captured one) so the
/// resume completes the same stopped call.
pub(crate) fn block_forward<F, H: Copy>(
    context: &KernelContext,
    futex: &Arc<carrick_thread::thread::FutexTable>,
    retained: &RetainedForwardSlot<F, H>,
    submission: &mut ExecutorSubmissionContext<'_>,
    request: ForwardRequest<H>,
    outcome: BlockingDispatchOutcome,
    frame: Option<F>,
) -> Result<ExecutorExit, TrapError> {
    let blocked = block_on_continuation(
        context,
        submission,
        BlockedContinuationRequest::from(request),
        outcome,
        futex,
    )?;
    if let Some(frame) = frame {
        retained.retain(RetainedForward { frame, request })?;
    }
    Ok(blocked)
}

/// A seat that keeps a stopped task's forward frame while its continuation
/// waits (#3631 step 2b). The frame token and the venue it opens are seat
/// mechanics; what a resumed forward does with them is
/// [`resume_retained_forward`].
pub(crate) trait ForwardSeat: CarrierSeat {
    /// The token of one stopped forward: x86 the CPL0 forward frame.
    type Frame;
    /// The stopped task's memory while its retained forward is served.
    type Venue<'a>: CurrentMmMemory;

    /// Complete the forward `frame` of `task` with `value`; the token is
    /// consumed and the task resumes from it at its next entry.
    fn complete_forward(
        &mut self,
        task: Self::TaskId,
        frame: Self::Frame,
        value: i64,
    ) -> Result<(), TrapError>;

    /// Serve `task`'s retained `frame` in its venue once the task holds a
    /// CPU again. The frame stays the task's until [`Self::complete_forward`].
    fn with_retained_forward<R>(
        &mut self,
        task: Self::TaskId,
        frame: &Self::Frame,
        service: impl FnOnce(&mut Self::Venue<'_>) -> Result<R, TrapError>,
    ) -> Result<R, TrapError>;

    /// Dispatch a resumed retained syscall in `task`'s venue, deferring bare
    /// stdio writes so the host sink runs after custody is released. Seats
    /// holding an exact-MM executor participation (such as Soft A64) override
    /// this so redispatch stays under that participation with the live lease.
    #[allow(
        clippy::too_many_arguments,
        reason = "one retained syscall redispatch's full host custody"
    )]
    fn dispatch_retained_syscall(
        &mut self,
        task: Self::TaskId,
        frame: &Self::Frame,
        dispatcher: &mut SyscallDispatcher,
        context: &KernelContext,
        request: SyscallRequest,
        reporter: &CompatReporter,
        lease: Option<&carrick_kernel::kernel::objects::ThreadExecutionLease>,
    ) -> Result<StdioDispatched, TrapError> {
        self.with_retained_forward(task, frame, |venue| {
            dispatcher
                .dispatch_deferring_stdio_with_lease(context, request, venue, reporter, lease)
                .map_err(|error| TrapError::Hypervisor(error.to_string()))
        })
    }

    /// Set the loaded `task`'s CPU memory-ordering model
    /// (`prctl(PR_SET_MEM_MODEL)`); [`SeatServed::Unserved`] when this seat
    /// has no such register.
    fn set_memory_model(&mut self, task: Self::TaskId, tso: bool) -> Result<SeatServed, TrapError>;

    /// Install `alias` in the loaded `task`'s address space under the
    /// dispatcher's alias transaction; [`SeatServed::Unserved`] when this
    /// seat cannot install host memory. An unserved alias drops its
    /// backing unclaimed: no backend mutation started.
    fn map_host_alias(
        &mut self,
        task: Self::TaskId,
        host: SeatForwardHost<'_>,
        alias: HostAliasForward,
    ) -> Result<SeatServed, TrapError>;
}

/// A task binding whose forwards park on its own lease: the slot that keeps
/// the parked frame, the task's futex table and its kernel context.
pub(crate) trait ForwardBinding<S: ForwardSeat>: IsaTaskBinding<S> {
    /// The ISA's host readiness request a parked forward may resume as.
    type Readiness: Copy;

    fn retained(&self) -> &RetainedForwardSlot<S::Frame, Self::Readiness>;

    fn futex(&self) -> &Arc<carrick_thread::thread::FutexTable>;

    /// The task's kernel context, captured now from its binding.
    fn fresh_context(&self) -> Result<KernelContext, TrapError>;
}

/// The host side a forward is dispatched against.
#[derive(Clone, Copy)]
pub(crate) struct ForwardHost<'a> {
    pub(crate) dispatcher: &'a Mutex<SyscallDispatcher>,
    pub(crate) reporter: &'a CompatReporter,
    pub(crate) stats: &'a ForwardStats,
}

/// The host side every executor of one carrier dispatches its forwards
/// against, owned: the run's dispatcher, compat reporter and forward counts.
#[derive(Clone)]
pub(crate) struct SharedForwardHost {
    pub(crate) dispatcher: Arc<Mutex<SyscallDispatcher>>,
    pub(crate) reporter: Arc<CompatReporter>,
    pub(crate) stats: Arc<ForwardStats>,
}

impl SharedForwardHost {
    /// A host over `dispatcher`, with a fresh reporter and fresh counts.
    pub(crate) fn new(dispatcher: Arc<Mutex<SyscallDispatcher>>) -> Self {
        Self {
            dispatcher,
            reporter: Arc::new(CompatReporter::default()),
            stats: Arc::new(ForwardStats::default()),
        }
    }

    pub(crate) fn host(&self) -> ForwardHost<'_> {
        ForwardHost {
            dispatcher: &self.dispatcher,
            reporter: &self.reporter,
            stats: &self.stats,
        }
    }
}

/// How a carrier run's root ended: its exit status, or the signal that
/// killed it. Both native root exits and terminal forwards publish it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GuestTerminal {
    Exited(GuestExitStatus),
    Signaled(GuestDeathSignal),
}

/// Park `binding`'s task on `outcome`, keyed on its own lease in
/// `submission`; see [`block_forward`].
pub(crate) fn block_bound_forward<S: ForwardSeat, B: ForwardBinding<S>>(
    binding: &B,
    submission: &mut ExecutorSubmissionContext<'_>,
    request: ForwardRequest<B::Readiness>,
    outcome: BlockingDispatchOutcome,
    frame: Option<S::Frame>,
) -> Result<ExecutorExit, TrapError> {
    block_forward(
        &binding.fresh_context()?,
        binding.futex(),
        binding.retained(),
        submission,
        request,
        outcome,
        frame,
    )
}

/// Classify a retained forward after its continuation folds or redispatches.
fn serve_retained_neutral(
    outcome: DispatchOutcome,
    stats: &ForwardStats,
) -> Result<NeutralOutcome<core::convert::Infallible>, TrapError> {
    match serve_neutral(outcome)? {
        NeutralOutcome::Refused(refusal) => {
            stats.record_authority_refusal(refusal)?;
            Err(TrapError::Hypervisor(refusal.to_string()))
        }
        NeutralOutcome::Settled(disposition) => Ok(NeutralOutcome::Settled(disposition)),
        NeutralOutcome::Seat(forward) => Ok(NeutralOutcome::Seat(forward)),
        NeutralOutcome::SharedFutex(shared_futex) => Ok(NeutralOutcome::SharedFutex(shared_futex)),
        NeutralOutcome::ZoneFutexWait(wait) => Ok(NeutralOutcome::ZoneFutexWait(wait)),
        NeutralOutcome::Contention(contention) => Ok(NeutralOutcome::Contention(contention)),
        NeutralOutcome::OwnerCancelled(cancellation) => {
            Ok(NeutralOutcome::OwnerCancelled(cancellation))
        }
        NeutralOutcome::Blocking(blocking) => Ok(NeutralOutcome::Blocking(blocking)),
    }
}

/// Resume the loaded `task`'s parked forward on its ready continuation.
///
/// The continuation's effects either refuse the call or let it continue (an
/// interrupted call its signal restarts is dispatched again). The completion
/// folds under the retained frame's venue; a fold that leaves the call open
/// re-dispatches its syscall through [`ForwardSeat::dispatch_retained_syscall`],
/// or hands a host readiness request to the ISA's `readiness` hook to sample
/// again. Settled, seat, and shared-futex outcomes complete the stopped frame;
/// proven-blocking outcomes park again on the same retained frame; and
/// carrier-deferred outcomes (`ZoneFutexWait`, `Contention`, `OwnerCancelled`)
/// move ownership of the retained frame to `on_deferred`.
#[allow(
    clippy::too_many_arguments,
    reason = "shared retained-forward resumption with readiness and deferred-outcome hooks"
)]
pub(crate) fn resume_retained_forward<S, B>(
    lane: &mut Lane<S, B>,
    binding: &B,
    task: S::TaskId,
    host: ForwardHost<'_>,
    submission: &mut ExecutorSubmissionContext<'_>,
    readiness: impl FnOnce(&mut S::Venue<'_>, B::Readiness) -> Result<DispatchOutcome, TrapError>,
    on_deferred: impl FnOnce(
        &mut Lane<S, B>,
        &B,
        S::TaskId,
        S::Frame,
        ForwardRequest<B::Readiness>,
        RetainedDeferred,
        &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError>,
) -> Result<ExecutorExit, TrapError>
where
    S: ForwardSeat,
    B: ForwardBinding<S>,
{
    let retained = binding.retained().take()?;
    let context = binding.fresh_context()?;
    let mut result = resume_blocked_lease(submission, &context)?;
    let restart = match route_resume_effects(result.take_resume_effects()) {
        ResumeEffect::Continue(restart) => restart,
        ResumeEffect::Refuse(errno) => {
            lane.seat_mut()
                .complete_forward(task, retained.frame, errno.guest_retval())?;
            return lane.loaded_syscall_boundary();
        }
    };
    restart_interrupted(&mut result.completion, restart);
    let mut dispatcher = host
        .dispatcher
        .lock()
        .map_err(|_| TrapError::Hypervisor("carrier dispatcher poisoned".into()))?;
    let current_mm = submission
        .execution_lease_mut()?
        .task_state_authority()
        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
    let request = retained.request;
    // A resumed stdio write's host sink, run after the retained venue's
    // custody (K2) and the dispatcher (K3) are released (#4034).
    let mut sink = DeferredSink::default();
    let folded = lane
        .seat_mut()
        .with_retained_forward(task, &retained.frame, |venue| {
            fold_continuation_completion(
                result.completion,
                &dispatcher,
                &context,
                venue,
                current_mm,
            )
            .map_err(|error| TrapError::Hypervisor(error.to_string()))
        })?;
    let outcome = match (folded, request) {
        (Some(outcome), _) => outcome,
        (None, ForwardRequest::HostReadiness(request)) => {
            lane.seat_mut()
                .with_retained_forward(task, &retained.frame, |venue| readiness(venue, request))?
        }
        (None, ForwardRequest::Syscall(request)) => {
            let lease = submission.execution_lease_mut()?;
            let dispatched = lane.seat_mut().dispatch_retained_syscall(
                task,
                &retained.frame,
                &mut dispatcher,
                &context,
                request,
                host.reporter,
                Some(lease),
            )?;
            sink.outcome(dispatched)?
        }
    };
    let disposition = match serve_retained_neutral(outcome, host.stats)? {
        NeutralOutcome::Settled(disposition) => disposition,
        NeutralOutcome::Refused(impossible) => match impossible {},
        NeutralOutcome::Seat(forward) => serve_seat_forward(
            lane.seat_mut(),
            task,
            SeatForwardHost {
                dispatcher: &mut dispatcher,
                context: &context,
            },
            forward,
            host.stats,
        )?,
        NeutralOutcome::SharedFutex(shared_futex) => serve_shared_futex(&dispatcher, shared_futex),
        NeutralOutcome::Blocking(blocking) => {
            drop(dispatcher);
            sink.unsettled()?;
            binding.retained().retain(retained)?;
            return block_bound_forward::<S, B>(binding, submission, request, *blocking, None);
        }
        NeutralOutcome::ZoneFutexWait(wait) => {
            drop(dispatcher);
            sink.unsettled()?;
            return on_deferred(
                lane,
                binding,
                task,
                retained.frame,
                request,
                RetainedDeferred::ZoneFutexWait(wait),
                submission,
            );
        }
        NeutralOutcome::Contention(contention) => {
            drop(dispatcher);
            sink.unsettled()?;
            return on_deferred(
                lane,
                binding,
                task,
                retained.frame,
                request,
                RetainedDeferred::Contention(contention),
                submission,
            );
        }
        NeutralOutcome::OwnerCancelled(cancellation) => {
            drop(dispatcher);
            sink.unsettled()?;
            return on_deferred(
                lane,
                binding,
                task,
                retained.frame,
                request,
                RetainedDeferred::OwnerCancelled(cancellation),
                submission,
            );
        }
    };
    drop(dispatcher);
    // No dispatcher or custody guard is held here; completion below
    // reacquires custody for the exact retained frame.
    let disposition = sink.run(disposition)?;
    let value = match lower_forwarded_outcome(disposition) {
        ForwardAction::Complete(value) => value,
        terminal @ (ForwardAction::RetireThread(_) | ForwardAction::EndProcess(_)) => {
            // A terminal settles on the stop that dispatched it; a resumed
            // wait that ends the process has no exit path here yet.
            return Err(TrapError::Hypervisor(format!(
                "a resumed forward settled as a process terminal ({terminal:?})"
            )));
        }
    };
    lane.seat_mut()
        .complete_forward(task, retained.frame, value)?;
    lane.loaded_syscall_boundary()
}

/// What a resumed continuation's effects ask of the stopped call.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResumeEffect {
    Continue(Option<RestartDecision>),
    Refuse(carrick_abi::LinuxErrno),
}

pub(crate) fn route_resume_effects(effects: ContinuationResumeEffects) -> ResumeEffect {
    // The reservation's Drop requeues the exact signal. Until the carrier
    // delivers signal frames on resume, return an interrupt refusal to this
    // guest call rather than losing the signal or aborting the carrier.
    if effects.reserved_signal.is_some() {
        ResumeEffect::Refuse(carrick_abi::LINUX_EINTR)
    } else {
        ResumeEffect::Continue(effects.restart)
    }
}

type ForwardCounts = BTreeMap<&'static str, u64>;

/// Forward and refusal counters by family, for the run's census.
#[derive(Default)]
pub(crate) struct ForwardStats {
    host: Mutex<ForwardCounts>,
    refusal: Mutex<ForwardCounts>,
    authority_refusals: Mutex<Vec<ForwardAuthorityRefusal>>,
}

impl ForwardStats {
    pub(crate) fn record(&self, class: ForwardClass) -> Result<(), TrapError> {
        let map = match class {
            ForwardClass::Host(_) => &self.host,
            ForwardClass::Refuse(_) => &self.refusal,
        };
        Self::count(map, class.family())
    }

    /// Refusals of a forward the stopped task's authority cannot serve are
    /// counted beside the ENOSYS refusals, so a refused run shows them.
    /// Settle a lowered forward on a carrier whose ring retires every guest
    /// thread, its leader too (the x86 CPL0 carrier, #3958): a host thread
    /// retirement is a typed, counted invariant refusal that returns before
    /// any run-exit publication, never the run's exit with the thread's
    /// code. Every other action passes through unchanged and uncounted.
    pub(crate) fn refuse_host_thread_retirement(
        &self,
        action: ForwardAction,
    ) -> Result<ForwardAction, TrapError> {
        if let ForwardAction::RetireThread(_) = action {
            self.record_authority_refusal(ForwardAuthorityRefusal::HostThreadRetirement)?;
            return Err(TrapError::Hypervisor(
                ForwardAuthorityRefusal::HostThreadRetirement.to_string(),
            ));
        }
        Ok(action)
    }

    pub(crate) fn record_authority_refusal(
        &self,
        refusal: ForwardAuthorityRefusal,
    ) -> Result<(), TrapError> {
        self.authority_refusals
            .lock()
            .map_err(|_| TrapError::Hypervisor("forward counters poisoned".into()))?
            .push(refusal);
        Self::count(&self.refusal, refusal.family())
    }

    fn count(map: &Mutex<ForwardCounts>, family: &'static str) -> Result<(), TrapError> {
        let mut map = map
            .lock()
            .map_err(|_| TrapError::Hypervisor("forward counters poisoned".into()))?;
        let count = map.entry(family).or_default();
        *count = count
            .checked_add(1)
            .ok_or_else(|| TrapError::Hypervisor("forward counter overflow".into()))?;
        Ok(())
    }

    pub(crate) fn snapshot(&self) -> Result<(ForwardCounts, ForwardCounts), TrapError> {
        let host = self
            .host
            .lock()
            .map_err(|_| TrapError::Hypervisor("forward counters poisoned".into()))?
            .clone();
        let refusal = self
            .refusal
            .lock()
            .map_err(|_| TrapError::Hypervisor("forward counters poisoned".into()))?
            .clone();
        Ok((host, refusal))
    }

    pub(crate) fn authority_refusals(&self) -> Result<Vec<ForwardAuthorityRefusal>, TrapError> {
        Ok(self
            .authority_refusals
            .lock()
            .map_err(|_| TrapError::Hypervisor("forward counters poisoned".into()))?
            .clone())
    }
}

/// The run root's current task binding, shared by every executor of one
/// carrier. The idle lane serves root forwards and host files with it, so a
/// root `execve` replaces it for all executors at once.
pub(crate) struct RootBinding<B>(Mutex<Arc<B>>);

impl<B> RootBinding<B> {
    pub(crate) fn new(root: Arc<B>) -> Self {
        Self(Mutex::new(root))
    }

    pub(crate) fn current(&self) -> Result<Arc<B>, TrapError> {
        self.0
            .lock()
            .map(|root| Arc::clone(&root))
            .map_err(|_| TrapError::Hypervisor("root binding poisoned".into()))
    }

    /// Replace the exact predecessor root with its exec successor once
    /// `rebind` has moved the physical root custody. A predecessor that is
    /// no longer the root is stale: `rebind` does not run and nothing
    /// changes.
    pub(crate) fn replace_exec(
        &self,
        predecessor: &Arc<B>,
        successor: Arc<B>,
        rebind: impl FnOnce() -> Result<(), TrapError>,
    ) -> Result<(), TrapError> {
        let mut root = self
            .0
            .lock()
            .map_err(|_| TrapError::Hypervisor("root binding poisoned".into()))?;
        if !Arc::ptr_eq(&root, predecessor) {
            return Err(TrapError::Hypervisor(
                "exec retarget names a stale root binding".into(),
            ));
        }
        rebind()?;
        *root = successor;
        Ok(())
    }
}
