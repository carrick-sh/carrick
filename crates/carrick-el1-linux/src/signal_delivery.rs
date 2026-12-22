//! One native process signal selection and handler-publication owner for both ISAs.

use super::native_process_runtime::{
    InterruptedRerun, JobStopPark, JobStopRequest, NativeFailure, NativeProcessEntry,
    NativeProcessError, NativeProcessService, PendingSignalDelivery, SignalCopyDeferral,
};
use super::native_process_signals::CheckpointDelivery;
use carrick_el1_abi::{BlockedMask, CurrentTask};
use carrick_guest_arch::{ProcessContext, UserVa};
use carrick_personality_linux::dispatch::CompletionRoute;
use carrick_personality_linux::lifecycle::LifecycleOutcome;
use carrick_personality_linux::signal::{ProcessSignals, SignalBackend, SignalFrameSetup};
use carrick_signal_core::policy::{self, SigBlockMask, Signal};

/// What a signal-return checkpoint decided, for its caller to handle by name
/// (#3043). A refusal names the site that refused, so a caller that must fail
/// reports which invariant broke instead of one folded label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalReturnRoute {
    /// The member left this return: a deferred frame copy parked it, it
    /// yielded to its exact host owner, or it is exiting.
    Suspended,
    /// A host-loaded member's host custody: it returns to user, and its
    /// executor retires it at that executor's next host-work boundary.
    Served,
    /// A broken invariant, at the named site.
    Refused(SignalReturnRefusal),
}

/// The site at which a signal-return checkpoint refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalReturnRefusal {
    /// The owed terminal user return transferred after it made progress.
    TerminalTransferProgressed,
    /// The owed terminal user return settled with an outcome a terminal
    /// return cannot have (a return, a redispatch).
    TerminalReturnOutcome,
    /// Host custody on a slot that runs another record.
    HostCustodyOtherRecord,
    /// Host custody on a slot that runs no record, for a member that is not
    /// the slot's host record.
    HostCustodyUnowned,
    /// Host custody: the switched-in record could not yield to its host owner.
    HostCustodyYield(carrick_core::entry::HostYieldRefusal),
    /// A default-terminating signal's group exit failed.
    TerminateExit,
    /// The machine has no group-exit custody transport.
    GroupExitCustody,
    /// The selected delivery has no handler.
    NoHandler,
    /// The handler frame copy found a stale or quarantined owner.
    FrameCopy,
    /// Preparing the handler frame's range found a broken owner.
    FramePrepare,
    /// Retaining the deferred delivery failed, with the owner's error.
    RetainDelivery(NativeProcessError),
    /// The retained delivery's rerun could not put the operation it held
    /// back on its record.
    RetainedOperation,
    /// Forcing SIGSEGV after a failed delivery failed.
    ForceSigsegv,
    /// Parking a member for a group job-control stop failed.
    JobStopPark,
}

impl SignalReturnRefusal {
    /// The refusal's stable name, as a fatal report's message.
    pub const fn name(self) -> &'static str {
        match self {
            Self::TerminalTransferProgressed => {
                "signal return refused: terminal_transfer_progressed"
            }
            Self::TerminalReturnOutcome => "signal return refused: terminal_return_outcome",
            Self::HostCustodyOtherRecord => "signal return refused: host_custody_other_record",
            Self::HostCustodyUnowned => "signal return refused: host_custody_unowned",
            Self::HostCustodyYield(refusal) => {
                use carrick_core::entry::HostYieldRefusal as Y;
                use carrick_sched_core::HostClaim as H;
                match refusal {
                    Y::Binding => "signal return refused: host_custody_yield: binding",
                    Y::ObjectOperation => {
                        "signal return refused: host_custody_yield: object_operation"
                    }
                    Y::NotUserReturn => {
                        "signal return refused: host_custody_yield: not_user_return"
                    }
                    Y::Claim(H::Claimed) => {
                        "signal return refused: host_custody_yield: claim_claimed"
                    }
                    Y::Claim(H::El1Held { .. }) => {
                        "signal return refused: host_custody_yield: claim_other_slot"
                    }
                    Y::Claim(H::Deferred) => {
                        "signal return refused: host_custody_yield: claim_deferred"
                    }
                    Y::Claim(H::AlreadyHost) => {
                        "signal return refused: host_custody_yield: claim_already_host"
                    }
                    Y::Claim(H::Stale) => "signal return refused: host_custody_yield: claim_stale",
                    Y::Unpublished => "signal return refused: host_custody_yield: unpublished",
                }
            }
            Self::TerminateExit => "signal return refused: terminate_exit",
            Self::GroupExitCustody => "signal return refused: group_exit_custody",
            Self::NoHandler => "signal return refused: no_handler",
            Self::FrameCopy => "signal return refused: frame_copy",
            Self::FramePrepare => "signal return refused: frame_prepare",
            Self::RetainDelivery(_) => "signal return refused: retain_delivery",
            Self::RetainedOperation => "signal return refused: retained_operation",
            Self::ForceSigsegv => "signal return refused: force_sigsegv",
            Self::JobStopPark => "signal return refused: job_stop_park",
        }
    }
}

impl SignalReturnRoute {
    /// The verdict's stable name, as a fatal report's message.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Suspended => "signal return: suspended",
            Self::Served => "signal return: served",
            Self::Refused(refusal) => refusal.name(),
        }
    }

    /// The common completion owner's route for this verdict.
    pub const fn completion_route(self) -> CompletionRoute {
        match self {
            Self::Suspended => CompletionRoute::Suspended,
            Self::Served => CompletionRoute::Served,
            Self::Refused(_) => CompletionRoute::InvalidCompletion,
        }
    }
}

/// The verdict's name, then any error it carries: a fatal report's message.
impl core::fmt::Display for SignalReturnRoute {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The fatal report's message holds about 48 bytes: a carried error
        // leads, so its variant survives the cut.
        match self {
            Self::Refused(SignalReturnRefusal::RetainDelivery(
                NativeProcessError::ServiceQuarantined(quarantine),
            )) => write!(f, "retain_delivery quarantined {quarantine:?}"),
            Self::Refused(SignalReturnRefusal::RetainDelivery(error)) => {
                write!(f, "retain_delivery {error:?}")
            }
            _ => f.write_str(self.name()),
        }
    }
}

/// Machine-specific register operations surrounding the shared selection.
pub trait SignalMachine<C> {
    type Backend: SignalBackend;
    fn backend(&mut self) -> &mut Self::Backend;
    fn user_sp(
        &self,
        frame: &<Self::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
    ) -> UserVa;
    /// Rerun `original`'s interrupted call from `frame`. A machine whose
    /// frame persists into a parked context records the position the rerun
    /// leaves, for `sync_parked_context` (#2872).
    fn restart(
        &mut self,
        frame: &mut <Self::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
        original: &C,
    ) -> bool;
    fn restart_forwarded(
        &mut self,
        _frame: &mut <Self::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
    ) -> Option<bool> {
        None
    }
    /// Rewrite `frame` to call `restart_syscall(2)` at its interrupted syscall
    /// instruction, with the arguments of the `original` call it restarts.
    fn restart_block(
        &mut self,
        _frame: &mut <Self::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
        _original: Option<&C>,
    ) -> bool {
        false
    }
    /// Consume a forwarded restartable syscall's original entry word without
    /// modifying `frame`, so it survives across a `JobStopPark`.
    fn take_forwarded_restart(
        &mut self,
        _frame: &mut <Self::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
    ) -> Option<u64> {
        None
    }
    /// A handler that declines SA_RESTART consumes the interrupted crossing
    /// without changing its return frame. Otherwise a nested signal could
    /// mistake the handler's registers for the interrupted syscall's.
    fn discard_forwarded_restart(&mut self) {}
    fn group_exit_custody(&self, task: &CurrentTask) -> SignalReturnRoute;
    /// Reflect the successfully published frame in a saved execution context.
    fn published_stack(&mut self, _sp: UserVa) {}
    /// Copy the current pre-handler return frame into the parked context before
    /// suspending on address-space contention, with the syscall position a
    /// restart left the frame at, never the context's stale one.
    fn sync_parked_context(
        &self,
        _frame: &<Self::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
        _ctx: &mut C,
    ) {
    }
}

/// The work a return to user owes the native signal and terminal owner, read
/// from those owners at the return boundary itself (#3229). Each bit names
/// one input of [`deliver_signal_on_syscall_return`]; an empty word means the
/// checkpoint would find nothing, so both ISAs return without entering the
/// process. The word is read after every doorbell the syscall rang (the
/// carrier's WORK and RETURN kicks, during which the host may publish signal
/// ingress), so a signal that arrives in that window is delivered at this
/// return, never one syscall late.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReturnWork(u8);

impl ReturnWork {
    /// Nothing is owed.
    pub const NONE: Self = Self(0);
    /// The thread group is closing: `resume_terminal_user_return` owes this
    /// member its terminal transfer.
    pub const TERMINAL: Self = Self(1 << 0);
    /// The process owner holds return work for this member: a pending and
    /// unblocked signal (thread or shared), a retained handler delivery, a
    /// `rt_sigsuspend`/`ppoll` mask to restore, an interrupted child wait to
    /// rerun, an armed forwarded-wait mask or a host exit request
    /// (`NativeProcessRegistry::signal_checkpoint_needed`).
    pub const SIGNAL_OWNER: Self = Self(1 << 1);
    /// An in-zone standard signal is staged on this thread's control slot.
    pub const IN_ZONE_SIGNAL: Self = Self(1 << 2);
    /// The host published external signal ingress the checkpoint drains.
    pub const INGRESS: Self = Self(1 << 3);
    /// The thread has no zone record yet: the owner cannot answer for it.
    pub const UNREGISTERED: Self = Self(1 << 4);
    /// An ISA mechanic owes the checkpoint (ARM: the host's synthetic
    /// owner-cancel entry, or a forwarded `EINTR` to restart; the x86
    /// test-support image: an armed checkpoint countdown).
    pub const ISA: Self = Self(1 << 5);

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn with_if(self, other: Self, owed: bool) -> Self {
        if owed { self.with(other) } else { self }
    }

    /// The terminal or owner work an admission gate must never suppress.
    pub const fn owes_owner_checkpoint(self) -> bool {
        self.0 & (Self::TERMINAL.0 | Self::SIGNAL_OWNER.0) != 0
    }

    /// The return work owed to `control`'s thread, on top of the ISA's
    /// own `isa` bits. `ingress_empty` is the shared signal ingress queue's
    /// state at this boundary; a claimed process alarm owes the same drain.
    pub fn owed<M: Clone, C: ProcessContext>(
        registry: &super::native_process_runtime::NativeProcessRegistry<'_, M, C>,
        zone: &carrick_sched_core::ZoneTables<C>,
        page: &carrick_el1_abi::ThreadLifecyclePage,
        control: &carrick_el1_abi::ThreadControlSlot,
        ingress_empty: bool,
        isa: Self,
    ) -> Self {
        let record = control.zone_record();
        let terminal = control.terminal_requested(page);
        // A closing group already owes the owner checkpoint: the registry's
        // locks are not taken for it, as ARM's gate never took them.
        isa.with_if(Self::TERMINAL, terminal)
            .with_if(
                Self::SIGNAL_OWNER,
                !terminal
                    && record.is_some_and(|record| registry.signal_checkpoint_needed(zone, record)),
            )
            .with_if(Self::IN_ZONE_SIGNAL, control.has_in_zone_standard_signal())
            .with_if(Self::INGRESS, zone.signal_ingress_owed(ingress_empty))
            .with_if(Self::UNREGISTERED, record.is_none())
    }
}

pub fn deliver_signal_on_syscall_return<'a, M, C, S, A>(
    task: &CurrentTask,
    slot: &carrick_el1_abi::ThreadControlSlot,
    process: &mut NativeProcessEntry<'_, 'a, M, C, S>,
    frame: &mut <A::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
    fpstate: &[u8],
    machine: &mut A,
) -> Option<SignalReturnRoute>
where
    M: Clone,
    C: ProcessContext,
    S: NativeProcessService<'a, C, Mm = M>,
    A: SignalMachine<C>,
{
    let route = deliver_checkpoint_signal(task, slot, process, frame, fpstate, machine);
    // The mask is the one the thread runs on with: a completed wait's is
    // restored and a handler's installed.
    if route.is_none() {
        process.hand_on_blocked_signals();
    }
    route
}

#[inline(always)]
fn deliver_checkpoint_signal<'a, M, C, S, A>(
    task: &CurrentTask,
    slot: &carrick_el1_abi::ThreadControlSlot,
    process: &mut NativeProcessEntry<'_, 'a, M, C, S>,
    frame: &mut <A::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
    fpstate: &[u8],
    machine: &mut A,
) -> Option<SignalReturnRoute>
where
    M: Clone,
    C: ProcessContext,
    S: NativeProcessService<'a, C, Mm = M>,
    A: SignalMachine<C>,
{
    use SignalReturnRefusal as Refusal;
    if !process.matches_signal_return(task, slot) {
        return None;
    }
    if let Some(outcome) = process.resume_terminal_user_return() {
        return Some(match outcome {
            LifecycleOutcome::Transferred {
                progress: carrick_core::Served::Idle,
                ..
            } => SignalReturnRoute::Suspended,
            LifecycleOutcome::Transferred { .. } => {
                SignalReturnRoute::Refused(Refusal::TerminalTransferProgressed)
            }
            LifecycleOutcome::HostCustody => process.user_return_host_custody(),
            LifecycleOutcome::Returned { .. } | LifecycleOutcome::Redispatch => {
                SignalReturnRoute::Refused(Refusal::TerminalReturnOutcome)
            }
        });
    }
    // A raw `exit` never returns to user mode: its resumed retry reruns the
    // saved `exit` with no handler, restart or mask change on the way.
    if process.raw_exit_in_flight() {
        return None;
    }
    if !carrick_personality_linux::signal::signal_delivery_before_work(
        CompletionRoute::Served,
        &task.linux,
    ) {
        process.defer_signal_return_for_work();
        return None;
    }

    let Ok(retained) = process.take_pending_signal_delivery() else {
        return Some(SignalReturnRoute::Refused(Refusal::RetainedOperation));
    };
    let (sig, mut info, action, saved_mask, thread_blocked, frame_refused) = if let Some(retained) =
        retained
    {
        let PendingSignalDelivery {
            sig,
            info,
            action,
            saved_mask,
            thread_blocked,
            frame_refused,
            ..
        } = *retained;
        (sig, info, action, saved_mask, thread_blocked, frame_refused)
    } else {
        let mut thread_blocked = SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(slot.blocked().0),
        );
        let (selected, saved_mask, new_blocked, restored_before_select) =
            select_checkpoint_delivery(slot, process, thread_blocked);
        thread_blocked = new_blocked;
        let selected_signal = match selected {
            Some(CheckpointDelivery::Stop(ticket)) => {
                match park_checkpoint_stop(process, frame, machine, JobStopRequest::Ticket(ticket))
                {
                    Some(route) => return Some(route),
                    None => None,
                }
            }
            Some(CheckpointDelivery::OwedStop(epoch)) => {
                match park_checkpoint_stop(process, frame, machine, JobStopRequest::Owed(epoch)) {
                    Some(route) => return Some(route),
                    None => None,
                }
            }
            Some(CheckpointDelivery::Signal(sig, info, action, _forced)) => {
                Some((sig, info, action))
            }
            None => None,
        };
        // Not parking in JobStop: restore saved_mask now (P0-1).
        if !restored_before_select {
            let _ = process.take_suspend_mask();
            slot.init_blocked(BlockedMask(saved_mask.signals().bits()));
        }
        // Every completed checkpoint consumes this exact member's interrupted wait,
        // including a handler without SA_RESTART. It cannot leak into a later SVC.
        let mut interrupted_child_wait = process.take_interrupted_child_wait();
        let wait_class = interrupted_child_wait
            .as_ref()
            .map_or(carrick_signal_core::wait::RestartClass::IfSaRestart, |w| {
                w.class
            });
        let mut rewind_interrupted_wait =
            |process: &mut NativeProcessEntry<'_, 'a, M, C, S>,
             frame: &mut <A::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
             machine: &mut A| {
                if let Some(wait) = interrupted_child_wait.take() {
                    Some(rewind_retained_wait(process, frame, machine, wait))
                } else {
                    machine.restart_forwarded(frame)
                }
            };
        let Some((sig, info, action)) = selected_signal else {
            let _ = rewind_interrupted_wait(process, frame, machine);
            return None;
        };
        let info = info.map(|info| *info);
        match action.disposition {
            policy::Disposition::Ignore => {
                if carrick_signal_core::wait::interrupted_wait(
                    wait_class,
                    carrick_signal_core::wait::WaitProgress::Blocked,
                    None,
                ) == carrick_signal_core::wait::WaitDecision::Continue
                {
                    let _ = rewind_interrupted_wait(process, frame, machine);
                }
                return None;
            }
            policy::Disposition::Default => {
                // The host already classified this synchronous fault. Select its
                // disposition here once, then return only a fatal verdict to the
                // existing host core/exit path. Carrier signal tables stay out.
                if slot
                    .synchronous_fault()
                    .is_some_and(|(signal, _, _, _)| signal == sig)
                {
                    slot.synchronous_fault_default();
                    return None;
                }
                if !process.last_selected_forced_fault()
                    && process.is_namespace_init()
                    && policy::is_init_protected_default_signal(sig.number())
                {
                    if carrick_signal_core::wait::interrupted_wait(
                        wait_class,
                        carrick_signal_core::wait::WaitProgress::Blocked,
                        None,
                    ) == carrick_signal_core::wait::WaitDecision::Continue
                    {
                        let _ = rewind_interrupted_wait(process, frame, machine);
                    }
                    return None;
                }
                return if let policy::Delivery::Terminate { .. } = policy::default_delivery(sig) {
                    // The fault that ends the run stays in this member's slot
                    // for the host's record of the run; the member never runs
                    // again to read it. An exit still owed withdraws it.
                    let fault = info.filter(|_| process.last_selected_forced_fault());
                    if let Some(fault) = &fault {
                        slot.publish_synchronous_fault(sig, fault.si_code, fault.si_addr);
                        slot.synchronous_fault_default();
                    }
                    let exited = process.exit_with_signal(sig);
                    if fault.is_some()
                        && matches!(exited, Ok(LifecycleOutcome::HostCustody) | Err(_))
                    {
                        slot.clear_synchronous_fault();
                    }
                    Some(match exited {
                        Ok(LifecycleOutcome::HostCustody) => process.user_return_host_custody(),
                        Ok(_) => SignalReturnRoute::Suspended,
                        Err(NativeFailure::GroupExitCustody) => machine.group_exit_custody(task),
                        Err(_) => SignalReturnRoute::Refused(Refusal::TerminateExit),
                    })
                } else {
                    if carrick_signal_core::wait::interrupted_wait(
                        wait_class,
                        carrick_signal_core::wait::WaitProgress::Blocked,
                        None,
                    ) == carrick_signal_core::wait::WaitDecision::Continue
                    {
                        let _ = rewind_interrupted_wait(process, frame, machine);
                    }
                    None
                };
            }
            policy::Disposition::Handler(_) => {
                if !action.flags.restart {
                    machine.discard_forwarded_restart();
                }
                let restarted = if carrick_signal_core::wait::interrupted_wait(
                    wait_class,
                    carrick_signal_core::wait::WaitProgress::Blocked,
                    Some(action.flags.restart),
                ) == carrick_signal_core::wait::WaitDecision::Restart
                {
                    rewind_interrupted_wait(process, frame, machine)
                } else {
                    None
                };
                if restarted == Some(false) {
                    return force_delivery_fault(
                        task,
                        slot,
                        process,
                        frame,
                        fpstate,
                        machine,
                        SignalDeliveryFailure {
                            original: sig,
                            blocked: saved_mask,
                        },
                    );
                }
                (sig, info, action, saved_mask, thread_blocked, false)
            }
        }
    };

    let policy::Disposition::Handler(handler) = action.disposition else {
        return Some(SignalReturnRoute::Refused(Refusal::NoHandler));
    };
    let interrupted_sp = machine.user_sp(frame);
    let selected_stack = carrick_personality_linux::signal::delivery_stack(
        slot.read_altstack(),
        interrupted_sp,
        action.flags.on_stack,
    );
    // A retained delivery whose frame memory the owner refused (#3004) has
    // no usable stack either: Linux cannot write the frame, and forces
    // SIGSEGV. One frame-failure call keeps the EL1 frame small.
    let Some((sp, stack)) = selected_stack.filter(|_| !frame_refused) else {
        return force_delivery_fault(
            task,
            slot,
            process,
            frame,
            fpstate,
            machine,
            SignalDeliveryFailure {
                original: sig,
                blocked: saved_mask,
            },
        );
    };
    let params = carrick_personality_linux::signal::SignalFrameParams {
        stack,
        signal: sig,
        sigcode: info.as_ref().map_or(0, |i| i.si_code),
        fault_addr: info.as_ref().map_or(0, |i| i.si_addr),
        handler: UserVa::new(handler.0),
        restorer: action.restorer.map(|r| UserVa::new(r.0)),
        mask: saved_mask,
        sp,
        interrupted_sp,
    };
    {
        let info_bytes = info.as_ref().map(|i| {
            // SAFETY: a borrowed ABI record is contiguous for its own size.
            unsafe {
                core::slice::from_raw_parts(i as *const _ as *const u8, core::mem::size_of_val(i))
            }
        });
        let mut deferred = None;
        let mut invariant_failure = false;
        let setup = machine.backend().setup_signal_frame(
            frame,
            params,
            info_bytes,
            fpstate,
            &mut |va, bytes| match process.copy_signal_frame(va, bytes) {
                Ok(()) => carrick_core::user_copy::CopyOutcome::Done,
                Err(NativeProcessError::OwnerWait(wait)) => {
                    deferred = Some(SignalCopyDeferral::Portal(wait));
                    carrick_core::user_copy::CopyOutcome::NotYet(
                        carrick_core::user_copy::GuestCopyRequest {
                            address: va,
                            len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
                            access: carrick_guest_arch::Access::Write,
                        },
                    )
                }
                Err(NativeProcessError::Busy) => {
                    deferred = Some(SignalCopyDeferral::Service);
                    carrick_core::user_copy::CopyOutcome::NotYet(
                        carrick_core::user_copy::GuestCopyRequest {
                            address: va,
                            len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
                            access: carrick_guest_arch::Access::Write,
                        },
                    )
                }
                // A valid stack page Linux would make resident on this
                // write (an untouched alternate stack, #3004): the range is
                // prepared below, outside the frame builder. The only
                // `NotYet` that records no deferral, so the delivery frame
                // (twice on the EL1 chain) holds no second answer.
                Err(NativeProcessError::NeedsSupply) => {
                    carrick_core::user_copy::CopyOutcome::NotYet(
                        carrick_core::user_copy::GuestCopyRequest {
                            address: va,
                            len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
                            access: carrick_guest_arch::Access::Write,
                        },
                    )
                }
                Err(NativeProcessError::Stale | NativeProcessError::Quarantined) => {
                    invariant_failure = true;
                    carrick_core::user_copy::CopyOutcome::Fault
                }
                Err(_) => carrick_core::user_copy::CopyOutcome::Fault,
            },
        );
        if invariant_failure {
            return Some(SignalReturnRoute::Refused(Refusal::FrameCopy));
        }
        match setup {
            Ok(SignalFrameSetup::Installed(published_sp)) => {
                // Drop any retained restart block only once the handler frame
                // is actually installed (#4261).
                process.clear_restart_block();
                machine.published_stack(published_sp);
            }
            Ok(SignalFrameSetup::NotYet(request)) => {
                let deferral = match deferred {
                    Some(deferral) => deferral,
                    // An unbacked frame page: prepare the stopped range.
                    None => match process.prepare_signal_frame(request) {
                        Ok(deferral) => deferral,
                        Err(
                            NativeProcessError::Stale
                            | NativeProcessError::Quarantined
                            | NativeProcessError::Invalid
                            | NativeProcessError::ServiceQuarantined(_),
                        ) => return Some(SignalReturnRoute::Refused(Refusal::FramePrepare)),
                        // The owner refuses the range (no mapping, no
                        // write permission, executable COW): Linux cannot
                        // write the frame either and forces SIGSEGV.
                        Err(_) => {
                            return force_delivery_fault(
                                task,
                                slot,
                                process,
                                frame,
                                fpstate,
                                machine,
                                SignalDeliveryFailure {
                                    original: sig,
                                    blocked: saved_mask,
                                },
                            );
                        }
                    },
                };
                machine.sync_parked_context(frame, process.resume_context_mut());
                match process.retain_and_defer_signal_delivery(
                    sig,
                    &mut info,
                    action,
                    saved_mask,
                    thread_blocked,
                    deferral,
                ) {
                    Ok(()) => return Some(SignalReturnRoute::Suspended),
                    Err(NativeProcessError::GroupExitCustody) => {
                        return Some(machine.group_exit_custody(task));
                    }
                    Err(error) => {
                        return Some(SignalReturnRoute::Refused(Refusal::RetainDelivery(error)));
                    }
                }
            }
            Err(_) => {
                return force_delivery_fault(
                    task,
                    slot,
                    process,
                    frame,
                    fpstate,
                    machine,
                    SignalDeliveryFailure {
                        original: sig,
                        blocked: saved_mask,
                    },
                );
            }
        }
    }
    if slot
        .synchronous_fault()
        .is_some_and(|(signal, _, _, _)| signal == sig)
    {
        slot.clear_synchronous_fault();
    }
    commit_handler_stack(slot, stack, sp, interrupted_sp, action.flags.on_stack);
    let mask = policy::handler_block_mask(sig, action, thread_blocked);
    let _ =
        slot.store_blocked_then_read_pending(BlockedMask(mask.signals().bits()), slot.pending());
    None
}

fn commit_handler_stack(
    slot: &carrick_el1_abi::ThreadControlSlot,
    saved: carrick_syscall_abi::LinuxSignalStack,
    selected_sp: UserVa,
    interrupted_sp: UserVa,
    on_stack: bool,
) {
    if on_stack
        && selected_sp != interrupted_sp
        && (saved.ss_flags as u32 & carrick_syscall_abi::LINUX_SS_AUTODISARM as u32) != 0
    {
        slot.write_altstack(carrick_personality_linux::abi::thread::AltStack::DISABLED);
    }
}

struct SignalDeliveryFailure {
    original: Signal,
    blocked: SigBlockMask,
}

#[inline(never)]
fn select_checkpoint_delivery<'a, M, C, S>(
    slot: &carrick_el1_abi::ThreadControlSlot,
    process: &mut NativeProcessEntry<'_, 'a, M, C, S>,
    mut thread_blocked: SigBlockMask,
) -> (
    Option<
        super::native_process_signals::CheckpointDelivery<
            carrick_personality_linux::abi::signal::LinuxSiginfo,
        >,
    >,
    SigBlockMask,
    SigBlockMask,
    bool,
)
where
    M: Clone,
    C: ProcessContext,
    S: NativeProcessService<'a, C, Mm = M>,
{
    // Peek (do not consume) suspend_mask so a JobStopPark keeps the
    // temporary mask installed on `slot` and `saved_mask` armed (#4261 P0-1).
    let peeked_suspend = process.peek_suspend_mask();
    let Some(saved_mask) = peeked_suspend else {
        let selected = process
            .take_checkpoint_delivery_with_restore(thread_blocked, None)
            .map(|(delivery, _)| delivery);
        return (selected, thread_blocked, thread_blocked, true);
    };
    // A signal the wait's mask blocks is not this wait's: hand it on and start
    // the wait again (#4350).
    let temp_mask_restart = process.hand_on_blocked_signals() || process.is_temp_mask_restart();
    // Selection order: temp mask (SIGKILL -> forced -> OwedStop -> unblocked),
    // then restored mask only when NOT restarting an interrupted
    // rt_sigsuspend/ppoll/pselect6 across stop+continue.
    let mut restored_before_select = false;
    let saved_for_restore =
        (!temp_mask_restart && saved_mask != thread_blocked).then_some(saved_mask);
    let selected =
        match process.take_checkpoint_delivery_with_restore(thread_blocked, saved_for_restore) {
            Some((delivery, used_saved)) => {
                if used_saved {
                    let _ = process.take_suspend_mask();
                    slot.init_blocked(BlockedMask(saved_mask.signals().bits()));
                    thread_blocked = saved_mask;
                    restored_before_select = true;
                }
                Some(delivery)
            }
            None if saved_for_restore.is_some() => {
                let _ = process.take_suspend_mask();
                slot.init_blocked(BlockedMask(saved_mask.signals().bits()));
                thread_blocked = saved_mask;
                restored_before_select = true;
                process.take_checkpoint_delivery(saved_mask)
            }
            None => None,
        };
    (selected, saved_mask, thread_blocked, restored_before_select)
}

#[inline(never)]
fn park_checkpoint_stop<'a, M, C, S, A>(
    process: &mut NativeProcessEntry<'_, 'a, M, C, S>,
    frame: &mut <A::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
    machine: &mut A,
    stop: JobStopRequest,
) -> Option<SignalReturnRoute>
where
    M: Clone,
    C: ProcessContext,
    S: NativeProcessService<'a, C, Mm = M>,
    A: SignalMachine<C>,
{
    if !process.has_interrupted_child_wait()
        && let Some(arg0) = machine.take_forwarded_restart(frame)
    {
        let mut original = *process.resume_context();
        machine.sync_parked_context(frame, &mut original);
        original.set_syscall_return(arg0);
        let _ = process.retain_forwarded_restart(original);
    }
    machine.sync_parked_context(frame, process.resume_context_mut());
    match process.park_for_job_stop(stop) {
        Ok(JobStopPark::Parked) => Some(SignalReturnRoute::Suspended),
        Ok(JobStopPark::GroupExiting) => {
            let outcome = process.resume_terminal_user_return()?;
            Some(match outcome {
                LifecycleOutcome::Transferred {
                    progress: carrick_core::Served::Idle,
                    ..
                } => SignalReturnRoute::Suspended,
                LifecycleOutcome::Transferred { .. } => {
                    SignalReturnRoute::Refused(SignalReturnRefusal::TerminalTransferProgressed)
                }
                LifecycleOutcome::HostCustody => process.user_return_host_custody(),
                LifecycleOutcome::Returned { .. } | LifecycleOutcome::Redispatch => {
                    SignalReturnRoute::Refused(SignalReturnRefusal::TerminalReturnOutcome)
                }
            })
        }
        Ok(JobStopPark::Aborted) => None,
        Err(_) => Some(SignalReturnRoute::Refused(SignalReturnRefusal::JobStopPark)),
    }
}

#[inline(never)]
fn rewind_retained_wait<'a, M, C, S, A>(
    process: &mut NativeProcessEntry<'_, 'a, M, C, S>,
    frame: &mut <A::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
    machine: &mut A,
    wait: super::native_process_runtime::RetainedInterruptedWait<C>,
) -> bool
where
    M: Clone,
    C: ProcessContext,
    S: NativeProcessService<'a, C, Mm = M>,
    A: SignalMachine<C>,
{
    match wait.rerun {
        InterruptedRerun::Entry => match wait.words {
            Some(original) => machine.restart(frame, original.as_ref()),
            None => machine.restart_forwarded(frame).unwrap_or(true),
        },
        InterruptedRerun::RestartSyscall(block) => {
            if !machine.restart_block(frame, wait.words.as_deref()) {
                return false;
            }
            process.store_restart_block(block);
            true
        }
    }
}

fn force_delivery_fault<'a, M, C, S, A>(
    task: &CurrentTask,
    slot: &carrick_el1_abi::ThreadControlSlot,
    process: &mut NativeProcessEntry<'_, 'a, M, C, S>,
    frame: &mut <A::Backend as carrick_guest_arch::ArchTypes>::NativeFrame,
    fpstate: &[u8],
    machine: &mut A,
    failure: SignalDeliveryFailure,
) -> Option<SignalReturnRoute>
where
    M: Clone,
    C: ProcessContext,
    S: NativeProcessService<'a, C, Mm = M>,
    A: SignalMachine<C>,
{
    use SignalReturnRefusal as Refusal;
    let SignalDeliveryFailure { original, blocked } = failure;
    if let Some((_, code, address, _)) = slot.synchronous_fault() {
        // Match host synchronous injection: an unusable handler stack is
        // terminal SIGSEGV, including when the original fault was SIGBUS.
        slot.publish_synchronous_fault(Signal::SEGV, code, address);
        slot.synchronous_fault_default();
        return None;
    }
    if original == Signal::SEGV {
        return Some(match process.exit_with_signal(Signal::SEGV) {
            Ok(LifecycleOutcome::HostCustody) => process.user_return_host_custody(),
            Ok(_) => SignalReturnRoute::Suspended,
            Err(NativeFailure::GroupExitCustody) => machine.group_exit_custody(task),
            Err(_) => SignalReturnRoute::Refused(Refusal::TerminateExit),
        });
    }
    if process.force_sigsegv(blocked).is_err() {
        return Some(SignalReturnRoute::Refused(Refusal::ForceSigsegv));
    }
    let mask = blocked.signals().without(Signal::SEGV);
    let _ = slot.store_blocked_then_read_pending(BlockedMask(mask.bits()), slot.pending());
    deliver_signal_on_syscall_return(task, slot, process, frame, fpstate, machine)
}

#[cfg(test)]
mod altstack_tests {
    use super::*;
    use carrick_personality_linux::abi::thread::AltStack;

    #[test]
    fn caught_onstack_handler_disarms_only_after_switching_stacks() {
        let slot = carrick_el1_abi::ThreadControlSlot::new();
        let setting = AltStack {
            sp: 0x10_0000,
            size: 8192,
            flags: carrick_syscall_abi::LINUX_SS_AUTODISARM as u32,
        };
        slot.write_altstack(setting);
        let (_, saved) = carrick_personality_linux::signal::delivery_stack(
            setting,
            UserVa::new(0x20_0000),
            true,
        )
        .unwrap();
        commit_handler_stack(
            &slot,
            saved,
            UserVa::new(0x10_2000),
            UserVa::new(0x20_0000),
            true,
        );
        assert!(slot.read_altstack().is_disabled());
        let restored = carrick_personality_linux::signal::restored_altstack(
            saved,
            carrick_guest_arch::GuestIsa::Aarch64,
        )
        .unwrap();
        let flags = restored.flags;
        assert_eq!(flags, carrick_syscall_abi::LINUX_SS_AUTODISARM as u32);
    }

    #[test]
    fn production_deliver_signal_on_syscall_return_preserves_interrupted_sp_and_masks_daif() {
        use crate::native_process_runtime::host_test_support::{
            NativeSignalFixture, take_signal_copies,
        };
        use carrick_core_abi::{
            EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding, SnapshotGeneration,
        };
        use carrick_personality_linux::signal::arm;
        use zerocopy::FromBytes;

        let binding = ExecutionBinding {
            task: EntryTaskKey::from_raw(777),
            generation: SnapshotGeneration::from_raw(1),
            mm: EntryMmKey::from_raw(1),
            thread_generation: EntryThreadGeneration::from_raw(1),
        };
        let fixture = NativeSignalFixture::new(
            binding,
            EntryTaskKey::from_raw(777),
            carrick_core_abi::BirthSerial::of_task(
                carrick_sched_core::process::TaskSerial::from_raw_u64(5).unwrap(),
            ),
        );
        fixture.install_sigint_handler(false);

        let _ = take_signal_copies();
        let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
        queue
            .admit(carrick_el1_abi::ExternalSignalRecord::new(
                carrick_core_abi::EntryEventIdentity::from_binding(binding),
                binding,
                fixture.record(),
                carrick_el1_abi::SignalEventGeneration::new(core::num::NonZeroU64::MIN),
                carrick_signal_core::policy::Signal::from_number(2).unwrap(),
                carrick_el1_abi::ExternalSignalSource::Terminal,
            ))
            .unwrap();
        let mut frame = carrick_el1_abi::TrapFrame {
            elr: 0x40_0000,
            // Interrupted EL0 SPSR with Z+C flags (0x6000_0000) and internal EL0 DAIF (0x3c0).
            // Before the fix, deliver_signal_on_syscall_return -> setup_arm_signal_frame -> build
            // fails in arm::encode because 0x3c0 is rejected by validate_pstate, causing
            // deliver_signal_on_syscall_return to take force_delivery_fault (SIGSEGV) instead of
            // writing the handler frame!
            spsr: 0x6000_03c0,
            ..Default::default()
        };
        let (drained, route) = fixture.drain_and_deliver(&queue, &mut frame);
        assert_eq!(drained, 1);
        assert_eq!(
            route, None,
            "deliver_signal_on_syscall_return must deliver SIGINT to handler without faulting on internal DAIF"
        );
        let copies = take_signal_copies();
        assert_eq!(copies.len(), 1, "signal frame must be copied to user stack");
        let (_, bytes) = &copies[0];
        let built = arm::SignalFrame::ref_from_bytes(bytes).unwrap();
        let saved_sp = built.rt.ucontext.uc_mcontext.sp;
        let saved_pstate = built.rt.ucontext.uc_mcontext.pstate;
        assert_eq!(saved_sp, 0x40_0000);
        assert_eq!(saved_pstate, 0x6000_0000);
    }

    /// #4142: the shared `deliver_signal_on_syscall_return` path (used by both
    /// ARM EL1 and x86 CPL0) must deliver a pending handler signal when only
    /// `PENDING_HOST_KICK_BIT` is raised (so a preemption kick mid-checkpoint
    /// rewrites the user frame before bouncing to the host, preventing
    /// livelock), while still deferring delivery when real EL1 return work
    /// (`mark_pending_host_work`) is owed.
    #[test]
    fn production_deliver_signal_on_syscall_return_delivers_under_host_kick_and_defers_under_return_work()
     {
        use crate::native_process_runtime::host_test_support::{
            NativeSignalFixture, take_signal_copies,
        };
        use carrick_core_abi::{
            EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding, SnapshotGeneration,
        };

        let make_fixture = |tid: u64, serial: u64| {
            let binding = ExecutionBinding {
                task: EntryTaskKey::from_raw(tid),
                generation: SnapshotGeneration::from_raw(1),
                mm: EntryMmKey::from_raw(1),
                thread_generation: EntryThreadGeneration::from_raw(1),
            };
            let fixture = NativeSignalFixture::new(
                binding,
                EntryTaskKey::from_raw(tid),
                carrick_core_abi::BirthSerial::of_task(
                    carrick_sched_core::process::TaskSerial::from_raw_u64(serial).unwrap(),
                ),
            );
            fixture.install_sigint_handler(false);
            let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
            queue
                .admit(carrick_el1_abi::ExternalSignalRecord::new(
                    carrick_core_abi::EntryEventIdentity::from_binding(binding),
                    binding,
                    fixture.record(),
                    carrick_el1_abi::SignalEventGeneration::new(core::num::NonZeroU64::MIN),
                    carrick_signal_core::policy::Signal::from_number(2).unwrap(),
                    carrick_el1_abi::ExternalSignalSource::Terminal,
                ))
                .unwrap();
            (fixture, queue)
        };

        // Positive case: asynchronous host boundary kick alone lets delivery
        // finish while keeping `has_pending_host_work()` true for the return
        // vector's host bounce.
        let (kick_fixture, kick_queue) = make_fixture(778, 6);
        kick_fixture.task().linux.mark_pending_host_kick();
        assert!(kick_fixture.task().linux.has_pending_host_work());
        assert!(!kick_fixture.task().linux.has_owed_return_work());
        let _ = take_signal_copies();
        let mut kick_frame = carrick_el1_abi::TrapFrame {
            elr: 0x40_1000,
            spsr: 0x6000_03c0,
            ..Default::default()
        };
        let (drained, route) =
            kick_fixture.drain_and_deliver_with_doorbell(&kick_queue, &mut kick_frame);
        assert_eq!(drained, 1);
        assert_eq!(route, None);
        assert_eq!(
            take_signal_copies().len(),
            1,
            "deliver_signal_on_syscall_return must write the signal frame under an owed host kick"
        );
        assert_ne!(
            kick_frame.elr, 0x40_1000,
            "handler PC must replace the interrupted PC before the kick boundary exits"
        );
        assert!(
            kick_fixture.task().linux.has_pending_host_work(),
            "host kick doorbell must remain set so EL1 still bounces to the host before EL0 runs"
        );
        if let Some(doorbell) = kick_fixture.task().linux.take_host_work_doorbell() {
            doorbell.settled();
        }

        // Negative case: real EL1 return work (`mark_pending_host_work`) still
        // defers signal delivery so unsettled completion work is never bypassed.
        let (work_fixture, work_queue) = make_fixture(779, 7);
        work_fixture.task().linux.mark_pending_host_kick();
        work_fixture.task().linux.mark_pending_host_work();
        assert!(work_fixture.task().linux.has_owed_return_work());
        let _ = take_signal_copies();
        let mut work_frame = carrick_el1_abi::TrapFrame {
            elr: 0x40_2000,
            spsr: 0x6000_03c0,
            ..Default::default()
        };
        let (drained, route) =
            work_fixture.drain_and_deliver_with_doorbell(&work_queue, &mut work_frame);
        assert_eq!(drained, 1);
        assert_eq!(route, None);
        assert!(
            take_signal_copies().is_empty(),
            "real owed return work must still defer signal delivery"
        );
        assert_eq!(
            work_frame.elr, 0x40_2000,
            "deferred delivery must leave the interrupted PC untouched"
        );
        if let Some(doorbell) = work_fixture.task().linux.take_host_work_doorbell() {
            doorbell.settled();
        }
    }
}
