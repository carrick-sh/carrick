//! The soft A64 carrier seat (#3631, L2a): the soft AArch64 CPU behind the
//! shared [`CarrierExecutor`](super::CarrierExecutor)'s seat and binding
//! traits, so the executor that runs KVM x86 and soft x86 runs it too.
//!
//! - [`SoftA64Seat`] is the [`CarrierSeat`] and [`ForwardSeat`]: it owns the
//!   carrier's engine (the soft vCPU, its stage 2 and its stage-1 tables) and
//!   names the one task loaded on it. Every guest entry goes through the
//!   executor's [`ArmedKick`] (`Aarch64EngineCore::next_syscall_armed`).
//! - [`SoftA64TaskBinding`] is the [`IsaTaskBinding`]: it composes the ARM
//!   load identity ([`Aarch64LoadIdentity`]) every ARM binding checks, and
//!   loads and saves the image through the engine.
//!
//! The soft carrier has one seat (s3b-plan 2.4): slot 0. Its stage 1 is the
//! engine's own, so the identity carries no HVPatch stage-1 lease.
//!
//! - [`SoftA64ExitService`] is what a stop means: a forwarded syscall
//!   settles through the shared forward core, and a blocking one parks the
//!   task on its owned continuation and releases the seat (#3631 L3).
//!
//! No production pool assembles this seat yet (#3631 L2b-2): a soft A64 run
//! still goes through `run_single_process`.
#![allow(
    dead_code,
    reason = "the soft root's production pool driver lands in #3631 L2b-2"
)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use carrick_guest_arch::CpuId;
use carrick_guest_arch::carrier_capabilities::CarrierCapabilities;
use carrick_hal::ThreadedEngine;
use carrick_hal::threaded::GuestCpuState;
use carrick_hal::{ArmedKick, RawSyscall, SyscallTrap, TrapError};
use carrick_kernel::dispatch::SyscallRequest;
use carrick_kernel::kernel::objects::{
    ExecutionGeneration, MigratableTaskState, ThreadExecutionLease, ThreadKey,
};
use carrick_kernel::kernel::{KernelContext, KernelTaskBinding};
use carrick_softcpu_aarch64_host::{HostBlockRunner, SoftA64Kick, SoftAarch64Engine};

use super::aarch64::Aarch64LoadIdentity;
use super::forward::{
    ForwardBinding, ForwardDecision, ForwardDisposition, ForwardRequest, ForwardSeat,
    GuestDeathSignal, GuestExitStatus, GuestTerminal, HostAliasForward, HostContextCrossing,
    RetainedForwardSlot, SeatForwardHost, SeatServed, SharedForwardHost, block_bound_forward,
    resume_retained_forward, serve_seat_forward, settle_dispatched,
};
use super::{
    CarrierSeat, CarrierSeatFactory, IdleStop, IsaExitService, IsaTaskBinding, Lane,
    LoadedHostIngress, LoadedStop,
};
use crate::vcpu_loop::executor::{
    ExecutorExit, ExecutorSubmissionContext, PersistentTaskBinding, TaskLoadIdentity,
};
use crate::vcpu_loop::executor::{TaskBindingDirectory, TaskBindingResolver};
use crate::vcpu_loop::signal_ingress_producer::{
    HostIngressTarget, HostSignalEntryAction, HostSignalIngressProducer,
};
use carrick_kernel::kernel::{Scheduler, SubmissionAuthority};

/// The soft carrier's one seat (s3b-plan 2.4).
pub(crate) const SOFT_A64_SEAT_SLOT: usize = 0;

/// The soft A64 vCPU a seat enters.
pub(crate) type SoftA64Cpu = carrick_softcpu_aarch64_host::SoftAarch64Vcpu<HostBlockRunner>;

/// One task as the soft seat knows it: its Kernel thread and its load
/// identity. Two threads of one address space share the identity, so the
/// thread tells them apart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SoftA64Task {
    thread: ThreadKey,
    identity: TaskLoadIdentity,
}

/// What one armed entry of the loaded task stopped on: the engine's next
/// syscall (`None`: a kick or another boundary the lane decides on).
pub(crate) struct SoftA64Stop {
    pub(crate) next: Result<Option<RawSyscall>, TrapError>,
}

/// The idle peer's stop. The soft seat has no idle peer until the zone
/// joins the pool (L2b), so no idle entry is ever made.
pub(crate) enum SoftA64NoIdle {}

/// Hands the carrier's one engine to the seat claimed for slot 0.
pub(crate) struct SoftA64SeatFactory {
    engine: Mutex<Option<SoftAarch64Engine<HostBlockRunner>>>,
}

impl SoftA64SeatFactory {
    pub(crate) fn new(engine: SoftAarch64Engine<HostBlockRunner>) -> Self {
        Self {
            engine: Mutex::new(Some(engine)),
        }
    }
}

impl CarrierSeatFactory for SoftA64SeatFactory {
    type Seat = SoftA64Seat;

    fn claim(&self, slot: usize) -> Result<SoftA64Seat, TrapError> {
        if slot != SOFT_A64_SEAT_SLOT {
            return Err(TrapError::Hypervisor(format!(
                "the soft A64 carrier has one seat (slot {SOFT_A64_SEAT_SLOT}); slot {slot} refused"
            )));
        }
        let engine = self
            .engine
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 seat factory poisoned".into()))?
            .take()
            .ok_or_else(|| TrapError::Hypervisor("the soft A64 seat was already claimed".into()))?;
        Ok(SoftA64Seat {
            engine,
            loaded: None,
        })
    }
}

/// The soft carrier's bound seat: its engine and the task loaded on it.
pub(crate) struct SoftA64Seat {
    engine: SoftAarch64Engine<HostBlockRunner>,
    loaded: Option<SoftA64Task>,
}

impl SoftA64Seat {
    /// Refuse an operation on a task the seat does not hold.
    fn holding(&self, task: SoftA64Task, operation: &str) -> Result<(), TrapError> {
        if self.loaded == Some(task) {
            Ok(())
        } else {
            Err(TrapError::Hypervisor(format!(
                "soft A64 seat refused {operation} for {task:?}: it holds {:?}",
                self.loaded
            )))
        }
    }
}

impl CarrierSeat for SoftA64Seat {
    type TaskId = SoftA64Task;
    type Cpu = SoftA64Cpu;
    type Factory = SoftA64SeatFactory;
    type Stopped = SoftA64Stop;
    type IdleStopped = SoftA64NoIdle;

    fn physical_slot(&self) -> Option<CpuId> {
        Some(CpuId::new(SOFT_A64_SEAT_SLOT as u32))
    }

    /// The soft seat runs only its loaded task.
    fn can_save_loaded_leader(&self, task: SoftA64Task) -> Result<bool, TrapError> {
        self.holding(task, "a leader save")?;
        Ok(true)
    }

    fn prepare_entry(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    fn arm_loaded_kick(
        &mut self,
        task: SoftA64Task,
        kick: &SoftA64Kick,
    ) -> Result<ArmedKick<SoftA64Cpu>, TrapError> {
        self.holding(task, "a loaded arm")?;
        ArmedKick::arm(self.engine.vcpu_mut(), kick)
    }

    fn run_loaded(
        &mut self,
        task: SoftA64Task,
        armed: &ArmedKick<SoftA64Cpu>,
    ) -> Result<SoftA64Stop, TrapError> {
        self.holding(task, "a loaded entry")?;
        Ok(SoftA64Stop {
            next: self.engine.next_syscall_armed(armed),
        })
    }

    fn reset_for_shutdown(&mut self, task: SoftA64Task) -> Result<(), TrapError> {
        self.holding(task, "a shutdown reset")?;
        self.loaded = None;
        Ok(())
    }

    fn audit_boundary(&mut self) -> Result<(), TrapError> {
        match self.loaded {
            None => Ok(()),
            Some(task) => Err(TrapError::Hypervisor(format!(
                "soft A64 seat still holds {task:?} between two loads"
            ))),
        }
    }

    fn is_idle_peer_slot(&self) -> bool {
        false
    }

    fn arm_idle_kick(&mut self, _kick: &SoftA64Kick) -> Result<ArmedKick<SoftA64Cpu>, TrapError> {
        Err(TrapError::Hypervisor(
            "the soft A64 seat has no idle peer to arm".into(),
        ))
    }

    fn run_idle_peer(
        &mut self,
        _armed: &ArmedKick<SoftA64Cpu>,
    ) -> Result<SoftA64NoIdle, TrapError> {
        Err(TrapError::Hypervisor(
            "the soft A64 seat has no idle peer to enter".into(),
        ))
    }
}

/// The token of one stopped forward on the soft seat: the syscall the
/// engine surfaced and still owes a return.
#[derive(Debug)]
pub(crate) struct SoftA64ForwardFrame {
    number: u64,
}

impl SoftA64ForwardFrame {
    /// The frame of `syscall`, the engine's pending one.
    pub(crate) fn of(syscall: &RawSyscall) -> Self {
        Self {
            number: syscall.native_number.0,
        }
    }

    /// Refuse a frame that is not the engine's pending syscall: the engine
    /// owes a return (its resume PC is set until `complete_syscall`) and
    /// the call it owes is this frame's.
    fn check_pending(&self, seat: &SoftA64Seat) -> Result<(), TrapError> {
        let owed = seat.engine.pending_resume_pc().is_some();
        let pending = seat.engine.last_syscall_nr();
        if owed && pending == Some(self.number) {
            Ok(())
        } else {
            Err(TrapError::Hypervisor(format!(
                "soft A64 forward frame for syscall {} is not the engine's pending {pending:?} (return owed: {owed})",
                self.number
            )))
        }
    }
}

/// Soft A64 has no host readiness request: every wait it parks on is the
/// Kernel's own.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SoftA64NoReadiness {}

impl ForwardSeat for SoftA64Seat {
    type Frame = SoftA64ForwardFrame;
    type Venue<'a> = SoftAarch64Engine<HostBlockRunner>;

    fn complete_forward(
        &mut self,
        task: SoftA64Task,
        frame: SoftA64ForwardFrame,
        value: i64,
    ) -> Result<(), TrapError> {
        self.holding(task, "a forward completion")?;
        frame.check_pending(self)?;
        self.engine.complete_syscall(value)
    }

    fn with_retained_forward<R>(
        &mut self,
        task: SoftA64Task,
        frame: &SoftA64ForwardFrame,
        service: impl FnOnce(&mut SoftAarch64Engine<HostBlockRunner>) -> Result<R, TrapError>,
    ) -> Result<R, TrapError> {
        self.holding(task, "a retained forward")?;
        frame.check_pending(self)?;
        service(&mut self.engine)
    }
    /// `prctl(PR_SET_MEM_MODEL)` on the soft vCPU, as `SoftRootLane` serves
    /// it today.
    fn set_memory_model(&mut self, task: SoftA64Task, tso: bool) -> Result<SeatServed, TrapError> {
        self.holding(task, "a memory-model edit")?;
        self.engine.set_memory_model(tso)?;
        Ok(SeatServed::Return(0))
    }

    /// Install the alias in the engine's stage 2 and stage 1 through the
    /// neutral carrier installer `SoftRootLane` uses. The seat has no zone
    /// participation of its own yet (L2b-2), so the installer takes the
    /// dispatcher's mutation directly.
    fn map_host_alias(
        &mut self,
        task: SoftA64Task,
        host: SeatForwardHost<'_>,
        alias: HostAliasForward,
    ) -> Result<SeatServed, TrapError> {
        self.holding(task, "a host alias")?;
        let HostAliasForward {
            transaction,
            va,
            ipa,
            len,
            success_retval,
            payload,
            backing,
            prot,
            prot_none,
        } = alias;
        carrick_kernel::dispatch::carrier_loop::install_host_alias_with_inventory(
            &mut self.engine,
            host.dispatcher,
            None,
            host.context,
            transaction,
            va,
            ipa,
            len,
            &payload,
            backing,
            prot,
            prot_none,
            success_retval,
        )
        .map(SeatServed::Return)
        .map_err(TrapError::Hypervisor)
    }
}

/// One soft A64 task's binding: its ARM load identity, its Kernel thread,
/// and the forward it keeps while parked.
pub(crate) struct SoftA64TaskBinding {
    load: Aarch64LoadIdentity,
    thread: ThreadKey,
    exec_transferred: AtomicBool,
    kernel_binding: KernelTaskBinding,
    retained: RetainedForwardSlot<SoftA64ForwardFrame, SoftA64NoReadiness>,
    futex: Arc<carrick_thread::thread::FutexTable>,
}

impl SoftA64TaskBinding {
    /// The binding of `context`'s thread, whose published image is `state`.
    pub(crate) fn new(
        context: &KernelContext,
        state: &MigratableTaskState,
    ) -> Result<Self, TrapError> {
        let identity = TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm: context.shared().mm().id(),
            asid_generation: state.asid_generation,
        };
        // The state's generation must be the one its CPU snapshot was
        // stamped with: a binding never derives its authority from the
        // state it is validating alone.
        if state.cpu.task_identity() != (identity.mm.raw(), identity.asid_generation) {
            return Err(TrapError::Hypervisor(format!(
                "soft A64 binding rejected stale MM/ASID generation: state {:?}/{}, CPU {:?}",
                identity.mm,
                identity.asid_generation,
                state.cpu.task_identity()
            )));
        }
        let load = Aarch64LoadIdentity::engine_owned_stage1(identity);
        load.validate_state(state)?;
        Ok(Self {
            load,
            thread: context.thread().key(),
            exec_transferred: AtomicBool::new(false),
            kernel_binding: context.task_binding(),
            retained: RetainedForwardSlot::default(),
            futex: Arc::new(carrick_thread::thread::FutexTable::new()),
        })
    }
}

impl PersistentTaskBinding for SoftA64TaskBinding {
    fn load_identity(&self) -> TaskLoadIdentity {
        self.load.identity()
    }

    fn validate_task_state(&self, state: &MigratableTaskState) -> Result<(), TrapError> {
        self.load.validate_state(state)
    }
}

impl IsaTaskBinding<SoftA64Seat> for SoftA64TaskBinding {
    type Service = SoftA64ExitService;
    type SavedSide = ();

    fn task(&self) -> SoftA64Task {
        SoftA64Task {
            thread: self.thread,
            identity: self.load.identity(),
        }
    }

    fn thread(&self) -> ThreadKey {
        self.thread
    }

    fn is_exec_transferred(&self) -> bool {
        self.exec_transferred.load(Ordering::Acquire)
    }

    /// The lease must be this binding's address space at its generation,
    /// and the image this binding's: then the engine takes it.
    fn load_image(
        &self,
        seat: &mut SoftA64Seat,
        lease: &ThreadExecutionLease,
        state: &MigratableTaskState,
    ) -> Result<(), TrapError> {
        if let Some(held) = seat.loaded {
            return Err(TrapError::Hypervisor(format!(
                "soft A64 seat refused a load while it holds {held:?}"
            )));
        }
        let identity = self.load.identity();
        let (mm, asid_generation) = lease.task_state_authority().map_err(|error| {
            TrapError::Hypervisor(format!("soft A64 load lease has no task state: {error:?}"))
        })?;
        if (mm, asid_generation) != (identity.mm, identity.asid_generation) {
            return Err(TrapError::Hypervisor(format!(
                "soft A64 load lease names {mm:?}/{asid_generation}, not the binding's {:?}/{}",
                identity.mm, identity.asid_generation
            )));
        }
        self.load.validate_state(state)?;
        seat.engine
            .overlay_task_state_on_live_executor(&state.cpu)?;
        seat.loaded = Some(self.task());
        Ok(())
    }

    fn save_image(
        &self,
        seat: &mut SoftA64Seat,
        task: SoftA64Task,
    ) -> Result<(GuestCpuState, ()), TrapError> {
        seat.holding(task, "a save")?;
        if task != self.task() {
            return Err(TrapError::Hypervisor(format!(
                "soft A64 binding of {:?} refused to save {task:?}",
                self.task()
            )));
        }
        let cpu = seat.engine.snapshot_task_state_from_live_executor()?;
        seat.loaded = None;
        Ok((cpu, ()))
    }

    fn commit_saved(&self, (): ()) -> Result<(), TrapError> {
        Ok(())
    }
}

impl ForwardBinding<SoftA64Seat> for SoftA64TaskBinding {
    type Readiness = SoftA64NoReadiness;

    fn retained(&self) -> &RetainedForwardSlot<SoftA64ForwardFrame, SoftA64NoReadiness> {
        &self.retained
    }

    fn futex(&self) -> &Arc<carrick_thread::thread::FutexTable> {
        &self.futex
    }

    fn fresh_context(&self) -> Result<KernelContext, TrapError> {
        self.kernel_binding
            .capture(self.thread.tid)
            .map_err(|error| {
                TrapError::Hypervisor(format!("soft A64 task binding became stale: {error}"))
            })
    }
}

/// What a soft A64 stop means (#3631 L2b-1 and L3). A forwarded syscall is
/// dispatched once under the loaded task's own context and settled through
/// the shared forward core, as on KVM x86 and soft x86: it returns, ends the
/// run, edits the seat, or parks the task on its owned continuation
/// ([`block_bound_forward`]), which releases the seat. The parked task's
/// resume is the shared [`resume_retained_forward`].
///
/// Still refused, typed, until the soft root's driver joins the pool
/// (#3631 L2b-2): EL0 faults and exec retargets. No
/// production pool assembles this service yet.
pub(crate) struct SoftA64ExitService {
    host: SharedForwardHost,
    capabilities: CarrierCapabilities,
    external_signals: HostSignalIngressProducer,
}

impl SoftA64ExitService {
    fn unserved(what: &str) -> TrapError {
        TrapError::Hypervisor(format!(
            "the soft A64 exit service does not serve {what} yet (#3631 L2b)"
        ))
    }

    /// End the run with `disposition`'s terminal, or complete the stopped
    /// `frame` with its value.
    fn settle_immediate(
        lane: &mut Lane<SoftA64Seat, SoftA64TaskBinding>,
        task: SoftA64Task,
        frame: SoftA64ForwardFrame,
        disposition: ForwardDisposition,
    ) -> Result<ExecutorExit, TrapError> {
        let value = match disposition {
            ForwardDisposition::Return(value) => value,
            ForwardDisposition::Refused(errno) => errno.guest_retval(),
            ForwardDisposition::Exit(status) => {
                lane.publish_exit(GuestTerminal::Exited(status))?;
                return Ok(ExecutorExit::Exited);
            }
            ForwardDisposition::Signaled(signal) => {
                lane.publish_exit(GuestTerminal::Signaled(signal))?;
                return Ok(ExecutorExit::Exited);
            }
        };
        lane.seat_mut().complete_forward(task, frame, value)?;
        lane.loaded_syscall_boundary()
    }

    /// Serve the loaded task's stopped syscall `raw`.
    fn service_syscall(
        &mut self,
        lane: &mut Lane<SoftA64Seat, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        mut raw: RawSyscall,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let mut dispatcher = self
            .host
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
        // EL1 served the call in ring, or hands back its original first
        // argument for the host to serve.
        match carrick_kernel::el1_delegation::settle_el1_boundary_for(
            SOFT_A64_SEAT_SLOT,
            &dispatcher,
        ) {
            Some(carrick_el1_abi::ServedBoundary::Completed) => {
                drop(dispatcher);
                let frame = SoftA64ForwardFrame::of(&raw);
                let value = raw.args[0] as i64;
                lane.seat_mut().complete_forward(task, frame, value)?;
                return lane.loaded_syscall_boundary();
            }
            Some(
                carrick_el1_abi::ServedBoundary::ReplayOriginal { x0 }
                | carrick_el1_abi::ServedBoundary::ForwardOriginal { x0 },
            ) => {
                let orig = carrick_el1_abi::get_orig_arg0(SOFT_A64_SEAT_SLOT);
                raw.args[0] = if orig != 0 { orig } else { x0 };
            }
            None => {}
        }
        let frame = SoftA64ForwardFrame::of(&raw);
        let refusal = lane
            .seat_mut()
            .with_retained_forward(task, &frame, |engine| {
                Ok(carrick_softcpu_aarch64_host::soft_capability_refusal(
                    &self.capabilities,
                    &raw,
                    engine,
                ))
            })?;
        if let Some(errno) = refusal {
            drop(dispatcher);
            self.host
                .reporter
                .record(carrick_kernel::compat::CompatEvent::partial_syscall(
                    raw.number.0,
                    format!("aarch64_native_{}", raw.native_number.0),
                    carrick_kernel::compat::SyscallArgs::new(raw.args),
                    "soft_a64_capability_refused",
                ));
            return Self::settle_immediate(lane, task, frame, ForwardDisposition::Refused(errno));
        }
        let context = binding.fresh_context()?;
        let request = SyscallRequest::from_raw(raw);
        let reporter = &self.host.reporter;
        let outcome = lane
            .seat_mut()
            .with_retained_forward(task, &frame, |engine| {
                dispatcher
                    .dispatch(&context, request, engine, reporter)
                    .map_err(|error| {
                        TrapError::Hypervisor(format!("dispatch soft A64 syscall: {error}"))
                    })
            })?;
        // The soft seat runs only the bound root, on the lease this lane
        // holds: it is the owner, and it may park.
        let decision = match settle_dispatched(
            outcome,
            HostContextCrossing::Owner { may_park: true },
            raw.native_number.0,
            ForwardRequest::Syscall(request),
        )? {
            Ok(decision) => decision,
            Err(refusal) => {
                self.host.stats.record_authority_refusal(refusal)?;
                return Err(TrapError::Hypervisor(refusal.to_string()));
            }
        };
        let disposition = match decision {
            ForwardDecision::Immediate(disposition) => disposition,
            ForwardDecision::Seat(forward) => serve_seat_forward(
                lane.seat_mut(),
                task,
                SeatForwardHost {
                    dispatcher: &mut dispatcher,
                    context: &context,
                },
                forward,
                &self.host.stats,
            )?,
            ForwardDecision::Blocked(request, outcome) => {
                drop(dispatcher);
                // The task parks on its own lease with the stopped call
                // retained; the worker saves it and the seat is free.
                return block_bound_forward::<SoftA64Seat, _>(
                    binding.as_ref(),
                    submission,
                    request,
                    *outcome,
                    Some(frame),
                );
            }
            ForwardDecision::HostFile { .. } => {
                return Err(TrapError::Hypervisor(
                    "a soft A64 syscall settled as a host-file record".into(),
                ));
            }
        };
        drop(dispatcher);
        Self::settle_immediate(lane, task, frame, disposition)
    }
}

impl IsaExitService<SoftA64Seat, SoftA64TaskBinding> for SoftA64ExitService {
    /// The run's forward host, and the carrier capability profile the soft
    /// root lane refuses calls against.
    type Shared = (SharedForwardHost, CarrierCapabilities);
    type RunExit = GuestTerminal;
    type Ingress = LoadedHostIngress;

    fn create((host, capabilities): &(SharedForwardHost, CarrierCapabilities)) -> Self {
        Self {
            host: host.clone(),
            capabilities: *capabilities,
            external_signals: HostSignalIngressProducer::new(),
        }
    }

    /// The boundary before an entry, as the soft root lane takes it: settle
    /// the host-work doorbell EL1 or an owed kick rang (EL1 stopped
    /// mid-operation re-enters first), then publish one host signal to the
    /// loaded task through the shared ingress producer, as x86 CPL0 does.
    fn publish_ingress(
        &mut self,
        lane: &mut Lane<SoftA64Seat, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        _generation: ExecutionGeneration,
    ) -> Result<LoadedHostIngress, TrapError> {
        lane.seat().holding(task, "a host ingress")?;
        let context = binding.fresh_context()?;
        let host_signal = {
            let dispatcher = self
                .host
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
            let engine = &lane.seat().engine;
            if !engine.el1_operation_suspended()
                && let Some(slot) = engine.mailbox_slot()
            {
                carrick_kernel::el1_delegation::settle_pending_host_work_for(slot, &dispatcher);
            }
            Arc::clone(&dispatcher.host_signal)
        };
        let target = HostIngressTarget::from_context(&context);
        if let Some(queue) = carrick_el1_abi::signal_ingress_host() {
            self.external_signals
                .publish(queue, target, |tid| host_signal.take_pending_event_for(tid))
                .map_err(|error| {
                    TrapError::Hypervisor(format!("soft A64 host signal ingress: {error:?}"))
                })?;
        }
        Ok(LoadedHostIngress {
            context,
            target,
            host_signal,
        })
    }

    /// The parked task holds a CPU again: its continuation's completion
    /// folds under the retained frame and completes the stopped call, or
    /// parks it again (the shared [`resume_retained_forward`]). Soft A64
    /// has no host readiness request to sample.
    fn resume_blocked(
        &mut self,
        lane: &mut Lane<SoftA64Seat, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let host = self.host.host();
        resume_retained_forward(
            lane,
            binding.as_ref(),
            task,
            host,
            submission,
            |_, readiness| match readiness {},
        )
    }

    fn signal_pending_at_entry(
        &self,
        _lane: &Lane<SoftA64Seat, SoftA64TaskBinding>,
        ingress: &LoadedHostIngress,
    ) -> bool {
        ingress.entry_action(&self.external_signals) == HostSignalEntryAction::RepublishBeforeEntry
    }

    /// A host signal the ingress could not publish yet is owed to EL1's next
    /// boundary: the pending host-work bit makes the entry leave there.
    fn entering_loaded(
        &mut self,
        _lane: &mut Lane<SoftA64Seat, SoftA64TaskBinding>,
        ingress: &mut LoadedHostIngress,
    ) -> Result<(), TrapError> {
        if ingress.entry_action(&self.external_signals)
            == HostSignalEntryAction::MarkPendingHostWorkAndEnter
        {
            carrick_el1_abi::mark_pending_host_work(SOFT_A64_SEAT_SLOT);
        }
        Ok(())
    }

    fn service_loaded_stop(
        &mut self,
        lane: &mut Lane<SoftA64Seat, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        _generation: ExecutionGeneration,
        _ingress: LoadedHostIngress,
        stopped: SoftA64Stop,
        _exited: usize,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<LoadedStop, TrapError> {
        let raw = match stopped.next {
            Ok(Some(raw)) => raw,
            // The entry returned on its kick, or at a boundary that owes
            // the guest nothing: the lane's reschedule rule decides.
            Ok(None) => return Ok(LoadedStop::Kick),
            // The in-ring root owner retired the process: its terminal
            // status is the run's result.
            Err(TrapError::NativeRootExit { status }) => {
                let (code, signal) = carrick_kernel::run_result::native_terminal_exit(status)
                    .ok_or_else(|| {
                        TrapError::Hypervisor(format!(
                            "soft A64 root exit status {status:?} exceeds the result domain"
                        ))
                    })?;
                let terminal = match signal {
                    Some(signal) => GuestTerminal::Signaled(GuestDeathSignal::from_linux(signal)?),
                    None => GuestTerminal::Exited(GuestExitStatus::from_linux_code(code)),
                };
                lane.publish_exit(terminal)?;
                return Ok(LoadedStop::Settled(ExecutorExit::Exited));
            }
            Err(error) => return Err(Self::unserved(&format!("the stop {error}"))),
        };
        self.service_syscall(lane, binding, task, raw, submission)
            .map(LoadedStop::Settled)
    }

    fn service_idle_stop(
        &mut self,
        _lane: &mut Lane<SoftA64Seat, SoftA64TaskBinding>,
        stopped: SoftA64NoIdle,
    ) -> Result<IdleStop, TrapError> {
        match stopped {}
    }

    fn retarget_loaded_exec(
        &mut self,
        _seat: &mut SoftA64Seat,
        _predecessor: &Arc<SoftA64TaskBinding>,
        _successor: &Arc<SoftA64TaskBinding>,
    ) -> Result<(), TrapError> {
        Err(Self::unserved("an exec retarget"))
    }
}

/// The soft A64 pool's binding directory: the neutral directory's lookups.
/// Soft A64 has no exec yet, so an exec replacement is the resolver's
/// default typed refusal.
impl TaskBindingResolver<SoftA64TaskBinding> for TaskBindingDirectory<SoftA64TaskBinding> {
    fn install_scheduler(self: &Arc<Self>, scheduler: &Arc<Scheduler>) -> Result<(), TrapError> {
        TaskBindingDirectory::install_scheduler(self, scheduler)
    }

    fn resolve(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Result<Arc<SoftA64TaskBinding>, TrapError> {
        self.resolve_active(thread, generation)
    }

    fn take_submission_authority(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
    ) -> Option<SubmissionAuthority> {
        self.take_authority(thread, generation)
    }

    fn restore_submission_authority(
        &self,
        authority: SubmissionAuthority,
    ) -> Result<(), SubmissionAuthority> {
        self.restore_authority(authority)
    }

    fn retire(&self, thread: ThreadKey, generation: ExecutionGeneration) {
        TaskBindingDirectory::retire(self, thread, generation);
    }
}

#[cfg(test)]
mod tests;
