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
//! - [`run_soft_a64_root`] is the production soft A64 run (#3631 L2b-2):
//!   the shared soft root boot, then the root's pool over this seat,
//!   binding and service, as KVM x86 and soft x86 run theirs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use carrick_aarch64::{Aarch64Vcpu as _, Aarch64Vmm as _};
use carrick_guest_arch::CpuId;
use carrick_guest_arch::carrier_capabilities::CarrierCapabilities;
use carrick_hal::ThreadedEngine;
use carrick_hal::threaded::GuestCpuState;
use carrick_hal::{ArmedKick, RawSyscall, SyscallTrap, TrapError};
use carrick_kernel::dispatch::SyscallRequest;
use carrick_kernel::dispatch::carrier_loop::{
    ResidentSlotLoaded, SingleCarrierHandbackWait, ZoneStopCause,
};
use carrick_kernel::dispatch::mem::fault::UnresolvedHostPage;
use carrick_kernel::kernel::objects::{
    ExecutionGeneration, MigratableTaskState, ThreadExecutionLease, ThreadKey,
};
use carrick_kernel::kernel::{KernelContext, KernelTaskBinding};
use carrick_sched_core::HomeRest;
use carrick_softcpu_aarch64_host::{
    HostBlockRunner, SoftA64Kick, SoftAarch64Engine, SoftEl0FaultVerdict, SoftFaultTermination,
    SoftNativeService, SoftProcessRun, SoftRunTally, SoftSeatCarrier, SoftSeatView, SoftZone,
    SoftZoneExit, serve_soft_el0_fault, soft_native_signal_checkpoint, soft_root_entry_verdict,
};

use super::aarch64::Aarch64LoadIdentity;
use super::forward::{
    ForwardAction, ForwardBinding, ForwardDecision, ForwardDisposition, ForwardRequest,
    ForwardSeat, GuestDeathSignal, GuestExitStatus, GuestTerminal, HostAliasForward,
    HostContextCrossing, RetainedDeferred, RetainedForwardSlot, SeatForwardHost, SeatServed,
    SharedForwardHost, ZoneFutexWaitForward, block_bound_forward, lower_forwarded_outcome,
    resume_retained_forward, serve_seat_forward, serve_shared_futex, settle_dispatched,
};
use super::{
    CarrierSeat, CarrierSeatFactory, IdleRootExit, IsaTaskBinding, Lane, LoadedHostIngress,
    LoadedSeat, ParkedContextCodec, ServicedStop,
};
use crate::vcpu_loop::executor::service::{ExecutionStop, IsaLeaf, Stopped};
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

use carrick_softcpu_aarch64_host::SpawnExecutor;

pub(crate) trait PoolExecutor:
    SpawnExecutor<Error: std::fmt::Debug, Code: Send + Sync> + Send + 'static
{
}
impl<X: SpawnExecutor<Error: std::fmt::Debug, Code: Send + Sync> + Send + 'static> PoolExecutor
    for X
{
}

/// The soft A64 vCPU a seat enters.
pub(crate) type SoftA64Cpu<X = HostBlockRunner> = carrick_softcpu_aarch64_host::SoftAarch64Vcpu<X>;

/// One task as the soft seat knows it: its Kernel thread and its load
/// identity. Two threads of one address space share the identity, so the
/// thread tells them apart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SoftA64Task {
    thread: ThreadKey,
    identity: TaskLoadIdentity,
}

/// Errors that end the soft A64 run unconditionally (never dropped on a
/// parked, requeued, switched, or idle stop and never wrapped as unserved).
fn is_fatal_stop_error(error: &TrapError) -> bool {
    !matches!(
        error,
        TrapError::EL0Fault { .. } | TrapError::NativeRootExit { .. }
    )
}

/// Mirror HVF's `CARRICK_LAST_FATAL` record for a soft A64 EL1 fatal without
/// aborting so `debug_soft_run` still writes `summary.carrier_error`.
fn record_soft_el1_fatal(error: &str) {
    if let Some((_, detail)) =
        error.split_once(carrick_softcpu_aarch64_host::SOFT_A64_EL1_FATAL_PREFIX)
    {
        carrick_fatal::record_last_fatal("el1", format_args!("{detail}"));
    }
}

/// What one armed entry of the loaded task stopped on: the engine's next
/// syscall (`None`: a kick or another boundary the lane decides on), whose
/// exit the zone settled it as, and any pending native-service ticket EL1
/// posted on slot 0.
pub(crate) struct SoftA64Stop {
    pub(crate) next: Result<Option<RawSyscall>, TrapError>,
    pub(crate) exit: SoftZoneExit,
    pub(crate) service: Option<SoftNativeService>,
}

/// The idle peer's stop: what the vCPU's run in EL1's idle loop ended on
/// (`None`: EL1 left the loop for the host, or a kick), and any pending
/// native-service ticket EL1 posted on slot 0.
pub(crate) struct SoftA64IdleStop {
    next: Result<Option<RawSyscall>, TrapError>,
    service: Option<SoftNativeService>,
    switched_current: Option<carrick_el1_abi::RecordId>,
}

/// Hands the one carrier to the seat claimed for slot 0, and takes it back
/// when that seat retires, so the run's driver samples its summary and
/// retires it after the pool stopped. The carrier owns its own teardown
/// order ([`SoftSeatCarrier`]): wherever it is when a run ends (unclaimed
/// here, on a seat, returned), dropping it retires it whole.
pub(crate) struct SoftA64SeatFactory<X: PoolExecutor = HostBlockRunner> {
    carrier: Mutex<Option<SoftSeatCarrier<X>>>,
    returned: Arc<Mutex<Option<SoftSeatCarrier<X>>>>,
    #[cfg(feature = "carrier-pool-test-control")]
    signal: Option<SignalHook>,
    scheduler: Mutex<Option<std::sync::Weak<Scheduler>>>,
    deadline_notifier: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl<X: PoolExecutor> SoftA64SeatFactory<X> {
    pub(crate) fn new(engine: SoftAarch64Engine<X>) -> Self {
        Self::supplied(Some(SoftSeatCarrier::bare(engine)))
    }

    /// A factory whose carrier is supplied later ([`Self::supply`]): the
    /// production root publishes its image under the pool's scheduler
    /// before its zone starts, as the single-process boot ordered them.
    pub(crate) fn unsupplied() -> Self {
        Self::supplied(None)
    }

    fn supplied(carrier: Option<SoftSeatCarrier<X>>) -> Self {
        Self {
            carrier: Mutex::new(carrier),
            returned: Arc::new(Mutex::new(None)),
            #[cfg(feature = "carrier-pool-test-control")]
            signal: None,
            scheduler: Mutex::new(None),
            deadline_notifier: Mutex::new(None),
        }
    }

    /// Bind the pool's scheduler so the seat's zone handback publisher wakes
    /// zone-parked continuations and pokes executor control, mirroring HVF.
    pub(crate) fn bind_scheduler(&self, scheduler: &Arc<Scheduler>) {
        *self
            .scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(scheduler));
    }

    /// Bind the shared `DeadlineDriver`'s notifier so `NativeDeadlineChanged`
    /// handbacks wake the deadline thread when a native-owned timed park moves
    /// to `Serving::CarrierDeadline`.
    pub(crate) fn bind_deadline_notifier(&self, notifier: Arc<dyn Fn() + Send + Sync>) {
        *self
            .deadline_notifier
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(notifier);
    }

    /// Supply the carrier the seat claims, taking it out of `carrier`. A
    /// factory that already holds one refuses and leaves `carrier` where it
    /// is, with its owner.
    pub(crate) fn supply(&self, carrier: &mut Option<SoftSeatCarrier<X>>) -> Result<(), String> {
        let mut slot = self.carrier.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_some() {
            return Err("the soft A64 seat factory already held a carrier".to_owned());
        }
        *slot = carrier.take();
        Ok(())
    }

    /// Take the carrier back: from its retired seat, or unclaimed.
    pub(crate) fn take_back(&self) -> Option<SoftSeatCarrier<X>> {
        // A poisoned slot still holds the carrier: a worker that panicked
        // with the lock held must not strand it.
        let returned = self
            .returned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        returned.or_else(|| {
            self.carrier
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        })
    }
}

impl<X: PoolExecutor> CarrierSeatFactory for SoftA64SeatFactory<X> {
    type Seat = SoftA64Seat<X>;

    fn claim(&self, slot: usize) -> Result<SoftA64Seat<X>, TrapError> {
        if slot != SOFT_A64_SEAT_SLOT {
            return Err(TrapError::Hypervisor(format!(
                "the soft A64 carrier has one seat (slot {SOFT_A64_SEAT_SLOT}); slot {slot} refused"
            )));
        }
        let carrier = self
            .carrier
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 seat factory poisoned".into()))?
            .take()
            .ok_or_else(|| TrapError::Hypervisor("the soft A64 seat was already claimed".into()))?;
        // The claim runs on the executor thread that drives the seat: an
        // owner-memory wait of the root's first touch parks this thread,
        // and the zone's handback wakes it.
        let wake_slot = Arc::new(SingleCarrierHandbackWait::for_current_thread());
        if carrier.has_zone() {
            let scheduler = self
                .scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let deadline_notifier = self
                .deadline_notifier
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            carrick_kernel::el1_zone::register_handback_publisher(
                carrick_kernel::el1_zone::carrier_handback_publisher(
                    scheduler.unwrap_or_default(),
                    deadline_notifier
                        .map(carrick_kernel::el1_zone::CarrierDeadlineNotice::Unconditional),
                    Some(Arc::clone(&wake_slot)),
                ),
            );
        }
        Ok(SoftA64Seat {
            carrier: Some(carrier),
            returned: Arc::clone(&self.returned),
            #[cfg(feature = "carrier-pool-test-control")]
            signal: self.signal.clone(),
            wake_slot,
            loaded: None,
            loaded_thread: None,
            terminal_loaded: false,
            idle_parked: false,
        })
    }
}

/// The soft carrier's bound seat: its carrier and the task loaded on it.
pub(crate) struct SoftA64Seat<X: PoolExecutor = HostBlockRunner> {
    carrier: Option<SoftSeatCarrier<X>>,
    returned: Arc<Mutex<Option<SoftSeatCarrier<X>>>>,
    #[cfg(feature = "carrier-pool-test-control")]
    signal: Option<SignalHook>,
    wake_slot: Arc<SingleCarrierHandbackWait>,
    loaded: Option<SoftA64Task>,
    /// The Kernel thread of the loaded task: the zone runs and publishes
    /// the slot under this thread, not the carrier's root.
    loaded_thread: Option<Arc<carrick_kernel::kernel::Thread>>,
    /// The loaded task's process was already over when the slot was published
    /// for it ([`ResidentSlotLoaded::Terminal`]): the lane retires it and never
    /// enters it (#4258 edge 1).
    terminal_loaded: bool,
    /// EL1 left its idle loop with the ring-resident loaded thread parked in
    /// the zone, and the seat re-entered the idle entry: the vCPU holds EL1's
    /// idle frame, not the thread's image, until the thread's next own exit
    /// ([`SoftA64ExitService::keeps_resident_seat`]).
    idle_parked: bool,
}

impl<X: PoolExecutor> Drop for SoftA64Seat<X> {
    fn drop(&mut self) {
        // The seat hands its carrier back whole, through a poisoned slot
        // too: the run's driver, not this worker, retires it.
        if let Some(carrier) = self.carrier.take() {
            *self.returned.lock().unwrap_or_else(PoisonError::into_inner) = Some(carrier);
        }
    }
}

impl<X: PoolExecutor> SoftA64Seat<X> {
    fn carrier(&self) -> Result<&SoftSeatCarrier<X>, TrapError> {
        self.carrier
            .as_ref()
            .ok_or_else(|| TrapError::Hypervisor("the soft A64 seat has no carrier".into()))
    }

    fn carrier_mut(&mut self) -> Result<&mut SoftSeatCarrier<X>, TrapError> {
        self.carrier
            .as_mut()
            .ok_or_else(|| TrapError::Hypervisor("the soft A64 seat has no carrier".into()))
    }

    /// Re-publish `thread`'s lifecycle mappings on slot 0 (binding any newly
    /// stocked birth controls after `CarrierWork { ThreadStock }`).
    fn publish_thread_lifecycle(
        &self,
        thread: &carrick_kernel::kernel::Thread,
    ) -> Result<(), TrapError> {
        self.carrier()?
            .publish_thread_lifecycle(thread)
            .map_err(TrapError::Hypervisor)
    }

    /// The seat's borrow of its carrier: the engine, the zone and the
    /// root thread, none of which it can take out.
    fn view(&mut self) -> Result<SoftSeatView<'_, X>, TrapError> {
        self.carrier
            .as_mut()
            .and_then(SoftSeatCarrier::seat)
            .ok_or_else(|| TrapError::Hypervisor("the soft A64 seat has no carrier".into()))
    }

    pub(crate) fn engine(&self) -> Result<&SoftAarch64Engine<X>, TrapError> {
        self.carrier()?
            .engine()
            .ok_or_else(|| TrapError::Hypervisor("the soft A64 carrier has retired".into()))
    }

    pub(crate) fn engine_mut(&mut self) -> Result<&mut SoftAarch64Engine<X>, TrapError> {
        Ok(self.view()?.engine)
    }

    /// Refuse an idle-lane operation unless the seat is a zoned idle peer
    /// holding no task: the idle entry overwrites the vCPU's registers.
    fn idle_peer(&self, operation: &str) -> Result<(), TrapError> {
        match (self.is_idle_peer_slot(), self.loaded) {
            (true, None) => Ok(()),
            (idle_peer, loaded) => Err(TrapError::Hypervisor(format!(
                "soft A64 seat refused {operation}: idle peer {idle_peer}, holds {loaded:?}"
            ))),
        }
    }

    /// Whether the host retires the loaded task before any entry: its process
    /// was over before this load, or its closing group asked it to exit. The
    /// request is the ring's to serve for a thread the ring schedules (#4258
    /// §2.1 edge 1): the host enters, and EL1 retires it at its next
    /// selection.
    fn retires_loaded(&self, context: &KernelContext) -> bool {
        self.terminal_loaded
            || (!self
                .carrier
                .as_ref()
                .is_some_and(SoftSeatCarrier::loaded_retires_in_ring)
                && context
                    .thread()
                    .control_slot()
                    .terminal_requested(&context.lifecycle_page()))
    }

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

impl<X: PoolExecutor> CarrierSeat for SoftA64Seat<X> {
    type TaskId = SoftA64Task;
    type Cpu = SoftA64Cpu<X>;
    type Factory = SoftA64SeatFactory<X>;
    type Stopped = SoftA64Stop;
    type IdleStopped = SoftA64IdleStop;

    fn physical_slot(&self) -> Option<CpuId> {
        Some(CpuId::new(SOFT_A64_SEAT_SLOT as u32))
    }

    fn note_bound_cpu(&mut self, cpu: Option<u32>) {
        if let Some(carrier) = self.carrier.as_mut() {
            carrier.set_bound_cpu(cpu.map(carrick_hal::GuestCpuId::new));
        }
    }

    /// The soft seat runs only its loaded task. Its image is reloadable
    /// unless the vCPU is in EL1's idle frame (`OffLeaderContext`) or
    /// mid-operation in EL1 (`SuspendedRingOperation`, #2991).
    fn leader_save_point(
        &self,
        task: SoftA64Task,
    ) -> Result<carrick_hal::carrier::stop::LeaderSavePoint, TrapError> {
        use carrick_hal::carrier::stop::{LeaderSavePoint, TransientSaveReason};
        self.holding(task, "a leader save")?;
        if self.idle_parked {
            Ok(LeaderSavePoint::DeferredTransient(
                TransientSaveReason::OffLeaderContext,
            ))
        } else if self.engine()?.el1_operation_suspended() {
            Ok(LeaderSavePoint::DeferredTransient(
                TransientSaveReason::SuspendedRingOperation,
            ))
        } else {
            Ok(LeaderSavePoint::Saveable)
        }
    }

    fn enrol_deferred_reschedule_kick(
        &mut self,
        task: SoftA64Task,
        _reason: carrick_hal::carrier::stop::TransientSaveReason,
    ) -> Result<(), TrapError> {
        self.holding(task, "a deferred reschedule kick")?;
        carrick_el1_abi::mark_pending_host_kick(SOFT_A64_SEAT_SLOT);
        Ok(())
    }

    fn prepare_entry(&mut self) -> Result<(), TrapError> {
        Ok(())
    }

    fn arm_loaded_kick(
        &mut self,
        task: SoftA64Task,
        kick: &SoftA64Kick,
    ) -> Result<ArmedKick<SoftA64Cpu<X>>, TrapError> {
        self.holding(task, "a loaded arm")?;
        ArmedKick::arm(self.engine_mut()?.vcpu_mut(), kick)
    }

    fn run_loaded(
        &mut self,
        task: SoftA64Task,
        armed: &ArmedKick<SoftA64Cpu<X>>,
    ) -> Result<SoftA64Stop, TrapError> {
        self.holding(task, "a loaded entry")?;
        let loaded = self.loaded_thread.clone();
        let (next, exit) = {
            let SoftSeatView {
                engine, zone, root, ..
            } = self.view()?;
            // With a zone, the slot is in the guest for exactly the run and is
            // settled at the exit; a bare engine's exit is always the root's.
            // The zone runs the loaded task's own thread.
            match (zone, loaded.as_ref().or(root)) {
                (Some(zone), Some(thread)) => {
                    let next = zone.run_guest(thread, || engine.next_syscall_armed(armed));
                    let cause = if matches!(next, Err(TrapError::NativeRootExit { .. })) {
                        ZoneStopCause::RootExit
                    } else if thread
                        .control_slot()
                        .terminal_requested(&thread.control_lease().lifecycle())
                    {
                        ZoneStopCause::Terminal
                    } else {
                        ZoneStopCause::Running
                    };
                    let exit = match zone.settle_exit_for_stop(cause) {
                        Ok(exit) => exit,
                        Err(error) => {
                            return Err(match next {
                                Err(fatal) if is_fatal_stop_error(&fatal) => {
                                    TrapError::Hypervisor(format!("{fatal}; settle_exit={error}"))
                                }
                                other => TrapError::Hypervisor(format!("{error}; stop={other:?}")),
                            });
                        }
                    };
                    if next.as_ref().is_err_and(is_fatal_stop_error)
                        && let Err(fatal) = next
                    {
                        return Err(fatal);
                    }
                    (next, exit)
                }
                _ => (engine.next_syscall_armed(armed), SoftZoneExit::Root),
            }
        };
        let service = self.carrier()?.take_native_service()?;
        Ok(SoftA64Stop {
            next,
            exit,
            service,
        })
    }

    fn reset_for_shutdown(&mut self, task: SoftA64Task) -> Result<(), TrapError> {
        self.holding(task, "a shutdown reset")?;
        if let Some(zone) = self.view()?.zone {
            // The run is over: whatever the ring still schedules ends with it.
            let _ = zone.vacate_task_slot();
        }
        self.loaded = None;
        self.loaded_thread = None;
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

    /// A zoned seat waits in EL1's idle loop while it holds no task, as
    /// an HVF executor does: a wake of the zone's root is a service record
    /// in EL1's run queue, which a worker parked on the host run queue
    /// never sees (#3631: sleep, pipe and first-touch roots never resumed).
    /// A bare seat (no zone) has no guest scheduler to wait in.
    fn is_idle_peer_slot(&self) -> bool {
        self.zone_slot().is_some()
    }

    /// With a zone, EL1's scheduler on the zone's slot holds the root's
    /// records: the root's activation is a zone record, never a host queue
    /// row. Naming the slot sends the pool's runnable probe there
    /// (`probe_zone_runnable`), as an HVF executor's does. Without it the
    /// worker waited on the host queue for a row that never comes, and
    /// every zoned soft run hung before its first entry (run 48257669292:
    /// receipts `Created`, `AuditPassed` only; zero exits).
    fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
        self.carrier.as_ref().and_then(SoftSeatCarrier::zone_slot)
    }

    fn arm_idle_kick(&mut self, kick: &SoftA64Kick) -> Result<ArmedKick<SoftA64Cpu<X>>, TrapError> {
        self.idle_peer("an idle arm")?;
        ArmedKick::arm(self.engine_mut()?.vcpu_mut(), kick)
    }

    /// Run the vCPU in EL1's idle loop on the zone's slot until EL1 leaves
    /// it for the host or the armed kick stops it, then settle the slot.
    fn run_idle_peer(
        &mut self,
        armed: &ArmedKick<SoftA64Cpu<X>>,
    ) -> Result<SoftA64IdleStop, TrapError> {
        self.idle_peer("an idle entry")?;
        let (next, switched_current) = {
            let SoftSeatView { engine, zone, .. } = self.view()?;
            let zone = zone.ok_or_else(|| {
                TrapError::Hypervisor("the soft A64 idle peer has no zone".into())
            })?;
            let next = zone
                .run_idle(engine, |engine| engine.next_syscall_armed(armed))
                .map_err(TrapError::Hypervisor)?;
            let (next, switched_current) = match next {
                Err(TrapError::NativeRootExit { .. }) => (next, None),
                Err(fatal) if is_fatal_stop_error(&fatal) => match zone.settle_idle_exit() {
                    Ok(_) => return Err(fatal),
                    Err(error) => {
                        return Err(TrapError::Hypervisor(format!(
                            "{fatal}; settle_idle_exit={error}"
                        )));
                    }
                },
                other => {
                    let switched_current =
                        zone.settle_idle_exit().map_err(TrapError::Hypervisor)?;
                    (other, switched_current)
                }
            };
            (next, switched_current)
        };
        let service = self.carrier()?.take_native_service()?;
        Ok(SoftA64IdleStop {
            next,
            service,
            switched_current,
        })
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
    fn check_pending<X: PoolExecutor>(&self, seat: &SoftA64Seat<X>) -> Result<(), TrapError> {
        let engine = seat.engine()?;
        let owed = engine.pending_resume_pc().is_some();
        let pending = engine.last_syscall_nr();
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

impl<X: PoolExecutor> ForwardSeat for SoftA64Seat<X> {
    type Frame = SoftA64ForwardFrame;
    type Venue<'a> = SoftAarch64Engine<X>;

    fn complete_forward(
        &mut self,
        task: SoftA64Task,
        frame: SoftA64ForwardFrame,
        value: i64,
    ) -> Result<(), TrapError> {
        self.holding(task, "a forward completion")?;
        frame.check_pending(self)?;
        let loaded = self.loaded_thread.clone();
        let SoftSeatView { engine, root, .. } = self.view()?;
        // A thread with native signal ownership takes its return through
        // EL1's signal return, as the single-process loop completes it.
        if loaded
            .as_ref()
            .or(root)
            .is_some_and(|thread| thread.control_slot().native_signal_owner())
        {
            return engine.complete_native_signal_return(value, true);
        }
        engine.complete_syscall(value)
    }

    fn with_retained_forward<R>(
        &mut self,
        task: SoftA64Task,
        frame: &SoftA64ForwardFrame,
        service: impl FnOnce(&mut SoftAarch64Engine<X>) -> Result<R, TrapError>,
    ) -> Result<R, TrapError> {
        self.holding(task, "a retained forward")?;
        frame.check_pending(self)?;
        service(self.engine_mut()?)
    }

    fn dispatch_retained_syscall(
        &mut self,
        task: SoftA64Task,
        frame: &SoftA64ForwardFrame,
        dispatcher: &mut carrick_kernel::dispatch::SyscallDispatcher,
        context: &KernelContext,
        request: SyscallRequest,
        reporter: &carrick_kernel::compat::CompatReporter,
        lease: Option<&ThreadExecutionLease>,
    ) -> Result<carrick_kernel::dispatch::StdioDispatched, TrapError> {
        self.holding(task, "a retained dispatch")?;
        frame.check_pending(self)?;
        let SoftSeatView { engine, zone, .. } = self.view()?;
        match zone.and_then(SoftZone::participation_mut) {
            Some(executor) => dispatcher.dispatch_deferring_stdio_with_mm_executor_and_lease(
                executor, context, request, engine, reporter, lease,
            ),
            None => dispatcher
                .dispatch_deferring_stdio_with_lease(context, request, engine, reporter, lease),
        }
        .map_err(|error| TrapError::Hypervisor(error.to_string()))
    }
    /// `prctl(PR_SET_MEM_MODEL)` on the soft vCPU.
    fn set_memory_model(&mut self, task: SoftA64Task, tso: bool) -> Result<SeatServed, TrapError> {
        self.holding(task, "a memory-model edit")?;
        self.engine_mut()?.set_memory_model(tso)?;
        Ok(SeatServed::Return(0))
    }

    /// Install the alias in the engine's stage 2 and stage 1 through the
    /// neutral carrier installer, under the root's
    /// executor participation when the seat runs a zone (a bare engine has
    /// none, so the installer takes the dispatcher's mutation directly).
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
        let SoftSeatView { engine, zone, .. } = self.view()?;
        carrick_kernel::dispatch::carrier_loop::install_host_alias_with_inventory(
            engine,
            host.dispatcher,
            zone.and_then(SoftZone::participation_mut),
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

/// A non-last thread exit parked on `TaskBusy` until the holding task
/// reservation releases and `reservation_epoch` advances.
struct PendingThreadExitRetry {
    status: GuestExitStatus,
    _subscription: Option<carrick_kernel::kernel::ReservationChangeSubscription>,
}

/// An owner-memory or IPC-lock operation parked on either a killable
/// owner-memory zone wait (`PendingOwnerZone`) or a killable physical-backing
/// wait (`PendingOwnerPhysical`), unifying IPC handback operations and
/// forwarded host syscalls onto one shared owner-wait lifecycle (#4174).
///
/// The linear `SoftA64ForwardFrame` token and architectural completion origin
/// live on the enclosing `PendingOwnerZone` / `PendingOwnerPhysical` so the
/// frame is never duplicated and remains available on cancellation even after
/// `OwnerWait::settle` drops the operation.
enum PendingOwnerOperation {
    Ipc(carrick_kernel::kernel::continuation::ipc::RetainedIpcOperation),
    Syscall {
        resume: crate::vcpu_loop::binding::OwnedSyscallResume,
        owner_read_progress: carrick_kernel::dispatch::OwnerReadProgress,
    },
}

/// An operation parked on a killable owner-memory or IPC-lock zone wait
/// (`BlockedContinuation::from_killable_owner_zone_park`).
struct PendingOwnerZone {
    request: SyscallRequest,
    operation: PendingOwnerOperation,
    origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    frame: Option<SoftA64ForwardFrame>,
}

/// An operation parked on a killable physical-backing wait
/// (`ExecutorExit::Blocked(BlockedReason::HostWait)`).
struct PendingOwnerPhysical {
    request: SyscallRequest,
    wait: crate::vcpu_loop::owner_wait::OwnerWait<
        crate::vcpu_loop::zone::OwnerPhysicalDependency,
        PendingOwnerOperation,
    >,
    origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    frame: Option<SoftA64ForwardFrame>,
}

pub use super::CarrierRunMetrics;

/// One soft A64 task's binding: its ARM load identity, its Kernel thread,
/// and the forward it keeps while parked.
pub(crate) struct SoftA64TaskBinding {
    load: Aarch64LoadIdentity,
    thread: ThreadKey,
    exec_transferred: AtomicBool,
    kernel_binding: KernelTaskBinding,
    retained: RetainedForwardSlot<SoftA64ForwardFrame, SoftA64NoReadiness>,
    /// The process's futex table, shared by every thread's binding: a
    /// host-served wait of one thread is woken by another's wake.
    futex: Arc<carrick_thread::thread::FutexTable>,
    /// The image this binding last put on the seat: the translation and
    /// system state a zone-parked thread keeps while its EL0 registers
    /// live in its zone record.
    loaded_image: Mutex<Option<GuestCpuState>>,
    /// EL1 parked the loaded thread and it settled into a zone wait: the
    /// next save keeps `loaded_image`, since the vCPU holds EL1's idle
    /// frame and the thread's registers are in its record.
    zone_parked: AtomicBool,
    /// Pending raw `exit(2)` parked on `KernelOperationError::TaskBusy`,
    /// holding its `reservation_epoch` subscription until the retry runs.
    pending_thread_exit: Mutex<Option<PendingThreadExitRetry>>,
    /// Pending IPC or forwarded-syscall operation parked on an owner-memory or
    /// IPC-lock zone wait.
    pending_owner_zone: Mutex<Option<PendingOwnerZone>>,
    /// Pending IPC or forwarded-syscall operation parked on a physical-backing
    /// wait (`OwnerPhysicalWait`).
    pending_owner_physical: Mutex<Option<PendingOwnerPhysical>>,
}

impl SoftA64TaskBinding {
    fn futex(&self) -> &Arc<carrick_thread::thread::FutexTable> {
        &self.futex
    }

    fn retained(&self) -> &RetainedForwardSlot<SoftA64ForwardFrame, SoftA64NoReadiness> {
        &self.retained
    }

    fn fresh_context(&self) -> Result<KernelContext, TrapError> {
        self.kernel_binding
            .capture(self.thread.tid)
            .map_err(|error| {
                TrapError::Hypervisor(format!("soft A64 task binding became stale: {error}"))
            })
    }

    fn task(&self) -> SoftA64Task {
        SoftA64Task {
            thread: self.thread,
            identity: self.load.identity(),
        }
    }

    /// The binding of `context`'s thread, whose published image is `state`.
    /// `futex` is its process's futex table.
    pub(crate) fn new(
        context: &KernelContext,
        state: &MigratableTaskState,
        futex: Arc<carrick_thread::thread::FutexTable>,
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
            futex,
            loaded_image: Mutex::new(None),
            zone_parked: AtomicBool::new(false),
            pending_thread_exit: Mutex::new(None),
            pending_owner_zone: Mutex::new(None),
            pending_owner_physical: Mutex::new(None),
        })
    }

    fn pending_thread_exit(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<PendingThreadExitRetry>>, TrapError> {
        self.pending_thread_exit
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 pending thread exit poisoned".into()))
    }

    fn pending_owner_zone(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<PendingOwnerZone>>, TrapError> {
        self.pending_owner_zone
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 pending owner zone poisoned".into()))
    }

    fn pending_owner_physical(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<PendingOwnerPhysical>>, TrapError> {
        self.pending_owner_physical
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 pending owner physical poisoned".into()))
    }

    fn image_slot(&self) -> Result<std::sync::MutexGuard<'_, Option<GuestCpuState>>, TrapError> {
        self.loaded_image
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 binding image poisoned".into()))
    }

    /// The image this binding last put on the seat.
    fn loaded_image(&self) -> Result<GuestCpuState, TrapError> {
        self.image_slot()?.clone().ok_or_else(|| {
            TrapError::Hypervisor("the soft A64 binding has put no image on a seat".into())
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

impl<X: PoolExecutor> IsaTaskBinding<SoftA64Seat<X>> for SoftA64TaskBinding {
    type Service = SoftA64ExitService;
    type SavedSide = ();

    fn task(&self) -> SoftA64Task {
        Self::task(self)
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
        seat: &mut SoftA64Seat<X>,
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
        // The slot is published under this binding's own thread: two
        // threads of one address space are two tasks to EL1's scheduler.
        let thread = Arc::clone(self.fresh_context()?.thread());
        seat.engine_mut()?
            .overlay_task_state_on_live_executor(&state.cpu)?;
        let loaded = seat
            .carrier_mut()?
            .publish_loaded_thread(
                &thread,
                lease.generation(),
                identity.asid_generation,
                lease.file_table_id().map_or(0, |id| id.raw()),
                lease.visible_pid().unwrap_or(0),
                lease.ptrace_traced(),
            )
            .map_err(TrapError::Hypervisor)?;
        seat.terminal_loaded = loaded == ResidentSlotLoaded::Terminal;
        *self.image_slot()? = Some(state.cpu.clone());
        seat.loaded = Some(self.task());
        seat.loaded_thread = Some(thread);
        Ok(())
    }

    fn save_image(
        &self,
        seat: &mut SoftA64Seat<X>,
        task: SoftA64Task,
    ) -> Result<(GuestCpuState, ()), TrapError> {
        seat.holding(task, "a save")?;
        if task != self.task() {
            return Err(TrapError::Hypervisor(format!(
                "soft A64 binding of {:?} refused to save {task:?}",
                self.task()
            )));
        }
        // A zone-parked thread's registers are in its record and the vCPU
        // holds EL1's idle frame: its save keeps the image it was loaded
        // with (cleared of any stale syscall continuation), which its resume
        // completes from the record.
        let parked = self.zone_parked.swap(false, Ordering::AcqRel);
        let SoftSeatView { engine, zone, .. } = seat.view()?;
        let cpu = if parked {
            engine.discard_terminal_syscall_continuation()?;
            clear_syscall_continuation(self.loaded_image()?)
        } else {
            let saved = engine.snapshot_task_state_from_live_executor()?;
            *self.image_slot()? = Some(saved.clone());
            saved
        };
        if let Some(zone) = zone
            && let HomeRest::Detached(record) = zone.vacate_task_slot()
        {
            return Err(TrapError::Hypervisor(format!(
                "soft A64 unloaded {task:?} while the ring still schedules its {record:?}"
            )));
        }
        seat.loaded = None;
        seat.loaded_thread = None;
        Ok((cpu, ()))
    }

    fn commit_saved(&self, (): ()) -> Result<(), TrapError> {
        Ok(())
    }
}

/// The fault of a service the ring selected nothing for because the host maps
/// the page.
fn host_owned_fault(service: &SoftNativeService) -> Option<carrick_guest_arch::FaultInfo> {
    use carrick_aarch64::persistent::Aarch64NativeService as _;
    match service.request().operation {
        carrick_core_abi::service::ServiceOperation::Fault(fault)
            if fault.cause == carrick_guest_arch::FaultCause::HostOwned =>
        {
            Some(fault)
        }
        _ => None,
    }
}

/// Strip any detached mailbox syscall continuation from a zone-parked image so
/// loading the thread back to run `resume_zone_wait` never re-imports a retired
/// syscall continuation into the live executor mailbox.
fn clear_syscall_continuation(state: GuestCpuState) -> GuestCpuState {
    match state {
        GuestCpuState::Aarch64V1(v1) => {
            let mut cleared = (*v1).clone();
            cleared.syscall_continuation = None;
            GuestCpuState::from_aarch64_v1(cleared)
        }
        other => other,
    }
}

impl<X: PoolExecutor> ForwardBinding<SoftA64Seat<X>> for SoftA64TaskBinding {
    type Readiness = SoftA64NoReadiness;

    fn retained(&self) -> &RetainedForwardSlot<SoftA64ForwardFrame, SoftA64NoReadiness> {
        Self::retained(self)
    }

    fn futex(&self) -> &Arc<carrick_thread::thread::FutexTable> {
        Self::futex(self)
    }

    fn fresh_context(&self) -> Result<KernelContext, TrapError> {
        Self::fresh_context(self)
    }
}

/// What a soft A64 stop means (#3631 L2b-1 and L3). A forwarded syscall is
/// dispatched once under the loaded task's own context and settled through
/// the shared forward core, as on KVM x86 and soft x86: it returns, ends the
/// run, edits the seat, or parks the task on its owned continuation
/// ([`block_bound_forward`]), which releases the seat. The parked task's
/// resume is the shared [`resume_retained_forward`].
///
/// An EL0 fault goes through the soft carrier's one fault service
/// ([`serve_soft_el0_fault`]); EL1's idle exit with the root parked goes
/// back to the idle entry ([`SoftZone::serve_idle_exit`]). Before every
/// entry a pending default action or settled native fault ends the run
/// ([`soft_root_entry_verdict`]). Still refused, typed: exec retargets.
pub(crate) struct SoftA64ExitService {
    host: SharedForwardHost,
    capabilities: CarrierCapabilities,
    report: Arc<super::CarrierRunReport<SoftRunTally>>,
    external_signals: HostSignalIngressProducer,
    #[cfg(test)]
    idle_observations: Option<Arc<parking_lot::Mutex<IdleRootObservations>>>,
}

#[cfg(test)]
pub(crate) struct IdleRootCrossing {
    binding: carrick_core_abi::ExecutionBinding,
    ttbr0: u64,
    maintenance_root: carrick_mem::memory::CarrierMaintenanceRoot,
    installed_space: u64,
}

/// What a soft A64 root exit test observes: the idle crossing's settled
/// slot, and the ring's status with the terminal the lane lowered it to.
#[cfg(test)]
pub(crate) type IdleRootObservations = (
    Option<IdleRootCrossing>,
    Option<(
        carrick_sched_core::process::TerminationStatus,
        GuestTerminal,
    )>,
);

impl SoftA64ExitService {
    fn unserved(what: &str) -> TrapError {
        TrapError::Hypervisor(format!(
            "the soft A64 exit service does not serve {what} yet (#3631 L2b)"
        ))
    }

    fn report(&self, edit: impl FnOnce(&mut SoftRunTally)) -> Result<(), TrapError> {
        let mut report = self
            .report
            .tally
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 run report poisoned".into()))?;
        edit(&mut report);
        Ok(())
    }

    /// End the run with Linux default signal death by `signum`, its
    /// synchronous `fault` recorded for the run's summary.
    fn signal_death<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        signum: i32,
        fault: Option<SoftFaultTermination>,
    ) -> Result<ExecutorExit, TrapError> {
        self.report(|report| report.terminating_fault = fault)?;
        lane.publish_exit(GuestTerminal::Signaled(GuestDeathSignal::from_linux(
            signum,
        )?))?;
        Ok(ExecutorExit::Exited)
    }

    /// The boundary before the root's next entry, after a stop it settled
    /// with `exit`: a pending default action or a settled native fault
    /// ends the run there ([`soft_root_entry_verdict`]).
    fn before_next_entry<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        exit: ExecutorExit,
    ) -> Result<ExecutorExit, TrapError> {
        if !matches!(exit, ExecutorExit::Syscall | ExecutorExit::ResumeEl1) {
            return Ok(exit);
        }
        let context = binding.fresh_context()?;
        if lane.seat().retires_loaded(&context) {
            return Self::settle_thread_exit(
                lane,
                binding,
                &context,
                GuestExitStatus::from_linux_code(0),
            );
        }
        let end = {
            let dispatcher = self
                .host
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
            soft_root_entry_verdict(
                lane.seat_mut().engine_mut()?,
                &dispatcher,
                &context,
                self.capabilities.job_control(),
            )
            .map_err(TrapError::Hypervisor)?
        };
        match end {
            Some(end) => self.signal_death(lane, end.signum, end.fault),
            None => Ok(exit),
        }
    }

    /// Serve the root's EL0 fault through the soft carrier's one fault
    /// service, under the root's executor participation.
    fn service_fault<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        fault: TrapError,
    ) -> Result<ExecutorExit, TrapError> {
        let context = binding.fresh_context()?;
        let verdict = {
            let mut dispatcher = self
                .host
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
            let seat = lane.seat_mut();
            let wake_slot = Arc::clone(&seat.wake_slot);
            let SoftSeatView { engine, zone, .. } = seat.view()?;
            serve_soft_el0_fault(
                engine,
                &mut dispatcher,
                zone.and_then(SoftZone::participation_mut),
                &context,
                &wake_slot,
                fault,
            )
            .map_err(TrapError::Hypervisor)?
        };
        match verdict {
            SoftEl0FaultVerdict::Resumed => Ok(ExecutorExit::ResumeEl1),
            SoftEl0FaultVerdict::Terminated(fault) => {
                self.signal_death(lane, fault.signum, Some(fault))
            }
        }
    }

    /// EL1 left its idle loop with the root parked in the zone: settle the
    /// host work it left for and return the vCPU to the idle entry. EL1
    /// keeps the root's wait and runs it again when the wait ends.
    fn service_idle_exit<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        next: Result<Option<RawSyscall>, TrapError>,
    ) -> Result<ServicedStop, TrapError> {
        if !matches!(next, Ok(None)) {
            return Err(TrapError::Hypervisor(format!(
                "EL1's idle exit with the root parked surfaced as {next:?}"
            )));
        }
        let dispatcher = self
            .host
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
        let seat = lane.seat_mut();
        let SoftSeatView { engine, zone, .. } = seat.view()?;
        zone.ok_or_else(|| {
            TrapError::Hypervisor("an idle exit with the root parked needs the soft zone".into())
        })?
        .serve_idle_exit(engine, &dispatcher)
        .map_err(TrapError::Hypervisor)?;
        seat.idle_parked = true;
        Ok(ServicedStop::Returned)
    }

    /// Both seats finish Fault, HostFile and Exec through the same owners.
    /// The idle seat returns other tickets to the pool. Its ring-owned
    /// worker shares the root's managed stock or has its native child's
    /// stock. Only an unmanaged pool can request host ThreadStock.
    /// A loaded seat finishes service with its submission and republishes
    /// any host-stocked birth controls through the loaded binding.
    fn finish_service<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        loaded: Option<(&Arc<SoftA64TaskBinding>, &ExecutorSubmissionContext<'_>)>,
        service: SoftNativeService,
    ) -> Result<Option<SoftNativeService>, TrapError> {
        use carrick_aarch64::persistent::Aarch64NativeService as _;
        match service.request().operation {
            carrick_core_abi::service::ServiceOperation::Fault(_) => {
                return self.finish_fault_service(lane, service).map(|()| None);
            }
            carrick_core_abi::service::ServiceOperation::HostFile { .. } => {
                return self.finish_host_file_service(lane, service).map(|()| None);
            }
            carrick_core_abi::service::ServiceOperation::Exec { .. } => {
                return self.finish_exec_service(lane, service).map(|()| None);
            }
            _ => {}
        }
        let Some((binding, submission)) = loaded else {
            return Ok(Some(service));
        };
        let thread_stock = matches!(
            service.request().operation,
            carrick_core_abi::service::ServiceOperation::CarrierWork {
                demand: carrick_core_abi::service::CarrierDemand::ThreadStock,
                ..
            }
        );
        crate::vcpu_loop::executor::backend::finish_native_service(
            service,
            submission.scheduler.kernel(),
        )?;
        if thread_stock {
            let context = binding.fresh_context()?;
            lane.seat().publish_thread_lifecycle(context.thread())?;
        }
        Ok(None)
    }

    /// Serve a native-owned thread's `ServiceOperation::Fault` ticket on soft
    /// A64: native forked children (`request_mm != root_mm`) and root COW
    /// refills route through `SoftAarch64Vmm`'s fork-stock supply; root
    /// `Backing`/`Prepared` faults use `resolve_host_first_touch_with_owner_wait`.
    fn finish_fault_service<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        service: SoftNativeService,
    ) -> Result<(), TrapError> {
        use carrick_aarch64::persistent::Aarch64NativeService as _;
        let request_mm = service.request().identity.birth.mm.mm().raw();
        let (root_mm, root_ttbr0) = {
            let SoftSeatView {
                engine,
                zone,
                context,
                ..
            } = lane.seat_mut().view()?;
            let context = context.ok_or_else(|| {
                TrapError::Hypervisor("soft A64 native fault service has no root context".into())
            })?;
            let root_mm = context.shared().mm().id().raw();
            let root_ttbr0 = match zone.as_deref().map(SoftZone::root_ttbr0) {
                Some(ttbr0) => ttbr0,
                None => engine.vcpu().get_sys_reg(carrick_hal::SysReg::Ttbr0)?,
            };
            (root_mm, root_ttbr0)
        };
        let effects = if request_mm != root_mm {
            let SoftSeatView { engine, .. } = lane.seat_mut().view()?;
            engine.vm().serve_native_child_fault(service)?
        } else if matches!(
            service.fault_selection(),
            Some(carrick_core_abi::service::ServiceFaultSupply::Cow(_))
        ) {
            let SoftSeatView { engine, .. } = lane.seat_mut().view()?;
            engine
                .vm()
                .serve_native_root_cow_fault(service, root_ttbr0)?
        } else if let Some(fault) = host_owned_fault(&service) {
            if self.resolve_root_first_touch(lane, fault)? {
                service.complete_supplied(true)?
            } else {
                let unresolved = self
                    .host
                    .dispatcher
                    .lock()
                    .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?
                    .unresolved_host_page(fault.address.raw());
                match unresolved {
                    UnresolvedHostPage::PastEndOfFile => service.complete_backing_fault()?,
                    // Another thread replaced the mapping after the ring read
                    // it: the rerun decides against the live one.
                    UnresolvedHostPage::Replaced => service.complete_supplied(true)?,
                    UnresolvedHostPage::StillMapped => {
                        return Err(TrapError::Hypervisor(format!(
                            "soft A64 host maps but does not supply {fault:?}"
                        )));
                    }
                }
            }
        } else {
            service.supply_fault(|fault, selection| {
                if !matches!(
                    selection,
                    carrick_core_abi::service::ServiceFaultSupply::Backing(_)
                        | carrick_core_abi::service::ServiceFaultSupply::Prepared(_)
                ) {
                    return Err(TrapError::Hypervisor(format!(
                        "soft A64 native fault service does not serve {selection:?}"
                    )));
                }
                self.resolve_root_first_touch(lane, fault)
            })?
        };
        for target in effects.sgi_slots() {
            carrick_kernel::el1_zone::resched_slot(target);
        }
        Ok(())
    }

    /// Resolve `fault` on the run root's address space through the host's
    /// first-touch path, whoever selected it. `false` when the host has no
    /// page for it.
    fn resolve_root_first_touch<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        fault: carrick_guest_arch::FaultInfo,
    ) -> Result<bool, TrapError> {
        let access = match fault.access {
            carrick_guest_arch::Access::Read => carrick_mmu_core::aarch64::LeafAccess::Read,
            carrick_guest_arch::Access::Write => carrick_mmu_core::aarch64::LeafAccess::Write,
            carrick_guest_arch::Access::Execute => carrick_mmu_core::aarch64::LeafAccess::Execute,
        };
        let kind = match fault.cause {
            // A host-owned page has no translation either.
            carrick_guest_arch::FaultCause::Translation
            | carrick_guest_arch::FaultCause::HostOwned => {
                carrick_mmu_core::aarch64::Stage1FaultKind::Translation
            }
            carrick_guest_arch::FaultCause::Permission => {
                carrick_mmu_core::aarch64::Stage1FaultKind::Permission
            }
            carrick_guest_arch::FaultCause::Declined(_) => return Ok(false),
        };
        let mut dispatcher = self
            .host
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
        let seat = lane.seat_mut();
        let wake_slot = Arc::clone(&seat.wake_slot);
        let SoftSeatView {
            engine,
            zone,
            context,
            ..
        } = seat.view()?;
        let context = context.ok_or_else(|| {
            TrapError::Hypervisor("soft A64 native fault service has no root context".into())
        })?;
        // When EL1 parked the faulting native-owned thread and returned via
        // the idle loop, `TTBR0_EL1` holds the maintenance root rather than
        // the root process's stage-1 tables. Temporarily install the root's
        // `TTBR0_EL1` (base + process ASID) so `protect_range` and its TLBI
        // maintenance target the root MM, then restore `TTBR0_EL1`.
        let saved_ttbr0 = match zone.as_deref().map(SoftZone::root_ttbr0) {
            Some(target) => {
                let current = engine.vcpu().get_sys_reg(carrick_hal::SysReg::Ttbr0)?;
                if current != target {
                    engine
                        .vcpu_mut()
                        .set_sys_reg(carrick_hal::SysReg::Ttbr0, target)?;
                    Some(current)
                } else {
                    None
                }
            }
            None => None,
        };
        let resolve_result =
            carrick_kernel::dispatch::carrier_loop::resolve_host_first_touch_with_owner_wait(
                engine,
                &mut dispatcher,
                zone.and_then(SoftZone::participation_mut),
                context,
                &wake_slot,
                fault.address.raw(),
                Some(access),
                Some(kind),
            );
        if let Some(saved) = saved_ttbr0 {
            engine
                .vcpu_mut()
                .set_sys_reg(carrick_hal::SysReg::Ttbr0, saved)?;
        }
        let (resolved, _owner_waits) = resolve_result.map_err(TrapError::Hypervisor)?;
        Ok(resolved)
    }

    /// Serve a native forked child's `ServiceOperation::Exec` ticket on soft
    /// A64 through `SoftAarch64Vmm::serve_native_child_exec`.
    fn finish_exec_service<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        service: SoftNativeService,
    ) -> Result<(), TrapError> {
        let SoftSeatView { engine, .. } = lane.seat_mut().view()?;
        let effects =
            engine
                .vm()
                .serve_native_child_exec(service, |request, payload, successor| {
                    let dispatcher = self.host.dispatcher.lock().map_err(|_| {
                        carrick_core_abi::service::ServiceFailureCode::new(12)
                            .unwrap_or(carrick_core_abi::service::ServiceFailureCode::MINIMUM)
                    })?;
                    let prepared = crate::runtime::exec::prepare_native_child_exec::<
                        carrick_hal::aarch64_arch::Aarch64GuestArch,
                    >(&dispatcher, request, payload, successor)?;
                    Ok(carrick_softcpu_aarch64_host::SoftNativeExecImage {
                        address_space: prepared.address_space,
                        lazy_regions: prepared.successor.lazy_regions,
                        sources: prepared.successor.sources,
                        executable: prepared.executable,
                    })
                })?;
        for target in effects.sgi_slots() {
            carrick_kernel::el1_zone::resched_slot(target);
        }
        Ok(())
    }

    /// Serve a native-owned thread's `ServiceOperation::HostFile` ticket
    /// through the shared `serve_host_root_file` / `serve_native_host_file_for`
    /// dispatcher path, wiring capability authentication, native child byte
    /// sources, and `/proc/self/exe` identity through
    /// `SoftAarch64Vmm::serve_native_host_file`.
    fn finish_host_file_service<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        service: SoftNativeService,
    ) -> Result<(), TrapError> {
        let (root_mm, resources, expected_capability) = {
            let context = lane.seat().carrier()?.root_context().ok_or_else(|| {
                TrapError::Hypervisor(
                    "soft A64 native host-file service has no root context".into(),
                )
            })?;
            (
                context.shared().mm().id().raw(),
                carrick_kernel::dispatch::resources::HostRootResources::capture(context),
                carrick_kernel::dispatch::exec_files::native_exec_capability(context),
            )
        };
        let SoftSeatView { engine, .. } = lane.seat_mut().view()?;
        let effects = engine.vm().serve_native_host_file(
            service,
            expected_capability,
            |request, record, executable| {
                let dispatcher = self
                    .host
                    .dispatcher
                    .lock()
                    .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)?;
                let served = match request.identity.birth.origin {
                    carrick_core_abi::service::ServiceOrigin::Initial => dispatcher
                        .serve_host_root_file(
                            &resources,
                            record,
                            Some(request.identity.birth.record),
                        ),
                    // A `vfork` child runs in the root's address space, so
                    // its `/proc/self/exe` is the root's executable.
                    carrick_core_abi::service::ServiceOrigin::Descendant => dispatcher
                        .serve_native_host_file_for(
                            record,
                            if request.identity.birth.mm.mm().raw() == root_mm {
                                dispatcher.root_executable_seed()
                            } else {
                                executable
                            },
                            request.identity.birth.record,
                        ),
                };
                served
                    .map(carrick_kernel::dispatch::native_files::NativeHostFileServed::into_reply)
                    .map_err(|_| carrick_hal::fork_stock::NativeHostFileRefused)
            },
        )?;
        for target in effects.sgi_slots() {
            carrick_kernel::el1_zone::resched_slot(target);
        }
        Ok(())
    }

    /// Settle the loaded thread's parked zone record `own` into a host
    /// `BlockedContinuation::from_zone_park`, releasing the seat.
    fn park_in_zone_wait<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        context: &KernelContext,
        own: carrick_el1_abi::RecordId,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ServicedStop, TrapError> {
        use carrick_kernel::kernel::continuation::{
            BlockedContinuation, ContinuationCapture, RestartClass, ZoneWait,
        };

        // The proof comes first: a resident record keeps its slot, and no
        // host continuation is built for it (#4258 §2.1 rule 1).
        let proof = carrick_kernel::el1_zone::zone()
            .and_then(|zone| carrick_kernel::el1_zone::mint_host_zone_park(zone.record_ref(own)))
            .ok_or_else(|| {
                TrapError::Hypervisor(format!("soft A64 refused a host zone wait of {own:?}"))
            })?;
        let (seq, timeout) = {
            let dispatcher = self
                .host
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
            let SoftSeatView { engine, zone, .. } = lane.seat_mut().view()?;
            let zone = zone.ok_or_else(|| {
                TrapError::Hypervisor("a parked soft A64 thread needs the soft zone".into())
            })?;
            zone.settle_idle_host_work(&dispatcher);
            zone.settle_parked(context.thread(), own, |count| {
                engine.vcpu().until_virtual_count(count)
            })
            .map_err(TrapError::Hypervisor)?
        };
        // The seat is released whole: nothing of an earlier idle-entry
        // stay of this thread carries over to the next task it holds.
        lane.seat_mut().idle_parked = false;
        let capture = ContinuationCapture::from_lease(
            context,
            submission.execution_lease_mut()?,
            SyscallRequest::new(98, carrick_observability::compat::SyscallArgs([0; 6])),
            RestartClass::Never,
        )
        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
        let continuation =
            BlockedContinuation::from_zone_park(capture, ZoneWait::new(proof, seq), timeout);
        binding.zone_parked.store(true, Ordering::Release);
        Ok(ServicedStop::Settled(ExecutorExit::BlockedContinuation {
            continuation: Box::new(continuation),
            vfork_activation: None,
        }))
    }

    /// EL1 left its idle loop (or requeued) with the loaded thread parked on
    /// its record `own`, which `service` serves if there is one. A
    /// ring-resident thread keeps the seat, on EL1's idle entry
    /// ([`Self::keeps_resident_seat`]); any other releases it into a zone
    /// wait, so a sibling at the head of slot 0's run queue can be adopted
    /// (even when `own` holds a replayable service/edit custody token, which
    /// [`Self::resume_zone_wait`] replays on resume).
    #[expect(
        clippy::too_many_arguments,
        reason = "zone settle state for soft A64 parked exit"
    )]
    fn service_parked<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        own: carrick_el1_abi::RecordId,
        requeued: bool,
        next: Result<Option<RawSyscall>, TrapError>,
        service: Option<SoftNativeService>,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ServicedStop, TrapError> {
        let syscall = next?.is_some();
        if syscall && requeued {
            self.settle_zone_boundary(lane)?;
            lane.seat_mut()
                .engine_mut()?
                .discard_terminal_syscall_continuation()?;
        } else if syscall && service.is_none() {
            return Err(TrapError::Hypervisor(
                "EL1's idle exit with the loaded thread parked surfaced a syscall".into(),
            ));
        }
        if let Some(service) = service {
            // `own` parked to await this native service: serving it wakes it.
            self.finish_service(lane, Some((binding, &*submission)), service)?;
        }
        if self.keeps_resident_seat(lane, own)? {
            return self.service_idle_exit(lane, Ok(None));
        }
        let context = binding.fresh_context()?;
        self.park_in_zone_wait(lane, binding, &context, own, submission)
    }

    /// Settle the EL1 boundary and the host work EL1 stopped with on slot 0.
    fn settle_zone_boundary<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
    ) -> Result<(), TrapError> {
        let dispatcher = self
            .host
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
        if let Some(zone) = lane.seat_mut().view()?.zone {
            zone.settle_idle_host_work(&dispatcher);
        }
        Ok(())
    }

    /// The loaded root left its living process by a raw `exit` in ring.
    fn loaded_root_retired<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
    ) -> Result<bool, TrapError> {
        let zone = lane.seat_mut().view()?.zone;
        Ok(zone.is_some_and(|zone| zone.loaded_root_retired()))
    }

    /// Whether the loaded thread, on its record `own`, keeps the seat while
    /// the ring schedules it: the ARM carriers' one rule
    /// ([`super::aarch64::zone::root_stays_resident`]). The host work the
    /// stop left is settled first, since it may wake `own` or queue a head.
    fn keeps_resident_seat<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        own: carrick_el1_abi::RecordId,
    ) -> Result<bool, TrapError> {
        self.settle_zone_boundary(lane)?;
        let (Some(zone), Some(slot)) = (carrick_kernel::el1_zone::zone(), lane.seat().zone_slot())
        else {
            return Ok(false);
        };
        super::aarch64::zone::root_stays_resident(zone, slot, own)
    }

    /// `current`, a ring-owned member of the root's process EL1 switched
    /// onto slot 0, stopped at the plain forward `raw` (#4125): serve it
    /// under the process's host context through the shared member crossing
    /// x86 CPL0 serves (`forward::serve_member_forward`), then return the
    /// member to the ring with the call completed
    /// (`zone::requeue_served_native_forward`). `bound` is the bound
    /// leader's fresh context on a loaded lane; the idle lane serves under
    /// the root's. A member's wait or terminal is its typed refusal: the run
    /// fails closed with it, counted, as on x86.
    fn serve_switched_member<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        bound: Option<KernelContext>,
        current: carrick_el1_abi::RecordId,
        raw: RawSyscall,
    ) -> Result<(), TrapError> {
        let zone_tables = carrick_kernel::el1_zone::zone().ok_or_else(|| {
            TrapError::Hypervisor("soft A64 member forward without zone tables".into())
        })?;
        let slot = lane.seat().zone_slot().ok_or_else(|| {
            TrapError::Hypervisor("soft A64 member forward without zone slot".into())
        })?;
        let record = zone_tables.record(current);
        let identity = record.identity();
        let stopped = super::forward::StoppedMemberIdentity {
            owner_task: lane
                .seat()
                .carrier()?
                .owner_of_lifecycle_page(identity.lifecycle_page),
            mm: identity.mm,
            file_table: identity.file_table,
            lifecycle_page: identity.lifecycle_page,
            execution_generation: identity.generation,
            native_owned: record.is_native_owned(),
        };
        let slot_index = usize::from(slot.raw());
        let mut dispatcher = self
            .host
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
        let value = match super::forward::settle_el1_syscall_boundary(slot_index, &dispatcher, raw)
        {
            super::forward::El1SyscallBoundary::Completed(value) => {
                drop(dispatcher);
                self.report(|report| report.reply_census.ring_completed += 1)?;
                value
            }
            super::forward::El1SyscallBoundary::Forward(raw) => {
                let SoftSeatView {
                    engine,
                    zone,
                    context: root,
                    ..
                } = lane.seat_mut().view()?;
                let context = bound.as_ref().or(root).ok_or_else(|| {
                    TrapError::Hypervisor("soft A64 member forward has no process context".into())
                })?;
                let served = super::forward::serve_member_forward(
                    &mut dispatcher,
                    zone.and_then(SoftZone::participation_mut),
                    context,
                    engine,
                    &self.host.reporter,
                    slot_index,
                    stopped,
                    raw,
                )?;
                drop(dispatcher);
                let value = match served {
                    Ok(value) => value,
                    Err(refusal) => {
                        self.host.stats.record_authority_refusal(refusal)?;
                        return Err(TrapError::Hypervisor(refusal.to_string()));
                    }
                };
                self.report(|report| report.reply_census.kernel_dispatched += 1)?;
                value
            }
        };
        let SoftSeatView { engine, .. } = lane.seat_mut().view()?;
        crate::vcpu_loop::zone::requeue_served_native_forward(
            engine,
            zone_tables,
            slot,
            current,
            value,
        )
        .map_err(|error| TrapError::Hypervisor(error.to_string()))
    }

    /// EL1 switched another sibling `current` onto slot 0 while the loaded
    /// thread parked on `own`, and `current` exited to the host. Take
    /// `current` off the vCPU into its zone record and owe its adoption
    /// (shared `zone::handback_switched_current`). A resident `own` keeps the
    /// seat; any other settles into its zone wait, and a pending native
    /// service is finished after `own` is unhomed.
    #[expect(
        clippy::too_many_arguments,
        reason = "zone settle state for soft A64 switched exit"
    )]
    fn service_switched<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        current: carrick_el1_abi::RecordId,
        own: Option<carrick_el1_abi::RecordId>,
        next: Result<Option<RawSyscall>, TrapError>,
        service: Option<SoftNativeService>,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ServicedStop, TrapError> {
        let exit = match &next {
            Ok(Some(_)) => crate::vcpu_loop::zone::ZoneExit::Syscall { completed: false },
            Ok(None) => crate::vcpu_loop::zone::ZoneExit::El0,
            Err(TrapError::EL0Fault { .. }) => crate::vcpu_loop::zone::ZoneExit::El0Fault,
            Err(error) => {
                return Err(Self::unserved(&format!("the switched-in stop {error}")));
            }
        };
        let zone = carrick_kernel::el1_zone::zone().ok_or_else(|| {
            TrapError::Hypervisor("soft A64 switched exit without zone tables".into())
        })?;
        let slot = lane.seat().zone_slot().ok_or_else(|| {
            TrapError::Hypervisor("soft A64 switched exit without zone slot".into())
        })?;
        if match own {
            Some(own) => zone.is_resident_home(slot, own),
            None => self.loaded_root_retired(lane)?,
        } {
            super::aarch64::zone::resident_seat_switched(zone, slot, current)?;
        }
        let expected = crate::vcpu_loop::zone::SwitchedRecordIdentity::capture(zone, current);
        let disposition = {
            let dispatcher = self
                .host
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
            let engine = lane.seat_mut().engine_mut()?;
            crate::vcpu_loop::zone::settle_switched_current(
                engine,
                &dispatcher,
                zone,
                slot,
                expected,
                exit,
            )
            .map_err(|error| TrapError::Hypervisor(error.to_string()))?
        };
        if matches!(
            disposition,
            crate::vcpu_loop::zone::SwitchedCurrentDisposition::NativeSyscallForward
        ) {
            let Ok(Some(raw)) = &next else {
                return Err(TrapError::Hypervisor(
                    "soft A64 switched native syscall forward without raw syscall".into(),
                ));
            };
            // A ring-owned member has no host thread to adopt it: its
            // forward is served here and it stays the ring's (#4125).
            self.serve_switched_member(lane, Some(binding.fresh_context()?), current, *raw)?;
        }
        // A resident thread keeps the seat beside the sibling EL1 ran, and
        // the seat of a root that left by its own raw `exit` runs the
        // members it left behind: EL1 picks the next ring thread, or wakes
        // the root, from the idle entry. The sibling's address space leaves
        // the slot first, whatever became of it (`SoftZone::serve_idle_exit`):
        // the idle entry runs on the maintenance root.
        let resident = match own {
            Some(own) => self.keeps_resident_seat(lane, own)?,
            None => self.loaded_root_retired(lane)?,
        };
        if resident {
            if let Some(service) = service {
                self.finish_service(lane, Some((binding, &*submission)), service)?;
            }
            return self.service_idle_exit(lane, Ok(None));
        }
        let own = own.ok_or_else(|| {
            TrapError::Hypervisor(
                "soft A64 slot ran another thread without parking the loaded one".into(),
            )
        })?;
        let context = binding.fresh_context()?;
        let parked = self.park_in_zone_wait(lane, binding, &context, own, submission)?;
        if let Some(service) = service {
            self.finish_service(lane, Some((binding, &*submission)), service)?;
        }
        Ok(parked)
    }

    fn publish_native_root_exit<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        status: carrick_sched_core::process::TerminationStatus,
    ) -> Result<ExecutorExit, TrapError> {
        let terminal = self.root_terminal(status)?;
        // The fault behind a signal death, when it was the root's own.
        let fault =
            lane.seat().carrier()?.root_context().and_then(|root| {
                SoftFaultTermination::settled_in_ring(root.thread().control_slot())
            });
        // The `NativeRootExit` crossing never re-enters EL1's guest stack:
        // switch the vCPU back to the carrier maintenance root and retire the
        // ring-installed space word on slot 0, mirroring `IdleRootExit::settle`
        // (`backend.rs`) so `SoftZone::close` can leave slot 0 cleanly.
        if let Some(slot) = lane.seat().zone_slot()
            && let Some(space) = lane.seat().carrier()?.root_context().map(|context| {
                carrick_sched_core::AddressSpaceKey::new(context.shared().mm().id().nonzero())
            })
        {
            if let Some(zone) = lane.seat_mut().view()?.zone {
                // The run ends here: no later load takes the root's record.
                let _ = zone.vacate_task_slot();
            }
            let maintenance_root = lane.seat().engine()?.vm().carrier_maintenance_root()?;
            lane.seat_mut()
                .engine_mut()?
                .vcpu_mut()
                .set_sys_reg(carrick_hal::SysReg::Ttbr0, maintenance_root.raw())?;
            let _ = carrick_kernel::kernel::retire_exited_zone_space(slot, space);
        }
        // Before the completion: its receiver reads the tally.
        self.report(|report| {
            report.terminal_owner =
                Some(carrick_softcpu_aarch64_host::SoftTerminalOwner::LoadedRootExit);
            report.terminating_fault = fault;
        })?;
        lane.publish_exit(terminal)?;
        Ok(ExecutorExit::Exited)
    }

    /// Clear and futex-wake `clear_child_tid` after graph retirement has
    /// committed (never before `exit_thread` decides retirement, so a
    /// `TaskBusy` retry never releases the joiner while this thread is still
    /// live).
    fn clear_and_wake_child_tid<X: PoolExecutor>(
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        context: &KernelContext,
    ) -> Result<(), TrapError> {
        use carrick_guest_mem::GuestMemory as _;

        let closing = carrick_el1_abi::Lifecycle::process_exit_custody(&*context.lifecycle_page())
            .caller_reserved();
        let clear_tid = context.thread().control_slot().clear_child_tid();
        if !closing && clear_tid != 0 {
            let SoftSeatView { engine, zone, .. } = lane.seat_mut().view()?;
            let saved_ttbr0 = match zone.as_deref().map(SoftZone::root_ttbr0) {
                Some(target) => {
                    let current = engine.vcpu().get_sys_reg(carrick_hal::SysReg::Ttbr0)?;
                    if current != target {
                        engine
                            .vcpu_mut()
                            .set_sys_reg(carrick_hal::SysReg::Ttbr0, target)?;
                        Some(current)
                    } else {
                        None
                    }
                }
                None => None,
            };
            let _ = engine.write_bytes(clear_tid, &[0u8; 4]);
            if let Some(saved) = saved_ttbr0 {
                engine
                    .vcpu_mut()
                    .set_sys_reg(carrick_hal::SysReg::Ttbr0, saved)?;
            }
            let mm = context.shared().mm().id();
            let woken = carrick_kernel::el1_zone::FutexQueueAuthority::of_mm(mm)
                .wake_child_tid(binding.futex(), clear_tid);
            carrick_kernel::el1_zone::hand_back(&woken.handed);
        }
        Ok(())
    }

    /// Retire one non-last thread on a forwarded raw `exit(2)`: decide
    /// retirement in the Kernel graph first; on `TaskBusy` enrol on
    /// `reservation_epoch` (shared `subscribe_thread_exit_retry`) and park in
    /// `Blocked(ChildState)` without clearing `clear_child_tid` or discarding
    /// the syscall continuation; only once retirement commits, clear and wake
    /// `clear_child_tid`, discard the continuation, and publish host retirement.
    fn settle_thread_exit<X: PoolExecutor>(
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        context: &KernelContext,
        status: GuestExitStatus,
    ) -> Result<ExecutorExit, TrapError> {
        use carrick_kernel::kernel::KernelOperationError;

        let observed_epoch = context.kernel().reservation_epoch();
        let last_thread = match context.kernel().exit_thread(context, None) {
            Ok(_) => false,
            Err(KernelOperationError::LastThreadRequiresTaskExit(_)) => true,
            Err(KernelOperationError::TaskBusy(_)) => {
                let subscription = crate::vcpu_loop::threads::subscribe_thread_exit_retry(
                    context,
                    Arc::clone(lane.scheduler()),
                    observed_epoch,
                );
                *binding.pending_thread_exit()? = Some(PendingThreadExitRetry {
                    status,
                    _subscription: subscription,
                });
                return Ok(ExecutorExit::Blocked(
                    carrick_kernel::kernel::objects::BlockedReason::ChildState,
                ));
            }
            Err(error) => {
                return Err(TrapError::Hypervisor(format!(
                    "retire soft A64 thread {:?}: {error:?}",
                    context.thread().key()
                )));
            }
        };
        let slot = lane
            .seat()
            .engine()?
            .mailbox_slot()
            .unwrap_or(SOFT_A64_SEAT_SLOT);
        let _ = carrick_kernel::el1_delegation::settle_el1_boundary(slot, context.kernel());
        if !last_thread {
            Self::clear_and_wake_child_tid(lane, binding, context)?;
        }
        lane.seat_mut()
            .engine_mut()?
            .discard_terminal_syscall_continuation()?;
        crate::vcpu_loop::threads::publish_host_thread_retirement(context);
        if last_thread {
            lane.publish_exit(GuestTerminal::Exited(status))?;
        }
        Ok(ExecutorExit::Exited)
    }

    /// A zone-parked thread holds the seat again after its record came
    /// back to the host: its EL0 registers are the record's, over the image
    /// the binding kept, and the wait's ending is its return value (or, for
    /// IPC custody, the shared [`crate::vcpu_loop::zone::resume_ipc_operation`]
    /// + [`crate::vcpu_loop::zone::drive_ipc_route`] path used by HVF).
    fn resume_zone_wait<X: PoolExecutor>(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        record: carrick_el1_abi::RecordRef,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let context = binding.fresh_context()?;
        let mut result = super::resume_blocked_lease(submission, &context)?;
        // Keep the reserved signal across `resume_ipc_operation` so an IPC
        // interruption sees the exact handler / SA_RESTART / stop policy; drop
        // it afterward so any unconsumed signal is requeued for delivery at
        // the boundary before the next entry.
        let reserved = result.take_reserved_signal();
        let zone = carrick_kernel::el1_zone::zone().ok_or_else(|| {
            TrapError::Hypervisor("a soft A64 zone resume without zone tables".into())
        })?;
        let ending =
            super::aarch64::zone_wait_ending(zone, record, super::aarch64::ZoneWaitResume::Active)
                .map_err(|error| TrapError::Hypervisor(format!("soft A64 {error}")))?;
        let base = binding.loaded_image()?;
        let materialized = super::super::materialize_zone_guest_record(zone, &base, record)?;
        let (GuestCpuState::Aarch64V1(resumed), GuestCpuState::Aarch64V1(base)) =
            (&materialized, &base)
        else {
            return Err(TrapError::Hypervisor(
                "a soft A64 zone resume on a non-AArch64 image".into(),
            ));
        };
        let mut resumed = (**resumed).clone();
        // The soft engine owns one stage 1 whose kernel half is not the
        // task's user root: the image keeps the roots it was loaded with.
        resumed.ttbr1 = base.ttbr1;
        match ending {
            // The materializer loaded the record's registers with its
            // call's ending in `x0` (#4099).
            super::aarch64::ZoneWaitEnding::Finished { disposition: _ } => {
                let resumed = GuestCpuState::from_aarch64_v1(resumed);
                zone.free_record(record.id);
                lane.seat_mut()
                    .engine_mut()?
                    .overlay_task_state_on_live_executor(&resumed)?;
                *binding.image_slot()? = Some(resumed);
                drop(reserved);
                Ok(ExecutorExit::Syscall)
            }
            super::aarch64::ZoneWaitEnding::TerminalRetired { .. } => Err(TrapError::Hypervisor(
                "active soft A64 zone wait resume returned TerminalRetired".into(),
            )),
            super::aarch64::ZoneWaitEnding::Custody(rec) => {
                let handback = rec.handback();
                // SAFETY: `zone.live(record)` authenticated host ownership of
                // this handed-back record and this executor loaded its task.
                let taken = unsafe { rec.take_object_operation() };
                let resumed = GuestCpuState::from_aarch64_v1(resumed);
                zone.free_record(record.id);
                lane.seat_mut()
                    .engine_mut()?
                    .overlay_task_state_on_live_executor(&resumed)?;
                *binding.image_slot()? = Some(resumed);
                if taken
                    .as_ref()
                    .is_some_and(|token| token.kind().replays_syscall())
                {
                    drop(reserved);
                    return Ok(ExecutorExit::Syscall);
                }
                self.report
                    .ipc_custody_resumes
                    .fetch_add(1, Ordering::Relaxed);
                let token = crate::vcpu_loop::zone::decode_ipc_custody_token(taken)
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                let submission_generation = submission.execution_lease_mut()?.generation().raw();
                let zone_mm = Some(context.shared().mm().id().raw());
                let this_tid = context.thread().registry_id();
                let scheduler = Arc::clone(lane.scheduler());
                let (drive_outcome, refreshed_state) = {
                    let dispatcher = self.host.dispatcher.lock().map_err(|_| {
                        TrapError::Hypervisor("soft A64 dispatcher poisoned".into())
                    })?;
                    let SoftSeatView { engine, zone, .. } = lane.seat_mut().view()?;
                    let mm_executor =
                        zone.and_then(SoftZone::participation_mut).ok_or_else(|| {
                            TrapError::Hypervisor(
                                "soft A64 IPC resume without MM executor participation".into(),
                            )
                        })?;
                    let outcome = crate::vcpu_loop::zone::resume_ipc_operation(
                        &dispatcher,
                        &context,
                        this_tid,
                        zone_mm,
                        submission_generation,
                        engine,
                        mm_executor,
                        handback,
                        token,
                        reserved.as_ref(),
                        &mut self.external_signals,
                    )
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                    match outcome {
                        crate::vcpu_loop::zone::IpcResumeOutcome::Ready => {
                            let refreshed = engine.snapshot_task_state_from_live_executor()?;
                            (None, Some(refreshed))
                        }
                        crate::vcpu_loop::zone::IpcResumeOutcome::Parked {
                            state,
                            record,
                            seq,
                            deadline,
                            request,
                        } => (
                            Some(crate::vcpu_loop::zone::IpcDriveOutcome::IpcParked {
                                state,
                                record,
                                seq,
                                deadline,
                                request,
                                origin: carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0,
                            }),
                            None,
                        ),
                        crate::vcpu_loop::zone::IpcResumeOutcome::OwnerMemory {
                            request,
                            pending,
                            action,
                        } => {
                            let driven = crate::vcpu_loop::zone::drive_ipc_route(
                                &dispatcher,
                                &context,
                                Some(&scheduler),
                                this_tid,
                                zone_mm,
                                submission_generation,
                                engine,
                                Some(mm_executor),
                                carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0,
                                request,
                                crate::vcpu_loop::zone::IpcHandbackRoute::OwnerMemory {
                                    pending,
                                    action,
                                },
                                &mut self.external_signals,
                            )
                            .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                            (Some(driven), None)
                        }
                        crate::vcpu_loop::zone::IpcResumeOutcome::Cancelled {
                            request,
                            pending,
                            cancellation,
                        } => {
                            let driven = crate::vcpu_loop::zone::drive_ipc_route(
                                &dispatcher,
                                &context,
                                Some(&scheduler),
                                this_tid,
                                zone_mm,
                                submission_generation,
                                engine,
                                Some(mm_executor),
                                carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0,
                                request,
                                crate::vcpu_loop::zone::IpcHandbackRoute::Cancelled {
                                    pending,
                                    cancellation,
                                },
                                &mut self.external_signals,
                            )
                            .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                            (Some(driven), None)
                        }
                    }
                };
                drop(reserved);
                match drive_outcome {
                    None => {
                        if let Some(state) = refreshed_state {
                            *binding.image_slot()? = Some(state);
                        }
                        Ok(ExecutorExit::Syscall)
                    }
                    Some(driven) => self.settle_ipc_drive_outcome(
                        lane, binding, task, &context, None, driven, submission,
                    ),
                }
            }
        }
    }

    /// Apply the outcome of the shared [`crate::vcpu_loop::zone::drive_ipc_route`]
    /// orchestration state machine onto the soft A64 seat and task binding,
    /// respecting the immutable `NativeOwnerWaitOrigin` (`HostTrap` keeps its
    /// live mailbox continuation until an IPC park or completion; `HostEl0`
    /// completes at `SVC` via `complete_ipc_el0`).
    #[expect(
        clippy::too_many_arguments,
        reason = "shared IPC orchestration settlement onto SoftA64Seat<X>"
    )]
    fn settle_ipc_drive_outcome<X: PoolExecutor>(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        context: &KernelContext,
        frame: Option<SoftA64ForwardFrame>,
        driven: crate::vcpu_loop::zone::IpcDriveOutcome,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        use crate::vcpu_loop::zone::IpcDriveOutcome;
        use carrick_hal::threaded::NativeOwnerWaitOrigin;
        use carrick_kernel::kernel::continuation::{
            BlockedContinuation, ContinuationCapture, RestartClass, ZoneWait,
        };

        match driven {
            IpcDriveOutcome::Complete { outcome, origin } => match origin {
                NativeOwnerWaitOrigin::HostTrap => {
                    let frame = frame.ok_or_else(|| {
                        TrapError::Hypervisor(
                            "soft A64 HostTrap IPC completion lost its forward frame".into(),
                        )
                    })?;
                    let request = SyscallRequest::new(
                        frame.number,
                        carrick_observability::compat::SyscallArgs([0; 6]),
                    );
                    let decision = match settle_dispatched(
                        outcome.into(),
                        HostContextCrossing::Owner { may_park: false },
                        frame.number,
                        ForwardRequest::<SoftA64NoReadiness>::Syscall(request),
                    )? {
                        Ok(decision) => decision,
                        Err(refusal) => {
                            self.host.stats.record_authority_refusal(refusal)?;
                            return Err(TrapError::Hypervisor(refusal.to_string()));
                        }
                    };
                    let ForwardDecision::Immediate(disposition) = decision else {
                        return Err(TrapError::Hypervisor(
                            "soft A64 IPC handback completion settled non-immediately".into(),
                        ));
                    };
                    Self::settle_immediate(lane, binding, task, frame, disposition)
                }
                NativeOwnerWaitOrigin::HostEl0 => {
                    let engine = lane.seat_mut().engine_mut()?;
                    crate::vcpu_loop::zone::complete_ipc_el0(engine, outcome)
                        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                    *binding.image_slot()? = Some(engine.snapshot_task_state_from_live_executor()?);
                    Ok(ExecutorExit::Syscall)
                }
            },
            IpcDriveOutcome::Restart => Ok(ExecutorExit::Syscall),
            IpcDriveOutcome::IpcParked {
                state,
                record,
                seq,
                deadline,
                request,
                origin,
            } => {
                let engine = lane.seat_mut().engine_mut()?;
                let timeout = deadline.and_then(|count| engine.vcpu().until_virtual_count(count));
                if origin == NativeOwnerWaitOrigin::HostTrap {
                    engine.discard_terminal_syscall_continuation()?;
                }
                lane.seat_mut().idle_parked = false;
                *binding.image_slot()? = Some(clear_syscall_continuation(state));
                let capture = ContinuationCapture::from_lease(
                    context,
                    submission.execution_lease_mut()?,
                    request,
                    RestartClass::Never,
                )
                .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                let proof =
                    carrick_kernel::el1_zone::mint_host_zone_park(record).ok_or_else(|| {
                        TrapError::Hypervisor(
                            "soft A64 zone park lost its record incarnation".into(),
                        )
                    })?;
                let continuation = BlockedContinuation::from_zone_park(
                    capture,
                    ZoneWait::new(proof, seq),
                    timeout,
                );
                binding.zone_parked.store(true, Ordering::Release);
                Ok(ExecutorExit::BlockedContinuation {
                    continuation: Box::new(continuation),
                    vfork_activation: None,
                })
            }
            IpcDriveOutcome::OwnerZoneParked {
                state: _,
                record,
                seq,
                pending,
                request,
                origin,
            } => {
                // Keep the live CPU state and mailbox continuation intact:
                // `zone_parked` stays `false`, so `save_image` captures the
                // live `HostTrap` or `HostEl0` frame and `load_image` restores
                // it verbatim when the metadata receipt record wakes.
                lane.seat_mut().idle_parked = false;
                let capture = ContinuationCapture::from_lease(
                    context,
                    submission.execution_lease_mut()?,
                    request,
                    RestartClass::Never,
                )
                .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                let proof =
                    carrick_kernel::el1_zone::mint_host_zone_park(record).ok_or_else(|| {
                        TrapError::Hypervisor(
                            "soft A64 owner-zone park lost its record incarnation".into(),
                        )
                    })?;
                let continuation = BlockedContinuation::from_killable_owner_zone_park(
                    capture,
                    ZoneWait::new(proof, seq),
                );
                let mut slot = binding.pending_owner_zone()?;
                if slot.is_some() {
                    return Err(TrapError::Hypervisor(
                        "soft A64 owner-zone slot already occupied".into(),
                    ));
                }
                *slot = Some(PendingOwnerZone {
                    request,
                    operation: PendingOwnerOperation::Ipc(pending),
                    origin,
                    frame,
                });
                Ok(ExecutorExit::BlockedContinuation {
                    continuation: Box::new(continuation),
                    vfork_activation: None,
                })
            }
            IpcDriveOutcome::OwnerPhysicalParked {
                wait,
                request,
                origin,
            } => {
                // Keep the live CPU state and mailbox continuation intact across
                // the physical-backing wait.
                lane.seat_mut().idle_parked = false;
                let mut slot = binding.pending_owner_physical()?;
                if slot.is_some() {
                    return Err(TrapError::Hypervisor(
                        "soft A64 owner-physical slot already occupied".into(),
                    ));
                }
                *slot = Some(PendingOwnerPhysical {
                    request,
                    wait: wait.map_resume(PendingOwnerOperation::Ipc),
                    origin,
                    frame,
                });
                Ok(ExecutorExit::Blocked(
                    carrick_kernel::kernel::objects::BlockedReason::HostWait,
                ))
            }
            IpcDriveOutcome::Cancelled {
                cancellation,
                origin,
            } => self.settle_owner_cancellation(
                lane,
                binding,
                task,
                context,
                origin,
                frame,
                cancellation,
            ),
        }
    }

    /// Settle an [`OwnerWaitCancellation`] uniformly for both IPC owner waits
    /// and forwarded syscall owner waits.
    #[expect(
        clippy::too_many_arguments,
        reason = "shared owner-wait cancellation settlement onto SoftA64Seat<X>"
    )]
    fn settle_owner_cancellation<X: PoolExecutor>(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        context: &KernelContext,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
        frame: Option<SoftA64ForwardFrame>,
        cancellation: carrick_kernel::kernel::continuation::OwnerWaitCancellation,
    ) -> Result<ExecutorExit, TrapError> {
        use carrick_hal::threaded::NativeOwnerWaitOrigin;
        use carrick_kernel::kernel::continuation::OwnerWaitCancellation;

        match cancellation {
            OwnerWaitCancellation::GroupExit => Self::settle_thread_exit(
                lane,
                binding,
                context,
                GuestExitStatus::from_linux_code(0),
            ),
            // A native signal owner's pending SIGKILL: transfer the
            // obligation to native custody through the shared step HVF
            // takes, never a thread exit with a fabricated status. The
            // seat keeps its live CPU state; EL1 delivers the kill at
            // the next entry and decides the terminal status.
            OwnerWaitCancellation::NativeFatal => {
                self.cancel_native_owner_wait(lane.seat_mut(), task, context, origin, frame)
            }
            OwnerWaitCancellation::Carrier => {
                if origin == NativeOwnerWaitOrigin::HostTrap {
                    lane.seat_mut()
                        .engine_mut()?
                        .discard_terminal_syscall_continuation()?;
                }
                self.signal_death(lane, carrick_abi::LINUX_SIGKILL, None)
            }
        }
    }

    /// A native signal owner's pending SIGKILL cancelled an IPC owner wait:
    /// transfer the obligation to native custody through the shared step
    /// HVF takes (`owner_wait::transfer_native_fatal`), never a thread exit
    /// with a fabricated status. The seat keeps its live CPU state; EL1
    /// delivers the kill at the next entry and decides the terminal status.
    ///
    /// Every refusal is decided before any state moves, so a refused cancel
    /// leaves the seat, the engine, the mailbox and the host bridge as they
    /// were. The origin is immutable in both directions, as HVF's
    /// `owner_wait_origin` check is: a `HostTrap` cancel consumes exactly the
    /// forward its frame names, and a `HostEl0` cancel names no forward and
    /// finds none owed.
    fn cancel_native_owner_wait<X: PoolExecutor>(
        &mut self,
        seat: &mut SoftA64Seat<X>,
        task: SoftA64Task,
        context: &KernelContext,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
        frame: Option<SoftA64ForwardFrame>,
    ) -> Result<ExecutorExit, TrapError> {
        use carrick_hal::threaded::NativeOwnerWaitOrigin;

        seat.holding(task, "a native owner cancel")?;
        match (origin, frame) {
            (NativeOwnerWaitOrigin::HostTrap, Some(frame)) => frame.check_pending(seat)?,
            (NativeOwnerWaitOrigin::HostTrap, None) => {
                return Err(TrapError::Hypervisor(
                    "soft A64 HostTrap native owner cancel lost its forward frame".into(),
                ));
            }
            (NativeOwnerWaitOrigin::HostEl0, Some(frame)) => {
                return Err(TrapError::Hypervisor(format!(
                    "soft A64 HostEl0 native owner cancel names forward {}",
                    frame.number
                )));
            }
            (NativeOwnerWaitOrigin::HostEl0, None) => {
                if seat.engine()?.pending_resume_pc().is_some() {
                    return Err(TrapError::Hypervisor(
                        "soft A64 HostEl0 native owner cancel found a forward still owed".into(),
                    ));
                }
            }
        }
        let host_signal = {
            let dispatcher = self
                .host
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
            Arc::clone(&dispatcher.host_signal)
        };
        crate::vcpu_loop::owner_wait::transfer_native_fatal(
            seat.engine_mut()?,
            origin,
            &mut self.external_signals,
            Some(context),
            host_signal.as_ref(),
        )
        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
        // Only a completed transfer leaves the idle park: the engine now
        // owes the cancel's entry, not an idle wait.
        seat.idle_parked = false;
        Ok(ExecutorExit::Syscall)
    }

    /// Resume a killable owner-memory or IPC-lock zone wait (`PendingOwnerZone`)
    /// through the shared `consume_owner_zone_record`, `OwnerWait::settle`, and
    /// either the IPC route driver or the unified syscall settlement loop.
    fn resume_owner_zone<X: PoolExecutor>(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        record: carrick_el1_abi::RecordRef,
        owner_zone: PendingOwnerZone,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let context = binding.fresh_context()?;
        let result = super::resume_blocked_lease(submission, &context)?;
        let zone = carrick_kernel::el1_zone::zone().ok_or_else(|| {
            TrapError::Hypervisor("soft A64 owner-zone resume without zone tables".into())
        })?;
        let terminal_requested = context
            .thread()
            .control_slot()
            .terminal_requested(&context.lifecycle_page());
        crate::vcpu_loop::zone::consume_owner_zone_record(
            zone,
            record,
            context.thread().key().serial.raw(),
            terminal_requested,
        )
        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
        let cancellation = crate::vcpu_loop::zone::owner_wait_cancellation_from_result(
            &result, &context,
        )
        .or_else(|| {
            terminal_requested
                .then_some(carrick_kernel::kernel::continuation::OwnerWaitCancellation::GroupExit)
        });
        let PendingOwnerZone {
            request,
            operation,
            origin,
            frame,
        } = owner_zone;
        match operation {
            PendingOwnerOperation::Ipc(pending) => {
                let driven = match crate::vcpu_loop::owner_wait::OwnerWait::new((), pending)
                    .settle(|| cancellation, |()| true)
                {
                    crate::vcpu_loop::owner_wait::Settlement::Cancelled(cancellation) => {
                        crate::vcpu_loop::zone::IpcDriveOutcome::Cancelled {
                            cancellation,
                            origin,
                        }
                    }
                    crate::vcpu_loop::owner_wait::Settlement::Waiting(_) => {
                        return Err(TrapError::Hypervisor(
                            "settled soft A64 IPC owner-zone wait was not ready".into(),
                        ));
                    }
                    crate::vcpu_loop::owner_wait::Settlement::Resume(retained) => {
                        if let Some(outcome) =
                            crate::vcpu_loop::zone::owner_wait_interruption(&result.completion)
                        {
                            crate::vcpu_loop::zone::IpcDriveOutcome::Complete { outcome, origin }
                        } else {
                            let submission_generation =
                                submission.execution_lease_mut()?.generation().raw();
                            let zone_mm = Some(context.shared().mm().id().raw());
                            let this_tid = context.thread().registry_id();
                            let scheduler = Arc::clone(lane.scheduler());
                            let dispatcher = self.host.dispatcher.lock().map_err(|_| {
                                TrapError::Hypervisor("soft A64 dispatcher poisoned".into())
                            })?;
                            let SoftSeatView { engine, zone, .. } = lane.seat_mut().view()?;
                            let route = crate::vcpu_loop::zone::resume_ipc_copyout_route(
                                &dispatcher,
                                &context,
                                this_tid,
                                zone_mm,
                                engine,
                                retained,
                                &mut self.external_signals,
                            )
                            .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                            crate::vcpu_loop::zone::drive_ipc_route(
                                &dispatcher,
                                &context,
                                Some(&scheduler),
                                this_tid,
                                zone_mm,
                                submission_generation,
                                engine,
                                zone.and_then(SoftZone::participation_mut),
                                origin,
                                request,
                                route,
                                &mut self.external_signals,
                            )
                            .map_err(|error| TrapError::Hypervisor(error.to_string()))?
                        }
                    }
                };
                drop(result);
                self.settle_ipc_drive_outcome(
                    lane, binding, task, &context, frame, driven, submission,
                )
            }
            PendingOwnerOperation::Syscall {
                resume,
                owner_read_progress,
            } => {
                let frame = frame.ok_or_else(|| {
                    TrapError::Hypervisor(
                        "soft A64 syscall owner-zone resume lost its forward frame".into(),
                    )
                })?;
                let interruption =
                    crate::vcpu_loop::zone::owner_wait_interruption(&result.completion);
                drop(result);
                match crate::vcpu_loop::owner_wait::OwnerWait::new((), resume)
                    .settle(|| cancellation, |()| true)
                {
                    crate::vcpu_loop::owner_wait::Settlement::Cancelled(cancellation) => self
                        .settle_owner_cancellation(
                            lane,
                            binding,
                            task,
                            &context,
                            origin,
                            Some(frame),
                            cancellation,
                        ),
                    crate::vcpu_loop::owner_wait::Settlement::Waiting(_) => {
                        Err(TrapError::Hypervisor(
                            "settled soft A64 syscall owner-zone wait was not ready".into(),
                        ))
                    }
                    crate::vcpu_loop::owner_wait::Settlement::Resume(resume) => {
                        let outcome = if let Some(interrupted) = interruption {
                            interrupted.into()
                        } else {
                            self.resume_owned_syscall_once(
                                lane,
                                task,
                                &context,
                                &frame,
                                request,
                                resume,
                                &owner_read_progress,
                                submission,
                            )?
                        };
                        let outcome = owner_read_progress.fold_errno_with_prefix(outcome);
                        let decision = match settle_dispatched(
                            outcome,
                            HostContextCrossing::Owner { may_park: true },
                            request.native_number.0,
                            ForwardRequest::Syscall(request),
                        )? {
                            Ok(decision) => decision,
                            Err(refusal) => {
                                self.host.stats.record_authority_refusal(refusal)?;
                                return Err(TrapError::Hypervisor(refusal.to_string()));
                            }
                        };
                        self.settle_syscall_decision(
                            lane,
                            binding,
                            task,
                            &context,
                            frame,
                            request,
                            decision,
                            owner_read_progress,
                            submission,
                        )
                    }
                }
            }
        }
    }

    /// Resume a killable physical-backing wait (`PendingOwnerPhysical`) through
    /// the shared `OwnerWait::settle` path.
    fn resume_owner_physical<X: PoolExecutor>(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        owner_physical: PendingOwnerPhysical,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let context = binding.fresh_context()?;
        let terminal_requested = context
            .thread()
            .control_slot()
            .terminal_requested(&context.lifecycle_page());
        let PendingOwnerPhysical {
            request,
            wait,
            origin,
            frame,
        } = owner_physical;
        match wait.settle(
            || {
                carrick_kernel::kernel::continuation::owner_wait_cancellation(&context).or_else(
                    || {
                        terminal_requested.then_some(
                            carrick_kernel::kernel::continuation::OwnerWaitCancellation::GroupExit,
                        )
                    },
                )
            },
            |(wait, _)| wait.0.is_ready(),
        ) {
            crate::vcpu_loop::owner_wait::Settlement::Waiting(wait) => {
                lane.seat_mut().idle_parked = false;
                let mut slot = binding.pending_owner_physical()?;
                if slot.is_some() {
                    return Err(TrapError::Hypervisor(
                        "soft A64 owner-physical slot already occupied".into(),
                    ));
                }
                *slot = Some(PendingOwnerPhysical {
                    request,
                    wait,
                    origin,
                    frame,
                });
                Ok(ExecutorExit::Blocked(
                    carrick_kernel::kernel::objects::BlockedReason::HostWait,
                ))
            }
            crate::vcpu_loop::owner_wait::Settlement::Cancelled(cancellation) => self
                .settle_owner_cancellation(
                    lane,
                    binding,
                    task,
                    &context,
                    origin,
                    frame,
                    cancellation,
                ),
            crate::vcpu_loop::owner_wait::Settlement::Resume(PendingOwnerOperation::Ipc(
                pending,
            )) => {
                let submission_generation = submission.execution_lease_mut()?.generation().raw();
                let zone_mm = Some(context.shared().mm().id().raw());
                let this_tid = context.thread().registry_id();
                let scheduler = Arc::clone(lane.scheduler());
                let dispatcher =
                    self.host.dispatcher.lock().map_err(|_| {
                        TrapError::Hypervisor("soft A64 dispatcher poisoned".into())
                    })?;
                let SoftSeatView { engine, zone, .. } = lane.seat_mut().view()?;
                let route = crate::vcpu_loop::zone::resume_ipc_copyout_route(
                    &dispatcher,
                    &context,
                    this_tid,
                    zone_mm,
                    engine,
                    pending,
                    &mut self.external_signals,
                )
                .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                let driven = crate::vcpu_loop::zone::drive_ipc_route(
                    &dispatcher,
                    &context,
                    Some(&scheduler),
                    this_tid,
                    zone_mm,
                    submission_generation,
                    engine,
                    zone.and_then(SoftZone::participation_mut),
                    origin,
                    request,
                    route,
                    &mut self.external_signals,
                )
                .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                drop(dispatcher);
                self.settle_ipc_drive_outcome(
                    lane, binding, task, &context, frame, driven, submission,
                )
            }
            crate::vcpu_loop::owner_wait::Settlement::Resume(PendingOwnerOperation::Syscall {
                resume,
                owner_read_progress,
            }) => {
                let frame = frame.ok_or_else(|| {
                    TrapError::Hypervisor(
                        "soft A64 syscall owner-physical resume lost its forward frame".into(),
                    )
                })?;
                let outcome = self.resume_owned_syscall_once(
                    lane,
                    task,
                    &context,
                    &frame,
                    request,
                    resume,
                    &owner_read_progress,
                    submission,
                )?;
                let outcome = owner_read_progress.fold_errno_with_prefix(outcome);
                let decision = match settle_dispatched(
                    outcome,
                    HostContextCrossing::Owner { may_park: true },
                    request.native_number.0,
                    ForwardRequest::Syscall(request),
                )? {
                    Ok(decision) => decision,
                    Err(refusal) => {
                        self.host.stats.record_authority_refusal(refusal)?;
                        return Err(TrapError::Hypervisor(refusal.to_string()));
                    }
                };
                self.settle_syscall_decision(
                    lane,
                    binding,
                    task,
                    &context,
                    frame,
                    request,
                    decision,
                    owner_read_progress,
                    submission,
                )
            }
        }
    }

    /// Dispatch a syscall once under Soft A64's exact-MM executor participation
    /// (when a soft zone is mounted) and live execution lease, advancing
    /// `request` by any accumulated `owner_read_progress`.
    #[expect(
        clippy::too_many_arguments,
        reason = "one soft A64 syscall dispatch with seat, frame, progress, and lease"
    )]
    fn dispatch_syscall_once<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        task: SoftA64Task,
        context: &KernelContext,
        frame: &SoftA64ForwardFrame,
        mut request: SyscallRequest,
        owner_read_progress: &carrick_kernel::dispatch::OwnerReadProgress,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<carrick_kernel::dispatch::DispatchOutcome, TrapError> {
        owner_read_progress
            .adjust_redispatch_request(&mut request)
            .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
        let mut dispatcher = self
            .host
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
        let lease = submission.execution_lease_mut().ok().map(|lease| &*lease);
        let seat = lane.seat_mut();
        seat.holding(task, "a dispatch")?;
        frame.check_pending(seat)?;
        let SoftSeatView { engine, zone, .. } = seat.view()?;
        let outcome = match zone.and_then(SoftZone::participation_mut) {
            Some(executor) => dispatcher.dispatch_with_mm_executor_and_lease(
                executor,
                context,
                request,
                engine,
                &self.host.reporter,
                lease,
            ),
            None => {
                dispatcher.dispatch_with_lease(context, request, engine, &self.host.reporter, lease)
            }
        }
        .map_err(|error| TrapError::Hypervisor(format!("dispatch soft A64 syscall: {error}")))?;
        Ok(outcome)
    }

    /// Supply an owner-memory dependency on Soft A64 through the shared
    /// `zone::supply_owner_memory_for_executor` helper (or directly on a bare
    /// engine in unit tests without a mounted soft zone).
    fn supply_owner_memory_once<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        context: &KernelContext,
        request: carrick_guest_mem::MemorySupplyRequest,
    ) -> Result<
        Option<crate::vcpu_loop::binding::OwnerSupplyWait>,
        carrick_kernel::run_result::RuntimeError,
    > {
        let dispatcher = self.host.dispatcher.lock().map_err(|_| {
            carrick_kernel::run_result::RuntimeError::Configuration(
                "soft A64 dispatcher poisoned".to_owned(),
            )
        })?;
        let SoftSeatView { engine, zone, .. } = lane
            .seat_mut()
            .view()
            .map_err(carrick_kernel::run_result::RuntimeError::Trap)?;
        if let Some(executor) = zone.and_then(SoftZone::participation_mut) {
            crate::vcpu_loop::zone::supply_owner_memory_for_executor(
                &dispatcher,
                context,
                executor,
                engine,
                request,
            )
        } else {
            use carrick_guest_mem::GuestMemory as _;
            let supplied = match engine.supply_memory(request) {
                Err(carrick_guest_mem::MemoryError::OwnerWait(wait)) => {
                    return Ok(Some(crate::vcpu_loop::binding::OwnerSupplyWait::Owner(
                        wait,
                    )));
                }
                Err(carrick_guest_mem::MemoryError::Physical(wait)) => {
                    return Ok(Some(crate::vcpu_loop::binding::OwnerSupplyWait::Physical(
                        wait,
                    )));
                }
                result => result.map_err(|error| {
                    carrick_kernel::run_result::RuntimeError::Configuration(format!(
                        "owner supply failed: {error}"
                    ))
                })?,
            };
            if !supplied {
                return Err(carrick_kernel::run_result::RuntimeError::Configuration(
                    "owner supply declined an exact grant".to_owned(),
                ));
            }
            Ok(None)
        }
    }

    /// Resume a retained `OwnedSyscallResume` operation on Soft A64 after its
    /// owner-memory or IPC-lock dependency became ready.
    #[expect(
        clippy::too_many_arguments,
        reason = "one retained owner-syscall resume with seat, frame, progress, and lease"
    )]
    fn resume_owned_syscall_once<X: PoolExecutor>(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        task: SoftA64Task,
        context: &KernelContext,
        frame: &SoftA64ForwardFrame,
        request: SyscallRequest,
        resume: crate::vcpu_loop::binding::OwnedSyscallResume,
        owner_read_progress: &carrick_kernel::dispatch::OwnerReadProgress,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<carrick_kernel::dispatch::DispatchOutcome, TrapError> {
        use crate::vcpu_loop::binding::{OwnedIoResume, OwnedSyscallResume};
        use carrick_kernel::dispatch::routing::OrdinaryDispatchRoute;

        match resume {
            OwnedSyscallResume::CopyoutRedispatch => self.dispatch_syscall_once(
                lane,
                task,
                context,
                frame,
                request,
                owner_read_progress,
                submission,
            ),
            OwnedSyscallResume::Output(pending) => {
                let dispatcher =
                    self.host.dispatcher.lock().map_err(|_| {
                        TrapError::Hypervisor("soft A64 dispatcher poisoned".into())
                    })?;
                let lease = submission.execution_lease_mut()?;
                let engine = lane.seat_mut().engine_mut()?;
                crate::vcpu_loop::owner_wait::resume_retained_output(
                    context,
                    lease,
                    engine,
                    pending,
                    &dispatcher,
                )
                .map_err(|error| TrapError::Hypervisor(error.to_string()))
            }
            OwnedSyscallResume::Sleep(pending) => {
                let engine = lane.seat_mut().engine_mut()?;
                Ok(pending.resume(engine))
            }
            OwnedSyscallResume::Io(OwnedIoResume::PipeRead(pending)) => {
                let engine = lane.seat_mut().engine_mut()?;
                pending
                    .resume(context, engine)
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))
            }
            OwnedSyscallResume::Io(OwnedIoResume::PreparedWrite(pending)) => {
                let dispatcher =
                    self.host.dispatcher.lock().map_err(|_| {
                        TrapError::Hypervisor("soft A64 dispatcher poisoned".into())
                    })?;
                let lease = submission.execution_lease_mut().ok().map(|lease| &*lease);
                let SoftSeatView { engine, zone, .. } = lane.seat_mut().view()?;
                let route = OrdinaryDispatchRoute {
                    host_wait: None,
                    lease,
                    mm_executor: zone.and_then(SoftZone::participation_mut),
                };
                dispatcher
                    .resume_owned_write_copy_in(
                        context,
                        request,
                        pending,
                        engine,
                        &self.host.reporter,
                        None,
                        route,
                    )
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))
            }
            OwnedSyscallResume::IpcLock(pending) => {
                let dispatcher =
                    self.host.dispatcher.lock().map_err(|_| {
                        TrapError::Hypervisor("soft A64 dispatcher poisoned".into())
                    })?;
                let lease = submission.execution_lease_mut().ok().map(|lease| &*lease);
                let SoftSeatView { engine, zone, .. } = lane.seat_mut().view()?;
                let route = OrdinaryDispatchRoute {
                    host_wait: None,
                    lease,
                    mm_executor: zone.and_then(SoftZone::participation_mut),
                };
                dispatcher
                    .resume_ipc_lock_operation(
                        context,
                        request,
                        *pending,
                        engine,
                        &self.host.reporter,
                        None,
                        route,
                    )
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))
            }
            OwnedSyscallResume::Ipc(_) => Err(TrapError::Hypervisor(
                "soft A64 syscall owner resume unexpectedly carried an IPC operation".into(),
            )),
        }
    }

    /// Unified settlement loop for every typed [`ForwardDecision`] on Soft A64
    /// (initial dispatch, resumed continuation deferred outcomes, and resumed
    /// owner-memory/IPC-lock waits). Handles every non-blocking and blocking
    /// outcome exhaustively through the shared helpers; never passes a
    /// non-blocking outcome to `block_bound_forward`.
    #[expect(
        clippy::too_many_arguments,
        reason = "unified soft A64 syscall decision settlement loop"
    )]
    fn settle_syscall_decision<X: PoolExecutor>(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        context: &KernelContext,
        frame: SoftA64ForwardFrame,
        request: SyscallRequest,
        mut decision: ForwardDecision<SoftA64NoReadiness>,
        mut owner_read_progress: carrick_kernel::dispatch::OwnerReadProgress,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        use crate::vcpu_loop::binding::OwnedSyscallResume;
        use crate::vcpu_loop::owner_wait::{OwnerMemoryResolution, resolve_owner_memory_action};
        use crate::vcpu_loop::zone::{
            OwnerZoneParkAttempt, enroll_ipc_lock_zone_record, enroll_owner_memory_zone_record,
            enroll_owner_physical_wait, park_zone_futex_record,
        };
        use carrick_hal::threaded::NativeOwnerWaitOrigin;
        use carrick_kernel::dispatch::DispatchContention;
        use carrick_kernel::kernel::continuation::{
            BlockedContinuation, ContinuationCapture, RestartClass, ZoneWait,
        };

        loop {
            match decision {
                ForwardDecision::Immediate(mut disposition) => {
                    if owner_read_progress.has_progress() {
                        disposition = match disposition {
                            ForwardDisposition::Refused(_) => ForwardDisposition::Return(
                                owner_read_progress
                                    .take_and_add_return(0)
                                    .map_err(|error| TrapError::Hypervisor(error.to_string()))?,
                            ),
                            ForwardDisposition::Return(value) => ForwardDisposition::Return(
                                owner_read_progress
                                    .take_and_add_return(value)
                                    .map_err(|error| TrapError::Hypervisor(error.to_string()))?,
                            ),
                            other => {
                                owner_read_progress.reset();
                                other
                            }
                        };
                    }
                    return Self::settle_immediate(lane, binding, task, frame, disposition);
                }
                ForwardDecision::Seat(forward) => {
                    let disposition = {
                        let mut dispatcher = self.host.dispatcher.lock().map_err(|_| {
                            TrapError::Hypervisor("soft A64 dispatcher poisoned".into())
                        })?;
                        serve_seat_forward(
                            lane.seat_mut(),
                            task,
                            SeatForwardHost {
                                dispatcher: &mut dispatcher,
                                context,
                            },
                            forward,
                            &self.host.stats,
                        )?
                    };
                    decision = ForwardDecision::Immediate(disposition);
                }
                ForwardDecision::SharedFutex(shared_futex) => {
                    let disposition = {
                        let dispatcher = self.host.dispatcher.lock().map_err(|_| {
                            TrapError::Hypervisor("soft A64 dispatcher poisoned".into())
                        })?;
                        serve_shared_futex(&dispatcher, shared_futex)
                    };
                    decision = ForwardDecision::Immediate(disposition);
                }
                ForwardDecision::OwnerCancelled(cancellation) => {
                    owner_read_progress.reset();
                    return self.settle_owner_cancellation(
                        lane,
                        binding,
                        task,
                        context,
                        NativeOwnerWaitOrigin::HostTrap,
                        Some(frame),
                        cancellation,
                    );
                }
                ForwardDecision::Blocked(req, blocking) => {
                    if owner_read_progress.has_progress() {
                        return Err(TrapError::Hypervisor(
                            "soft A64 blocking continuation reached with uncommitted owner read prefix"
                                .into(),
                        ));
                    }
                    // The task parks on its own lease with the stopped call
                    // retained; the worker saves it and the seat is free.
                    return block_bound_forward::<SoftA64Seat<X>, _>(
                        binding.as_ref(),
                        submission,
                        req,
                        *blocking,
                        Some(frame),
                    );
                }
                ForwardDecision::ZoneFutexWait(req, wait) => {
                    let ZoneFutexWaitForward {
                        queue,
                        guest_address,
                        scheduler_address,
                        value,
                        bitset,
                        timeout,
                        index,
                    } = *wait;
                    // Validate and build ContinuationCapture BEFORE enrolling
                    // the zone futex record so an invalid lease cannot leak a
                    // parked zone record.
                    let lease = submission.execution_lease_mut()?;
                    let generation = lease.generation().raw();
                    let capture = ContinuationCapture::from_lease(
                        context,
                        lease,
                        req.syscall().unwrap_or_else(|| {
                            SyscallRequest::new(
                                98,
                                carrick_observability::compat::SyscallArgs([0; 6]),
                            )
                        }),
                        RestartClass::Never,
                    )
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                    let engine = lane.seat_mut().engine_mut()?;
                    match park_zone_futex_record(
                        engine,
                        context,
                        generation,
                        queue,
                        guest_address,
                        scheduler_address,
                        value,
                        bitset,
                        index,
                    )
                    .map_err(|error| TrapError::Hypervisor(error.to_string()))?
                    {
                        Ok((record, seq, state)) => {
                            engine.discard_terminal_syscall_continuation()?;
                            lane.seat_mut().idle_parked = false;
                            *binding.image_slot()? = Some(clear_syscall_continuation(state));
                            let proof = carrick_kernel::el1_zone::mint_host_zone_park(record)
                                .ok_or_else(|| {
                                    TrapError::Hypervisor(
                                        "soft A64 futex zone park lost its record incarnation"
                                            .into(),
                                    )
                                })?;
                            let continuation = BlockedContinuation::from_zone_park(
                                capture,
                                ZoneWait::new(proof, seq),
                                timeout,
                            );
                            binding.zone_parked.store(true, Ordering::Release);
                            return Ok(ExecutorExit::BlockedContinuation {
                                continuation: Box::new(continuation),
                                vfork_activation: None,
                            });
                        }
                        Err(immediate_outcome) => {
                            decision = match settle_dispatched(
                                immediate_outcome,
                                HostContextCrossing::Owner { may_park: true },
                                request.native_number.0,
                                req,
                            )? {
                                Ok(decision) => decision,
                                Err(refusal) => {
                                    self.host.stats.record_authority_refusal(refusal)?;
                                    return Err(TrapError::Hypervisor(refusal.to_string()));
                                }
                            };
                        }
                    }
                }
                ForwardDecision::Contention(req, contention) => match *contention {
                    DispatchContention::IpcLock(pending) => {
                        // Validate lease, build ContinuationCapture, and check
                        // empty slot BEFORE enrolling the zone record so zero
                        // fallible steps remain after enrollment.
                        let lease = submission.execution_lease_mut()?;
                        let submission_generation = lease.generation().raw();
                        let capture = ContinuationCapture::from_lease(
                            context,
                            lease,
                            request,
                            RestartClass::Never,
                        )
                        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                        if binding.pending_owner_zone()?.is_some() {
                            return Err(TrapError::Hypervisor(
                                "soft A64 owner-zone slot already occupied before IPC lock park"
                                    .into(),
                            ));
                        }
                        let engine = lane.seat_mut().engine_mut()?;
                        let (_, record, seq) = enroll_ipc_lock_zone_record(
                            context,
                            Some(context.shared().mm().id().raw()),
                            submission_generation,
                            engine,
                            None,
                            &pending,
                        )
                        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                        lane.seat_mut().idle_parked = false;
                        *binding.pending_owner_zone()? = Some(PendingOwnerZone {
                            request,
                            operation: PendingOwnerOperation::Syscall {
                                resume: OwnedSyscallResume::IpcLock(pending),
                                owner_read_progress,
                            },
                            origin: NativeOwnerWaitOrigin::HostTrap,
                            frame: Some(frame),
                        });
                        let proof = carrick_kernel::el1_zone::mint_host_zone_park(record)
                            .ok_or_else(|| {
                                TrapError::Hypervisor(
                                    "soft A64 IPC lock zone park lost its record incarnation"
                                        .into(),
                                )
                            })?;
                        let continuation = BlockedContinuation::from_killable_owner_zone_park(
                            capture,
                            ZoneWait::new(proof, seq),
                        );
                        return Ok(ExecutorExit::BlockedContinuation {
                            continuation: Box::new(continuation),
                            vfork_activation: None,
                        });
                    }
                    DispatchContention::OwnerMemory(_) | DispatchContention::SuspendedOwner(_) => {
                        let (action, resume) = match *contention {
                            DispatchContention::OwnerMemory(action) => {
                                (action, OwnedSyscallResume::CopyoutRedispatch)
                            }
                            DispatchContention::SuspendedOwner(route) => {
                                let (action, op) = route.into_parts();
                                (action, OwnedSyscallResume::from_suspended_owner(op))
                            }
                            DispatchContention::IpcLock(_) => unreachable!(),
                        };
                        let resolution = resolve_owner_memory_action(
                            &mut owner_read_progress,
                            action,
                            |supply_request| {
                                self.supply_owner_memory_once(lane, context, supply_request)
                            },
                        )
                        .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                        match resolution {
                            OwnerMemoryResolution::Ready => {
                                let outcome = self.resume_owned_syscall_once(
                                    lane,
                                    task,
                                    context,
                                    &frame,
                                    request,
                                    resume,
                                    &owner_read_progress,
                                    submission,
                                )?;
                                let outcome = owner_read_progress.fold_errno_with_prefix(outcome);
                                decision = match settle_dispatched(
                                    outcome,
                                    HostContextCrossing::Owner { may_park: true },
                                    request.native_number.0,
                                    req,
                                )? {
                                    Ok(decision) => decision,
                                    Err(refusal) => {
                                        self.host.stats.record_authority_refusal(refusal)?;
                                        return Err(TrapError::Hypervisor(refusal.to_string()));
                                    }
                                };
                            }
                            OwnerMemoryResolution::ParkOwner(wait) => {
                                // Validate lease, build ContinuationCapture,
                                // and verify empty slot BEFORE enrolling the
                                // zone record so zero fallible steps remain
                                // after enrollment.
                                let lease = submission.execution_lease_mut()?;
                                let submission_generation = lease.generation().raw();
                                let capture = ContinuationCapture::from_lease(
                                    context,
                                    lease,
                                    request,
                                    RestartClass::Never,
                                )
                                .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                                if binding.pending_owner_zone()?.is_some() {
                                    return Err(TrapError::Hypervisor(
                                        "soft A64 owner-zone slot already occupied".into(),
                                    ));
                                }
                                let engine = lane.seat_mut().engine_mut()?;
                                match enroll_owner_memory_zone_record(
                                    context,
                                    Some(context.shared().mm().id().raw()),
                                    submission_generation,
                                    engine,
                                    None,
                                    wait,
                                    false,
                                )
                                .map_err(|error| TrapError::Hypervisor(error.to_string()))?
                                {
                                    OwnerZoneParkAttempt::Ready { .. } => {
                                        let outcome = self.resume_owned_syscall_once(
                                            lane,
                                            task,
                                            context,
                                            &frame,
                                            request,
                                            resume,
                                            &owner_read_progress,
                                            submission,
                                        )?;
                                        let outcome =
                                            owner_read_progress.fold_errno_with_prefix(outcome);
                                        decision = match settle_dispatched(
                                            outcome,
                                            HostContextCrossing::Owner { may_park: true },
                                            request.native_number.0,
                                            req,
                                        )? {
                                            Ok(decision) => decision,
                                            Err(refusal) => {
                                                self.host
                                                    .stats
                                                    .record_authority_refusal(refusal)?;
                                                return Err(TrapError::Hypervisor(
                                                    refusal.to_string(),
                                                ));
                                            }
                                        };
                                    }
                                    OwnerZoneParkAttempt::Parked {
                                        state: _,
                                        record,
                                        seq,
                                    } => {
                                        lane.seat_mut().idle_parked = false;
                                        *binding.pending_owner_zone()? = Some(PendingOwnerZone {
                                            request,
                                            operation: PendingOwnerOperation::Syscall {
                                                resume,
                                                owner_read_progress,
                                            },
                                            origin: NativeOwnerWaitOrigin::HostTrap,
                                            frame: Some(frame),
                                        });
                                        let proof =
                                            carrick_kernel::el1_zone::mint_host_zone_park(record)
                                                .ok_or_else(|| {
                                                    TrapError::Hypervisor(
                                                        "soft A64 owner zone park lost its record incarnation"
                                                            .into(),
                                                    )
                                                })?;
                                        let continuation =
                                            BlockedContinuation::from_killable_owner_zone_park(
                                                capture,
                                                ZoneWait::new(proof, seq),
                                            );
                                        return Ok(ExecutorExit::BlockedContinuation {
                                            continuation: Box::new(continuation),
                                            vfork_activation: None,
                                        });
                                    }
                                }
                            }
                            OwnerMemoryResolution::ParkPhysical(wait) => {
                                if binding.pending_owner_physical()?.is_some() {
                                    return Err(TrapError::Hypervisor(
                                        "soft A64 owner-physical slot already occupied".into(),
                                    ));
                                }
                                let (owner_wait, _ready) = enroll_owner_physical_wait(
                                    context,
                                    Arc::clone(lane.scheduler()),
                                    wait,
                                    PendingOwnerOperation::Syscall {
                                        resume,
                                        owner_read_progress,
                                    },
                                );
                                let terminal_requested = context
                                    .thread()
                                    .control_slot()
                                    .terminal_requested(&context.lifecycle_page());
                                // Enrol, then probe once: release dependency
                                // and resume immediately if already ready, or
                                // park on `BlockedReason::HostWait`.
                                match owner_wait.settle(
                                    || {
                                        carrick_kernel::kernel::continuation::owner_wait_cancellation(
                                            context,
                                        )
                                        .or_else(|| {
                                            terminal_requested.then_some(
                                                carrick_kernel::kernel::continuation::OwnerWaitCancellation::GroupExit,
                                            )
                                        })
                                    },
                                    |(wait, _)| wait.0.is_ready(),
                                ) {
                                    crate::vcpu_loop::owner_wait::Settlement::Cancelled(
                                        cancellation,
                                    ) => {
                                        return self.settle_owner_cancellation(
                                            lane,
                                            binding,
                                            task,
                                            context,
                                            NativeOwnerWaitOrigin::HostTrap,
                                            Some(frame),
                                            cancellation,
                                        );
                                    }
                                    crate::vcpu_loop::owner_wait::Settlement::Waiting(wait) => {
                                        lane.seat_mut().idle_parked = false;
                                        *binding.pending_owner_physical()? =
                                            Some(PendingOwnerPhysical {
                                                request,
                                                wait,
                                                origin: NativeOwnerWaitOrigin::HostTrap,
                                                frame: Some(frame),
                                            });
                                        return Ok(ExecutorExit::Blocked(
                                            carrick_kernel::kernel::objects::BlockedReason::HostWait,
                                        ));
                                    }
                                    crate::vcpu_loop::owner_wait::Settlement::Resume(
                                        PendingOwnerOperation::Syscall {
                                            resume,
                                            owner_read_progress: progress,
                                        },
                                    ) => {
                                        owner_read_progress = progress;
                                        let outcome = self.resume_owned_syscall_once(
                                            lane,
                                            task,
                                            context,
                                            &frame,
                                            request,
                                            resume,
                                            &owner_read_progress,
                                            submission,
                                        )?;
                                        let outcome =
                                            owner_read_progress.fold_errno_with_prefix(outcome);
                                        decision = match settle_dispatched(
                                            outcome,
                                            HostContextCrossing::Owner { may_park: true },
                                            request.native_number.0,
                                            req,
                                        )? {
                                            Ok(decision) => decision,
                                            Err(refusal) => {
                                                self.host
                                                    .stats
                                                    .record_authority_refusal(refusal)?;
                                                return Err(TrapError::Hypervisor(
                                                    refusal.to_string(),
                                                ));
                                            }
                                        };
                                    }
                                    crate::vcpu_loop::owner_wait::Settlement::Resume(
                                        PendingOwnerOperation::Ipc { .. },
                                    ) => unreachable!("syscall physical wait carries Syscall"),
                                }
                            }
                        }
                    }
                },
                ForwardDecision::HostFile { .. } => {
                    return Err(TrapError::Hypervisor(
                        "a soft A64 syscall settled as a host-file record".into(),
                    ));
                }
            }
        }
    }

    /// End the run with `disposition`'s terminal, retire a non-last exiting
    /// thread, or complete the stopped `frame` with its value.
    fn settle_immediate<X: PoolExecutor>(
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        frame: SoftA64ForwardFrame,
        disposition: ForwardDisposition,
    ) -> Result<ExecutorExit, TrapError> {
        let value = match lower_forwarded_outcome(disposition) {
            ForwardAction::Complete(value) => value,
            ForwardAction::RetireThread(status) => {
                let context = binding.fresh_context()?;
                return Self::settle_thread_exit(lane, binding, &context, status);
            }
            ForwardAction::EndProcess(terminal) => {
                lane.publish_exit(terminal)?;
                return Ok(ExecutorExit::Exited);
            }
        };
        lane.seat_mut().complete_forward(task, frame, value)?;
        lane.loaded_syscall_boundary()
    }

    /// Serve the loaded task's stopped syscall `raw`.
    fn service_syscall<X: PoolExecutor>(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        raw: RawSyscall,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let dispatcher = self
            .host
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
        // EL1 served the call in ring, or hands back its original first
        // argument for the host to serve.
        let mut raw =
            match super::forward::settle_el1_syscall_boundary(SOFT_A64_SEAT_SLOT, &dispatcher, raw)
            {
                super::forward::El1SyscallBoundary::Completed(value) => {
                    drop(dispatcher);
                    self.report(|report| report.reply_census.ring_completed += 1)?;
                    let frame = SoftA64ForwardFrame::of(&raw);
                    lane.seat_mut().complete_forward(task, frame, value)?;
                    return lane.loaded_syscall_boundary();
                }
                super::forward::El1SyscallBoundary::Forward(raw) => raw,
            };
        let frame = SoftA64ForwardFrame::of(&raw);
        let context = binding.fresh_context()?;
        let mut request = SyscallRequest::from_raw(raw);
        if request.number.raw() == carrick_el1_abi::ipc::IPC_HANDBACK_NR {
            self.report.ipc_handbacks.fetch_add(1, Ordering::Relaxed);
            let zone_mm = Some(context.shared().mm().id().raw());
            let this_tid = context.thread().registry_id();
            let generation = submission.execution_lease_mut()?.generation().raw();
            let scheduler = Arc::clone(lane.scheduler());
            let driven = {
                let SoftSeatView { engine, zone, .. } = lane.seat_mut().view()?;
                let route = crate::vcpu_loop::zone::ipc_handback_route(
                    &dispatcher,
                    &context,
                    this_tid,
                    engine,
                    zone_mm,
                    &mut request,
                    &mut self.external_signals,
                )
                .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
                crate::vcpu_loop::zone::drive_ipc_route(
                    &dispatcher,
                    &context,
                    Some(&scheduler),
                    this_tid,
                    zone_mm,
                    generation,
                    engine,
                    zone.and_then(SoftZone::participation_mut),
                    carrick_hal::threaded::NativeOwnerWaitOrigin::HostTrap,
                    request,
                    route,
                    &mut self.external_signals,
                )
                .map_err(|error| TrapError::Hypervisor(error.to_string()))?
            };
            if matches!(driven, crate::vcpu_loop::zone::IpcDriveOutcome::Restart) {
                raw.number = request.number;
                raw.native_number = request.native_number;
                raw.args = request.args.0;
            } else {
                drop(dispatcher);
                return self.settle_ipc_drive_outcome(
                    lane,
                    binding,
                    task,
                    &context,
                    Some(frame),
                    driven,
                    submission,
                );
            }
        }
        // If EL1 Closing already requested this host thread's retirement while
        // it was racing into a forwarded syscall (e.g. a sibling's SIGKILL or
        // exit_group arrived before this host crossing dispatched), retire it
        // through the one terminal owner instead of dispatching a losing call
        // that could overwrite the process's terminal status.
        if context
            .thread()
            .control_slot()
            .terminal_requested(&context.lifecycle_page())
        {
            drop(dispatcher);
            let _ = binding.retained().take();
            return Self::settle_thread_exit(
                lane,
                binding,
                &context,
                GuestExitStatus::from_linux_code(0),
            );
        }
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
            self.report(|report| {
                report.reply_census.runner_refused += 1;
                *report
                    .refused_by_runner
                    .entry(raw.number.raw())
                    .or_default() += 1;
            })?;
            self.host
                .reporter
                .record(carrick_kernel::compat::CompatEvent::partial_syscall(
                    raw.number.0,
                    format!("aarch64_native_{}", raw.native_number.0),
                    carrick_kernel::compat::SyscallArgs::new(raw.args),
                    "soft_a64_capability_refused",
                ));
            return Self::settle_immediate(
                lane,
                binding,
                task,
                frame,
                ForwardDisposition::Refused(errno),
            );
        }
        drop(dispatcher);
        self.report(|report| report.reply_census.kernel_dispatched += 1)?;
        let owner_read_progress = carrick_kernel::dispatch::OwnerReadProgress::new();
        let outcome = self.dispatch_syscall_once(
            lane,
            task,
            &context,
            &frame,
            request,
            &owner_read_progress,
            submission,
        )?;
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
        self.settle_syscall_decision(
            lane,
            binding,
            task,
            &context,
            frame,
            request,
            decision,
            owner_read_progress,
            submission,
        )
    }
}

/// A zone obligation owns the pending ticket together with its stop. In
/// particular a switched member may have both a forward and a ticket.
pub(crate) enum SoftOperation {
    Parked {
        own: carrick_el1_abi::RecordId,
        requeued: bool,
        next: Result<Option<RawSyscall>, TrapError>,
        service: Option<SoftNativeService>,
    },
    Switched {
        current: carrick_el1_abi::RecordId,
        own: Option<carrick_el1_abi::RecordId>,
        next: Result<Option<RawSyscall>, TrapError>,
        service: Option<SoftNativeService>,
    },
    /// The loaded root left its living process by a raw `exit` served in
    /// ring; its seat runs the members from EL1's idle entry.
    Retired {
        next: Result<Option<RawSyscall>, TrapError>,
        service: Option<SoftNativeService>,
    },
    Idle(SoftA64IdleStop),
    Terminal(carrick_sched_core::process::TerminationStatus),
}

impl<X: PoolExecutor> IsaLeaf<SoftA64Seat<X>, SoftA64TaskBinding> for SoftA64ExitService {
    type Crossing = RawSyscall;
    type Fault = TrapError;
    type Operation = SoftOperation;
    fn decode(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        loaded: Option<
            &mut LoadedSeat<'_, '_, SoftA64Seat<X>, SoftA64TaskBinding, LoadedHostIngress>,
        >,
        stopped: Stopped<SoftA64Seat<X>>,
    ) -> Result<ExecutionStop<RawSyscall, TrapError, SoftOperation>, TrapError> {
        let next = match stopped {
            Stopped::Loaded(stopped) => {
                let SoftA64Stop {
                    next,
                    exit,
                    service,
                } = stopped;
                if next.as_ref().is_err_and(is_fatal_stop_error)
                    && let Err(error) = next
                {
                    return Err(error);
                }
                let seat = loaded
                    .ok_or_else(|| TrapError::Hypervisor("soft loaded stop lost custody".into()))?;
                let binding = seat.binding;
                let submission = &mut *seat.submission;
                // Mirror HVF (`binding.rs`): whenever EL1's `exit_group` has
                // published `page.exit_wait()`, wake every host-blocked
                // sibling with `terminal_requested` so it can run and publish
                // its retirement receipt regardless of whether this stop is
                // Parked, Requeued, Switched, or Root.
                let closing_context = binding.fresh_context()?;
                crate::vcpu_loop::threads::wake_native_terminal_members(
                    &closing_context,
                    submission.scheduler,
                )
                .map_err(|error| TrapError::Hypervisor(error.to_string()))?;

                // The run ends on this crossing whoever else is on the slot:
                // a member's `exit_group` crosses with the resident root
                // still parked on it.
                if let Err(TrapError::NativeRootExit { status, .. }) = next {
                    return Ok(ExecutionStop::Carrier(SoftOperation::Terminal(status)));
                }

                match exit {
                    SoftZoneExit::Retired => {
                        return Ok(ExecutionStop::Carrier(SoftOperation::Retired {
                            next,
                            service,
                        }));
                    }
                    SoftZoneExit::Parked { own } | SoftZoneExit::Requeued { own } => {
                        return Ok(ExecutionStop::Carrier(SoftOperation::Parked {
                            own,
                            requeued: matches!(exit, SoftZoneExit::Requeued { .. }),
                            next,
                            service,
                        }));
                    }
                    SoftZoneExit::Switched { current, own } => {
                        return Ok(ExecutionStop::Carrier(SoftOperation::Switched {
                            current,
                            own,
                            next,
                            service,
                        }));
                    }
                    SoftZoneExit::Root => {
                        if let Some(service) = service {
                            self.finish_service(lane, Some((binding, submission)), service)?;
                        }
                        lane.seat_mut().idle_parked = false;
                    }
                }
                next
            }
            Stopped::Idle(stopped) => {
                if stopped.next.as_ref().is_err_and(is_fatal_stop_error)
                    && let Err(error) = stopped.next
                {
                    return Err(error);
                }
                if stopped.switched_current.is_none() && stopped.next.is_ok() {
                    self.settle_non_syscall_el1_boundary(lane)?;
                }
                if stopped.switched_current.is_some()
                    || stopped.service.is_some()
                    || matches!(stopped.next, Err(TrapError::NativeRootExit { .. }))
                {
                    return Ok(ExecutionStop::Carrier(SoftOperation::Idle(stopped)));
                }
                return Ok(match stopped.next? {
                    Some(raw) => ExecutionStop::Crossing(raw),
                    None => ExecutionStop::Kick,
                });
            }
        };
        Ok(match next {
            Ok(None) => ExecutionStop::Kick,
            Ok(Some(raw)) => ExecutionStop::Crossing(raw),
            Err(fault @ TrapError::EL0Fault { .. }) => ExecutionStop::Fault(fault),
            Err(error) => return Err(Self::unserved(&format!("the stop {error}"))),
        })
    }
    fn kick_boundary(
        &self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
    ) -> Result<ExecutorExit, TrapError> {
        self.settle_non_syscall_el1_boundary(lane)?;
        self.before_next_entry(lane, binding, ExecutorExit::ResumeEl1)
    }
    fn crossing(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        loaded: Option<
            &mut LoadedSeat<'_, '_, SoftA64Seat<X>, SoftA64TaskBinding, LoadedHostIngress>,
        >,
        raw: RawSyscall,
    ) -> Result<ExecutorExit, TrapError> {
        let seat = loaded.ok_or_else(|| {
            Self::unserved(&format!(
                "a native syscall {} on the idle peer",
                raw.native_number.0
            ))
        })?;
        let exit = self.service_syscall(lane, seat.binding, seat.task, raw, seat.submission)?;
        self.before_next_entry(lane, seat.binding, exit)
    }
    fn fault(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        loaded: Option<
            &mut LoadedSeat<'_, '_, SoftA64Seat<X>, SoftA64TaskBinding, LoadedHostIngress>,
        >,
        fault: TrapError,
    ) -> Result<ExecutorExit, TrapError> {
        let Some(seat) = loaded else {
            return Err(fault);
        };
        self.settle_non_syscall_el1_boundary(lane)?;
        let exit = self.service_fault(lane, seat.binding, fault)?;
        self.before_next_entry(lane, seat.binding, exit)
    }
    fn operation(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        loaded: Option<LoadedSeat<'_, '_, SoftA64Seat<X>, SoftA64TaskBinding, LoadedHostIngress>>,
        op: SoftOperation,
    ) -> Result<ServicedStop, TrapError> {
        match (loaded, op) {
            (
                Some(seat),
                SoftOperation::Parked {
                    own,
                    requeued,
                    next,
                    service,
                },
            ) => self.service_parked(
                lane,
                seat.binding,
                own,
                requeued,
                next,
                service,
                seat.submission,
            ),
            (
                Some(seat),
                SoftOperation::Switched {
                    current,
                    own,
                    next,
                    service,
                },
            ) => self.service_switched(
                lane,
                seat.binding,
                current,
                own,
                next,
                service,
                seat.submission,
            ),
            (Some(seat), SoftOperation::Retired { next, service }) => {
                if let Some(service) = service {
                    self.finish_service(lane, Some((seat.binding, &*seat.submission)), service)?;
                }
                self.service_idle_exit(lane, next)
            }
            (Some(_), SoftOperation::Terminal(status)) => self
                .publish_native_root_exit(lane, status)
                .map(ServicedStop::Settled),
            (None, SoftOperation::Idle(stopped)) => {
                if let Err(TrapError::NativeRootExit { status, binding }) = stopped.next {
                    let slot = lane.seat().zone_slot().ok_or_else(|| {
                        TrapError::Hypervisor("soft A64 idle root exit without zone slot".into())
                    })?;
                    let engine = lane.seat_mut().engine_mut()?;
                    let maintenance_root = engine.vm().carrier_maintenance_root()?;
                    let exit = IdleRootExit::settle(slot, status, binding, || {
                        engine
                            .vcpu_mut()
                            .set_sys_reg(carrick_hal::SysReg::Ttbr0, maintenance_root.raw())
                    })?;
                    self.report(|report| {
                        report.terminal_owner =
                            Some(carrick_softcpu_aarch64_host::SoftTerminalOwner::IdleRootExit);
                    })?;
                    #[cfg(test)]
                    {
                        let zone = carrick_kernel::el1_zone::zone().ok_or_else(|| {
                            TrapError::Hypervisor(
                                "soft A64 idle root exit without zone tables".into(),
                            )
                        })?;
                        let ttbr0 = engine.vcpu().get_sys_reg(carrick_hal::SysReg::Ttbr0)?;
                        if let Some(observations) = &self.idle_observations {
                            observations.lock().0 = Some(IdleRootCrossing {
                                binding: exit.binding(),
                                ttbr0,
                                maintenance_root,
                                installed_space: zone.installed_space(slot),
                            });
                        }
                    }
                    return Ok(ServicedStop::RootExit(exit));
                }
                let switched = if let Some(current) = stopped.switched_current {
                    let exit = match &stopped.next {
                        Ok(Some(_)) => {
                            crate::vcpu_loop::zone::ZoneExit::Syscall { completed: false }
                        }
                        Ok(None) => crate::vcpu_loop::zone::ZoneExit::El0,
                        Err(TrapError::EL0Fault { .. }) => {
                            crate::vcpu_loop::zone::ZoneExit::El0Fault
                        }
                        Err(error) => {
                            return Err(Self::unserved(&format!(
                                "the idle switched-in stop {error}"
                            )));
                        }
                    };
                    let zone_tables = carrick_kernel::el1_zone::zone().ok_or_else(|| {
                        TrapError::Hypervisor(
                            "soft A64 idle switched exit without zone tables".into(),
                        )
                    })?;
                    let slot = lane.seat().zone_slot().ok_or_else(|| {
                        TrapError::Hypervisor(
                            "soft A64 idle switched exit without zone slot".into(),
                        )
                    })?;
                    let expected = crate::vcpu_loop::zone::SwitchedRecordIdentity::capture(
                        zone_tables,
                        current,
                    );
                    let disposition = {
                        let dispatcher = self.host.dispatcher.lock().map_err(|_| {
                            TrapError::Hypervisor("soft A64 dispatcher poisoned".into())
                        })?;
                        let SoftSeatView { engine, .. } = lane.seat_mut().view()?;
                        crate::vcpu_loop::zone::settle_switched_current(
                            engine,
                            &dispatcher,
                            zone_tables,
                            slot,
                            expected,
                            exit,
                        )
                        .map_err(|error| TrapError::Hypervisor(error.to_string()))?
                    };
                    if matches!(
                        disposition,
                        crate::vcpu_loop::zone::SwitchedCurrentDisposition::NativeSyscallForward
                    ) {
                        let Ok(Some(raw)) = &stopped.next else {
                            return Err(TrapError::Hypervisor(
                                "soft A64 idle switched native syscall forward without raw syscall"
                                    .into(),
                            ));
                        };
                        // A ring-owned member has no host thread to adopt it: its
                        // forward is served here and it stays the ring's (#4125).
                        self.serve_switched_member(lane, None, current, *raw)?;
                    }
                    let SoftSeatView { engine, zone, .. } = lane.seat_mut().view()?;
                    // EL1 installed the switched thread's space onto slot 0 during
                    // `run_idle` with no host occupancy port, and the host crossing
                    // bypassed EL1's `release_space`. Switch TTBR0 back to the
                    // maintenance root and retire the EL1-installed occupancy word
                    // before returning to `SettledIdleSlot::admit` (#1100).
                    if let Some(space) =
                        core::num::NonZeroU64::new(zone_tables.installed_space(slot))
                            .map(carrick_sched_core::AddressSpaceKey::new)
                    {
                        let maintenance_root = engine.vm().carrier_maintenance_root()?;
                        let _settled =
                            crate::vcpu_loop::executor::backend::SettledIdleSlot::retire_space(
                                slot,
                                space,
                                "soft A64 idle switched exit",
                                || {
                                    engine.vcpu_mut().set_sys_reg(
                                        carrick_hal::SysReg::Ttbr0,
                                        maintenance_root.raw(),
                                    )
                                },
                            )?;
                    }
                    if let Some(zone) = zone {
                        // The idle seat holds no task, so nothing is resident.
                        let _ = zone.vacate_task_slot();
                    }
                    true
                } else {
                    false
                };
                if let Some(service) = stopped.service {
                    if !switched {
                        let _ = stopped.next?;
                    }
                    // The idle peer holds no task lease: what needs one goes
                    // back to the pool.
                    return Ok(match self.finish_service(lane, None, service)? {
                        Some(service) => ServicedStop::Service(Box::new(service)),
                        None => ServicedStop::Returned,
                    });
                }
                if switched {
                    return Ok(ServicedStop::Returned);
                }

                Err(TrapError::Hypervisor("empty soft idle operation".into()))
            }
            _ => Err(TrapError::Hypervisor("soft operation changed venue".into())),
        }
    }
}
impl<X: PoolExecutor> ParkedContextCodec<SoftA64Seat<X>, SoftA64TaskBinding>
    for SoftA64ExitService
{
    /// The run's forward host, the carrier capability profile the soft
    /// root lane refuses calls against, and the run's tally.
    #[cfg(test)]
    type Shared = (
        SharedForwardHost,
        CarrierCapabilities,
        Arc<super::CarrierRunReport<SoftRunTally>>,
        Option<Arc<parking_lot::Mutex<IdleRootObservations>>>,
    );
    #[cfg(not(test))]
    type Shared = (
        SharedForwardHost,
        CarrierCapabilities,
        Arc<super::CarrierRunReport<SoftRunTally>>,
    );
    type RunExit = GuestTerminal;
    type Ingress = LoadedHostIngress;

    fn create(shared: &Self::Shared) -> Self {
        Self {
            host: shared.0.clone(),
            capabilities: shared.1,
            report: Arc::clone(&shared.2),
            external_signals: HostSignalIngressProducer::new(),
            #[cfg(test)]
            idle_observations: shared.3.clone(),
        }
    }

    /// The boundary before an entry, as the soft root lane takes it: settle
    /// the host-work doorbell EL1 or an owed kick rang (EL1 stopped
    /// mid-operation re-enters first), then publish one host signal to the
    /// loaded task through the shared ingress producer, as x86 CPL0 does.
    fn publish_ingress(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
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
            let engine = lane.seat().engine()?;
            if !engine.el1_operation_suspended()
                && let Some(slot) = engine.mailbox_slot()
            {
                carrick_kernel::el1_delegation::settle_pending_host_work_for(slot, &dispatcher);
            }
            Arc::clone(&dispatcher.host_signal)
        };
        let mut target = None;
        let mut publish = || {
            target = HostIngressTarget::from_context(&context);
            if let Some(queue) = carrick_el1_abi::signal_ingress_host() {
                self.external_signals
                    .publish(queue, target, |tid| host_signal.take_pending_event_for(tid))
                    .map_err(|error| {
                        TrapError::Hypervisor(format!("soft A64 host signal ingress: {error:?}"))
                    })?;
            }
            Ok::<_, TrapError>(())
        };
        #[cfg(feature = "carrier-pool-test-control")]
        if let Some(hook) = &lane.seat().signal {
            hook(SoftSignalPublishSite::PreEntry, &context, &mut publish)?;
        } else {
            publish()?;
        }
        #[cfg(not(feature = "carrier-pool-test-control"))]
        publish()?;
        Ok(LoadedHostIngress {
            context,
            target,
            host_signal,
        })
    }

    fn resume_pending_retry(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<Option<ExecutorExit>, TrapError> {
        if let Some(retry) = binding.pending_thread_exit()?.take() {
            let context = binding.fresh_context()?;
            return Self::settle_thread_exit(lane, binding, &context, retry.status).map(Some);
        }
        if let Some(owner_physical) = binding.pending_owner_physical()?.take() {
            let exit =
                self.resume_owner_physical(lane, binding, task, owner_physical, submission)?;
            return self.before_next_entry(lane, binding, exit).map(Some);
        }
        Ok(None)
    }

    fn retire_terminal_blocked(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        _task: SoftA64Task,
        ingress: &LoadedHostIngress,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<Option<ExecutorExit>, TrapError> {
        if binding.pending_owner_zone()?.is_some() {
            return Ok(None);
        }
        if !lane.seat().retires_loaded(&ingress.context) {
            return Ok(None);
        }
        // A sibling woken out of a host continuation or zone wait by
        // `exit_group` Closing (`terminal_requested`) via `wake_control` may
        // carry an `Enrolled` (non-`Ready`) continuation. Retire any zone-wait
        // IPC custody first, then cancel the continuation directly without
        // requiring a `Ready` event (`MissingContinuation`).
        let zone_wait = submission
            .execution_lease_mut()?
            .blocked_continuation()
            .and_then(|continuation| continuation.zone_wait())
            .map(|wait| wait.record);
        let mut zone_wait_consumed = false;
        if let Some(record) = zone_wait
            && let Some(zone) = carrick_kernel::el1_zone::zone()
            && let super::aarch64::ZoneWaitEnding::TerminalRetired { custody } =
                super::aarch64::zone_wait_ending(
                    zone,
                    record,
                    super::aarch64::ZoneWaitResume::Terminal,
                )
                .map_err(|error| TrapError::Hypervisor(format!("soft A64 {error}")))?
        {
            zone_wait_consumed = true;
            let dispatcher = self
                .host
                .dispatcher
                .lock()
                .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
            let engine = lane.seat_mut().engine_mut()?;
            let zone_mm = Some(ingress.context.shared().mm().id().raw());
            crate::vcpu_loop::zone::retire_terminal_custody(
                &dispatcher,
                &ingress.context,
                zone_mm,
                engine,
                custody,
            )
            .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
        }
        super::cancel_terminal_blocked_lease(submission, &ingress.context, zone_wait_consumed)?;
        let _ = binding.retained().take();
        Self::settle_thread_exit(
            lane,
            binding,
            &ingress.context,
            GuestExitStatus::from_linux_code(0),
        )
        .map(Some)
    }

    /// The parked task holds a CPU again: its continuation's completion
    /// folds under the retained frame and completes the stopped call, or
    /// parks it again (the shared [`resume_retained_forward`]). Soft A64
    /// has no host readiness request to sample.
    fn resume_blocked(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        task: SoftA64Task,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let zone_wait = submission
            .execution_lease_mut()?
            .blocked_continuation()
            .and_then(|continuation| continuation.zone_wait())
            .map(|wait| wait.record);
        if let Some(owner_zone) = binding.pending_owner_zone()?.take() {
            let record = zone_wait.ok_or_else(|| {
                TrapError::Hypervisor("soft A64 owner-zone resume lost its zone wait".into())
            })?;
            let exit =
                self.resume_owner_zone(lane, binding, task, record, owner_zone, submission)?;
            return self.before_next_entry(lane, binding, exit);
        }
        if let Some(record) = zone_wait {
            let exit = self.resume_zone_wait(lane, binding, task, record, submission)?;
            return self.before_next_entry(lane, binding, exit);
        }
        let shared_host = self.host.clone();
        let exit = resume_retained_forward(
            lane,
            binding.as_ref(),
            task,
            shared_host.host(),
            submission,
            |_, readiness| match readiness {},
            |lane, _binding, task, frame, request, deferred, submission| {
                let context = binding.fresh_context()?;
                let syscall_req = request.syscall().ok_or_else(|| {
                    TrapError::Hypervisor(
                        "soft A64 deferred retained outcome lost its syscall request".into(),
                    )
                })?;
                let decision = match deferred {
                    RetainedDeferred::ZoneFutexWait(wait) => {
                        ForwardDecision::ZoneFutexWait(request, wait)
                    }
                    RetainedDeferred::Contention(contention) => {
                        ForwardDecision::Contention(request, contention)
                    }
                    RetainedDeferred::OwnerCancelled(cancellation) => {
                        ForwardDecision::OwnerCancelled(cancellation)
                    }
                };
                self.settle_syscall_decision(
                    lane,
                    binding,
                    task,
                    &context,
                    frame,
                    syscall_req,
                    decision,
                    carrick_kernel::dispatch::OwnerReadProgress::new(),
                    submission,
                )
            },
        )?;
        self.before_next_entry(lane, binding, exit)
    }

    fn retire_terminal_before_entry(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        binding: &Arc<SoftA64TaskBinding>,
        _task: SoftA64Task,
        ingress: &LoadedHostIngress,
    ) -> Result<Option<ExecutorExit>, TrapError> {
        if !lane.seat().retires_loaded(&ingress.context) {
            return Ok(None);
        }
        let _ = binding.retained().take();
        Self::settle_thread_exit(
            lane,
            binding,
            &ingress.context,
            GuestExitStatus::from_linux_code(0),
        )
        .map(Some)
    }

    fn signal_pending_at_entry(
        &self,
        _lane: &Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        ingress: &LoadedHostIngress,
    ) -> bool {
        ingress.entry_action(&self.external_signals) == HostSignalEntryAction::RepublishBeforeEntry
    }

    /// A host signal the ingress could not publish yet is owed to EL1's next
    /// boundary: the pending host-work bit makes the entry leave there.
    fn entering_loaded(
        &mut self,
        lane: &mut Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
        ingress: &mut LoadedHostIngress,
    ) -> Result<(), TrapError> {
        if ingress.entry_action(&self.external_signals)
            == HostSignalEntryAction::MarkPendingHostWorkAndEnter
        {
            carrick_el1_abi::mark_pending_host_work(SOFT_A64_SEAT_SLOT);
        }
        // A queued signal of the native signal owner enters EL1's
        // checkpoint, as the single-process loop enters it.
        soft_native_signal_checkpoint(lane.seat_mut().engine_mut()?, &ingress.context)
            .map_err(TrapError::Hypervisor)
    }

    fn retarget_loaded_exec(
        &mut self,
        _seat: &mut SoftA64Seat<X>,
        _predecessor: &Arc<SoftA64TaskBinding>,
        _successor: &Arc<SoftA64TaskBinding>,
    ) -> Result<(), TrapError> {
        Err(Self::unserved("an exec retarget"))
    }

    fn root_exit_terminal(
        &self,
        status: carrick_sched_core::process::TerminationStatus,
        _exits: usize,
    ) -> Result<GuestTerminal, TrapError> {
        self.root_terminal(status)
    }
}

impl SoftA64ExitService {
    /// Settle any EL1 `ServedBoundary` and pending host work on a non-syscall
    /// stop (`Ok(None)` kick, `EL0Fault`, or idle stop), mirroring HVF
    /// (`binding.rs` / `executor.rs`). Without this, an EL1 ring-served
    /// syscall that exited via `pending_host_work` (`Exit::Kick`) leaves
    /// `served_with_work = SERVED_WAKES_OWED` armed across the kick; the next
    /// forwarded syscall (e.g. `getrandom(b.ptr, 256, 0)`) then misreads
    /// `ServedBoundary::Completed` and returns `raw.args[0]` (`b.ptr`) as its
    /// syscall result (#4164).
    fn settle_non_syscall_el1_boundary<X: PoolExecutor>(
        &self,
        lane: &Lane<SoftA64Seat<X>, SoftA64TaskBinding>,
    ) -> Result<(), TrapError> {
        let slot = if let Some(carrier) = lane.seat().carrier.as_ref() {
            let engine = carrier
                .engine()
                .ok_or_else(|| TrapError::Hypervisor("the soft A64 carrier has retired".into()))?;
            if engine.el1_operation_suspended() {
                return Ok(());
            }
            engine.mailbox_slot().unwrap_or(SOFT_A64_SEAT_SLOT)
        } else {
            SOFT_A64_SEAT_SLOT
        };
        let dispatcher = self
            .host
            .dispatcher
            .lock()
            .map_err(|_| TrapError::Hypervisor("soft A64 dispatcher poisoned".into()))?;
        let _ = carrick_kernel::el1_delegation::settle_el1_boundary_for(slot, &dispatcher);
        Ok(())
    }

    /// The run's terminal for the ring's root exit `status`, unchanged.
    fn root_terminal(
        &self,
        status: carrick_sched_core::process::TerminationStatus,
    ) -> Result<GuestTerminal, TrapError> {
        let (code, signal) =
            carrick_kernel::run_result::native_terminal_exit(status).ok_or_else(|| {
                TrapError::Hypervisor(format!(
                    "soft A64 root exit status {status:?} exceeds the result domain"
                ))
            })?;
        let terminal = match signal {
            Some(signal) => GuestTerminal::Signaled(GuestDeathSignal::from_linux(signal)?),
            None => GuestTerminal::Exited(GuestExitStatus::from_linux_code(code)),
        };
        #[cfg(test)]
        if let Some(observations) = &self.idle_observations {
            observations.lock().1 = Some((status, terminal));
        }
        Ok(terminal)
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

/// Launch parameters for the shared soft root driver. Normal callers pass
/// an optional stall report path. Integration tests can supply a block
/// executor and prepare the booted image before the pool starts.
pub struct RootLaunch<'a, X: SpawnExecutor<Error: std::fmt::Debug> + Send + 'static> {
    stall_report: Option<&'a std::path::Path>,
    executor: Result<X, String>,
    census_on_error: Option<(
        Arc<AtomicBool>,
        Option<carrick_kernel::kernel::CarrierScopeId>,
    )>,
    #[cfg(feature = "carrier-pool-test-control")]
    setup: Option<Setup<'a, X>>,
    #[cfg(feature = "carrier-pool-test-control")]
    signal: Option<SignalHook>,
}

impl<'a> From<Option<&'a std::path::Path>> for RootLaunch<'a, HostBlockRunner> {
    fn from(stall_report: Option<&'a std::path::Path>) -> Self {
        Self {
            stall_report,
            executor: HostBlockRunner::new()
                .map_err(|e| format!("HostBlockRunner::new failed: {e:?}")),
            census_on_error: None,
            #[cfg(feature = "carrier-pool-test-control")]
            setup: None,
            #[cfg(feature = "carrier-pool-test-control")]
            signal: None,
        }
    }
}

impl<'a, X: SpawnExecutor<Error: std::fmt::Debug> + Send + 'static> RootLaunch<'a, X> {
    /// Record `true` into `published` if the run returns `Err` and the EL1
    /// terminal census was written before retiring the carrier (#4258 M7).
    pub fn with_error_census(
        mut self,
        published: Arc<AtomicBool>,
        scope: Option<carrick_kernel::kernel::CarrierScopeId>,
    ) -> Self {
        self.census_on_error = Some((published, scope));
        self
    }
}

#[cfg(feature = "carrier-pool-test-control")]
type Setup<'a, X> = Box<dyn FnOnce(&mut SoftAarch64Engine<X>) -> Result<(), String> + 'a>;

#[cfg(feature = "carrier-pool-test-control")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftSignalPublishSite {
    PreEntry,
    SyscallCompletion,
}

#[cfg(feature = "carrier-pool-test-control")]
type SignalHook = Arc<
    dyn Fn(
            SoftSignalPublishSite,
            &KernelContext,
            &mut dyn FnMut() -> Result<(), TrapError>,
        ) -> Result<(), TrapError>
        + Send
        + Sync,
>;

#[cfg(feature = "carrier-pool-test-control")]
impl<'a, X: SpawnExecutor<Error: std::fmt::Debug> + Send + 'static> RootLaunch<'a, X> {
    pub fn for_test(
        executor: X,
        setup: impl FnOnce(&mut SoftAarch64Engine<X>) -> Result<(), String> + 'a,
    ) -> Self {
        Self {
            stall_report: None,
            executor: Ok(executor),
            census_on_error: None,
            setup: Some(Box::new(setup)),
            signal: None,
        }
    }

    pub fn with_signal_hook(
        mut self,
        hook: impl Fn(
            SoftSignalPublishSite,
            &KernelContext,
            &mut dyn FnMut() -> Result<(), TrapError>,
        ) -> Result<(), TrapError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.signal = Some(Arc::new(hook));
        self
    }
}

/// Run one AArch64 Linux root on the soft CPU through the shared executor
/// pool (#3631 L2b-2), the production soft A64 path (`carrick debug
/// soft-run`): the soft root boot every soft run takes
/// ([`carrick_softcpu_aarch64_host::boot_soft_root`]), then the root's pool
/// over the soft seat, binding and exit service, assembled by the neutral
/// [`assemble_carrier_root_pool`](super::assemble_carrier_root_pool) and run
/// by the production [`ExecutorPool`](crate::vcpu_loop::executor::ExecutorPool),
/// as KVM x86 and soft x86 run theirs. A blocking call parks the root on
/// its owned continuation and releases the seat. Returns the run and the
/// guest entries the pool's lanes made (nonzero: the root ran in the pool).
///
/// `stall_report` names a file for diagnostics: a run still going after
/// [`STALL_REPORT_AFTER`] writes there where its scheduler, zone and
/// threads stand, and keeps going. `None` reports nothing.
pub fn run_soft_a64_root<
    'a,
    X: SpawnExecutor<Error: std::fmt::Debug, Code: Send + Sync> + Send + 'static,
>(
    config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'_>,
    launch: impl Into<RootLaunch<'a, X>>,
) -> Result<(SoftProcessRun<X>, CarrierRunMetrics), String> {
    let (run, metrics, _) = execute_root(
        config,
        RootDriverStop::default(),
        launch.into(),
        #[cfg(test)]
        None,
    )?;
    Ok((run, metrics))
}

/// Live EL1 counters mapped at `EL1_COUNTERS_BASE` in the soft engine's stage-2
/// region. Returns `None` when the EL1 region is not mapped or misaligned.
fn soft_el1_counters<X: PoolExecutor>(
    engine: &SoftAarch64Engine<X>,
) -> Option<&carrick_el1_abi::Counters> {
    use carrick_el1_abi::{Counters, EL1_COUNTERS_BASE};
    let ptr = carrick_hal::GuestVmBackend::host_ptr(
        engine.backend(),
        EL1_COUNTERS_BASE,
        size_of::<Counters>(),
    )?;
    if ptr.align_offset(align_of::<Counters>()) != 0 {
        return None;
    }
    // SAFETY: `engine`'s stage-2 maps `size_of::<Counters>()` bytes at the
    // aligned `EL1_COUNTERS_BASE` for as long as `engine` lives, and every
    // field of `Counters` is an atomic valid for any bit pattern.
    Some(unsafe { &*ptr.cast::<Counters>() })
}

/// Run an already-prepared `carrick run` container on the soft A64 carrier
/// through the shared executor pool (#3953 L8a): preserves the prepared
/// `SyscallDispatcher` (OCI rootfs, bind mounts, credentials, seccomp, stdio
/// sink, namespaces, extensions), drives the root via [`drive_root_pool`]
/// (sharing host signal ingress and deadline driving with `debug soft-run`),
/// publishes terminal census / `ExecutionWitness`, and retires the carrier in
/// its exact order on both success and failure.
pub(crate) fn run_prepared_soft_a64_root(
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
    config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'_>,
) -> Result<carrick_kernel::run_result::RunResult, carrick_kernel::run_result::RuntimeError> {
    use carrick_kernel::run_result::{RunResult, RuntimeError};
    use carrick_softcpu_aarch64_host::{SoftRootView, boot_soft_root_with_dispatcher};

    let census_scope = dispatcher.container().launch().carrier_scope_id.clone();
    let seats = Arc::new(SoftA64SeatFactory::unsupplied());
    let executor = HostBlockRunner::new()
        .map_err(|e| RuntimeError::CarrierFailed(format!("HostBlockRunner::new failed: {e:?}")))?;
    let boot = boot_soft_root_with_dispatcher(dispatcher, config, executor)?;
    crate::el1_census::init_from_env();
    let driven = drive_root_pool(
        config,
        RootDriverStop::default(),
        None,
        &seats,
        Some(boot.into_carrier()),
        #[cfg(feature = "carrier-pool-test-control")]
        None,
        #[cfg(test)]
        None,
    );
    let Some(mut carrier) = seats.take_back() else {
        return Err(RuntimeError::CarrierFailed(driven.err().unwrap_or_else(
            || "the soft A64 pool completed without returning its carrier".to_owned(),
        )));
    };
    let result = driven
        .map_err(RuntimeError::CarrierFailed)
        .and_then(|driven| {
            let SharedForwardHost {
                dispatcher: host_dispatcher,
                reporter,
                ..
            } = driven.host;
            drop(host_dispatcher);
            let reporter = Arc::try_unwrap(reporter).map_err(|_| {
                RuntimeError::CarrierFailed("the soft A64 reporter outlived its pool".to_owned())
            })?;
            let SoftRootView {
                engine, dispatcher, ..
            } = carrier.root_view().ok_or_else(|| {
                RuntimeError::CarrierFailed("the returned soft A64 carrier has no root".to_owned())
            })?;
            let mut report = reporter.snapshot();
            if let Some(counters) = soft_el1_counters(engine) {
                if crate::el1_census::enabled() {
                    crate::el1_census::publish_counters_terminal(
                        Some(&census_scope),
                        counters,
                        carrick_spec::syscall_census::CensusIsa::Aarch64,
                        None,
                    )
                    .map_err(|error| {
                        RuntimeError::CarrierFailed(format!("publish terminal census: {error}"))
                    })?;
                }
                report.set_ring_refusals(crate::el1_census::ring_refusals(
                    counters,
                    carrick_spec::syscall_census::CensusIsa::Aarch64,
                ));
            }
            let census = driven.report.reply_census;
            report.execution_witness = Some(crate::compat::ExecutionWitness {
                backend: "soft-a64".to_owned(),
                guest_entries: driven.metrics.executor_entries,
                portal_exits: census.total(),
                host_forwards: census.kernel_dispatched,
                anonymous_private_pages: 0,
                anonymous_private_mms: Vec::new(),
                cross_mm_private_aliases: 0,
                peer_active_private_grants: 0,
                shootdown_rendezvous: 0,
                host_stage2_faults: None,
                large_page_windows: 0,
                reservation_node_banks: 0,
                physical_crossing_families: Vec::new(),
                host_forward_families: Vec::new(),
                guest_refusal_families: Vec::new(),
                fork_stock_families: Vec::new(),
                peak_memslots: 0,
                live_memslots: 0,
                live_window_slots: 0,
                reclaimed_window_slots: 0,
                fork_admission_refusal: None,
            });
            let (stdout, stderr) = {
                let dispatcher = dispatcher.lock().map_err(|_| {
                    RuntimeError::CarrierFailed("soft A64 dispatcher poisoned".to_owned())
                })?;
                (dispatcher.stdout(), dispatcher.stderr())
            };
            let (exit_code, terminating_signal) = match driven.terminal {
                GuestTerminal::Exited(status) => (status.code(), None),
                GuestTerminal::Signaled(signal) => {
                    (signal.shell_status(), Some(i32::from(signal.signum())))
                }
            };
            Ok(RunResult {
                exit_code,
                terminating_signal,
                stdout,
                stderr,
                traps: usize::try_from(driven.metrics.executor_entries).unwrap_or(usize::MAX),
                report,
                trap_limit_hit: false,
                terminal_reason: None,
            })
        });
    // The one release: no `?` stands between take-back and `retire()`, and an
    // unwind drops `carrier` through the same order.
    let retired = carrier.retire().map_err(RuntimeError::CarrierFailed);
    let run = result?;
    let _engine = retired?;
    Ok(run)
}

/// Where a witness stops the production root driver, to show that the
/// carrier retires in its one order from every way out
/// (`carrier-pool-test-control` only; a product build has no such stop).
#[cfg(feature = "carrier-pool-test-control")]
pub(crate) mod root_driver_fault {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Stage {
        /// The carrier is booted and held by the driver; no zone yet.
        Booted,
        /// The zone started; the carrier is still held by the driver.
        ZoneStarted,
        /// The pool is assembled and the root activated; the seat factory
        /// holds the carrier, unclaimed.
        Supplied,
        /// The pool's worker claimed the seat and runs the root.
        PoolRunning,
        /// The pool stopped; the retired seat handed the carrier back.
        PoolStopped,
        /// The driver took the carrier back and sampled the summary.
        Reclaimed,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Exit {
        /// An early `Err` return.
        Return,
        /// A panic unwinding through the driver.
        Unwind,
    }

    pub(super) fn at(armed: Option<(Stage, Exit)>, stage: Stage) -> Result<(), String> {
        match armed {
            Some((armed, Exit::Return)) if armed == stage => {
                Err(format!("root driver stopped at {stage:?}"))
            }
            Some((armed, Exit::Unwind)) if armed == stage => {
                std::panic::resume_unwind(Box::new(format!("root driver unwound at {stage:?}")))
            }
            _ => Ok(()),
        }
    }
}

/// The one stop a witness asked of this run of the root driver. A product
/// build cannot ask for one: the value is empty.
#[derive(Clone, Default)]
pub(crate) struct RootDriverStop {
    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) armed: Option<(root_driver_fault::Stage, root_driver_fault::Exit)>,
    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) loaded_pre_entry_hook: Option<super::LoadedPreEntryHook<SoftA64Kick>>,
    /// Where the driver leaves a weak handle on the run's dispatcher, so a
    /// witness can read what the guest wrote before it chooses an entry.
    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) dispatcher_tap: Option<DispatcherTap>,
}

/// A witness's weak view of the soft root's dispatcher (test control only).
#[cfg(feature = "carrier-pool-test-control")]
pub(crate) type DispatcherTap =
    Arc<std::sync::OnceLock<std::sync::Weak<Mutex<carrick_kernel::dispatch::SyscallDispatcher>>>>;

/// A witness's stop of the root driver; nothing in a product build.
macro_rules! root_driver_stage {
    ($stop:ident, $stage:ident) => {
        #[cfg(feature = "carrier-pool-test-control")]
        root_driver_fault::at($stop.armed, root_driver_fault::Stage::$stage)?;
    };
}

/// What the root's pool left for the run's summary.
struct SoftRootDriven {
    terminal: GuestTerminal,
    /// The pool's forward host: its reporter, and the one handle on the
    /// carrier's dispatcher that leaves the pool's driver. The summary
    /// drops that handle before it samples, so before the carrier retires.
    host: SharedForwardHost,
    report: SoftRunTally,
    metrics: CarrierRunMetrics,
}

fn execute_root<X: PoolExecutor>(
    config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'_>,
    stop: RootDriverStop,
    launch: RootLaunch<'_, X>,
    #[cfg(test)] idle_observations: Option<Arc<parking_lot::Mutex<IdleRootObservations>>>,
) -> Result<(SoftProcessRun<X>, CarrierRunMetrics, GuestTerminal), String> {
    use carrick_softcpu_aarch64_host::{
        SoftRootView, boot_soft_root, finish_single_process_summary,
    };

    // The seats hold the carrier from its supply to its take-back. Wherever
    // this function leaves, the carrier is dropped whole (by the driver
    // below, or here with `seats` or as `carrier`), and its own release
    // orders the zone, the kernel graph, the aperture and the engine.
    let factory = SoftA64SeatFactory::unsupplied();
    #[cfg(feature = "carrier-pool-test-control")]
    let factory = SoftA64SeatFactory {
        signal: launch.signal,
        ..factory
    };
    let seats = Arc::new(factory);
    let census_on_error = launch.census_on_error;
    let executor = launch.executor?;
    let boot = boot_soft_root(config, executor)?;
    let root_namespaces = boot.root_namespaces();
    let driven = drive_root_pool(
        config,
        stop.clone(),
        launch.stall_report,
        &seats,
        Some(boot.into_carrier()),
        #[cfg(feature = "carrier-pool-test-control")]
        launch.setup,
        #[cfg(test)]
        idle_observations,
    );
    let Some(mut carrier) = seats.take_back() else {
        // The driver failed before it supplied the carrier and retired it
        // on its way out; or the pool's seat never came back.
        return Err(driven.err().unwrap_or_else(|| {
            "the soft A64 pool completed without returning its carrier".to_owned()
        }));
    };
    // The run's summary samples the root's memory (its VMA snapshot reads
    // the delegated root's program break) while the root's address space
    // is still published, before its zone closes. After the carrier retires, the space entry is retired
    // and the delegated root answers `Stale` (run 48265247928: every hello
    // run died on "refused a program break observation: Refused(Stale)").
    let summary = driven.and_then(|driven| {
        let SharedForwardHost {
            dispatcher: host_dispatcher,
            reporter,
            ..
        } = driven.host;
        drop(host_dispatcher);
        let reporter = Arc::try_unwrap(reporter)
            .map_err(|_| "the soft A64 reporter outlived its pool".to_owned())?;
        let SoftRootView {
            engine,
            dispatcher,
            kernel,
            ..
        } = carrier
            .root_view()
            .ok_or_else(|| "the returned soft A64 carrier has no root".to_owned())?;
        let mut dispatcher = dispatcher
            .lock()
            .map_err(|_| "soft A64 dispatcher poisoned".to_owned())?;
        let exit_code = match driven.terminal {
            GuestTerminal::Exited(status) => status.code(),
            GuestTerminal::Signaled(signal) => signal.shell_status(),
        };
        let census = driven.report.reply_census;
        let terminal_owner = driven.report.terminal_owner;
        let summary = finish_single_process_summary(
            engine,
            &mut dispatcher,
            kernel,
            reporter,
            &driven.report.refused_by_runner,
            exit_code,
            census.total(),
            census,
            driven.report.terminating_fault,
        );
        Ok((summary, driven.terminal, driven.metrics, terminal_owner))
    });
    #[cfg(feature = "carrier-pool-test-control")]
    let stopped = root_driver_fault::at(stop.armed, root_driver_fault::Stage::Reclaimed);
    #[cfg(not(feature = "carrier-pool-test-control"))]
    let RootDriverStop {} = stop;
    // The one release: no `?` stands between the take-back and it, and an
    // unwind drops the carrier through the same order.
    let error_census_result = if summary.is_err()
        && let Some((published, scope)) = census_on_error.as_ref()
        && crate::el1_census::enabled()
        && let Some(counters) = carrier
            .root_view()
            .and_then(|view| soft_el1_counters(view.engine))
    {
        crate::el1_census::publish_counters_terminal(
            scope.as_ref(),
            counters,
            carrick_spec::syscall_census::CensusIsa::Aarch64,
            // The soft carrier lends no host fork stock (#3012).
            None,
        )
        .map(|()| published.store(true, Ordering::Release))
    } else {
        Ok(())
    };
    let retired = carrier.retire();
    #[cfg(feature = "carrier-pool-test-control")]
    stopped?;
    let (summary, terminal, metrics, terminal_owner) = match (summary, error_census_result) {
        (Ok(ok), _) => ok,
        (Err(error), Ok(())) => return Err(error),
        (Err(error), Err(census_error)) => {
            return Err(format!("{error} (publish terminal census: {census_error})"));
        }
    };
    let engine = retired?;
    Ok((
        SoftProcessRun {
            exit_code: summary.exit_code,
            stdout: summary.stdout,
            stderr: summary.stderr,
            syscalls_dispatched: summary.syscalls_dispatched,
            reply_census: summary.reply_census,
            terminating_fault: summary.terminating_fault,
            terminal_owner,
            counted_enosys: summary.counted_enosys,
            vmas: summary.vmas,
            frame_inventory: summary.frame_inventory,
            root_namespaces,
            engine,
        },
        metrics,
        terminal,
    ))
}

impl crate::deadline_driver::GuestCounter for carrick_softcpu_aarch64_host::SoftVirtualClock {
    fn now(&self) -> carrick_guest_arch::CounterTick {
        Self::now(self)
    }

    fn until(&self, deadline: carrick_guest_arch::CounterTick) -> std::time::Duration {
        self.until_virtual_count(deadline.raw())
            .unwrap_or(std::time::Duration::MAX)
    }
}

/// Assemble and run the booted root's pool over `seats`, to its settlement.
///
/// `carrier` is a parameter so that it outlives every local here: whatever
/// shares the carrier's dispatcher (the forward host, the pool's exit
/// services, the pool itself) is a local of this function and is gone
/// before the carrier is, on a return, a `?` and an unwind alike. Once
/// supplied, the carrier is the seats', and the caller takes it back. A
/// settled run hands the forward host back for its reporter; the caller
/// drops that host's dispatcher handle before it samples the summary.
fn drive_root_pool<X: PoolExecutor>(
    config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'_>,
    stop: RootDriverStop,
    stall_report: Option<&std::path::Path>,
    seats: &Arc<SoftA64SeatFactory<X>>,
    mut carrier: Option<SoftSeatCarrier<X>>,
    #[cfg(feature = "carrier-pool-test-control")] setup: Option<Setup<'_, X>>,
    #[cfg(test)] idle_observations: Option<Arc<parking_lot::Mutex<IdleRootObservations>>>,
) -> Result<SoftRootDriven, String> {
    use carrick_softcpu_aarch64_host::{SoftHostSignalScope, SoftRootView};

    use super::{CarrierRootPoolConfig, assemble_carrier_root_pool};
    use crate::vcpu_loop::executor::{
        ExecutorBoundaryAudit, ExecutorPool, ExecutorPoolConfig, ExecutorPoolScope,
        PersistentTaskBinding, TaskActivationProof,
    };

    #[cfg(not(feature = "carrier-pool-test-control"))]
    let RootDriverStop {} = stop;
    let no_root = || "the booted soft A64 carrier has no root".to_owned();
    root_driver_stage!(stop, Booted);
    {
        // The frame inventory outlives the exiting task: the carrier holds
        // the kernel so the summary samples it after `exit_group` retires
        // the root.
        let SoftRootView {
            engine,
            context,
            kernel,
            ..
        } = carrier
            .as_mut()
            .and_then(SoftSeatCarrier::root_view)
            .ok_or_else(no_root)?;
        engine
            .vm_mut()
            .bind_kernel_frame_inventory(kernel, context.shared().mm().id());
    }
    // The zone starts before the root's first image is snapshotted: it
    // gives the root its process ASID (TTBR0, TCR.AS), which every load of
    // the published image restores.
    carrier.as_mut().ok_or_else(no_root)?.start_zone()?;
    root_driver_stage!(stop, ZoneStarted);
    let budget = config.max_syscalls.max(1);
    let capabilities = carrier
        .as_ref()
        .ok_or_else(no_root)?
        .dispatch_capabilities(budget)?;
    let SoftRootView {
        engine,
        context: root,
        dispatcher,
        ..
    } = carrier
        .as_mut()
        .and_then(SoftSeatCarrier::root_view)
        .ok_or_else(no_root)?;
    let mm = root.shared().mm().id();
    let virtual_clock = engine.vcpu().virtual_clock();
    let live_cpu = engine.vcpu().live_cpu_observer();
    let state = MigratableTaskState {
        cpu: engine
            .snapshot_initial_task_state()
            .map_err(|e| format!("snapshot soft root CPU state: {e}"))?,
        mm,
        asid_generation: mm.raw(),
    };

    #[cfg(feature = "carrier-pool-test-control")]
    if let Some(tap) = &stop.dispatcher_tap {
        let _ = tap.set(Arc::downgrade(dispatcher));
    }
    let shared = (
        SharedForwardHost::new(Arc::clone(dispatcher)),
        capabilities,
        Arc::<super::CarrierRunReport<SoftRunTally>>::default(),
    );
    #[cfg(test)]
    let shared = (shared.0, shared.1, shared.2, idle_observations);
    let futex = Arc::new(carrick_thread::thread::FutexTable::new());
    let pool = assemble_carrier_root_pool::<SoftA64Seat<X>, SoftA64TaskBinding>(
        root,
        CarrierRootPoolConfig {
            seats: Arc::clone(seats),
            cpu_count: 1,
            state: state.clone(),
            max_loaded_exits: budget,
            max_idle_exits: budget,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: stop.loaded_pre_entry_hook.clone(),
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        },
        {
            let futex = Arc::clone(&futex);
            move |state, _generation| SoftA64TaskBinding::new(root, state, futex)
        },
        |_| Ok(shared.clone()),
    )
    .map_err(|error| format!("assemble the soft A64 root pool: {error}"))?;
    // A thread the root clones is born in ring and adopted by this pool:
    // its own binding, over the process's image and futex table.
    super::births::CarrierThreadBirths::<SoftA64Seat<X>, SoftA64TaskBinding>::install(
        root,
        state.clone(),
        &pool.scheduler,
        &pool.directory,
        Box::new(move |context, state| SoftA64TaskBinding::new(context, state, Arc::clone(&futex))),
    )
    .map_err(|error| format!("install the soft A64 thread births: {error}"))?;
    let host_signals = SoftHostSignalScope::bind(engine);
    #[cfg(feature = "carrier-pool-test-control")]
    if let Some(setup) = setup {
        setup(engine)?;
    }
    let super::CarrierRootPool {
        scheduler,
        generation,
        binding,
        directory,
        dormant,
        factory,
        completed,
    } = pool;
    // Boot has installed the root's address space on the seat. Publish its
    // runnable ownership before a worker can enter the maintenance root as
    // an idle peer and vacate that installation.
    root.thread()
        .take_opened_start_gate(generation)
        .ok_or_else(|| "the soft root has no opened start gate".to_owned())
        .and_then(|gate| {
            TaskActivationProof::validate(root, &state, generation, binding.load_identity(), gate)
                .map_err(|error| format!("the soft root's activation proof: {error:?}"))
        })
        .and_then(|proof| {
            dormant
                .activate(&scheduler, Arc::clone(root.thread()), proof)
                .map_err(|error| format!("activate the soft root: {error:?}"))
        })?;
    let root_thread = Arc::clone(root.thread());
    let deadline_driver = crate::deadline_driver::DeadlineDriver::start(Arc::new(
        crate::deadline_driver::NativeParks::current(virtual_clock),
    ))
    .map_err(|error| format!("start the soft A64 deadline driver: {error}"))?;
    seats.bind_scheduler(&scheduler);
    seats.bind_deadline_notifier(deadline_driver.notifier());
    seats.supply(&mut carrier)?;
    root_driver_stage!(stop, Supplied);
    // Stopped and joined on every way out of here: a worker never outlives
    // this function holding the carrier.
    let mut running = ExecutorPoolScope::new(
        ExecutorPool::start(
            ExecutorPoolConfig {
                bound_workers: 1,
                spare_executors: 0,
                vcpu_ceiling: 1,
                reserve: 0,
            },
            Arc::clone(&scheduler),
            Arc::clone(&factory),
            Arc::clone(&directory),
            ExecutorBoundaryAudit,
        )
        .map_err(|error| format!("start the soft A64 executor pool: {error}"))?,
    );
    root_driver_stage!(stop, PoolRunning);
    let completion = match stall_report {
        // A run asked to report a stall refreshes the report every
        // `STALL_REPORT_AFTER` while waiting, so a long startup (Go) never
        // freezes the file at an early startup snapshot. The seats hold the
        // carrier here, so the zone and the EL1 region the census reads are
        // mapped.
        Some(path) => {
            let started = std::time::Instant::now();
            let mut previous: Option<(u64, String)> = None;
            loop {
                match completed.recv_timeout(STALL_REPORT_AFTER) {
                    Ok(settled) => {
                        if let Err(ref error) = settled {
                            let elapsed_s = started.elapsed().as_secs();
                            let current = stalled(&scheduler, &root_thread, &directory, &live_cpu);
                            let mut report = String::with_capacity(current.len() * 2 + 256);
                            use std::fmt::Write as _;
                            let _ = writeln!(
                                report,
                                "=== stall snapshot (worker died @ +{elapsed_s}s: {error}) ==="
                            );
                            report.push_str(&current);
                            if let Some((prev_s, prev_body)) = previous.as_ref() {
                                let _ = writeln!(
                                    report,
                                    "\n=== stall snapshot (previous @ +{prev_s}s) ==="
                                );
                                for line in prev_body.lines() {
                                    report.push_str("  ");
                                    report.push_str(line);
                                    report.push('\n');
                                }
                            }
                            let _ = std::fs::write(path, report);
                        }
                        break Ok(settled);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        let elapsed_s = started.elapsed().as_secs();
                        let current = stalled(&scheduler, &root_thread, &directory, &live_cpu);
                        let mut report = String::with_capacity(current.len() * 2 + 128);
                        use std::fmt::Write as _;
                        let _ = writeln!(report, "=== stall snapshot (latest @ +{elapsed_s}s) ===");
                        report.push_str(&current);
                        if let Some((prev_s, prev_body)) = previous.as_ref() {
                            let _ = writeln!(
                                report,
                                "\n=== stall snapshot (previous @ +{prev_s}s) ==="
                            );
                            for line in prev_body.lines() {
                                report.push_str("  ");
                                report.push_str(line);
                                report.push('\n');
                            }
                        }
                        let _ = std::fs::write(path, report);
                        previous = Some((elapsed_s, current));
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        break Err("receiving on a closed channel".to_owned());
                    }
                }
            }
        }
        None => completed.recv().map_err(|error| error.to_string()),
    }
    .map_err(|error| format!("the soft A64 root never settled: {error}"))
    .and_then(|settled| settled);
    if let Err(ref error) = completion {
        record_soft_el1_fatal(error);
    }
    let shutdown = running.stop().map_or_else(
        || Err("the soft A64 executor pool had already stopped".to_owned()),
        |stopped| {
            stopped
                .map(|_| ())
                .map_err(|error| format!("soft A64 executor pool shutdown: {error}"))
        },
    );
    root_driver_stage!(stop, PoolStopped);
    let deadline_shutdown = deadline_driver
        .shutdown()
        .map_err(|error| format!("soft A64 deadline driver shutdown: {error}"));
    let terminal = completion
        .and_then(|terminal| shutdown.map(|()| terminal))
        .and_then(|terminal| deadline_shutdown.map(|()| terminal))?;
    let executor_entries = factory.total_exits() as u64;
    drop((scheduler, binding, directory, factory, completed));
    drop(host_signals);
    let host = shared.0;
    let report = shared.2;
    let report = Arc::try_unwrap(report)
        .map_err(|_| "the soft A64 run report outlived its pool".to_owned())?;
    let ipc_custody_resumes = report.ipc_custody_resumes.into_inner();
    let ipc_handbacks = report.ipc_handbacks.into_inner();
    let report = report
        .tally
        .into_inner()
        .map_err(|_| "soft A64 run report poisoned".to_owned())?;
    Ok(SoftRootDriven {
        terminal,
        host,
        report,
        metrics: CarrierRunMetrics {
            executor_entries,
            ipc_custody_resumes,
            ipc_handbacks,
        },
    })
}

/// How long a run that asked for a stall report may go before it writes
/// one. A report never ends or fails a run.
const STALL_REPORT_AFTER: std::time::Duration = std::time::Duration::from_secs(10);

/// The fixture's root has no object wait except its pipe read. The enrolled
/// operation and exact root identity keep another thread's wait from
/// releasing the worker, without reading a live record's syscall frame.
#[derive(Debug, PartialEq, Eq)]
enum RootReadWaitEvidence {
    ZoneParkedObjectWait,
    ZoneParkedFutexWait,
    ZoneParkedChildWait,
    Absent,
}

fn root_read_wait_evidence(root: &carrick_kernel::kernel::Thread) -> RootReadWaitEvidence {
    let Some(zone) = carrick_kernel::el1_zone::zone() else {
        return RootReadWaitEvidence::Absent;
    };
    let Some(reference) = root.control_slot().zone_record() else {
        return RootReadWaitEvidence::Absent;
    };
    if carrick_kernel::el1_zone::thread_record_runs(reference, root.key()) != Some(false) {
        return RootReadWaitEvidence::Absent;
    }
    let parked = zone.record(reference.id);
    if !matches!(parked.claim(), carrick_el1_abi::Claim::Parked { .. }) {
        return RootReadWaitEvidence::Absent;
    }
    let evidence = match zone
        .parked_futex_snapshot(reference)
        .map(|wait| carrick_abi::CanonicalNr(wait.registers.number))
    {
        Some(carrick_abi::syscall::nr::FUTEX) => RootReadWaitEvidence::ZoneParkedFutexWait,
        Some(carrick_abi::syscall::nr::WAIT4) => RootReadWaitEvidence::ZoneParkedChildWait,
        _ if !parked.holds_custody() => RootReadWaitEvidence::Absent,
        _ => match parked.object_wait_census() {
            Some(wait) if wait.queue != 0 && wait.operation != 0 => {
                RootReadWaitEvidence::ZoneParkedObjectWait
            }
            _ => RootReadWaitEvidence::Absent,
        },
    };
    if matches!(parked.claim(), carrick_el1_abi::Claim::Parked { .. })
        && carrick_kernel::el1_zone::thread_record_runs(reference, root.key()) == Some(false)
    {
        evidence
    } else {
        RootReadWaitEvidence::Absent
    }
}

/// Where a stalled soft A64 run stands, read without stopping it: the
/// pool's scheduler, its run queue and its bindings, the root thread, and
/// the soft carrier's own census of slot 0, the zone and EL1's thread
/// calls ([`carrick_softcpu_aarch64_host::soft_stall_census`]).
fn stalled(
    scheduler: &Scheduler,
    root: &carrick_kernel::kernel::Thread,
    directory: &TaskBindingDirectory<SoftA64TaskBinding>,
    live_cpu: &carrick_softcpu_aarch64_host::SoftLiveCpuObserver,
) -> String {
    use carrick_el1_abi::Lifecycle as _;
    let bindings: Vec<_> = directory
        .bindings
        .lock()
        .iter()
        .map(|(key, record)| {
            let image = record
                .binding
                .loaded_image
                .try_lock()
                .ok()
                .and_then(|guard| {
                    guard.as_ref().map(|cpu| match cpu {
                        GuestCpuState::Aarch64V1(v1) => format!(
                            "pc={:#x} lr={:#x} sp={:#x} pstate={:#x} tpidr={:#x} x0={:#x} x1={:#x} x8={} x28={:#x} trap_pc={:#x} elr={:#x} last_nr={:?}",
                            v1.pc,
                            v1.gprs[30],
                            v1.sp_el0,
                            v1.pstate,
                            v1.tpidr_el0,
                            v1.gprs[0],
                            v1.gprs[1],
                            v1.gprs[8],
                            v1.gprs[28],
                            v1.trap_pc,
                            v1.elr_el1,
                            v1.last_syscall_nr,
                        ),
                        _ => "non-a64".to_owned(),
                    })
                });
            (*key, record.active, image)
        })
        .collect();
    // The root's birth pool, entry by entry (generation, state): what a
    // ring clone can claim and what the host has stocked.
    let lifecycle = root.control_lease().lifecycle();
    let pool: Vec<_> = (0..lifecycle.entry_count())
        .map(|index| lifecycle.state(index))
        .collect();
    let live_cpu = live_cpu
        .snapshot()
        .map_or_else(|| "none".to_owned(), |snap| snap.to_string());
    format!(
        "scheduler: {:?}\nrun queue: {:?}\nroot thread {:?}: {:?}\nroot execution: {}\nroot zone record: {:?}\nroot ring stocked: {}\nroot read wait evidence: {:?}\nroot birth pool (generation, state): {pool:?}\nsoft_live_cpu: {live_cpu}\nbindings (thread, generation, active, image): {bindings:?}\nkernel: {:?}\n{}",
        scheduler.scheduler_summary(),
        scheduler.snapshot_run_queue_rows(),
        root.key(),
        root.execution_state(),
        root.execution_diagnostic(),
        root.control_slot().zone_record(),
        lifecycle.ring_stocked(),
        root_read_wait_evidence(root),
        scheduler
            .kernel()
            .degraded_snapshot(std::time::Instant::now() + std::time::Duration::from_millis(200)),
        carrick_softcpu_aarch64_host::soft_stall_census(),
    )
}

#[cfg(all(test, target_arch = "aarch64", target_os = "linux"))]
mod tests;

#[cfg(all(test, target_arch = "aarch64", target_os = "linux"))]
mod terminal_owner_tests {
    use std::path::Path;

    use carrick_abi::LINUX_SIGKILL;
    use carrick_softcpu_aarch64_host::SoftSingleProcessConfig;

    use super::{GuestDeathSignal, GuestTerminal, RootDriverStop, execute_root};

    /// The idle lane settles a root exit only while the root is off its seat,
    /// so the fixture's root blocks in a real host read: the harness holds its
    /// stdin open and never writes. The worker observes that read itself
    /// before it kills the process, so no report has to release it.
    #[test]
    fn soft_a64_terminal_owner_idle_receipt_carries_sigkill() {
        if std::env::var_os("CARRICK_4014_HOST_READ_CHILD").is_none() {
            let mut child = carrick_test_support::report_watch::bounded_self_test_command(
                45,
                "vcpu_loop::executor::carrier::soft_a64::terminal_owner_tests::soft_a64_terminal_owner_idle_receipt_carries_sigkill",
            )
            .expect("build witnessed root driver command")
            .env("CARRICK_4014_HOST_READ_CHILD", "1")
            .env(
                "CARRICK_RUN_ID",
                format!("4014-runtime-{}", std::process::id()),
            )
            .spawn()
            .expect("start witnessed root driver");
            let unwritten = child.stdin.take().expect("the root's stdin pipe");
            let output = child.wait_with_output().expect("witness process");
            drop(unwritten);
            assert!(
                output.status.success(),
                "witness failed: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let rootfs = tempfile::tempdir().expect("create the SIGKILL fixture rootfs");
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../carrick-cli/tests/fixtures/a64_terminal_owner_host_read.c");
        let binary = rootfs.path().join("terminal_sigkill");
        let compile = carrick_test_support::static_fixture_cc_command(&source, &binary)
            .output()
            .expect("compile the soft A64 SIGKILL fixture");
        assert!(
            compile.status.success(),
            "SIGKILL fixture compilation failed: {}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let elf = std::fs::read(binary).expect("read the SIGKILL fixture ELF");
        let el1 = std::env::var_os("CARRICK_A64_ELF")
            .map(|path| std::fs::read(path).expect("read the production EL1 image"));
        let mut config = SoftSingleProcessConfig::new(&elf, "/terminal_sigkill");
        config.rootfs_dir = Some(rootfs.path());
        config.el1_elf_override = el1.as_deref();

        let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let observations = std::sync::Arc::new(parking_lot::Mutex::new((None, None)));
        let (run, metrics, terminal) = execute_root(
            &config,
            RootDriverStop::default(),
            None::<&Path>.into(),
            Some(std::sync::Arc::clone(&observations)),
        )
        .expect("the SIGKILL fixture must finish through the production root driver");
        assert_eq!(
            terminal,
            GuestTerminal::Signaled(GuestDeathSignal::from_linux(LINUX_SIGKILL).expect("SIGKILL")),
            "the idle root exit must publish a signal-9 terminal (81..99 name the failed step)"
        );
        assert_eq!(
            run.terminal_owner,
            Some(carrick_softcpu_aarch64_host::SoftTerminalOwner::IdleRootExit),
            "the root was blocked on the host, off its seat"
        );
        {
            let observations = observations.lock();
            let crossing = observations
                .0
                .as_ref()
                .expect("the SIGKILL fixture must settle an idle root exit");
            assert_eq!(
                crossing.ttbr0,
                crossing.maintenance_root.raw(),
                "the idle root exit must restore the maintenance TTBR0"
            );
            assert_eq!(
                crossing.installed_space, 0,
                "the idle root exit must retire the installed space"
            );
            let (status, published) = observations
                .1
                .expect("the idle lane must apply the ring's root exit verdict");
            assert!(
                crossing.binding.issued(),
                "the crossing must carry an issued execution binding"
            );
            // #4123: the lane applies the ring's verdict itself, with no
            // host owner; the exiting worker is a ring-owned birth.
            assert_eq!(
                status,
                carrick_sched_core::process::TerminationStatus::signaled(
                    LINUX_SIGKILL.unsigned_abs(),
                    false
                ),
                "the lane applies the ring's own status"
            );
            assert_eq!(
                published, terminal,
                "the run's terminal is the one the idle lane published"
            );
        }
        assert!(
            metrics.executor_entries > 0,
            "the SIGKILL fixture must enter the shared executor"
        );
    }
}

/// #4164: hosted Linux arm64 production-entry witnesses proving that every
/// non-syscall soft A64 exit (`Ok(None)` kick, `EL0Fault`, idle stop
/// `Ok(None)`, and thread retirement) consumes any stale `ServedBoundary` on
/// slot 0 via `settle_el1_boundary`, so the next forwarded syscall (such as
/// Go's `getrandom(b.ptr, 256, 0)`) cannot read `ServedBoundary::Completed`
/// and return `raw.args[0]` (`b.ptr`) as its byte count.
#[cfg(all(test, target_arch = "aarch64", target_os = "linux"))]
mod served_boundary_tests {
    use std::sync::{Arc, Mutex};

    use carrick_guest_mem::GuestMemory as _;
    use carrick_hal::threaded::ThreadedEngine;
    use carrick_hal::{CarrierCpu, ThreadId, TrapError};
    use carrick_kernel::dispatch::SyscallDispatcher;
    use carrick_kernel::kernel::objects::{ExecutionGeneration, ExecutorId, MigratableTaskState};
    use carrick_mem::memory::AddressSpace;
    use carrick_softcpu_aarch64_host::{
        GUEST_PAGE_BYTES, SoftAarch64Vmm, SoftZoneExit, finalize_soft_root_image,
    };

    use super::super::forward::SharedForwardHost;
    use super::super::{
        CarrierSeat, CarrierSeatFactory, IsaTaskBinding, Lane, LoadedSeat, ParkedContextCodec,
        ServicedStop, StopSeat,
    };
    use super::{
        GuestExitStatus, SOFT_A64_SEAT_SLOT, SoftA64Cpu, SoftA64ExitService, SoftA64IdleStop,
        SoftA64Seat, SoftA64SeatFactory, SoftA64Stop, SoftA64TaskBinding,
    };
    use crate::vcpu_loop::executor::{ExecutionLeaseAuthoritySlot, ExecutorSubmissionContext};

    const CODE_VA: u64 = 0x0040_0000;
    const A64_NOP: u32 = 0xd503_201f;
    const GETRANDOM_CODE: [u32; 7] = [
        0xd101_03e0, // sub x0, sp, #64 (mapped writable user stack VA)
        0xd280_0401, // movz x1, #32
        0xd280_0002, // movz x2, #0
        0xd280_22c8, // movz x8, #278 (SYS_getrandom)
        0xd400_0001, // svc #0
        0xd280_0bc8, // movz x8, #94 (SYS_exit_group; x0 carries getrandom's real EL0 return)
        0xd400_0001, // svc #0
    ];

    fn program_elf(code: &[u32]) -> Vec<u8> {
        let mut elf = vec![0u8; 0x2000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&CODE_VA.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let phdr = 64;
        elf[phdr..phdr + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[phdr + 4..phdr + 8].copy_from_slice(&5u32.to_le_bytes());
        elf[phdr + 8..phdr + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[phdr + 16..phdr + 24].copy_from_slice(&CODE_VA.to_le_bytes());
        elf[phdr + 24..phdr + 32].copy_from_slice(&CODE_VA.to_le_bytes());
        elf[phdr + 32..phdr + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[phdr + 40..phdr + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[phdr + 48..phdr + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        for at in (0x1000..0x2000).step_by(4) {
            elf[at..at + 4].copy_from_slice(&A64_NOP.to_le_bytes());
        }
        for (index, word) in code.iter().enumerate() {
            let at = 0x1000 + index * 4;
            elf[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        elf
    }

    struct Harness {
        lane: Lane<SoftA64Seat, SoftA64TaskBinding>,
        binding: Arc<SoftA64TaskBinding>,
        service: SoftA64ExitService,
        scheduler: Arc<carrick_kernel::kernel::Scheduler>,
        context: carrick_kernel::kernel::KernelContext,
        generation: ExecutionGeneration,
    }

    fn slot_current_task(
        region: &carrick_test_support::TestEl1Region,
    ) -> &carrick_el1_abi::CurrentTask {
        // SAFETY: `TestEl1Region` provides ABI alignment and owns the backing
        // page for slot 0's `CurrentTask`.
        unsafe {
            &*(region
                .as_ptr()
                .add(
                    carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                        + SOFT_A64_SEAT_SLOT * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
                )
                .cast::<carrick_el1_abi::CurrentTask>())
        }
    }

    fn with_harness(
        test_name: &'static str,
        synthetic_tid: i32,
        body: impl FnOnce(&mut Harness, &carrick_test_support::TestEl1Region),
    ) {
        let signal_guard =
            crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(test_name);
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        // SAFETY: `TestEl1Region` is aligned and exclusively owned until `_published` drops.
        unsafe {
            let ptr = region
                .as_mut_ptr()
                .add(carrick_el1_abi::EL1_SIGNAL_INGRESS_OFFSET as usize)
                .cast::<carrick_el1_abi::SharedSignalIngressQueue>();
            carrick_el1_abi::SharedSignalIngressQueue::initialize_at(ptr);
        }
        let _published = signal_guard.lease().publish_el1_region(region.as_ptr());

        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher
            .capture_one_task_context()
            .expect("capture root context");
        let elf = program_elf(&GETRANDOM_CODE);
        let space = AddressSpace::load_elf_bytes_with_reader(&elf, &|_| None)
            .expect("load witness ELF")
            .with_vdso_auxv(false)
            .with_linux_initial_stack_execfn_page_size(
                &[b"/seat".to_vec()],
                &Vec::<Vec<u8>>::new(),
                b"/seat",
                GUEST_PAGE_BYTES,
            )
            .expect("initial stack");
        let image = finalize_soft_root_image(space).expect("finalize soft root image");
        let mut engine =
            SoftAarch64Vmm::bring_up(&image, None, None).expect("bring up soft engine");
        let mm = context.shared().mm().id();
        engine.bind_task_snapshot_identity(mm.raw(), mm.raw());
        let state = MigratableTaskState {
            cpu: engine.snapshot_initial_task_state().expect("snapshot"),
            mm,
            asid_generation: mm.raw(),
        };
        context
            .thread()
            .publish_initial_task_state(state.clone())
            .expect("publish task state");
        let lease = context
            .thread()
            .claim_runnable(
                ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(synthetic_tid))
                    .expect("executor id"),
            )
            .expect("claim runnable");
        let generation = lease.generation();
        let binding = Arc::new(
            SoftA64TaskBinding::new(
                &context,
                &state,
                Arc::new(carrick_thread::thread::FutexTable::new()),
            )
            .expect("bind task"),
        );
        let seat = SoftA64SeatFactory::new(engine)
            .claim(SOFT_A64_SEAT_SLOT)
            .expect("claim slot 0");
        let scheduler = Arc::new(carrick_kernel::kernel::Scheduler::new(Arc::clone(
            context.kernel(),
        )));
        let (completed, _completions) = std::sync::mpsc::channel();
        let mut lane = Lane::<SoftA64Seat, SoftA64TaskBinding> {
            seat,
            idle_kick: <SoftA64Cpu>::for_current_thread_kick(),
            idle_armed: None,
            completed,
            loaded_exits: Arc::default(),
            idle_exits: Arc::default(),
            total_exits: Arc::default(),
            max_loaded_exits: 16,
            max_idle_exits: 16,
            scheduler: Arc::clone(&scheduler),
            binding: Some(Arc::clone(&binding)),
            task: Some(binding.task()),
            loaded_generation: Some(generation),
            completion_sent: false,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        };
        binding
            .load_image(lane.seat_mut(), &lease, &state)
            .expect("load task onto slot 0");
        let capabilities =
            carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
        let service =
            <SoftA64ExitService as ParkedContextCodec<SoftA64Seat, SoftA64TaskBinding>>::create(&(
                SharedForwardHost::new(Arc::new(Mutex::new(dispatcher))),
                capabilities,
                Arc::default(),
                None,
            ));
        let mut harness = Harness {
            lane,
            binding,
            service,
            scheduler,
            context,
            generation,
        };
        body(&mut harness, &region);
    }

    /// #4164: when a soft A64 loaded stop exits via `Ok(None)` (kick / pending
    /// host work after an EL1 ring-served syscall), `service_stop (loaded)` must
    /// consume slot 0's `ServedBoundary::Completed` before returning
    /// `ServicedStop::Returned`. Otherwise the very next forwarded `getrandom(buf, 32, 0)`
    /// misreads the stale `Completed` flag and returns `buf` (`raw.args[0]`, a
    /// guest heap/stack pointer like `0x140_0016_2100`) instead of `32` bytes.
    #[test]
    fn soft_a64_kick_exit_clears_stale_served_boundary_before_next_getrandom() {
        with_harness(
            "soft_a64_kick_exit_clears_stale_served_boundary_before_next_getrandom",
            41640,
            |h, region| {
                let task = h.binding.task();
                let kick = <SoftA64Cpu>::for_current_thread_kick();
                let armed = h
                    .lane
                    .seat_mut()
                    .arm_loaded_kick(task, &kick)
                    .expect("arm loaded kick");
                let stopped = h
                    .lane
                    .seat_mut()
                    .run_loaded(task, &armed)
                    .expect("run guest to getrandom");
                drop(armed);
                let raw = stopped
                    .next
                    .expect("guest stopped cleanly")
                    .expect("getrandom forwarded via HVC #2");
                assert_eq!(
                    raw.native_number.0,
                    carrick_abi::syscall::nr::GETRANDOM.raw(),
                    "guest must stop on getrandom"
                );
                let buf_va = raw.args[0];
                assert_eq!(raw.args[1], 32);
                assert!(
                    buf_va > 0x1000,
                    "stack buffer VA {buf_va:#x} must be distinct from the 32-byte count"
                );
                h.lane
                    .seat_mut()
                    .engine_mut()
                    .expect("seat engine")
                    .write_bytes(buf_va, &[0u8; 32])
                    .expect("zero user getrandom buffer");

                let reject =
                    |_: Arc<carrick_kernel::kernel::Thread>,
                     _: ExecutionGeneration|
                     -> Result<(), TrapError> { unreachable!("no descendant") };
                let mut submission = ExecutorSubmissionContext {
                    scheduler: &h.scheduler,
                    registration: None,
                    publish_test_descendant: &reject,
                    current: None,
                    authority: ExecutionLeaseAuthoritySlot::new(None),
                    exec_replacement: None,
                };

                // 1. Intervening EL1 ring-served syscall exits via Ok(None) kick with
                //    `served_with_work = SERVED_WAKES_OWED` and `pending_host_work = 1`.
                let ingress = h
                    .service
                    .publish_ingress(&mut h.lane, &h.binding, task, h.generation)
                    .expect("publish ingress 1");
                let current_task = slot_current_task(region);
                current_task.linux.record_completed_with_work();
                current_task.linux.mark_pending_host_work();

                let kick_outcome = crate::vcpu_loop::executor::service::dispatch(
                    &mut h.service,
                    &mut h.lane,
                    StopSeat::Loaded(
                        LoadedSeat {
                            binding: &h.binding,
                            task,
                            generation: h.generation,
                            ingress,
                            exited: 0,
                            submission: &mut submission,
                        },
                        SoftA64Stop {
                            next: Ok(None),
                            exit: SoftZoneExit::Root,
                            service: None,
                        },
                    ),
                )
                .expect("service Ok(None) kick stop");
                assert!(
                    matches!(kick_outcome, ServicedStop::Returned),
                    "expected ServicedStop::Returned"
                );

                // 2. The very next forwarded `getrandom(buf_va, 32, 0)` runs
                //    without manually draining `ServedBoundary` first, so an
                //    uncleared flag propagates straight to EL0 `x0 == buf_va`.
                let ingress = h
                    .service
                    .publish_ingress(&mut h.lane, &h.binding, task, h.generation)
                    .expect("publish ingress 2");
                let _ = crate::vcpu_loop::executor::service::dispatch(
                    &mut h.service,
                    &mut h.lane,
                    StopSeat::Loaded(
                        LoadedSeat {
                            binding: &h.binding,
                            task,
                            generation: h.generation,
                            ingress,
                            exited: 0,
                            submission: &mut submission,
                        },
                        SoftA64Stop {
                            next: Ok(Some(raw)),
                            exit: SoftZoneExit::Root,
                            service: None,
                        },
                    ),
                )
                .expect("service getrandom stop");

                // 3. Re-enter EL1 so mailbox completion reaches EL0 `x0` and
                //    runs `exit_group(x0)`.
                let armed_exit = h
                    .lane
                    .seat_mut()
                    .arm_loaded_kick(task, &kick)
                    .expect("arm loaded kick for exit_group");
                let exit_stopped = h
                    .lane
                    .seat_mut()
                    .run_loaded(task, &armed_exit)
                    .expect("run guest to exit_group");
                drop(armed_exit);
                let exit_raw = exit_stopped
                    .next
                    .expect("exit_group stopped cleanly")
                    .expect("exit_group forwarded via HVC #2");
                assert_eq!(
                    exit_raw.native_number.0,
                    carrick_abi::syscall::nr::EXIT_GROUP.raw(),
                    "guest must reach exit_group after getrandom"
                );
                assert_eq!(
                    exit_raw.args[0], 32,
                    "getrandom must return 32 to EL0 x0, not stale raw.args[0] ({buf_va:#x})"
                );
                let filled = h
                    .lane
                    .seat_mut()
                    .engine_mut()
                    .expect("engine")
                    .read_bytes(buf_va, 32)
                    .expect("read filled entropy buffer");
                assert_ne!(
                    filled.as_slice(),
                    &[0u8; 32],
                    "getrandom must copy entropy bytes into user memory"
                );
            },
        );
    }

    /// #4164: `service_stop (idle)` (`Ok(None)`), `service_stop (loaded)`
    /// (`Err(TrapError::EL0Fault)`), and `settle_thread_exit` must each consume
    /// any stale `ServedBoundary` on slot 0.
    #[test]
    fn soft_a64_idle_fault_and_thread_exit_clear_stale_served_boundary() {
        with_harness(
            "soft_a64_idle_fault_and_thread_exit_clear_stale_served_boundary",
            41641,
            |h, region| {
                let task = h.binding.task();
                let reject =
                    |_: Arc<carrick_kernel::kernel::Thread>,
                     _: ExecutionGeneration|
                     -> Result<(), TrapError> { unreachable!("no descendant") };
                let mut submission = ExecutorSubmissionContext {
                    scheduler: &h.scheduler,
                    registration: None,
                    publish_test_descendant: &reject,
                    current: None,
                    authority: ExecutionLeaseAuthoritySlot::new(None),
                    exec_replacement: None,
                };

                // 1. `service_stop (idle)` on `Ok(None)`.
                slot_current_task(region).linux.record_completed_with_work();
                let idle = crate::vcpu_loop::executor::service::dispatch(
                    &mut h.service,
                    &mut h.lane,
                    StopSeat::Idle(SoftA64IdleStop {
                        next: Ok(None),
                        service: None,
                        switched_current: None,
                    }),
                )
                .expect("service idle Ok(None)");
                assert!(matches!(idle, ServicedStop::Returned));
                assert_eq!(
                    carrick_el1_abi::take_served_boundary(SOFT_A64_SEAT_SLOT),
                    None,
                    "service_stop (idle) Ok(None) must clear stale ServedBoundary"
                );

                // 2. `service_stop (loaded)` on `Err(TrapError::EL0Fault)`.
                let ingress = h
                    .service
                    .publish_ingress(&mut h.lane, &h.binding, task, h.generation)
                    .expect("publish ingress");
                slot_current_task(region).linux.record_completed_with_work();
                // Data abort from EL0 (EC = 0x24, translation fault level 3 = 0x07) at unmapped address 0.
                let fault = TrapError::el0_fault(0x9200_0007, CODE_VA, 0, 0, 0, 0, 0, 0, false);
                let _ = crate::vcpu_loop::executor::service::dispatch(
                    &mut h.service,
                    &mut h.lane,
                    StopSeat::Loaded(
                        LoadedSeat {
                            binding: &h.binding,
                            task,
                            generation: h.generation,
                            ingress,
                            exited: 0,
                            submission: &mut submission,
                        },
                        SoftA64Stop {
                            next: Err(fault),
                            exit: SoftZoneExit::Root,
                            service: None,
                        },
                    ),
                )
                .expect("service EL0Fault stop");
                assert_eq!(
                    carrick_el1_abi::take_served_boundary(SOFT_A64_SEAT_SLOT),
                    None,
                    "service_stop (loaded) EL0Fault must clear stale ServedBoundary"
                );

                // 3. `settle_thread_exit` on thread retirement.
                slot_current_task(region).linux.record_completed_with_work();
                let _ = SoftA64ExitService::settle_thread_exit(
                    &mut h.lane,
                    &h.binding,
                    &h.context,
                    GuestExitStatus::from_linux_code(0),
                )
                .expect("settle thread exit");
                assert_eq!(
                    carrick_el1_abi::take_served_boundary(SOFT_A64_SEAT_SLOT),
                    None,
                    "settle_thread_exit must clear stale ServedBoundary"
                );
            },
        );
    }
}

#[cfg(test)]
mod switched_native_el0_tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use carrick_aarch64::Aarch64Vcpu as _;
    use carrick_hal::CarrierCpu as _;
    use carrick_hal::{Reg, ThreadId, TrapError};
    use carrick_kernel::kernel::Scheduler;
    use carrick_kernel::kernel::objects::{ExecutionGeneration, ExecutorId, MigratableTaskState};
    use carrick_sched_core::{Aarch64ParkedContext, OwedPasses, SlotId, ThreadIdentity};
    use carrick_softcpu_aarch64_host::{
        SoftSingleProcessConfig, SoftZoneExit, boot_soft_root, soft_carrier_capabilities,
    };
    use zerocopy::FromZeros as _;

    use super::super::forward::SharedForwardHost;
    use super::super::{
        CarrierSeatFactory as _, IsaTaskBinding as _, Lane, LoadedSeat, ParkedContextCodec,
        ServicedStop, StopSeat,
    };
    use super::{
        SOFT_A64_SEAT_SLOT, SoftA64Cpu, SoftA64ExitService, SoftA64IdleStop, SoftA64Seat,
        SoftA64SeatFactory, SoftA64Stop, SoftA64TaskBinding, ZoneStopCause,
    };
    use crate::vcpu_loop::executor::{ExecutionLeaseAuthoritySlot, ExecutorSubmissionContext};

    struct BootOnlySoftExecutor;

    impl carrick_softcpu_aarch64::dispatch::ExecuteBlock for BootOnlySoftExecutor {
        type Error = String;
        type Code = ();

        fn prepare(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn execute(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
            _code: &(),
            _cpu: &mut carrick_softcpu_aarch64::state::CpuState,
        ) -> Result<usize, Self::Error> {
            Err("BootOnlySoftExecutor does not execute guest blocks".to_owned())
        }
    }

    impl carrick_softcpu_aarch64_host::SpawnExecutor for BootOnlySoftExecutor {
        type Spawner = ();

        fn spawner(&self) -> Self::Spawner {}

        fn spawn(_spawner: &Self::Spawner) -> Result<Self, Self::Error> {
            Ok(Self)
        }
    }

    fn minimal_soft_aarch64_elf() -> Vec<u8> {
        const ENTRY_VA: u64 = 0x0040_0000;
        const A64_NOP: u32 = 0xd503_201f;
        let mut elf = vec![0u8; 0x2000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&ENTRY_VA.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64usize;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&ENTRY_VA.to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&ENTRY_VA.to_le_bytes());
        elf[ph + 32..ph + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[0x1000..0x1004].copy_from_slice(&A64_NOP.to_le_bytes());
        elf
    }

    #[derive(Clone, Copy)]
    enum SoftSwitchedCase {
        NativeEl0Requeues,
        /// #4324: the switched-in record is a forked child's, which runs in
        /// its own address space.
        ForkedChildEl0Requeues,
        NativeEl0FaultRefuses,
        NativeOffSlotRefusesWithoutClobber,
        HostEl0FaultHandsBack,
    }

    #[test]
    fn serial_host_soft_native_deadline_uses_the_seat_virtual_counter() {
        let _lease = carrick_test_support::HostGlobalsLease::acquire();
        let elf = minimal_soft_aarch64_elf();
        let config = SoftSingleProcessConfig::new(&elf, "/soft-native-deadline");
        let mut carrier = boot_soft_root(&config, BootOnlySoftExecutor)
            .expect("boot soft root")
            .into_carrier();
        carrier.start_zone().expect("start soft zone");
        let clock = carrier.root_view().unwrap().engine.vcpu().virtual_clock();
        let target = crate::deadline_driver::NativeParks::current(clock);
        crate::deadline_driver::tests::check_native_clock(&target, clock.now().raw(), |count| {
            clock.until_virtual_count(count).unwrap()
        });
    }

    /// What the seat holds when a case starts.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SeatHolds {
        /// The loaded run root, its lane bound to it.
        Root,
        /// The run root's image, on a lane that holds no task.
        RootImage,
        /// No task.
        Nothing,
    }

    /// A booted soft carrier on its seat, stopped, with the service that
    /// answers its exits.
    struct SoftLane {
        // Declaration order: `service` drops before `lane`, which hands the
        // carrier back to its factory.
        service: SoftA64ExitService,
        lane: Lane<SoftA64Seat<BootOnlySoftExecutor>, SoftA64TaskBinding>,
        binding: Arc<SoftA64TaskBinding>,
        scheduler: Arc<Scheduler>,
        root_ctx: carrick_kernel::kernel::KernelContext,
        exec_lease: Option<carrick_kernel::kernel::objects::ThreadExecutionLease>,
        generation: ExecutionGeneration,
        mm_raw: u64,
    }

    impl SoftLane {
        /// Settle the loaded root's stop `next` at the slot state `exit`.
        fn serve_loaded(
            &mut self,
            next: Result<Option<carrick_hal::RawSyscall>, TrapError>,
            exit: SoftZoneExit,
        ) -> Result<ServicedStop, TrapError> {
            let task = self.binding.task();
            let ingress = self
                .service
                .publish_ingress(&mut self.lane, &self.binding, task, self.generation)
                .expect("publish ingress");
            let reject = |_: Arc<carrick_kernel::kernel::Thread>,
                          _: ExecutionGeneration|
             -> Result<(), TrapError> { unreachable!("no descendant") };
            let mut submission = ExecutorSubmissionContext {
                scheduler: &self.scheduler,
                registration: None,
                publish_test_descendant: &reject,
                current: None,
                authority: ExecutionLeaseAuthoritySlot::from(self.exec_lease.take()),
                exec_replacement: None,
            };
            crate::vcpu_loop::executor::service::dispatch(
                &mut self.service,
                &mut self.lane,
                StopSeat::Loaded(
                    LoadedSeat {
                        binding: &self.binding,
                        task,
                        generation: self.generation,
                        ingress,
                        exited: 0,
                        submission: &mut submission,
                    },
                    SoftA64Stop {
                        next,
                        exit,
                        service: None,
                    },
                ),
            )
        }

        /// The seat's own settlement of the stopped slot, as after a run.
        fn settle_exit(&mut self) -> Result<SoftZoneExit, String> {
            self.lane
                .seat_mut()
                .view()
                .expect("seat view")
                .zone
                .expect("seat zone")
                .settle_exit_for_stop(ZoneStopCause::Running)
        }
    }

    /// Boot a soft carrier, run `observe` on its stopped seat, and tear it
    /// down. A case asserts on what `observe` returns, so no unwind leaves a
    /// live zone open.
    fn with_soft_lane<R>(
        path: &str,
        seat_holds: SeatHolds,
        observe: impl FnOnce(&mut SoftLane) -> R,
    ) -> R {
        let _lease = carrick_test_support::HostGlobalsLease::acquire();
        let elf = minimal_soft_aarch64_elf();
        let config = SoftSingleProcessConfig::new(&elf, path);
        let mut carrier = boot_soft_root(&config, BootOnlySoftExecutor)
            .expect("boot soft root")
            .into_carrier();
        carrier.start_zone().expect("start soft zone");

        let root_ctx = carrier.root_context().expect("root context").retain_exact();
        let dispatcher = Arc::clone(carrier.root_view().expect("root view").dispatcher);
        let mm_raw = root_ctx.shared().mm().id().raw();
        let scheduler = Arc::new(Scheduler::new(Arc::clone(root_ctx.kernel())));
        let state = MigratableTaskState {
            cpu: carrier
                .root_view()
                .expect("root view")
                .engine
                .snapshot_initial_task_state()
                .expect("snapshot initial"),
            mm: root_ctx.shared().mm().id(),
            asid_generation: mm_raw,
        };
        let _ = root_ctx.thread().publish_initial_task_state(state.clone());
        let exec_lease = root_ctx
            .thread()
            .claim_runnable(
                ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(74_142))
                    .expect("executor id"),
            )
            .expect("claim runnable");
        let generation = exec_lease.generation();
        let binding = Arc::new(
            SoftA64TaskBinding::new(
                &root_ctx,
                &state,
                Arc::new(carrick_thread::thread::FutexTable::new()),
            )
            .expect("bind task"),
        );

        let factory = SoftA64SeatFactory::supplied(Some(carrier));
        factory.bind_scheduler(&scheduler);
        let mut seat = factory.claim(SOFT_A64_SEAT_SLOT).expect("claim slot 0");
        if seat_holds == SeatHolds::Nothing {
            let _ = seat
                .view()
                .expect("seat view")
                .zone
                .expect("seat zone")
                .vacate_task_slot();
        } else {
            binding
                .load_image(&mut seat, &exec_lease, &state)
                .expect("load root image onto slot 0");
        }
        let idle = seat_holds != SeatHolds::Root;
        let (completed, _completions) = std::sync::mpsc::channel();
        let lane = Lane::<SoftA64Seat<BootOnlySoftExecutor>, SoftA64TaskBinding> {
            seat,
            idle_kick: <SoftA64Cpu<BootOnlySoftExecutor>>::for_current_thread_kick(),
            idle_armed: None,
            completed,
            loaded_exits: Arc::default(),
            idle_exits: Arc::default(),
            total_exits: Arc::default(),
            max_loaded_exits: 8,
            max_idle_exits: 8,
            scheduler: Arc::clone(&scheduler),
            binding: (!idle).then(|| Arc::clone(&binding)),
            task: (!idle).then(|| binding.task()),
            loaded_generation: (!idle).then_some(generation),
            completion_sent: false,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        };
        let capabilities = soft_carrier_capabilities().expect("soft capabilities");
        let service = <SoftA64ExitService as ParkedContextCodec<
            SoftA64Seat<BootOnlySoftExecutor>,
            SoftA64TaskBinding,
        >>::create(&(
            SharedForwardHost::new(dispatcher),
            capabilities,
            Arc::default(),
            None,
        ));
        let mut soft = SoftLane {
            service,
            lane,
            binding,
            scheduler,
            root_ctx,
            exec_lease: Some(exec_lease),
            generation,
            mm_raw,
        };
        let observed = observe(&mut soft);
        let zone = carrick_kernel::el1_zone::zone().expect("zone tables");
        let slot = SlotId::new(SOFT_A64_SEAT_SLOT as u8);
        if let Some(left) = zone.slot(slot).current() {
            let _ = zone.requeue_checkpoint_tail(slot, left, &OwedPasses::new());
        }
        drop(soft);
        if let Some(carrier) = factory.take_back() {
            let _ = carrier.retire();
        }
        observed
    }

    fn run_soft_switched_case(path: &str, idle_path: bool, case: SoftSwitchedCase) {
        let switched_is_native = !matches!(case, SoftSwitchedCase::HostEl0FaultHandsBack);
        let seat_holds = match (idle_path, switched_is_native) {
            (false, _) => SeatHolds::Root,
            (true, false) => SeatHolds::RootImage,
            (true, true) => SeatHolds::Nothing,
        };
        with_soft_lane(path, seat_holds, |soft| {
            soft_switched_case(soft, idle_path, case)
        })();
    }

    /// Run `case` on `soft`; the returned check asserts on its outcome once
    /// the carrier is gone.
    fn soft_switched_case(
        soft: &mut SoftLane,
        idle_path: bool,
        case: SoftSwitchedCase,
    ) -> impl FnOnce() + use<> {
        let switched_is_native = !matches!(case, SoftSwitchedCase::HostEl0FaultHandsBack);
        let (mm_raw, generation) = (soft.mm_raw, soft.generation);
        {
            let engine = soft.lane.seat_mut().engine_mut().expect("seat engine");
            engine
                .vcpu_mut()
                .set_reg(Reg::Pc, 0x0040_0040)
                .expect("set pc");
            engine
                .vcpu_mut()
                .set_reg(Reg::Pstate, 0x2000_0000)
                .expect("set pstate EL0t");
            engine
                .vcpu_mut()
                .set_reg(Reg::X(0), 0xdead_beef_cafe_7777)
                .expect("set x0");
        }

        let zone = carrick_kernel::el1_zone::zone().expect("zone tables");
        let slot = SlotId::new(SOFT_A64_SEAT_SLOT as u8);
        let passes = OwedPasses::new();
        // A forked child runs in its own address space, published open as a
        // fork publishes it.
        let switched_mm = if matches!(case, SoftSwitchedCase::ForkedChildEl0Requeues) {
            let child_mm = mm_raw + 0x4324;
            let child_ttbr = (0x24 << 48) | 0x7432_4000;
            let space = zone
                .spaces
                .publish_closed(child_mm, child_ttbr, child_ttbr)
                .expect("publish the forked child's space");
            zone.spaces.open(space);
            child_mm
        } else {
            mm_raw
        };
        let make_identity = |tid: u64, serial: u64, generation_raw: u64, mm: u64| ThreadIdentity {
            tid,
            serial,
            mm,
            file_table: 1,
            generation: generation_raw,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        };

        let own = if !idle_path {
            let own = zone
                .current_or_new(
                    slot,
                    make_identity(
                        soft.root_ctx.thread().key().tid.raw() as u64,
                        soft.root_ctx.thread().key().serial.raw(),
                        generation.raw(),
                        mm_raw,
                    ),
                )
                .expect("own home record");
            assert!(zone.requeue_preempted(slot, own, &passes).is_queued());
            Some(own)
        } else {
            None
        };

        let switched = zone
            .alloc_record(make_identity(
                501,
                1501,
                if switched_is_native { 0 } else { 1 },
                switched_mm,
            ))
            .expect("switched record");
        if switched_is_native {
            assert!(zone.mark_native_owned(switched));
        }
        let peer = zone
            .alloc_record(make_identity(502, 1502, 0, mm_raw))
            .expect("peer record");
        assert!(zone.mark_native_owned(peer));

        assert!(zone.requeue_preempted(slot, switched, &passes).is_queued());
        if let Some(own_id) = own {
            assert_eq!(zone.switch_in(slot, &passes), Some(own_id));
            assert!(zone.requeue_preempted(slot, own_id, &passes).is_queued());
        }
        assert_eq!(zone.switch_in(slot, &passes), Some(switched));
        if switched_mm != mm_raw {
            assert!(
                zone.install_space(slot, switched_mm).is_some(),
                "EL1 installs the child's space before it runs it"
            );
        }
        if idle_path && !switched_is_native {
            let _ = soft
                .lane
                .seat_mut()
                .view()
                .expect("seat view")
                .zone
                .expect("seat zone")
                .vacate_task_slot();
        }
        assert!(zone.requeue_preempted(slot, peer, &passes).is_queued());

        let mut sentinel = Aarch64ParkedContext::new_zeroed();
        sentinel.native.pc = 0xfeed_face_7777;
        sentinel.native.x[0] = 0x1111_2222_3333_4444;
        // SAFETY: peer is queued off-CPU.
        unsafe {
            *zone.record(peer).ctx_mut() = sentinel;
        }

        let target_record = if matches!(case, SoftSwitchedCase::NativeOffSlotRefusesWithoutClobber)
        {
            peer
        } else {
            switched
        };
        let next = match case {
            SoftSwitchedCase::NativeEl0Requeues
            | SoftSwitchedCase::ForkedChildEl0Requeues
            | SoftSwitchedCase::NativeOffSlotRefusesWithoutClobber => Ok(None),
            SoftSwitchedCase::NativeEl0FaultRefuses | SoftSwitchedCase::HostEl0FaultHandsBack => {
                Err(TrapError::el0_fault(
                    0x9200_0007,
                    0x0040_0040,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    false,
                ))
            }
        };

        let adoptions_before = zone.counters.exit_adoptions.load(Ordering::Relaxed);
        let refusals_before = zone
            .counters
            .native_member_forward_refusals
            .load(Ordering::Relaxed);
        let queued_before = zone.slot(slot).queued();

        let mut outcome_ok = false;
        let mut live_loaded_stop = None;
        let result: Result<(), TrapError> = if idle_path {
            crate::vcpu_loop::executor::service::dispatch(
                &mut soft.service,
                &mut soft.lane,
                StopSeat::Idle(SoftA64IdleStop {
                    next,
                    service: None,
                    switched_current: Some(target_record),
                }),
            )
            .map(|idle| {
                outcome_ok = matches!(idle, ServicedStop::Returned);
            })
        } else {
            // The seat's own settlement names the exit, as after a run; only
            // the off-slot record is one it never would.
            let exit = if target_record == switched {
                soft.settle_exit()
            } else {
                Ok(SoftZoneExit::Switched {
                    current: target_record,
                    own,
                })
            };
            exit.map_err(TrapError::Hypervisor)
                .and_then(|exit| soft.serve_loaded(next, exit))
                .map(|stopped| {
                    outcome_ok = matches!(
                        stopped,
                        ServicedStop::Settled(
                            crate::vcpu_loop::executor::ExecutorExit::BlockedContinuation {
                                ref continuation,
                                ..
                            }
                        ) if matches!(
                            continuation.as_ref(),
                            carrick_kernel::kernel::continuation::BlockedContinuation::ZoneFutexWait(_)
                        )
                    );
                    live_loaded_stop = Some(stopped);
                })
        };

        // Sample post-state while `live_loaded_stop` (and thus `own`'s
        // `ZoneWait` continuation) is still live.
        let slot_current_after = zone.slot(slot).current();
        let slot_queued_after = zone.slot(slot).queued();
        let switched_claim_after = zone.record(switched).claim();
        let adoptions_after = zone.counters.exit_adoptions.load(Ordering::Relaxed);
        let refusals_after = zone
            .counters
            .native_member_forward_refusals
            .load(Ordering::Acquire);
        // SAFETY: both records are sampled while the vCPU is stopped.
        let saved_switched = unsafe { *zone.record(switched).ctx_mut() };
        let saved_peer = unsafe { *zone.record(peer).ctx_mut() };

        drop(live_loaded_stop);

        move || match case {
            SoftSwitchedCase::NativeEl0Requeues | SoftSwitchedCase::ForkedChildEl0Requeues => {
                result.expect("switched ring-owned Ok(None) must requeue cleanly");
                assert!(outcome_ok, "expected ZoneFutexWait/Idle outcome on requeue");
                assert_eq!(slot_current_after, None);
                assert_eq!(slot_queued_after, queued_before + 1);
                assert!(
                    matches!(
                        switched_claim_after,
                        carrick_sched_core::Claim::Queued { slot: s, .. } if s == slot
                    ),
                    "requeued ring-owned record must be Claim::Queued on slot 0, got {switched_claim_after:?}"
                );
                assert_eq!(adoptions_after, adoptions_before);
                assert_eq!(refusals_after, refusals_before);
                assert_eq!(saved_switched.native.pc, 0x0040_0040);
                assert_eq!(saved_switched.native.x[0], 0xdead_beef_cafe_7777);
            }
            SoftSwitchedCase::NativeEl0FaultRefuses => {
                let err = result.expect_err("switched ring-owned EL0Fault must fail closed");
                assert!(
                    err.to_string()
                        .contains("native-owned member forward unsupported"),
                    "expected NativeMemberForwardUnsupported error, got {err:?}"
                );
                assert_eq!(refusals_after, refusals_before + 1);
                assert_eq!(adoptions_after, adoptions_before);
                assert_eq!(slot_current_after, Some(switched));
                assert_eq!(slot_queued_after, queued_before);
            }
            SoftSwitchedCase::NativeOffSlotRefusesWithoutClobber => {
                assert!(
                    result.is_err(),
                    "off-slot ring-owned record must be refused"
                );
                assert_eq!(
                    (saved_peer.native.pc, saved_peer.native.x[0]),
                    (sentinel.native.pc, sentinel.native.x[0]),
                    "refused off-slot ring-owned record must keep its ctx_mut byte-identical"
                );
                assert_eq!(slot_current_after, Some(switched));
            }
            SoftSwitchedCase::HostEl0FaultHandsBack => {
                result.expect("switched host-owned EL0Fault must hand back to host custody");
                assert!(
                    outcome_ok,
                    "expected ZoneFutexWait/Idle outcome on handback"
                );
                assert_eq!(adoptions_after, adoptions_before + 1);
                assert_eq!(refusals_after, refusals_before);
            }
        }
    }

    /// What a resident root's slot looks like when its vCPU stops (#4258).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ResidentStop {
        /// EL1 left its idle loop, no address space installed, with nothing
        /// on the run queue.
        Idle,
        /// The run-queue head's address space is closed.
        GatedHead,
        /// The host asked for the ring-owned head.
        WantedHead,
        /// The host retired the head while EL1 held it.
        CancelledHead,
        /// The host asked for the ring-owned head after the stop was settled,
        /// so the settlement's own drain never saw it.
        LateWantedHead,
        /// The head is a thread only a host executor can run.
        HostHead,
        /// A member of the root's own process stopped at EL0.
        Member,
        /// A forked child stopped at EL0 in its own open space.
        ForkedChild,
        /// A forked child stopped at EL0 in a space that has since closed.
        RetiringChild,
        /// A host thread EL1 ran on the slot stopped at EL0.
        HostMember,
    }

    /// What the seat did with that stop.
    #[derive(Debug, PartialEq, Eq)]
    struct ResidentSeat {
        /// The seat went back to EL1's idle entry with the root loaded.
        kept: bool,
        /// The root's record is still parked in the ring on this seat.
        parked_in_ring: bool,
        retained: bool,
        installed_space: u64,
        host_parks: u64,
        drains: u64,
        refusals: u64,
    }

    fn resident_seat_identity(tid: u64, mm: u64, generation: u64) -> ThreadIdentity {
        ThreadIdentity {
            tid,
            serial: 1000 + tid,
            mm,
            file_table: 1,
            generation,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        }
    }

    /// EL1's first entry registers the loaded root and switches it in.
    fn register_loaded_root(
        soft: &SoftLane,
        zone: &carrick_el1_abi::ZoneTables,
        slot: SlotId,
    ) -> carrick_el1_abi::RecordId {
        let root = soft.root_ctx.thread().key();
        let own = zone
            .current_or_new(
                slot,
                ThreadIdentity {
                    serial: root.serial.raw(),
                    ..resident_seat_identity(
                        root.tid.raw() as u64,
                        soft.mm_raw,
                        soft.generation.raw(),
                    )
                },
            )
            .expect("the root's record");
        assert!(zone.mark_native_owned(own));
        assert_eq!(
            zone.seat_first_registration(slot, zone.record_ref(own)),
            Ok(true)
        );
        own
    }

    fn resident_seat_after(stop: ResidentStop) -> ResidentSeat {
        with_soft_lane("/soft-resident-root", SeatHolds::Root, |soft| {
            let zone = carrick_kernel::el1_zone::zone().expect("zone tables");
            let slot = SlotId::new(SOFT_A64_SEAT_SLOT as u8);
            let passes = OwedPasses::new();
            let identity = resident_seat_identity;
            let own = register_loaded_root(soft, zone, slot);

            // The root waits in the ring; EL1 ran what the case names since.
            let seq = zone.next_seq(own);
            zone.publish_park(own, seq);
            zone.clear_current(slot);
            let member = |tid: u64, mm: u64| {
                let record = zone.alloc_record(identity(tid, mm, 0)).expect("member");
                assert!(zone.mark_native_owned(record));
                record
            };
            let queue = |record| {
                assert!(zone.requeue_preempted(slot, record, &passes).is_queued());
            };
            let child_space = |tid: u64| {
                let mm = soft.mm_raw + tid;
                let ttbr = (0x24 << 48) | 0x7432_4000;
                let space = zone
                    .spaces
                    .publish_closed(mm, ttbr, ttbr)
                    .expect("publish a forked child's space");
                (mm, space)
            };
            let run = |record, mm| {
                queue(record);
                assert_eq!(zone.switch_in(slot, &passes), Some(record));
                assert!(zone.install_space(slot, mm).is_some());
            };
            // The host asks for the thread while EL1 runs it: the request
            // stays with the record EL1 then queues.
            let root_mm = soft.mm_raw;
            let asked_for = |kind| {
                let record = member(502, root_mm);
                queue(record);
                assert_eq!(zone.switch_in(slot, &passes), Some(record));
                assert_eq!(
                    zone.claim_for_host(
                        zone.record_ref(record),
                        None,
                        kind,
                        &carrick_sched_core::ShortLockSpin,
                        &|_| panic!("a running record completes no object wait"),
                        &passes,
                    ),
                    carrick_sched_core::HostClaim::El1Held { slot }
                );
                queue(record);
            };
            if stop == ResidentStop::HostMember {
                let host = zone
                    .alloc_record(identity(501, soft.mm_raw, 1))
                    .expect("a host thread's record");
                run(host, soft.mm_raw);
            } else if matches!(
                stop,
                ResidentStop::Member | ResidentStop::ForkedChild | ResidentStop::RetiringChild
            ) {
                let (mm, space) = if stop == ResidentStop::Member {
                    (soft.mm_raw, None)
                } else {
                    let (mm, space) = child_space(501);
                    zone.spaces.open(space);
                    (mm, Some(space))
                };
                run(member(501, mm), mm);
                if stop == ResidentStop::RetiringChild {
                    zone.spaces.close(space.expect("the child's space"));
                }
            } else {
                let _ = zone.release_space(slot);
            }
            match stop {
                ResidentStop::GatedHead => queue(member(502, child_space(502).0)),
                ResidentStop::WantedHead => asked_for(carrick_el1_abi::Handback::Signal),
                ResidentStop::CancelledHead => asked_for(carrick_el1_abi::Handback::Cancelled),
                ResidentStop::HostHead => {
                    let host = zone
                        .alloc_host_runnable(identity(502, soft.mm_raw, 1))
                        .expect("a host thread's row");
                    assert!(zone.place_from_host(host, &passes).is_some());
                }
                _ => {}
            }

            let count = |counter: &core::sync::atomic::AtomicU64| counter.load(Ordering::Relaxed);
            let publisher: carrick_kernel::el1_zone::HandbackPublisher = Arc::new(|_| {});
            let kept = carrick_kernel::el1_zone::with_test_handback_publisher(publisher, || {
                let exit = soft.settle_exit().expect("settle the slot");
                if stop == ResidentStop::LateWantedHead {
                    asked_for(carrick_el1_abi::Handback::Signal);
                }
                soft.serve_loaded(Ok(None), exit)
            });
            ResidentSeat {
                kept: matches!(kept, Ok(ServicedStop::Returned)),
                parked_in_ring: zone.record(own).claim()
                    == carrick_sched_core::Claim::Parked { seq },
                retained: zone.is_resident_home(slot, own),
                installed_space: zone.installed_space(slot),
                host_parks: count(&zone.counters.resident_host_parks),
                drains: count(&zone.counters.resident_head_drains),
                refusals: count(&zone.counters.resident_head_refusals),
            }
        })
    }

    /// #4258 §2.1: a ring-resident root waits on its own seat. Whatever EL1
    /// left on the slot, an empty queue, a gated head, a head to drain, or
    /// another thread in any address space, the seat returns to EL1's idle
    /// entry on the maintenance root and no host wait takes the root.
    #[test]
    fn serial_host_soft_a64_resident_root_keeps_its_seat_at_every_stop() {
        for (stop, drains) in [
            (ResidentStop::Idle, 0),
            (ResidentStop::GatedHead, 0),
            (ResidentStop::WantedHead, 1),
            (ResidentStop::CancelledHead, 1),
            (ResidentStop::LateWantedHead, 1),
            (ResidentStop::Member, 0),
            (ResidentStop::ForkedChild, 0),
            (ResidentStop::RetiringChild, 0),
        ] {
            assert_eq!(
                resident_seat_after(stop),
                ResidentSeat {
                    kept: true,
                    parked_in_ring: true,
                    retained: true,
                    installed_space: 0,
                    host_parks: 0,
                    drains,
                    refusals: 0,
                },
                "{stop:?}"
            );
        }
    }

    /// #4258 §2.1 rule 2: only a host executor could run these threads, and
    /// the seat that holds a resident root never becomes one. The run ends,
    /// counted, instead of spinning on the slot, parking the root, or owing
    /// an adoption nobody takes.
    #[test]
    fn serial_host_soft_a64_resident_root_refuses_a_host_thread_on_its_slot() {
        for stop in [ResidentStop::HostHead, ResidentStop::HostMember] {
            let after = resident_seat_after(stop);
            assert!(!after.kept, "{stop:?} {after:?}");
            assert!(after.parked_in_ring && after.retained, "{stop:?} {after:?}");
            assert_eq!((after.refusals, after.host_parks), (1, 0), "{stop:?}");
            assert!(crate::vcpu_loop::zone::take_pending_adoption().is_none());
        }
    }

    /// #4258 §2.1 edge 1: a closing group's exit request is served where the
    /// root is scheduled. The host retires a root it schedules; EL1 retires
    /// one the ring schedules, at its next selection, and settles the group's
    /// status there. A root that already left by a raw `exit` in ring has
    /// nothing left to end, and its exit left no address space on the slot.
    #[test]
    fn serial_host_soft_a64_a_closing_group_ends_the_root_where_it_is_scheduled() {
        #[derive(Clone, Copy, Debug)]
        enum Root {
            HostScheduled,
            RingScheduled,
            RetiredInRing,
        }
        for (root, exit, host_retires) in [
            (Root::HostScheduled, SoftZoneExit::Root, true),
            (Root::RingScheduled, SoftZoneExit::Root, false),
            (Root::RetiredInRing, SoftZoneExit::Retired, false),
        ] {
            let observed = with_soft_lane("/soft-closing-root", SeatHolds::Root, |soft| {
                let zone = carrick_kernel::el1_zone::zone().expect("zone tables");
                let slot = SlotId::new(SOFT_A64_SEAT_SLOT as u8);
                if !matches!(root, Root::HostScheduled) {
                    let own = register_loaded_root(soft, zone, slot);
                    let running = soft.settle_exit();
                    if matches!(root, Root::RingScheduled) {
                        assert_eq!(running, Ok(SoftZoneExit::Root));
                    } else {
                        let _ = zone.release_current(
                            slot,
                            own,
                            &carrick_sched_core::ShortLockSpin,
                            &OwedPasses::new(),
                        );
                        let _ = zone.release_space(slot);
                    }
                }
                let exit = soft.settle_exit();
                soft.root_ctx.thread().control_slot().request_host_exit();
                (exit, soft.lane.seat().retires_loaded(&soft.root_ctx))
            });
            assert_eq!(observed, (Ok(exit), host_retires), "{root:?}");
        }
    }

    #[test]
    fn serial_host_soft_a64_service_switched_requeues_native_el0_and_refuses_fault_or_off_slot() {
        for (path, case) in [
            ("/soft-switched-el0", SoftSwitchedCase::NativeEl0Requeues),
            (
                "/soft-switched-forked-el0",
                SoftSwitchedCase::ForkedChildEl0Requeues,
            ),
            (
                "/soft-switched-fault",
                SoftSwitchedCase::NativeEl0FaultRefuses,
            ),
            (
                "/soft-switched-offslot",
                SoftSwitchedCase::NativeOffSlotRefusesWithoutClobber,
            ),
            (
                "/soft-switched-host-fault",
                SoftSwitchedCase::HostEl0FaultHandsBack,
            ),
        ] {
            run_soft_switched_case(path, false, case);
        }
    }

    #[test]
    fn serial_host_soft_a64_service_idle_stop_requeues_native_el0_and_refuses_fault_or_off_slot() {
        for (path, case) in [
            ("/soft-idle-el0", SoftSwitchedCase::NativeEl0Requeues),
            (
                "/soft-idle-forked-el0",
                SoftSwitchedCase::ForkedChildEl0Requeues,
            ),
            ("/soft-idle-fault", SoftSwitchedCase::NativeEl0FaultRefuses),
            (
                "/soft-idle-offslot",
                SoftSwitchedCase::NativeOffSlotRefusesWithoutClobber,
            ),
            (
                "/soft-idle-host-fault",
                SoftSwitchedCase::HostEl0FaultHandsBack,
            ),
        ] {
            run_soft_switched_case(path, true, case);
        }
    }
}

#[cfg(test)]
mod idle_boundary_tests {
    use std::sync::{Arc, Mutex};

    use carrick_hal::CarrierCpu as _;
    use carrick_kernel::dispatch::SyscallDispatcher;
    use carrick_kernel::kernel::Scheduler;

    use super::super::forward::SharedForwardHost;
    use super::super::{Lane, ParkedContextCodec, ServicedStop, StopSeat};
    use super::{
        SOFT_A64_SEAT_SLOT, SoftA64Cpu, SoftA64ExitService, SoftA64IdleStop, SoftA64Seat,
        SoftA64TaskBinding,
    };
    use carrick_kernel::dispatch::carrier_loop::SingleCarrierHandbackWait;

    /// #4142: leaving EL1's idle loop with `Ok(None)` (a host kick or host-work
    /// exit, with no switched-in thread or native service record) must settle
    /// slot 0's `pending_host_work` doorbell before releasing the slot back to
    /// the pool. Left unsettled, the stale doorbell leaks into the next loaded
    /// thread's entry (`m0` entering `el0_signal_hook_entry`).
    #[test]
    fn soft_a64_service_idle_stop_ok_none_settles_pending_host_work() {
        let lease = carrick_test_support::HostGlobalsLease::acquire();
        let region = carrick_test_support::TestEl1Region::zeroed();
        let _published = lease.publish_el1_region(region.as_ptr());

        let dispatcher = SyscallDispatcher::new();
        let root = dispatcher
            .capture_one_task_context()
            .expect("capture root context");
        let scheduler = Arc::new(Scheduler::new(Arc::clone(root.kernel())));
        let (completed, _completions) = std::sync::mpsc::channel();
        let seat = SoftA64Seat {
            carrier: None,
            returned: Arc::new(Mutex::new(None)),
            #[cfg(feature = "carrier-pool-test-control")]
            signal: None,
            wake_slot: Arc::new(SingleCarrierHandbackWait::for_current_thread()),
            loaded: None,
            loaded_thread: None,
            terminal_loaded: false,
            idle_parked: false,
        };
        let mut lane = Lane::<SoftA64Seat, SoftA64TaskBinding> {
            seat,
            idle_kick: <SoftA64Cpu>::for_current_thread_kick(),
            idle_armed: None,
            completed,
            loaded_exits: Arc::default(),
            idle_exits: Arc::default(),
            total_exits: Arc::default(),
            max_loaded_exits: 1,
            max_idle_exits: 1,
            scheduler,
            binding: None,
            task: None,
            loaded_generation: None,
            completion_sent: false,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        };
        let dispatcher = Arc::new(Mutex::new(dispatcher));
        let capabilities =
            carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
        let mut service =
            <SoftA64ExitService as ParkedContextCodec<SoftA64Seat, SoftA64TaskBinding>>::create(&(
                SharedForwardHost::new(dispatcher),
                capabilities,
                Arc::default(),
                None,
            ));

        let slot = carrick_el1_abi::SlotId::new(SOFT_A64_SEAT_SLOT as u8);
        carrick_el1_abi::mark_pending_host_work(SOFT_A64_SEAT_SLOT);
        assert!(
            carrick_el1_abi::peek_pending_host_work(slot),
            "slot 0 starts with pending host work"
        );
        let outcome = crate::vcpu_loop::executor::service::dispatch(
            &mut service,
            &mut lane,
            StopSeat::Idle(SoftA64IdleStop {
                next: Ok(None),
                service: None,
                switched_current: None,
            }),
        )
        .expect("service_stop (idle)(Ok(None)) must succeed");
        assert!(
            matches!(outcome, ServicedStop::Returned),
            "Ok(None) settles as ServicedStop::Returned"
        );
        assert!(
            !carrick_el1_abi::peek_pending_host_work(slot),
            "service_stop (idle)(Ok(None)) must clear slot 0's pending_host_work doorbell"
        );
    }

    struct FatalWitnessExecutor;

    impl carrick_softcpu_aarch64::dispatch::ExecuteBlock for FatalWitnessExecutor {
        type Error = String;
        type Code = ();

        fn prepare(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn execute(
            &mut self,
            _block: &carrick_softcpu_aarch64::translate::TranslatedBlock,
            _code: &(),
            _cpu: &mut carrick_softcpu_aarch64::state::CpuState,
        ) -> Result<usize, Self::Error> {
            Err("FatalWitnessExecutor does not execute guest blocks".to_owned())
        }
    }

    impl carrick_softcpu_aarch64_host::SpawnExecutor for FatalWitnessExecutor {
        type Spawner = ();

        fn spawner(&self) -> Self::Spawner {}

        fn spawn(_spawner: &Self::Spawner) -> Result<Self, Self::Error> {
            Ok(Self)
        }
    }

    fn minimal_aarch64_elf() -> Vec<u8> {
        const ENTRY_VA: u64 = 0x0040_0000;
        const A64_NOP: u32 = 0xd503_201f;
        let mut elf = vec![0u8; 0x2000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&ENTRY_VA.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64usize;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&ENTRY_VA.to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&ENTRY_VA.to_le_bytes());
        elf[ph + 32..ph + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[0x1000..0x1004].copy_from_slice(&A64_NOP.to_le_bytes());
        elf
    }

    /// #4280 (Defect A): an EL1 fatal (`TrapError::Hypervisor("soft A64 EL1 fatal: ...")`)
    /// must end the run verbatim on every soft A64 stop shape (`Root`, `Parked`,
    /// `Requeued`, `Switched`, `Idle` with or without a switched record).
    /// Previously `service_parked` ignored `Err` when `requeued == true` and
    /// re-entered `el1_idle_entry_va()`, looping forever, and `decode` /
    /// `service_switched` / `Idle` mislabelled the fatal as `unserved`.
    #[test]
    fn soft_a64_el1_fatal_propagates_across_every_stop_shape() {
        use carrick_hal::TrapError;
        use carrick_kernel::kernel::objects::{
            ExecutionGeneration, ExecutorId, MigratableTaskState,
        };
        use carrick_softcpu_aarch64_host::{SoftSingleProcessConfig, SoftZoneExit, boot_soft_root};

        use super::super::LoadedSeat;
        use super::{SoftA64Stop, SoftA64TaskBinding};
        use crate::vcpu_loop::executor::{ExecutionLeaseAuthoritySlot, ExecutorSubmissionContext};

        const FATAL_TEXT: &str = "soft A64 EL1 fatal: el1::sched switch-in on a stale root: slot=0 mm=1 live=0x30000 expected=0x10000";

        let _lease = carrick_test_support::HostGlobalsLease::acquire();
        let elf = minimal_aarch64_elf();
        let config = SoftSingleProcessConfig::new(&elf, "/soft-a64-el1-fatal");
        let mut carrier = boot_soft_root(&config, FatalWitnessExecutor)
            .expect("boot soft root")
            .into_carrier();
        carrier.start_zone().expect("start soft zone");

        let root_ctx = carrier.root_context().expect("root context").retain_exact();
        let dispatcher = Arc::clone(carrier.root_view().expect("root view").dispatcher);
        let mm_raw = root_ctx.shared().mm().id().raw();
        let scheduler = Arc::new(Scheduler::new(Arc::clone(root_ctx.kernel())));
        let state = MigratableTaskState {
            cpu: carrier
                .root_view()
                .expect("root view")
                .engine
                .snapshot_initial_task_state()
                .expect("snapshot initial"),
            mm: root_ctx.shared().mm().id(),
            asid_generation: mm_raw,
        };
        let _ = root_ctx.thread().publish_initial_task_state(state.clone());
        let exec_lease = root_ctx
            .thread()
            .claim_runnable(
                ExecutorId::for_transitional_thread(carrick_hal::ThreadId::synthetic_for_tests(
                    74_280,
                ))
                .expect("executor id"),
            )
            .expect("claim runnable");
        let generation = exec_lease.generation();
        let binding = Arc::new(
            SoftA64TaskBinding::new(
                &root_ctx,
                &state,
                Arc::new(carrick_thread::thread::FutexTable::new()),
            )
            .expect("bind task"),
        );
        let task = binding.task();
        let (completed, _completions) = std::sync::mpsc::channel();
        let seat = SoftA64Seat {
            carrier: Some(carrier),
            returned: Arc::new(Mutex::new(None)),
            #[cfg(feature = "carrier-pool-test-control")]
            signal: None,
            wake_slot: Arc::new(SingleCarrierHandbackWait::for_current_thread()),
            loaded: Some(task),
            loaded_thread: Some(Arc::clone(root_ctx.thread())),
            terminal_loaded: false,
            idle_parked: false,
        };
        let mut lane = Lane::<SoftA64Seat<FatalWitnessExecutor>, SoftA64TaskBinding> {
            seat,
            idle_kick: SoftA64Cpu::<FatalWitnessExecutor>::for_current_thread_kick(),
            idle_armed: None,
            completed,
            loaded_exits: Arc::default(),
            idle_exits: Arc::default(),
            total_exits: Arc::default(),
            max_loaded_exits: 1,
            max_idle_exits: 1,
            scheduler: Arc::clone(&scheduler),
            binding: Some(Arc::clone(&binding)),
            task: Some(task),
            loaded_generation: Some(generation),
            completion_sent: false,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: None,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: None,
        };
        let capabilities =
            carrick_softcpu_aarch64_host::soft_carrier_capabilities().expect("soft capabilities");
        let mut service = <SoftA64ExitService as ParkedContextCodec<
            SoftA64Seat<FatalWitnessExecutor>,
            SoftA64TaskBinding,
        >>::create(&(
            SharedForwardHost::new(dispatcher),
            capabilities,
            Arc::default(),
            None,
        ));
        let reject = |_: Arc<carrick_kernel::kernel::Thread>,
                      _: ExecutionGeneration|
         -> Result<(), TrapError> { unreachable!("no descendant") };
        let mut authority = ExecutionLeaseAuthoritySlot::from(Some(exec_lease));
        let own = carrick_el1_abi::RecordId::from_raw(1).expect("record id 1");
        let switched = carrick_el1_abi::RecordId::from_raw(2).expect("record id 2");

        let mut failures = Vec::new();
        for (label, exit) in [
            ("requeued", SoftZoneExit::Requeued { own }),
            ("parked", SoftZoneExit::Parked { own }),
            ("root", SoftZoneExit::Root),
            (
                "switched",
                SoftZoneExit::Switched {
                    current: switched,
                    own: Some(own),
                },
            ),
        ] {
            let ingress = service
                .publish_ingress(&mut lane, &binding, task, generation)
                .expect("publish ingress");
            let mut submission = ExecutorSubmissionContext {
                scheduler: &scheduler,
                registration: None,
                publish_test_descendant: &reject,
                current: None,
                authority: ExecutionLeaseAuthoritySlot::from(authority.take_lease()),
                exec_replacement: None,
            };
            let result = crate::vcpu_loop::executor::service::dispatch(
                &mut service,
                &mut lane,
                StopSeat::Loaded(
                    LoadedSeat {
                        binding: &binding,
                        task,
                        generation,
                        ingress,
                        exited: 0,
                        submission: &mut submission,
                    },
                    SoftA64Stop {
                        next: Err(TrapError::Hypervisor(FATAL_TEXT.to_owned())),
                        exit,
                        service: None,
                    },
                ),
            );
            authority = ExecutionLeaseAuthoritySlot::from(submission.authority.take_lease());
            let expected = TrapError::Hypervisor(FATAL_TEXT.to_owned()).to_string();
            match result {
                Err(err) if err.to_string() == expected => {}
                Err(err) => failures.push(format!("{label}: got Err({err}), want {expected}")),
                Ok(_) => failures.push(format!("{label}: got Ok(_), want {expected}")),
            }
        }

        for (label, switched_current) in [("idle", None), ("idle_switched", Some(switched))] {
            let result = crate::vcpu_loop::executor::service::dispatch(
                &mut service,
                &mut lane,
                StopSeat::Idle(SoftA64IdleStop {
                    next: Err(TrapError::Hypervisor(FATAL_TEXT.to_owned())),
                    service: None,
                    switched_current,
                }),
            );
            let expected = TrapError::Hypervisor(FATAL_TEXT.to_owned()).to_string();
            match result {
                Err(err) if err.to_string() == expected => {}
                Err(err) => failures.push(format!("{label}: got Err({err}), want {expected}")),
                Ok(_) => failures.push(format!("{label}: got Ok(_), want {expected}")),
            }
        }

        // Drop task references before the carrier unmaps the EL1 region.
        let carrier = lane.seat.carrier.take();
        drop((lane, service, binding, authority, root_ctx, scheduler));
        drop(carrier);
        assert!(
            failures.is_empty(),
            "EL1 fatal must propagate verbatim on every soft A64 stop shape:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn soft_a64_record_el1_fatal_populates_last_fatal_from_trap_error() {
        use carrick_hal::TrapError;
        use carrick_softcpu_aarch64_host::SOFT_A64_EL1_FATAL_PREFIX;

        const DETAIL: &str =
            "el1::sched switch-in on a stale root: slot=0 mm=1 live=0x30000 expected=0x10000";
        let plain = TrapError::Hypervisor(format!("{SOFT_A64_EL1_FATAL_PREFIX}{DETAIL}"));
        super::record_soft_el1_fatal(&plain.to_string());
        assert_eq!(
            carrick_fatal::CARRICK_LAST_FATAL.magic,
            carrick_fatal::CARRICK_FATAL_MAGIC
        );
        assert_eq!(carrick_fatal::CARRICK_LAST_FATAL.domain_str(), "el1");
        assert_eq!(carrick_fatal::CARRICK_LAST_FATAL.message_str(), DETAIL);

        // A non-EL1-fatal error leaves the last recorded fatal untouched.
        super::record_soft_el1_fatal("hypervisor operation failed: unrelated error");
        assert_eq!(carrick_fatal::CARRICK_LAST_FATAL.message_str(), DETAIL);

        // A settle_exit failure suffix still preserves the EL1 fatal detail.
        let with_settle =
            TrapError::Hypervisor(format!("{plain}; settle_exit=slot 0 unexpected space"));
        super::record_soft_el1_fatal(&with_settle.to_string());
        assert_eq!(
            carrick_fatal::CARRICK_LAST_FATAL.message_str(),
            format!("{DETAIL}; settle_exit=slot 0 unexpected space")
        );
    }
}
