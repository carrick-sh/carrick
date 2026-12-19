//! The carrier executor: one persistent executor over any carrier seat.
//!
//! [`CarrierExecutor`] owns the lane order every carrier backend shares: the
//! reschedule rule, the exact-lease admission, the exit budgets, the armed
//! guest entry, the kick rule, the idle lane's armed wait, load, save and the
//! exec retarget. ISA mechanics sit behind four traits (#3631, #3592):
//!
//! - [`CarrierSeat`]: the bound CPU seat (claim, arm, run, audit);
//! - [`IsaTaskBinding`]: the task's identity and its register image;
//! - [`ParkedContextCodec`]: entry, continuation and image mechanics;
//! - [`IsaLeaf`](super::service::IsaLeaf): stopped frames, faults and ports.
//!
//! The x86 CPL0 implementors (KVM and the soft x86 CPU) are in
//! `executor::cpl0`. The ARM load identity an ARM binding composes is in
//! [`aarch64`].
#![cfg_attr(
    not(all(feature = "platform-linux", target_arch = "x86_64")),
    allow(
        dead_code,
        reason = "only Linux has migrated carrier seats, and Halt is currently CPL0-only"
    )
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;

use carrick_hal::guest_arch_binding::core_arch::CpuId;
use carrick_hal::threaded::GuestCpuState;
use carrick_hal::{ArmedKick, CarrierCpu, TrapError};
use carrick_kernel::kernel::continuation::{
    BlockedContinuationRequest, ContinuationCompletion, ContinuationResult, RestartDecision,
    prepare_blocked_continuation, resume_continuation,
};
use carrick_kernel::kernel::objects::{
    ExecutionGeneration, MigratableTaskState, ThreadExecutionLease, ThreadKey,
};
use carrick_kernel::kernel::{KernelContext, Scheduler};

use super::{
    ExactHardwareKick, ExecutorCpuReceipt, ExecutorExit, ExecutorSaveError,
    ExecutorSubmissionContext, GuestIdleExit, IdleProofSource, IdleRootExit, LoadedExecRetarget,
    PendingNativeService, PersistentExecutor, PersistentExecutorFactory, PersistentTaskBinding,
    RunnableTask, SavedRunnable, SettledIdleSlot,
};

pub(crate) mod aarch64;
// Used by every carrier whose guest publishes host-owned births; today
// that is soft A64, which only builds on Linux arm64.
#[allow(
    dead_code,
    reason = "the host-owned birth path has no caller on a CPL0-only build"
)]
pub(crate) mod births;
pub(crate) mod forward;
#[cfg(any(
    feature = "carrier-pool-test-control",
    all(
        feature = "platform-linux",
        target_os = "linux",
        target_arch = "aarch64"
    )
))]
pub mod soft_a64;
#[cfg(test)]
mod tests;

/// The kick handle of a seat's CPU.
pub(crate) type KickOf<S> = <<S as CarrierSeat>::Cpu as CarrierCpu>::Kick;
/// The exit service of a binding on seat `S`.
pub(crate) type ServiceOf<S, B> = <B as IsaTaskBinding<S>>::Service;
/// What a run on seat `S` with binding `B` completes with.
pub(crate) type RunExitOf<S, B> = <ServiceOf<S, B> as ParkedContextCodec<S, B>>::RunExit;
/// The run's one completion: its terminal exit, or the lane error that ended it.
pub(crate) type RunCompletion<S, B> = Result<RunExitOf<S, B>, String>;

/// Shared per-run carrier counters collected alongside a `CarrierExecutor` run
/// (carrier-specific tally plus IPC `Custody` resume and handback counts).
#[derive(Default)]
pub(crate) struct CarrierRunReport<T = ()> {
    pub(crate) tally: std::sync::Mutex<T>,
    pub(crate) ipc_custody_resumes: AtomicU64,
    pub(crate) ipc_handbacks: AtomicU64,
    /// Exec services a loaded thread finished and then settled into a zone
    /// wait (soft A64, #4225).
    pub(crate) exec_zone_parks: AtomicU64,
    /// The first such thread's zone-wait resume.
    pub(crate) exec_zone_resume: std::sync::Mutex<Option<ExecZoneResume>>,
    /// The first loaded stop of a thread whose exec service the carrier
    /// had just finished, in either shape (zone wait or idle entry).
    pub(crate) exec_first_stop: std::sync::Mutex<Option<ExecFirstStop>>,
}

/// The vCPU's registers at a thread's first loaded stop after its exec
/// service finished (soft A64, #4225 exec-0), read passively: at a stop
/// EL1 took these are EL1's registers (`pstate` names the level), and the
/// thread's parked record says whether the ring resumed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecFirstStop {
    /// The service finished with siblings live (the zone-wait shape).
    pub siblings: bool,
    pub x0: u64,
    pub x8: u64,
    pub pc: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub pstate: u64,
    /// The thread's record (the one its exec service parked) at this stop.
    pub record: Option<ZoneRecordLook>,
    /// The syscall the stop surfaced, if any.
    pub next_nr: Option<u64>,
}

/// Snapshot of carrier-level counters returned at the end of a carrier run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CarrierRunMetrics {
    pub executor_entries: u64,
    pub ipc_custody_resumes: u64,
    pub ipc_handbacks: u64,
    pub exec_zone_parks: u64,
    pub exec_zone_resume: Option<ExecZoneResume>,
    pub exec_first_stop: Option<ExecFirstStop>,
}

/// A zone record's wait state, read where a carrier parks or resumes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneRecordLook {
    pub handback: Option<carrick_el1_abi::Handback>,
    /// `SERVICE_PARK`: a native service owns the thread's resume.
    pub service_park: bool,
    pub object_operation: bool,
    /// `OWNER_CONTINUATION`: the owner, not a wake value, ends the call.
    pub owner_continuation: bool,
    pub result: u64,
    pub incarnation: u64,
    pub claim: carrick_el1_abi::Claim,
    pub home: Option<carrick_el1_abi::SlotId>,
    pub native_owned: bool,
    /// Zone totals when read: queued records a vacating slot handed to the
    /// host (`reconcile_woken`) and host handbacks published.
    pub zone_vacated_woken: u64,
    pub zone_host_handbacks: u64,
}

/// How a zone wait ended when its thread resumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneResumeEnding {
    Finished,
    Custody,
    TerminalRetired,
}

/// One zone-wait park and resume of a thread whose exec service the
/// carrier had just finished (#4225 exec-0: a failed root exec read 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecZoneResume {
    /// The thread's record after its park settled.
    pub parked: ZoneRecordLook,
    /// The record when its thread held a CPU again.
    pub resumed: ZoneRecordLook,
    pub ending: ZoneResumeEnding,
    /// The value the wait's handback ends a call with, if any.
    pub wait_value: Option<i64>,
    pub resumed_x0: u64,
}

/// Hands each bound CPU's seat to the one executor created for it.
pub(crate) trait CarrierSeatFactory: Send + Sync + 'static {
    type Seat: CarrierSeat;

    /// Claim guest CPU `slot`'s seat. A seat is claimed once.
    fn claim(&self, slot: usize) -> Result<Self::Seat, TrapError>;
}

/// A release revision observed before the physical entry probe.
#[derive(Clone, Copy)]
pub(crate) struct EntryReleaseRevision(u64);

impl EntryReleaseRevision {
    pub(crate) const fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub(crate) const fn raw(self) -> u64 {
        self.0
    }
}

pub(crate) type EntryWakeSender = mpsc::SyncSender<()>;

/// A carrier-wide release source sampled before the backend's admission probe.
pub(crate) trait EntryReleaseSource {
    fn revision(&self) -> EntryReleaseRevision;
    fn retain_wait(&self, observed: EntryReleaseRevision) -> EntryWait;
}

/// The observation associated with one refused physical entry. Allocation
/// and source retention occur only after a real refusal from the backend.
pub(crate) struct EntryWait {
    enroll: Box<dyn FnOnce(std::sync::Weak<EntryWakeSender>) -> bool + Send>,
}

impl EntryWait {
    pub(crate) fn new(
        enroll: impl FnOnce(std::sync::Weak<EntryWakeSender>) -> bool + Send + 'static,
    ) -> Self {
        Self {
            enroll: Box::new(enroll),
        }
    }

    pub(super) fn enroll(self, wake: &Arc<EntryWakeSender>) -> bool {
        (self.enroll)(Arc::downgrade(wake))
    }
}

impl std::fmt::Debug for EntryWait {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryWait").finish_non_exhaustive()
    }
}

/// One bound carrier CPU seat: the ISA mechanics of entering the guest.
pub(crate) trait CarrierSeat: Send + Sized + 'static {
    /// The carrier's identity of one loaded task. Each ISA names its own: the
    /// lane only copies it, compares it and hands it back to the seat.
    type TaskId: Copy + Eq + Send + 'static;
    /// The CPU every guest entry arms through [`ArmedKick`].
    type Cpu: CarrierCpu;
    type Factory: CarrierSeatFactory<Seat = Self>;
    /// What a loaded entry stopped on.
    type Stopped;
    /// What the idle peer's entry stopped on.
    type IdleStopped;

    fn physical_slot(&self) -> Option<CpuId>;

    /// Whether saving now captures the lease leader's own reloadable image, or
    /// why the stop is a non-saveable transient window (#2991).
    fn leader_save_point(
        &self,
        task: Self::TaskId,
    ) -> Result<carrick_hal::carrier::stop::LeaderSavePoint, TrapError>;

    /// Arm a deferred reschedule kick before re-entering the guest from a
    /// transient non-saveable window (`FaultStack`, `IstStack`,
    /// `SyscallPrologue`, `SuspendedRingOperation`), so the guest surfaces
    /// immediately once it reaches a save point (#2991).
    fn enrol_deferred_reschedule_kick(
        &mut self,
        _task: Self::TaskId,
        _reason: carrick_hal::carrier::stop::TransientSaveReason,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// Publish seat state the guest reads at its next entry.
    fn prepare_entry(&mut self) -> Result<(), TrapError>;

    fn arm_loaded_kick(
        &mut self,
        task: Self::TaskId,
        kick: &KickOf<Self>,
    ) -> Result<ArmedKick<Self::Cpu>, TrapError>;

    /// Snapshot a release source before the actual read-side admission probe.
    fn entry_release_source(&self) -> Option<&dyn EntryReleaseSource> {
        None
    }

    /// Enter the loaded task. The entry is refused without its armed kick.
    fn run_loaded(
        &mut self,
        task: Self::TaskId,
        armed: &ArmedKick<Self::Cpu>,
    ) -> Result<Self::Stopped, TrapError>;

    /// Detach the loaded task at shutdown without saving its image.
    fn reset_for_shutdown(&mut self, task: Self::TaskId) -> Result<(), TrapError>;

    /// Check that the seat owns no task between two loads.
    fn audit_boundary(&mut self) -> Result<(), TrapError>;

    /// Whether this seat waits in the guest while it has no task. A seat
    /// with no idle peer never arms or enters the idle lane.
    fn is_idle_peer_slot(&self) -> bool;

    fn arm_idle_kick(&mut self, kick: &KickOf<Self>) -> Result<ArmedKick<Self::Cpu>, TrapError>;

    fn run_idle_peer(
        &mut self,
        armed: &ArmedKick<Self::Cpu>,
    ) -> Result<Self::IdleStopped, TrapError>;

    /// The guest CPU the pool bound this seat's executor to (`None`: a
    /// spare), noted before each load. A seat whose guest places threads by
    /// it records it; the default has nothing to record.
    fn note_bound_cpu(&mut self, _cpu: Option<u32>) {}

    /// Check that the hardware still carries the loaded task's identity.
    fn validate_loaded_hardware_identity(&self) -> Result<(), TrapError> {
        Ok(())
    }

    /// Apply `thread`'s current affinity to the loaded task's seat state.
    fn refresh_loaded_affinity(
        &mut self,
        _thread: &carrick_kernel::kernel::Thread,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// Drop translations the seat caches under an ASID generation older than
    /// `generation`. A seat that caches none has nothing to drop.
    fn invalidate_asid(
        &mut self,
        _generation: crate::hvpatch::AsidGeneration,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// The EL1 zone slot this seat's CPU leases, if its guest schedules
    /// threads itself. The pool then waits for work in that slot's guest
    /// scheduler ([`Self::run_idle_peer`]) instead of on the host run queue,
    /// so a seat that names a slot is an idle peer
    /// ([`Self::is_idle_peer_slot`]). The default seat leases none.
    fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
        None
    }

    /// Project the stopped seat's authenticated idle occupancy source.
    fn idle_proof_source(&self) -> Result<IdleProofSource<'_>, TrapError> {
        Ok(match self.zone_slot() {
            Some(slot) => IdleProofSource::Zone(slot),
            None => IdleProofSource::Unexposed(std::marker::PhantomData),
        })
    }
}

/// The ISA half of a task binding: its identity and its register image.
pub(crate) trait IsaTaskBinding<S: CarrierSeat>:
    PersistentTaskBinding + Send + Sync + Sized + 'static
{
    type Service: super::service::IsaLeaf<S, Self>;
    /// State a save captures beside the CPU image and commits to the binding
    /// once the lease holds the image.
    type SavedSide;

    /// The carrier's identity of this task.
    fn task(&self) -> S::TaskId;

    /// The Kernel thread this binding runs.
    fn thread(&self) -> ThreadKey;

    fn is_exec_transferred(&self) -> bool;

    /// Restore `state` and this binding's side state onto the seat. `lease`
    /// is the execution lease being loaded: a binding whose image is tied to
    /// the lease's address space or ASID generation checks it here.
    fn load_image(
        &self,
        seat: &mut S,
        lease: &ThreadExecutionLease,
        state: &MigratableTaskState,
    ) -> Result<(), TrapError>;

    /// Capture `task`'s image and detach it from the seat. The receiver is
    /// the loaded binding, so the image can carry what only the binding
    /// knows (an ARM binding tags it with its stage-1 roots).
    fn save_image(
        &self,
        seat: &mut S,
        task: S::TaskId,
    ) -> Result<(GuestCpuState, Self::SavedSide), TrapError>;

    fn commit_saved(&self, side: Self::SavedSide) -> Result<(), TrapError>;
}

/// What the ISA leaf decoded from a stopped carrier. The payloads stay
/// with the same seat through dispatch, including any pending ticket.
pub(crate) enum ExecutionStop<C, F, O> {
    Kick,
    Halt,
    Crossing(C),
    Fault(F),
    Carrier(O),
}

/// The seat one stopped entry is served on, with its stop. A loaded seat
/// holds the task's execution lease; the idle peer holds none, so its service
/// may serve only what needs none.
pub(crate) enum StopSeat<'a, 'c, S: CarrierSeat, B, I> {
    Loaded(LoadedSeat<'a, 'c, S, B, I>, S::Stopped),
    Idle(S::IdleStopped),
}

/// A loaded seat's custody of its stopped entry: the bound task and the
/// generation it was loaded at, the boundary's host ingress, the exit count
/// charged at entry, and the submission the lease's continuation settles
/// through.
pub(crate) struct LoadedSeat<'a, 'c, S: CarrierSeat, B, I> {
    pub(crate) binding: &'a Arc<B>,
    pub(crate) task: S::TaskId,
    pub(crate) generation: ExecutionGeneration,
    pub(crate) ingress: I,
    pub(crate) exited: usize,
    pub(crate) submission: &'a mut ExecutorSubmissionContext<'c>,
}

/// A served stop, on either seat. Each verdict is named once; the carrier
/// projects it onto the seat it was served on and refuses (a fatal
/// `TrapError`) a verdict only the other seat yields.
pub(crate) enum ServicedStop {
    /// The entry returned owing the host nothing (its kick, or an idle peer
    /// that settled back to idle): the seat's own rule continues it. A loaded
    /// seat applies the lane's reschedule rule; the idle peer admits its
    /// settled slot.
    Returned,
    /// The loaded task's stop settled as this exit. A loaded seat only.
    Settled(ExecutorExit),
    /// The idle peer leaves the guest wait. The idle peer only.
    Unsupported,
    /// The idle entry stopped on a parked native continuation. The pool
    /// finishes it with the scheduler's kernel; the seat keeps no task. The
    /// idle peer only.
    Service(Box<dyn PendingNativeService>),
    /// The in-ring owner crossed its root exit on this idle seat. The value
    /// is the settled crossing ([`IdleRootExit::settle`] is its only
    /// constructor). The ring's owner already decided the process's exit, so
    /// the lane applies that verdict itself
    /// ([`ParkedContextCodec::root_exit_terminal`], then the run's completion):
    /// no host thread owns it, and the exiting member may have none (a
    /// ring-owned birth, #4123).
    RootExit(IdleRootExit),
}

/// One loaded boundary's host signal ingress, from its publication to the
/// armed entry: the context it was published under, the ring owner it named
/// (`None`: no owner to publish to), and the host bridge a signal arriving
/// after the publication is read from.
pub(crate) struct LoadedHostIngress {
    pub(crate) context: KernelContext,
    pub(crate) target: Option<crate::vcpu_loop::signal_ingress_producer::HostIngressTarget>,
    pub(crate) host_signal: Arc<dyn carrick_hal::HostSignalBridge>,
}

impl LoadedHostIngress {
    /// What `producer` asks of the entry this ingress was published for.
    pub(crate) fn entry_action(
        &self,
        producer: &crate::vcpu_loop::signal_ingress_producer::HostSignalIngressProducer,
    ) -> crate::vcpu_loop::signal_ingress_producer::HostSignalEntryAction {
        producer.entry_action(
            self.target,
            self.context.thread().registry_id(),
            self.host_signal.as_ref(),
        )
    }
}

/// The state that outlives one stopped entry: ingress, parked continuations,
/// and the binding changes at retirement or image replacement.
pub(crate) trait ParkedContextCodec<S: CarrierSeat, B: IsaTaskBinding<S, Service = Self>>:
    Sized + 'static
{
    /// What every executor of one carrier shares.
    type Shared: Send + Sync + 'static;
    /// The run's terminal exit.
    type RunExit: Send + 'static;
    /// One loaded boundary's host ingress, from its publication to its stop.
    type Ingress;

    fn create(shared: &Self::Shared) -> Self;

    /// Publish host signals to the loaded task before it is entered.
    ///
    /// This runs on every way back into the guest, also after a kick
    /// stopped the CPU inside a ring critical section that only this entry
    /// can finish. At such a stop it must not wait for the run's dispatcher:
    /// a peer serving a guest call holds it while it spins on that
    /// section's zone lock (#4233).
    fn publish_ingress(
        &mut self,
        lane: &mut Lane<S, B>,
        binding: &Arc<B>,
        task: S::TaskId,
        generation: ExecutionGeneration,
    ) -> Result<Self::Ingress, TrapError>;

    /// Retry a carrier-owned deferred exit (such as a Busy non-last thread
    /// exit parked on `reservation_epoch`) after the scheduler woke the task,
    /// before entering the guest. `None` means no retry is pending.
    fn resume_pending_retry(
        &mut self,
        _lane: &mut Lane<S, B>,
        _binding: &Arc<B>,
        _task: S::TaskId,
        _submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<Option<ExecutorExit>, TrapError> {
        Ok(None)
    }

    /// Retire a loaded task carrying a blocked continuation when `Closing`
    /// already requested its exit (e.g. `exit_group` waking a host-blocked
    /// member via `wake_control`, which publishes no `Ready` event on non-zone
    /// continuations). Returning `Ok(None)` leaves the continuation to control-
    /// quantum re-park or `resume_blocked`.
    fn retire_terminal_blocked(
        &mut self,
        _lane: &mut Lane<S, B>,
        _binding: &Arc<B>,
        _task: S::TaskId,
        _ingress: &Self::Ingress,
        _submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<Option<ExecutorExit>, TrapError> {
        Ok(None)
    }

    /// Finish the loaded lease's blocked continuation.
    fn resume_blocked(
        &mut self,
        lane: &mut Lane<S, B>,
        binding: &Arc<B>,
        task: S::TaskId,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError>;

    /// Whether a host signal arrived between `ingress` and the arm. The lane
    /// then takes it through the next publication instead of entering.
    fn signal_pending_at_entry(&self, lane: &Lane<S, B>, ingress: &Self::Ingress) -> bool;

    /// Retire the loaded task through the one terminal owner before guest entry
    /// when `Closing` already requested its exit while it was `Runnable` (with
    /// no blocked continuation) or after a `Running` kick. Runs strictly after
    /// `arm_loaded_kick` (arm-before-probe): a peer entering `Closing` before
    /// this probe retires here without entering the guest; one entering after
    /// kicks the armed handle and retires at the stop.
    fn retire_terminal_before_entry(
        &mut self,
        _lane: &mut Lane<S, B>,
        _binding: &Arc<B>,
        _task: S::TaskId,
        _ingress: &Self::Ingress,
    ) -> Result<Option<ExecutorExit>, TrapError> {
        Ok(None)
    }

    /// Runs after the last check, immediately before the armed entry.
    fn entering_loaded(
        &mut self,
        _lane: &mut Lane<S, B>,
        _ingress: &mut Self::Ingress,
    ) -> Result<(), TrapError> {
        Ok(())
    }

    /// The run's terminal for the in-ring owner's root exit `status`, the
    /// ring's own verdict, lowered unchanged into this ISA's result domain
    /// after `exits` guest exits. A status the domain cannot carry is the
    /// ISA's typed run failure or an error, never a different status.
    fn root_exit_terminal(
        &self,
        status: carrick_sched_core::process::TerminationStatus,
        exits: usize,
    ) -> Result<Self::RunExit, TrapError>;

    /// Move the seat's custody of the loaded task from an exec `predecessor`
    /// to its `successor`. Both move, or neither does. Which loaded tasks may
    /// exec is the ISA's rule: x86 CPL0 retargets only the run root.
    fn retarget_loaded_exec(
        &mut self,
        seat: &mut S,
        predecessor: &Arc<B>,
        successor: &Arc<B>,
        successor_generation: carrick_kernel::kernel::objects::ExecutionGeneration,
    ) -> Result<(), TrapError>;
}

/// The run's completion, applying the scheduler's executor-death verdict:
/// the run ends with the dead worker's error.
pub(crate) struct ExecutorDeathCompletion<X> {
    completed: mpsc::Sender<Result<X, String>>,
}

impl<X> ExecutorDeathCompletion<X> {
    pub(crate) const fn new(completed: mpsc::Sender<Result<X, String>>) -> Self {
        Self { completed }
    }
}

impl<X: Send + 'static> carrick_kernel::kernel::ExecutorDeathObserver
    for ExecutorDeathCompletion<X>
{
    fn executor_died(&self, death: &carrick_kernel::kernel::ExecutorDeath) {
        // The receiver takes the first completion only: a guest exit that
        // already ended the run stays the run's result.
        let _ = self.completed.send(Err(death.to_string()));
    }
}

/// Loaded-lane pre-entry hook for test control; it runs before every loaded
/// entry and receives the backend kick handle armed for that entry.
#[cfg(feature = "carrier-pool-test-control")]
pub(crate) type LoadedPreEntryHook<K> = Arc<dyn Fn(&AtomicBool, &K) + Send + Sync + 'static>;

/// Where a test-control run kills one of its executors.
#[doc(hidden)]
#[cfg(feature = "carrier-pool-test-control")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InjectedExecutorDeath {
    /// The idle peer's worker dies at its first guest idle, holding no task
    /// and outside any lane: only the executor-death verdict ends the run.
    IdlePeerFirstIdle,
    /// The worker that sent the guest's exit dies right after sending it.
    AfterGuestExit,
    /// The executor dies right after sealing an exec row (before the guest
    /// resumes to adopt it), leaving the sealed row live at carrier exit.
    AfterExecSealed,
    /// The idle peer's guest idle skips its arm, so the pool reaches the idle
    /// lane unarmed: the lane must refuse that entry, and the refusal is the
    /// worker's death (#3669).
    IdlePeerUnarmedEntry,
}

pub(crate) struct CarrierExecutorConfig<S: CarrierSeat, B: IsaTaskBinding<S>> {
    pub(crate) seats: Arc<S::Factory>,
    pub(crate) completed: mpsc::Sender<RunCompletion<S, B>>,
    pub(crate) max_loaded_exits: usize,
    pub(crate) max_idle_exits: usize,
    pub(crate) scheduler: Arc<Scheduler>,
    pub(crate) service: <ServiceOf<S, B> as ParkedContextCodec<S, B>>::Shared,
    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) loaded_pre_entry_hook: Option<LoadedPreEntryHook<KickOf<S>>>,
    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) injected_death: Option<InjectedExecutorDeath>,
}

pub(crate) struct CarrierExecutorFactory<S: CarrierSeat, B: IsaTaskBinding<S>> {
    seats: Arc<S::Factory>,
    completed: mpsc::Sender<RunCompletion<S, B>>,
    loaded_exits: Arc<AtomicUsize>,
    idle_exits: Arc<AtomicUsize>,
    total_exits: Arc<AtomicUsize>,
    max_loaded_exits: usize,
    max_idle_exits: usize,
    scheduler: Arc<Scheduler>,
    service: <ServiceOf<S, B> as ParkedContextCodec<S, B>>::Shared,
    #[cfg(feature = "carrier-pool-test-control")]
    loaded_pre_entry_hook: Option<LoadedPreEntryHook<KickOf<S>>>,
    #[cfg(feature = "carrier-pool-test-control")]
    injected_death: Option<InjectedExecutorDeath>,
}

impl<S: CarrierSeat, B: IsaTaskBinding<S>> CarrierExecutorFactory<S, B> {
    /// The guest entries and idle stops every lane of this run made.
    pub(crate) fn total_exits(&self) -> usize {
        self.total_exits.load(Ordering::Acquire)
    }

    pub(crate) fn new(config: CarrierExecutorConfig<S, B>) -> Self {
        Self {
            seats: config.seats,
            completed: config.completed,
            loaded_exits: Arc::new(AtomicUsize::new(0)),
            idle_exits: Arc::new(AtomicUsize::new(0)),
            total_exits: Arc::new(AtomicUsize::new(0)),
            max_loaded_exits: config.max_loaded_exits,
            max_idle_exits: config.max_idle_exits,
            scheduler: config.scheduler,
            service: config.service,
            #[cfg(feature = "carrier-pool-test-control")]
            loaded_pre_entry_hook: config.loaded_pre_entry_hook,
            #[cfg(feature = "carrier-pool-test-control")]
            injected_death: config.injected_death,
        }
    }
}

/// A carrier's root task, published dormant under its scheduler and binding
/// directory, with the executor factory that will run it. Every carrier
/// backend assembles its root pool through [`assemble_carrier_root_pool`].
pub(crate) struct CarrierRootPool<S: CarrierSeat, B: IsaTaskBinding<S>> {
    pub(crate) scheduler: Arc<Scheduler>,
    pub(crate) generation: ExecutionGeneration,
    pub(crate) binding: Arc<B>,
    pub(crate) directory: Arc<super::binding::TaskBindingDirectory<B>>,
    pub(crate) dormant: super::PreparedTaskSubmission<B>,
    pub(crate) factory: Arc<CarrierExecutorFactory<S, B>>,
    pub(crate) completed: mpsc::Receiver<RunCompletion<S, B>>,
}

/// What one backend hands [`assemble_carrier_root_pool`]: its seats, its
/// guest CPU count, the root's first image and the lanes' exit budgets.
pub(crate) struct CarrierRootPoolConfig<S: CarrierSeat> {
    pub(crate) seats: Arc<S::Factory>,
    pub(crate) cpu_count: usize,
    pub(crate) state: MigratableTaskState,
    pub(crate) max_loaded_exits: usize,
    pub(crate) max_idle_exits: usize,
    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) loaded_pre_entry_hook: Option<LoadedPreEntryHook<KickOf<S>>>,
    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) injected_death: Option<InjectedExecutorDeath>,
}

/// Publish `root_context`'s first image under a new scheduler over
/// `config.cpu_count` guest CPUs, issue its binding (`bind`) and its dormant
/// root submission, and build the executor factory over `config.seats` with
/// the exit service `service` makes for that binding. The run's completion
/// also answers the scheduler's executor-death verdict: a dead worker ends
/// the run, never parks it (#2420).
///
/// The neutral half of every carrier's root pool (#3631 L2b): a backend
/// brings its own seats, image, binding and service; the scheduler, the
/// publication order and the factory are the same for each.
pub(crate) fn assemble_carrier_root_pool<S, B>(
    root_context: &KernelContext,
    config: CarrierRootPoolConfig<S>,
    bind: impl FnOnce(&MigratableTaskState, ExecutionGeneration) -> Result<B, TrapError>,
    service: impl FnOnce(
        &Arc<B>,
    )
        -> Result<<ServiceOf<S, B> as ParkedContextCodec<S, B>>::Shared, TrapError>,
) -> Result<CarrierRootPool<S, B>, carrick_kernel::run_result::RuntimeError>
where
    S: CarrierSeat,
    B: IsaTaskBinding<S>,
{
    use carrick_kernel::kernel::scheduler::{CpuAffinity, GuestCpuId, GuestCpuPolicy};
    use carrick_kernel::run_result::RuntimeError;
    root_context
        .thread()
        .set_affinity(CpuAffinity::single(GuestCpuId::new(0)));
    let scheduler = Arc::new(Scheduler::new_with_policy(
        Arc::clone(root_context.kernel()),
        Arc::new(GuestCpuPolicy::new(config.cpu_count)),
    ));
    root_context
        .kernel()
        .publish_guest_cpu_count(config.cpu_count);
    let generation = scheduler
        .publish_initial_task_state_gated(root_context.thread(), config.state.clone())
        .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
    let binding = Arc::new(bind(&config.state, generation)?);
    let directory = Arc::new(super::binding::TaskBindingDirectory::default());
    let dormant = directory.prepare_submission(
        &scheduler,
        super::TaskSubmissionShape::Root,
        None,
        Arc::clone(root_context.thread()),
        generation,
        Arc::clone(&binding),
    )?;
    let (completed_tx, completed) = mpsc::channel();
    scheduler.observe_executor_death(Arc::new(ExecutorDeathCompletion::new(completed_tx.clone())));
    let service = service(&binding)?;
    let factory = Arc::new(CarrierExecutorFactory::new(CarrierExecutorConfig {
        seats: config.seats,
        completed: completed_tx,
        max_loaded_exits: config.max_loaded_exits,
        max_idle_exits: config.max_idle_exits,
        scheduler: Arc::clone(&scheduler),
        service,
        #[cfg(feature = "carrier-pool-test-control")]
        loaded_pre_entry_hook: config.loaded_pre_entry_hook,
        #[cfg(feature = "carrier-pool-test-control")]
        injected_death: config.injected_death,
    }));
    Ok(CarrierRootPool {
        scheduler,
        generation,
        binding,
        directory,
        dormant,
        factory,
        completed,
    })
}

impl<S: CarrierSeat, B: IsaTaskBinding<S>> PersistentExecutorFactory
    for CarrierExecutorFactory<S, B>
{
    type Executor = CarrierExecutor<S, B>;

    fn create(
        &self,
        registration: &carrick_kernel::kernel::ExecutorRegistration,
    ) -> Result<Self::Executor, TrapError> {
        let guest_cpu = registration.bound_cpu().ok_or_else(|| {
            TrapError::Hypervisor("carrier executor has no registered guest CPU".into())
        })?;
        let seat = self.seats.claim(guest_cpu.as_usize())?;
        if seat.physical_slot() != Some(CpuId::new(guest_cpu.as_u32())) {
            return Err(TrapError::Hypervisor(
                "claimed carrier seat slot differs from registered guest CPU".into(),
            ));
        }
        Ok(CarrierExecutor {
            lane: Lane {
                seat,
                idle_kick: <S::Cpu as CarrierCpu>::for_current_thread_kick(),
                idle_armed: None,
                completed: self.completed.clone(),
                loaded_exits: Arc::clone(&self.loaded_exits),
                idle_exits: Arc::clone(&self.idle_exits),
                total_exits: Arc::clone(&self.total_exits),
                max_loaded_exits: self.max_loaded_exits,
                max_idle_exits: self.max_idle_exits,
                scheduler: Arc::clone(&self.scheduler),
                binding: None,
                task: None,
                loaded_generation: None,
                completion_sent: false,
                #[cfg(feature = "carrier-pool-test-control")]
                loaded_pre_entry_hook: self.loaded_pre_entry_hook.clone(),
                #[cfg(feature = "carrier-pool-test-control")]
                injected_death: self.injected_death,
            },
            service: ServiceOf::<S, B>::create(&self.service),
        })
    }
}

/// The exact running guest task that may request a stopped forward.
/// The seat's physical slot alone carries no authority to choose a task.
struct LoadedOwner<T> {
    thread: ThreadKey,
    generation: ExecutionGeneration,
    task: T,
}

impl<T: Copy + Eq> LoadedOwner<T> {
    fn new(thread: ThreadKey, generation: ExecutionGeneration, task: T) -> Self {
        Self {
            thread,
            generation,
            task,
        }
    }

    fn admit(
        &self,
        thread: ThreadKey,
        generation: ExecutionGeneration,
        loaded: Option<T>,
    ) -> Result<(), TrapError> {
        if thread != self.thread || generation != self.generation || loaded != Some(self.task) {
            return Err(TrapError::Hypervisor(
                "carrier forward requires the exact running task lease".into(),
            ));
        }
        Ok(())
    }
}

/// Park the loaded lease on a proven-blocking `outcome`: the one way a lane
/// turns a blocking dispatch outcome into an owned continuation.
///
/// Accepting [`carrick_kernel::kernel::continuation::BlockingDispatchOutcome`]
/// enforces at compile time that non-blocking outcomes (owner-memory waits,
/// suspended copyouts, zone futex waits, shared futex wakes, owner
/// cancellations, and unserved process/thread outcomes) can never reach
/// `prepare_blocked_continuation` and crash with `"dispatch outcome is not
/// blocking"`.
pub(crate) fn block_on_continuation(
    context: &KernelContext,
    submission: &mut ExecutorSubmissionContext<'_>,
    request: impl Into<BlockedContinuationRequest>,
    outcome: carrick_kernel::kernel::continuation::BlockingDispatchOutcome,
    futex: &Arc<carrick_thread::thread::FutexTable>,
) -> Result<ExecutorExit, TrapError> {
    let request = request.into();
    let continuation = prepare_blocked_continuation(
        context,
        submission.execution_lease_mut()?,
        request,
        outcome,
        Some(futex),
    )
    .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
    Ok(ExecutorExit::BlockedContinuation {
        continuation: Box::new(continuation),
        vfork_activation: None,
    })
}

/// Resume the loaded lease's blocked continuation on its ready event.
pub(crate) fn resume_blocked_lease(
    submission: &mut ExecutorSubmissionContext<'_>,
    context: &KernelContext,
) -> Result<ContinuationResult, TrapError> {
    let event = submission
        .execution_lease_mut()?
        .blocked_continuation()
        .ok_or_else(|| TrapError::Hypervisor("carrier continuation vanished".into()))?
        .ready_event()
        .map_err(|error| TrapError::Hypervisor(format!("carrier wake event: {error:?}")))?;
    resume_continuation(submission.execution_lease_mut()?, event, context)
        .map_err(|error| TrapError::Hypervisor(format!("carrier resume: {error:?}")))
}

/// Cancel the loaded lease's blocked continuation and clear any latched
/// `SchedulerControlQuantum` when retiring a thread under `Closing`. Unlike
/// [`resume_blocked_lease`], this does not require a `Ready` event on the
/// continuation, because `wake_control` intentionally leaves non-zone
/// continuations `Enrolled`.
pub(crate) fn cancel_terminal_blocked_lease(
    submission: &mut ExecutorSubmissionContext<'_>,
    context: &KernelContext,
    zone_wait_consumed: bool,
) -> Result<(), TrapError> {
    let lease = submission.execution_lease_mut()?;
    let _ = lease.cancel_blocked_continuation_for_terminal(
        carrick_kernel::kernel::continuation::CancellationCause::ThreadExit,
        zone_wait_consumed,
    );
    let key = context.thread().key();
    if context
        .thread()
        .scheduler_control_quantum(key)
        .map_err(|error| TrapError::Hypervisor(error.to_string()))?
        .is_some()
    {
        let _ = context
            .thread()
            .finish_scheduler_control_quantum(key)
            .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
    }
    Ok(())
}

/// An interrupted call whose signal restarts it is dispatched again.
pub(crate) fn restart_interrupted(
    completion: &mut ContinuationCompletion,
    restart: Option<RestartDecision>,
) {
    if restart == Some(RestartDecision::Restart)
        && matches!(
            completion,
            ContinuationCompletion::Errno(carrick_abi::LINUX_EINTR)
        )
    {
        *completion = ContinuationCompletion::Redispatch;
    }
}

/// One executor's neutral lane state. Its ISA exit service works on it
/// through the seat and the methods here.
pub(crate) struct Lane<S: CarrierSeat, B: IsaTaskBinding<S>> {
    seat: S,
    idle_kick: KickOf<S>,
    /// The idle peer's armed guest wait, from `arm_guest_idle` until
    /// `disarm_guest_idle` drops it.
    idle_armed: Option<ArmedKick<S::Cpu>>,
    completed: mpsc::Sender<RunCompletion<S, B>>,
    loaded_exits: Arc<AtomicUsize>,
    idle_exits: Arc<AtomicUsize>,
    total_exits: Arc<AtomicUsize>,
    max_loaded_exits: usize,
    max_idle_exits: usize,
    scheduler: Arc<Scheduler>,
    binding: Option<Arc<B>>,
    task: Option<S::TaskId>,
    loaded_generation: Option<ExecutionGeneration>,
    completion_sent: bool,
    #[cfg(feature = "carrier-pool-test-control")]
    loaded_pre_entry_hook: Option<LoadedPreEntryHook<KickOf<S>>>,
    #[cfg(feature = "carrier-pool-test-control")]
    injected_death: Option<InjectedExecutorDeath>,
}

impl<S: CarrierSeat, B: IsaTaskBinding<S>> Lane<S, B> {
    /// The seat, for the ISA exit service's own mechanics. The lane's
    /// custody (what is loaded, under which lease generation, and the idle
    /// arm) is read-only from outside this module: only load, save and the
    /// exec retarget change it.
    pub(super) fn seat(&self) -> &S {
        &self.seat
    }

    pub(super) fn seat_mut(&mut self) -> &mut S {
        &mut self.seat
    }

    /// This executor's kick handle: the one every entry of its seat arms.
    pub(super) fn kick(&self) -> &KickOf<S> {
        &self.idle_kick
    }

    pub(super) fn scheduler(&self) -> &Arc<Scheduler> {
        &self.scheduler
    }

    /// The seat beside the scheduler, for an exit service that serves one
    /// stop against both.
    pub(super) fn seat_and_scheduler(&mut self) -> (&mut S, &Scheduler) {
        (&mut self.seat, &self.scheduler)
    }

    pub(super) fn loaded_binding(&self) -> Option<&Arc<B>> {
        self.binding.as_ref()
    }

    pub(super) fn loaded_task(&self) -> Option<S::TaskId> {
        self.task
    }

    pub(super) fn loaded_generation(&self) -> Option<ExecutionGeneration> {
        self.loaded_generation
    }

    /// Retire the idle arm before an exit service enters the seat again on
    /// its own arm: a CPU holds one live arm at a time. An exit service can
    /// drop the arm but never mint or replace it.
    pub(super) fn disarm_idle(&mut self) {
        self.idle_armed = None;
    }

    #[cfg(feature = "carrier-pool-test-control")]
    pub(super) fn injected_death(&self) -> Option<InjectedExecutorDeath> {
        self.injected_death
    }

    fn task(&self) -> Result<S::TaskId, TrapError> {
        self.task
            .ok_or_else(|| TrapError::Hypervisor("carrier executor has no loaded task".into()))
    }

    pub(super) fn publish_exit(&mut self, result: RunExitOf<S, B>) -> Result<(), TrapError> {
        self.completed
            .send(Ok(result))
            .map_err(|_| TrapError::Hypervisor("carrier completion receiver closed".into()))?;
        self.completion_sent = true;
        #[cfg(feature = "carrier-pool-test-control")]
        if self.injected_death == Some(InjectedExecutorDeath::AfterGuestExit) {
            return Err(TrapError::Hypervisor(
                "injected executor death after the guest exit".into(),
            ));
        }
        Ok(())
    }

    /// The exit for a completed loaded-lane crossing. The generic quantum
    /// loop may turn a syscall boundary into a preemption and save the lease
    /// there, so this is a syscall boundary only where the reschedule rule
    /// lets the lease be saved: the leader's own crossing on its root. A
    /// member's or a forked child's crossing resumes the guest instead, and
    /// a reschedule stays owed to the next boundary (#2962).
    pub(super) fn loaded_syscall_boundary(&self) -> Result<ExecutorExit, TrapError> {
        let task = self.task()?;
        if self.seat.leader_save_point(task)?.is_saveable() {
            Ok(ExecutorExit::Syscall)
        } else {
            Ok(ExecutorExit::ResumeEl1)
        }
    }

    /// The one neutral reschedule rule for every loaded carrier lane (#2962,
    /// #2991). Shutdown always preempts. A reschedule preempts at a reloadable
    /// save point (`LeaderSavePoint::Saveable`), defers and enrols a kick on
    /// transient non-saveable windows (`FaultStack`, `IstStack`,
    /// `SyscallPrologue`, `SuspendedRingOperation`), and leaves `need_resched`
    /// owed on `OffLeaderContext`.
    fn reschedule_decision(
        &self,
        task: S::TaskId,
        need_resched: &AtomicBool,
    ) -> Result<carrick_hal::carrier::stop::RescheduleDecision, TrapError> {
        let shutdown = carrick_hal::vcpu_run::current_shutdown_requested();
        let owed = need_resched.load(Ordering::Acquire);
        let save_point = if shutdown || !owed {
            carrick_hal::carrier::stop::LeaderSavePoint::Saveable
        } else {
            self.seat.leader_save_point(task)?
        };
        Ok(carrick_hal::carrier::stop::decide_loaded_reschedule(
            shutdown, owed, save_point,
        ))
    }

    /// Charge one loaded entry attempt and return the run's entry count.
    /// A proven admission refusal returns both reservations before reuse.
    fn charge_loaded_entry(&self) -> Result<usize, TrapError> {
        let lane_exited = self
            .loaded_exits
            .fetch_add(1, Ordering::AcqRel)
            .checked_add(1)
            .ok_or_else(|| TrapError::Hypervisor("carrier exit count overflow".into()))?;
        if lane_exited > self.max_loaded_exits {
            return Err(TrapError::Hypervisor(
                "loaded carrier lane guest exit budget exceeded".into(),
            ));
        }
        self.charge_total()
    }

    /// Charge one serviced idle stop against the run's budgets and return
    /// the run's entry count.
    pub(super) fn charge_idle_stop(&self) -> Result<usize, TrapError> {
        let lane_exited = self
            .idle_exits
            .fetch_add(1, Ordering::AcqRel)
            .checked_add(1)
            .ok_or_else(|| TrapError::Hypervisor("carrier exit count overflow".into()))?;
        if lane_exited > self.max_idle_exits {
            return Err(TrapError::Hypervisor(
                "idle carrier lane guest exit budget exceeded".into(),
            ));
        }
        self.charge_total()
    }

    fn charge_total(&self) -> Result<usize, TrapError> {
        self.total_exits
            .fetch_add(1, Ordering::AcqRel)
            .checked_add(1)
            .ok_or_else(|| TrapError::Hypervisor("carrier total exit count overflow".into()))
    }

    pub(super) fn total_exits(&self) -> usize {
        self.total_exits.load(Ordering::Acquire)
    }
}

pub(crate) struct CarrierExecutor<S: CarrierSeat, B: IsaTaskBinding<S>> {
    lane: Lane<S, B>,
    pub(super) service: ServiceOf<S, B>,
}

impl<S: CarrierSeat, B: IsaTaskBinding<S>> CarrierExecutor<S, B> {
    /// The task binding this executor has loaded, for the KVM exec
    /// retarget witness.
    #[cfg(feature = "carrier-pool-test-control")]
    pub(crate) fn loaded_binding(&self) -> Option<&Arc<B>> {
        self.lane.binding.as_ref()
    }

    /// The single terminal path for every executor lane: a lane error that
    /// ends the run reaches the run's completion receiver exactly once, so no
    /// early return can leave `prepare` waiting on a retired worker.
    fn settle_lane<T>(&mut self, result: Result<T, TrapError>) -> Result<T, TrapError> {
        if let Err(error) = &result
            && !self.lane.completion_sent
        {
            let _ = self.lane.completed.send(Err(error.to_string()));
            self.lane.completion_sent = true;
        }
        result
    }

    fn run_loaded_lane(
        &mut self,
        need_resched: &AtomicBool,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let Self { lane, service } = self;
        let task = lane.task()?;
        if lane.reschedule_decision(task, need_resched)?
            == carrick_hal::carrier::stop::RescheduleDecision::PreemptNow
        {
            return Ok(ExecutorExit::Preempted);
        }
        let binding = lane
            .binding
            .clone()
            .ok_or_else(|| TrapError::Hypervisor("carrier forward lost task binding".into()))?;
        let loaded_generation = lane.loaded_generation.ok_or_else(|| {
            TrapError::Hypervisor("carrier forward has no loaded lease generation".into())
        })?;
        let lease = submission.execution_lease_mut()?;
        LoadedOwner::new(binding.thread(), loaded_generation, binding.task()).admit(
            lease.thread_key(),
            lease.generation(),
            lane.task,
        )?;
        let mut ingress = service.publish_ingress(lane, &binding, task, loaded_generation)?;
        if let Some(exit) = service.resume_pending_retry(lane, &binding, task, submission)? {
            return Ok(exit);
        }
        if submission
            .execution_lease_mut()?
            .blocked_continuation()
            .is_some()
        {
            if let Some(exit) =
                service.retire_terminal_blocked(lane, &binding, task, &ingress, submission)?
            {
                return Ok(exit);
            }
            if let Some(reason) = submission
                .execution_lease_mut()?
                .finish_unready_blocked_control_quantum()
                .map_err(|error| TrapError::Hypervisor(error.to_string()))?
            {
                // Clear-then-probe: re-check both Closing retirement and a
                // real producer Ready event after clearing control_quantum.
                if let Some(exit) =
                    service.retire_terminal_blocked(lane, &binding, task, &ingress, submission)?
                {
                    return Ok(exit);
                }
                if submission
                    .execution_lease_mut()?
                    .blocked_continuation()
                    .is_none_or(|continuation| continuation.ready_event().is_ok())
                {
                    return service.resume_blocked(lane, &binding, task, submission);
                }
                return Ok(ExecutorExit::Blocked(reason));
            }
            return service.resume_blocked(lane, &binding, task, submission);
        }
        let exited = lane.charge_loaded_entry()?;
        lane.seat.prepare_entry()?;
        // The token disarms on drop: every way out that does not enter the
        // guest, the error included, disarms exactly once (the vCPU still
        // revokes its publication before reuse).
        let armed = lane.seat.arm_loaded_kick(task, &lane.idle_kick)?;
        #[cfg(feature = "carrier-pool-test-control")]
        if let Some(hook) = lane.loaded_pre_entry_hook.clone() {
            hook(need_resched, armed.kick());
        }
        // Arm-before-probe for Closing: a peer entering Closing after this
        // probe kicks the armed handle above; one that already requested this
        // member's retirement retires it here before entering the guest, even
        // when Runnable with no blocked continuation.
        if let Some(exit) = service.retire_terminal_before_entry(lane, &binding, task, &ingress)? {
            drop(armed);
            lane.loaded_exits.fetch_sub(1, Ordering::AcqRel);
            lane.total_exits.fetch_sub(1, Ordering::AcqRel);
            return Ok(exit);
        }
        match lane.reschedule_decision(task, need_resched)? {
            carrick_hal::carrier::stop::RescheduleDecision::PreemptNow => {
                drop(armed);
                return Ok(ExecutorExit::Preempted);
            }
            carrick_hal::carrier::stop::RescheduleDecision::DeferAndEnrol(reason) => {
                lane.seat.enrol_deferred_reschedule_kick(task, reason)?;
            }
            carrick_hal::carrier::stop::RescheduleDecision::Continue => {}
        }
        // The host signal pump kicks this lane only once its kick is armed.
        // A host signal that arrived after this boundary's ingress publication
        // but before the arm would otherwise wait for an unrelated exit: take
        // it now, through the same publication, before entering (#3258).
        if service.signal_pending_at_entry(lane, &ingress) {
            return Ok(ExecutorExit::ResumeEl1);
        }
        service.entering_loaded(lane, &mut ingress)?;
        let observed = lane
            .seat
            .entry_release_source()
            .map(EntryReleaseSource::revision);
        let stopped = lane.seat.run_loaded(task, &armed);
        drop(armed);
        if matches!(stopped, Err(TrapError::ExecutionAdmissionBusy))
            && let Some((observed, source)) = observed.zip(lane.seat.entry_release_source())
        {
            lane.loaded_exits.fetch_sub(1, Ordering::AcqRel);
            lane.total_exits.fetch_sub(1, Ordering::AcqRel);
            return Ok(ExecutorExit::DeferEntry(source.retain_wait(observed)));
        }
        let stopped = stopped?;
        let seat = LoadedSeat {
            binding: &binding,
            task,
            generation: loaded_generation,
            ingress,
            exited,
            submission,
        };
        match super::service::dispatch(service, lane, StopSeat::Loaded(seat, stopped))? {
            ServicedStop::Settled(exit) => Ok(exit),
            // A kick preempts here or leaves its reschedule owed; re-entry
            // is not a syscall boundary, so the generic loop cannot preempt
            // around this rule.
            ServicedStop::Returned => match lane.reschedule_decision(task, need_resched)? {
                carrick_hal::carrier::stop::RescheduleDecision::PreemptNow => {
                    Ok(ExecutorExit::Preempted)
                }
                carrick_hal::carrier::stop::RescheduleDecision::DeferAndEnrol(_)
                | carrick_hal::carrier::stop::RescheduleDecision::Continue => {
                    Ok(ExecutorExit::ResumeEl1)
                }
            },
            ServicedStop::Unsupported | ServicedStop::Service(_) | ServicedStop::RootExit(_) => {
                Err(TrapError::Hypervisor(
                    "a loaded stop yielded an idle peer's verdict".into(),
                ))
            }
        }
    }

    /// The idle peer's guest wait. It owns no host task lease, so its exit
    /// service may serve only what needs none.
    fn run_idle_lane(&mut self) -> Result<GuestIdleExit, TrapError> {
        let Self { lane, service } = self;
        if !lane.seat.is_idle_peer_slot() || lane.completion_sent {
            return Ok(GuestIdleExit::Unsupported);
        }
        lane.seat.prepare_entry()?;
        // The pool arms every idle wait (`arm_guest_idle`) before its final
        // runnable check; an unarmed idle entry could lose that kick.
        let armed = lane.idle_armed.as_ref().ok_or(TrapError::ArmedKickRefused(
            carrick_hal::ArmRefusal::Unarmed,
        ))?;
        let observed = lane
            .seat
            .entry_release_source()
            .map(EntryReleaseSource::revision);
        let stopped = lane.seat.run_idle_peer(armed);
        if matches!(stopped, Err(TrapError::ExecutionAdmissionBusy))
            && let Some((observed, source)) = observed.zip(lane.seat.entry_release_source())
        {
            return Ok(GuestIdleExit::DeferEntry(source.retain_wait(observed)));
        }
        match super::service::dispatch(service, lane, StopSeat::Idle(stopped?))? {
            ServicedStop::Returned => SettledIdleSlot::admit_source(lane.seat.idle_proof_source()?),
            ServicedStop::Unsupported => Ok(GuestIdleExit::Unsupported),
            ServicedStop::Service(service) => Ok(GuestIdleExit::Service(service)),
            ServicedStop::Settled(_) => Err(TrapError::Hypervisor(
                "the idle peer's stop yielded a loaded exit".into(),
            )),
            // The ring's owner decided the process's exit and the crossing
            // settled this slot. The lane publishes that verdict as the run's
            // terminal: it needs no host thread, so a ring-owned exiting
            // member (#4123) ends the run as a host-born one does, and x86
            // CPL0's idle root exit publishes the same way.
            ServicedStop::RootExit(exit) => {
                let terminal = service.root_exit_terminal(exit.status(), lane.total_exits())?;
                lane.publish_exit(terminal)?;
                Ok(GuestIdleExit::Idle(exit.into_settled()))
            }
        }
    }
}

impl<S: CarrierSeat, B: IsaTaskBinding<S>> Drop for CarrierExecutor<S, B> {
    fn drop(&mut self) {
        if !self.lane.completion_sent {
            let _ = self.lane.completed.send(Err(
                "carrier worker stopped before terminal guest exit".into(),
            ));
        }
    }
}

impl<S: CarrierSeat, B: IsaTaskBinding<S>> PersistentExecutor for CarrierExecutor<S, B> {
    type TaskBinding = B;

    fn load(&mut self, task: &RunnableTask<'_, Self::TaskBinding>) -> Result<(), TrapError> {
        let state = task.validate_for_load()?;
        task.binding()
            .load_image(&mut self.lane.seat, task.lease(), state)?;
        self.lane.task = Some(task.binding().task());
        self.lane.loaded_generation = Some(task.generation());
        self.lane.binding = Some(Arc::clone(task.binding()));
        Ok(())
    }

    fn run_until_boundary(
        &mut self,
        need_resched: &AtomicBool,
        submission: &mut ExecutorSubmissionContext<'_>,
    ) -> Result<ExecutorExit, TrapError> {
        let result = self.run_loaded_lane(need_resched, submission);
        self.settle_lane(result)
    }

    fn take_cpu_receipt(&mut self) -> ExecutorCpuReceipt {
        ExecutorCpuReceipt::default()
    }

    fn hardware_kick(&self) -> Result<ExactHardwareKick, TrapError> {
        let slot =
            self.lane.seat.physical_slot().ok_or_else(|| {
                TrapError::Hypervisor("carrier executor has no physical slot".into())
            })?;
        ExactHardwareKick::new(
            Box::new(self.lane.idle_kick.clone()),
            u64::from(slot.raw()),
            super::current_owner_thread_port(),
        )
    }

    /// Follow the loaded run root to its `execve` successor. The directory
    /// already published the successor's record and the predecessor gave up
    /// its terminal role; the seat's custody, the carrier's root binding and
    /// this executor's loaded task all move to the successor together, or
    /// none does.
    fn retarget_loaded_task(
        &mut self,
        retarget: LoadedExecRetarget<Self::TaskBinding>,
    ) -> Result<(), TrapError> {
        let LoadedExecRetarget {
            predecessor: predecessor_generation,
            successor,
            successor_generation,
        } = retarget;
        let lane = &mut self.lane;
        let predecessor = lane.binding.clone().ok_or_else(|| {
            TrapError::Hypervisor("carrier exec retarget has no loaded task".into())
        })?;
        if lane.task != Some(predecessor.task())
            || lane.loaded_generation != Some(predecessor_generation)
        {
            return Err(TrapError::Hypervisor(
                "carrier exec retarget lost its loaded predecessor".into(),
            ));
        }
        if !predecessor.is_exec_transferred() || successor.is_exec_transferred() {
            return Err(TrapError::Hypervisor(
                "carrier exec retarget requires a transferred predecessor and a live successor"
                    .into(),
            ));
        }
        self.service.retarget_loaded_exec(
            &mut lane.seat,
            &predecessor,
            &successor,
            successor_generation,
        )?;
        lane.task = Some(successor.task());
        lane.loaded_generation = Some(successor_generation);
        lane.binding = Some(successor);
        Ok(())
    }

    fn save(
        &mut self,
        mut lease: ThreadExecutionLease,
    ) -> Result<SavedRunnable, ExecutorSaveError> {
        let lane = &mut self.lane;
        let task = match lane.task.take() {
            Some(task) => task,
            None => {
                return Err(ExecutorSaveError::new(
                    TrapError::Hypervisor("carrier save without task".into()),
                    lease,
                ));
            }
        };
        lane.loaded_generation = None;
        // At shutdown, or once this lane published the run's result (its
        // exit ends the run), no image is ever reloaded: the CPU is reset
        // and the lease keeps its last snapshot. The CPU may stand on any
        // root then, such as a fork child's whose run failure it crossed
        // (#3249), so its image is never captured as the lease's own.
        if carrick_hal::vcpu_run::current_shutdown_requested() || lane.completion_sent {
            if let Err(error) = lane.seat.reset_for_shutdown(task) {
                return Err(ExecutorSaveError::new(
                    TrapError::Hypervisor(format!("carrier shutdown detach: {error}")),
                    lease,
                ));
            }
            lane.binding = None;
            return Ok(SavedRunnable::new(lease));
        }
        let Some(binding) = lane.binding.clone() else {
            return Err(ExecutorSaveError::new(
                TrapError::Hypervisor("carrier save lost its loaded task binding".into()),
                lease,
            ));
        };
        let (cpu, side) = match binding.save_image(&mut lane.seat, task) {
            Ok(saved) => saved,
            Err(error) => return Err(ExecutorSaveError::new(error, lease)),
        };
        let (mm, asid_generation) = match lease.task_state_authority() {
            Ok(identity) => identity,
            Err(error) => {
                return Err(ExecutorSaveError::new(
                    TrapError::Hypervisor(error.to_string()),
                    lease,
                ));
            }
        };
        if let Err(error) = lease.replace_task_state(MigratableTaskState {
            cpu,
            mm,
            asid_generation,
        }) {
            return Err(ExecutorSaveError::new(
                TrapError::Hypervisor(error.to_string()),
                lease,
            ));
        }
        if let Err(error) = binding.commit_saved(side) {
            return Err(ExecutorSaveError::new(error, lease));
        }
        lane.binding = None;
        Ok(SavedRunnable::new(lease))
    }

    fn invalidate_asid(
        &mut self,
        generation: crate::hvpatch::AsidGeneration,
    ) -> Result<(), TrapError> {
        self.lane.seat.invalidate_asid(generation)
    }

    fn note_bound_cpu(&mut self, cpu: Option<u32>) {
        self.lane.seat.note_bound_cpu(cpu);
    }

    fn validate_loaded_hardware_identity(&self) -> Result<(), TrapError> {
        self.lane.seat.validate_loaded_hardware_identity()
    }

    fn refresh_loaded_affinity(
        &mut self,
        thread: &carrick_kernel::kernel::Thread,
    ) -> Result<(), TrapError> {
        self.lane.seat.refresh_loaded_affinity(thread)
    }

    fn audit_boundary(&mut self) -> Result<(), TrapError> {
        self.lane.seat.audit_boundary()
    }

    fn destroy(mut self) -> Result<(), TrapError> {
        self.audit_boundary()
    }

    fn has_physical_idle_lane(&self) -> bool {
        self.lane.seat.is_idle_peer_slot() && self.lane.seat.zone_slot().is_none()
    }

    fn arm_guest_idle(&mut self) -> Result<(), TrapError> {
        let lane = &mut self.lane;
        #[cfg(feature = "carrier-pool-test-control")]
        if lane.injected_death == Some(InjectedExecutorDeath::IdlePeerFirstIdle)
            && lane.seat.is_idle_peer_slot()
        {
            return Err(TrapError::Hypervisor(
                "injected executor death at the idle peer's first guest idle".into(),
            ));
        }
        // Retire an earlier token first: its drop must not land after the
        // new arm.
        lane.idle_armed = None;
        #[cfg(feature = "carrier-pool-test-control")]
        if lane.injected_death == Some(InjectedExecutorDeath::IdlePeerUnarmedEntry) {
            return Ok(());
        }
        if lane.seat.is_idle_peer_slot() {
            lane.idle_armed = Some(lane.seat.arm_idle_kick(&lane.idle_kick)?);
        }
        Ok(())
    }

    fn disarm_guest_idle(&mut self) {
        self.lane.idle_armed = None;
    }

    fn wait_in_guest(&mut self) -> Result<GuestIdleExit, TrapError> {
        let result = self.run_idle_lane();
        self.settle_lane(result)
    }

    fn zone_slot(&self) -> Option<carrick_el1_abi::SlotId> {
        self.lane.seat.zone_slot()
    }

    fn carrier_away_slot(&self) -> Option<carrick_el1_abi::SlotId> {
        if self.lane.seat.is_idle_peer_slot() || self.lane.seat.zone_slot().is_some() {
            return None;
        }
        let cpu = self.lane.seat.physical_slot()?;
        carrick_el1_abi::SlotId::from_index(usize::try_from(cpu.raw()).ok()?)
    }
}

#[cfg(test)]
mod loaded_owner_tests {
    use super::*;
    use carrick_hal::guest_arch_binding::core_arch::{
        CarrierGeneration, ExecutionGeneration as ArchExecutionGeneration, TaskIdentity, TaskSerial,
    };
    use std::num::NonZeroU64;

    #[test]
    fn loaded_owner_rejects_wrong_lease_and_idle_peer() {
        let thread = ThreadKey::from_zone_identity(41, NonZeroU64::new(7).unwrap()).unwrap();
        let other = ThreadKey::from_zone_identity(42, NonZeroU64::new(8).unwrap()).unwrap();
        let task = TaskIdentity {
            carrier: CarrierGeneration::new(NonZeroU64::new(1).unwrap()),
            task: TaskSerial::new(NonZeroU64::new(41).unwrap()),
            execution: ArchExecutionGeneration::new(NonZeroU64::new(3).unwrap()),
        };
        let owner = LoadedOwner::new(thread, ExecutionGeneration::from_raw(3), task);
        assert!(
            owner
                .admit(thread, ExecutionGeneration::from_raw(3), Some(task))
                .is_ok()
        );
        assert!(
            owner
                .admit(other, ExecutionGeneration::from_raw(3), Some(task))
                .is_err()
        );
        assert!(
            owner
                .admit(thread, ExecutionGeneration::from_raw(4), Some(task))
                .is_err()
        );
        assert!(
            owner
                .admit(thread, ExecutionGeneration::from_raw(3), None)
                .is_err()
        );
    }
}
